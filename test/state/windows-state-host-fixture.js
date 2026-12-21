import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { basename, dirname, win32 } from "node:path";

import { openWindowsStateFilesystem } from "../../src/platform/windows/filesystem.js";
import { withWindowsStateHostSpawn } from "../../src/platform/windows/state-storage.js";

function replaceOnce(source, text, replacement) {
  const offset = source.indexOf(text);
  assert.notEqual(offset, -1, "Missing native fault boundary.");
  assert.equal(source.indexOf(text, offset + text.length), -1);
  return (
    source.slice(0, offset) + replacement + source.slice(offset + text.length)
  );
}

function flushFault(source) {
  source = replaceOnce(
    source,
    "Add-Operation 'state-flush' @('anchor')",
    "Add-Operation 'state-flush' @('anchor')\nAdd-Operation 'state-test-flush' @('anchor')",
  );
  for (const prefix of ["'state-stat', ", ""]) {
    const operations = `${prefix}'state-flush', 'state-flush-ancestry'`;
    const list = prefix ? operations : `@(${operations})`;
    source = replaceOnce(
      source,
      list,
      list.replace("'state-flush',", "'state-test-flush', 'state-flush',"),
    );
  }
  source = replaceOnce(
    source,
    "Add-Operation 'state-flush-parents' @('anchor')",
    "Add-Operation 'state-flush-parents' @('anchor')\nAdd-Operation 'state-test-flush-parents' @('anchor')",
  );
  source = replaceOnce(
    source,
    "$operation -ceq 'state-flush-parents'",
    "$operation -cin @('state-flush-parents', 'state-test-flush-parents')",
  );
  // A parent preparation whose creating request refuses its parent flush.
  source = replaceOnce(
    source,
    "Add-Operation 'state-parent' @('kind', 'parent', 'name', 'create')",
    "Add-Operation 'state-parent' @('kind', 'parent', 'name', 'create')\nAdd-Operation 'state-test-parent' @('kind', 'parent', 'name', 'create')",
  );
  source = replaceOnce(
    source,
    "$operation -cin @('state-parent', 'state-root', 'state-open')",
    "$operation -cin @('state-parent', 'state-test-parent', 'state-root', 'state-open')",
  );
  source = replaceOnce(
    source,
    "$isParent = Test-Same $Request['type'] 'state-parent'",
    "$isParent = $Request['type'] -cin @('state-parent', 'state-test-parent')",
  );
  return replaceOnce(
    source,
    "(Invoke-Native FlushFileBuffers $opened.handle)[0] -ne 0",
    String.raw`(Invoke-Native FlushFileBuffers $(
      if ($Request['type'] -cin @('state-test-flush', 'state-test-flush-parents', 'state-test-parent')) { $Zero } else { $opened.handle }
    ))[0] -ne 0`,
  );
}

const REPLACEMENT_INTERRUPTED = 73;

function replacementFault(source) {
  source = source.replaceAll(
    /^Add-Operation 'state-replace' @\([^)]*\)$/gmu,
    (declaration) =>
      `${declaration}\n${declaration.replace("'state-replace'", "'state-test-replace'")}`,
  );
  source = replaceOnce(
    source,
    "$operation -ceq 'state-replace'",
    "$operation -cin @('state-replace', 'state-test-replace')",
  );
  const operation =
    "  $status = Rename-StateFile $source.handle $parent $destination";
  const exit = `[Environment]::Exit(${REPLACEMENT_INTERRUPTED})`;
  return replaceOnce(
    source,
    operation,
    `    if ($Request['type'] -ceq 'state-test-replace' -and $Request.Contains('priorVolume')) { ${exit} }\n` +
      `${operation}\n` +
      `    if ($status -eq 0 -and $Request['type'] -ceq 'state-test-replace') { ${exit} }`,
  );
}

function lowIntegrityProbe(source) {
  source = replaceOnce(
    source,
    "DuplicateToken = @(",
    "DuplicateTokenEx = @($B, $H, $D, $H, $D, $D, $H)\n    SetTokenInformation = @($B, $H, $D, $H, $D)\n    DuplicateToken = @(",
  );
  return replaceOnce(
    source,
    "$opened = Open-Native $Entry '' 0x1201ff $ShareAll ($OpenOptions -bor 1)",
    String.raw`
  # Restrict only this thread for the access witness. The same account
  # retains ownership and its full-control DACL. No elevated token is used.
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $token = $Zero
  $context = $null
  $label = $Marshal::AllocHGlobal(32)
  try {
    if ((Invoke-Native DuplicateTokenEx $identity.Token 0x8c $Zero 2 2 $label)[0] -eq 0) { throw 'Duplicate failed.' }
    $token = $Marshal::ReadIntPtr($label)
    $sid = [Security.Principal.SecurityIdentifier]::new('S-1-16-4096')
    $bytes = [byte[]]::new($sid.BinaryLength)
    $sid.GetBinaryForm($bytes, 0)
    $Marshal::Copy([byte[]]::new(32), 0, $label, 32)
    $sidBuffer = [IntPtr]::Add($label, 16)
    $Marshal::Copy($bytes, 0, $sidBuffer, $bytes.Length)
    $Marshal::WriteIntPtr($label, $sidBuffer)
    $Marshal::WriteInt32($label, 8, 0x20)
    if ((Invoke-Native SetTokenInformation $token 25 $label (16 + $bytes.Length))[0] -eq 0) { throw 'Integrity reduction failed.' }
    $context = [Security.Principal.WindowsIdentity]::Impersonate($token)
    $read = Open-Native $Entry '' $DirectoryAccess $ShareAll ($OpenOptions -bor 1)
    if ($null -eq $read.handle) { throw 'The DACL did not permit reading as the restricted owner.' }
    try {
      if (-not (Test-Identity $Entry (Get-Observation $read.handle))) { throw 'Read identity mismatch.' }
    } finally { Close-Native $read.handle }
    $opened = Open-Native $Entry '' 0x1201ff $ShareAll ($OpenOptions -bor 1)
    if ($opened.status -ne 0xC0000022L) {
      if ($null -ne $opened.handle) { Close-Native $opened.handle }
      throw 'Expected an NTFS access denial.'
    }
  } finally {
    if ($null -ne $context) { $context.Dispose() }
    if ($token -ne $Zero) { Close-Native $token }
    $identity.Dispose()
    $Marshal::FreeHGlobal($label)
  }
`,
  );
}

const NAME_CHANGES = new Set(["state-rename", "state-replace", "state-remove"]);
const MUTATIONS = new Set([
  "state-create-file",
  "state-write",
  "state-truncate",
  "state-flush-file",
  "state-flush",
  "state-flush-ancestry",
  "state-flush-parents",
  ...NAME_CHANGES,
]);
const samePath = (left, right) =>
  left !== undefined &&
  right !== undefined &&
  win32.normalize(left).toLowerCase() === win32.normalize(right).toLowerCase();

// Resolve a request frame's anchor or parent to the path its host opened.
function logRequest(host, frame) {
  const entry = { host: host.index, id: frame.id, type: frame.type };
  if (frame.type === "open" && typeof frame.drive === "string")
    entry.path = `${frame.drive}:\\${frame.components.join("\\")}`;
  if (["state-parent", "state-root", "state-open"].includes(frame.type)) {
    entry.path = win32.join(host.anchors.get(frame.parent), frame.name);
    entry.create = frame.create === "yes";
    if (frame.access !== undefined) entry.access = frame.access;
  }
  if (frame.type === "state-open") entry.access = frame.access;
  // One request creates, writes, flushes and retires the named file.
  if (frame.type === "state-create-file") {
    entry.path = win32.join(host.anchors.get(frame.parent), frame.name);
    entry.create = true;
    entry.access = "write";
  }
  if (
    ["open", "metadata", "state-observe"].includes(frame.type) &&
    frame.parent !== undefined
  )
    entry.path = win32.join(host.anchors.get(frame.parent), frame.name);
  if (frame.type === "state-observe-read") {
    entry.offset = frame.offset;
    entry.count = frame.count;
  }
  if (NAME_CHANGES.has(frame.type) || frame.type === "state-publish-payload") {
    entry.parent = host.anchors.get(frame.parent);
    entry.name = frame.name;
    entry.destination = frame.destination;
    entry.witnesses = frame.witnesses;
  }
  if (frame.anchor !== undefined) {
    entry.anchor = String(frame.anchor);
    entry.path = host.anchors.get(frame.anchor);
    entry.opened = host.opened.get(frame.anchor);
  }
  // A request without a reply was lost.
  entry.outcome = "lost";
  host.requests.set(frame.id, entry);
  return entry;
}

// Each reply settles the request with the same id: verified, or its refusal.
function logReplies(host, text, requestCount, onReply) {
  const lines = text.split("\n");
  for (const line of lines.slice(0, -1)) {
    let frame;
    try {
      frame = JSON.parse(line);
    } catch {
      continue;
    }
    const entry = host.requests.get(frame?.id);
    if (entry === undefined || frame.type === "query-work") continue;
    host.requests.delete(frame.id);
    entry.outcome = frame.type === "refused" ? frame.reason : "verified";
    if (entry.type === "state-observe-read" && frame.type === "state-data") {
      entry.bytesRead = Buffer.from(frame.data, "base64").length;
      entry.repliedAfterRequest = requestCount;
    }
    if (frame.type === "state-retired") {
      entry.links = frame.observation.links;
      entry.deletePending = frame.deletePending;
    }
    // A created state file binds its continuity anchor to the same path.
    if (
      (frame.type === "anchor" || frame.type === "state-file") &&
      entry.path !== undefined
    ) {
      entry.anchor = String(frame.anchor);
      if (frame.observation?.kind === "file") {
        const { volume, fileId, creationTime, size } = frame.observation;
        entry.identity = `${volume}:${fileId}:${creationTime}`;
        entry.size = size;
      }
      host.anchors.set(frame.anchor, entry.path);
      host.opened.set(frame.anchor, entry);
    }
    onReply?.(entry);
  }
  return lines.at(-1);
}

// Track host exit independently of the RunStore outcome and even if the host
// failed before opening a session. Faults use the real host and protocol.
export function withPrivateStateHosts(run) {
  const hosts = [];
  // Every request frame issued to each host, in order, with its outcome.
  const requests = [];
  let stopAfter;
  let refuseAfter;
  let refuseParentAfter;
  let parentFlushRequested = false;
  let createFlushRequested = false;
  let holdStartup;
  let stops = 0;
  let flushRequested = false;
  let flushAttempts = 0;
  let restrictNextHost = false;
  let injectFlush = false;
  let nextRequest;
  let replacementToInterrupt;
  let replacementInterruptions = 0;
  let deleteWitnessNextHost = false;
  let nextReply;

  function spawnHost(hold, command, args, options) {
    const child = spawnChild(command, args, {
      ...options,
      ...(hold && { stdio: ["pipe", "pipe", "pipe"] }),
    });
    if (hold) {
      let pending = "";
      child.stderr.on("data", (chunk) => {
        pending += chunk.toString("utf8");
        if (pending.length > 1024) {
          child.kill();
          return;
        }
        if (pending.includes("payload-fixture-held"))
          hold.reached.resolve(() =>
            child.stdin.write("release-payload-fixture\n"),
          );
      });
    }
    const host = {
      retired: false,
      index: hosts.length,
      anchors: new Map(),
      // The request that opened each anchor.
      opened: new Map(),
      requests: new Map(),
      stopArmed: false,
    };
    hosts.push(host);
    child.once("exit", (code) => {
      host.retired = true;
      if (code === REPLACEMENT_INTERRUPTED) replacementInterruptions++;
    });
    child.once("error", () => {
      if (child.pid === undefined) host.retired = true;
    });
    const restrict = restrictNextHost;
    restrictNextHost = false;
    const injectReplacement = replacementToInterrupt !== undefined;
    const deleteWitness = deleteWitnessNextHost;
    deleteWitnessNextHost = false;
    const faulted =
      restrict ||
      injectFlush ||
      injectReplacement ||
      deleteWitness ||
      hold ||
      nextRequest !== undefined;
    // The session attaches its only reply listener after spawn returns.
    if (child.stdout) {
      const on = child.stdout.on.bind(child.stdout);
      let pending = "";
      child.stdout.on = (event, listener, ...rest) =>
        on(
          event,
          event === "data"
            ? (chunk) => {
                pending = logReplies(
                  host,
                  pending + chunk.toString("utf8"),
                  requests.length,
                  (entry) => {
                    if (!nextReply?.matches(entry)) return;
                    const { resolve } = nextReply;
                    nextReply = undefined;
                    resolve(entry);
                  },
                );
                return listener(chunk);
              }
            : listener,
          ...rest,
        );
    }
    if (child.stdin) {
      const write = child.stdin.write.bind(child.stdin);
      let bootstrap = true;
      child.stdin.write = (data, ...parameters) => {
        if (bootstrap) {
          bootstrap = false;
          if (!faulted) return write(data, ...parameters);
          let script = Buffer.from(data.trim(), "base64").toString("utf8");
          if (restrict) script = lowIntegrityProbe(script);
          if (injectFlush) script = flushFault(script);
          if (injectReplacement) script = replacementFault(script);
          if (hold) {
            const { boundary, line, guard } = hold;
            const start = script.indexOf(boundary);
            assert.notEqual(start, -1, "Missing publication hold function.");
            const end = script.indexOf("\nfunction ", start + boundary.length);
            assert.notEqual(end, -1);
            const pause = [
              line,
              `    if (${guard}) {`,
              "      [Console]::Error.WriteLine('payload-fixture-held')",
              "      [Console]::Error.Flush()",
              "      if ($Reader.ReadLine() -cne 'release-payload-fixture') { throw 'Invalid fixture release.' }",
              "    }",
            ].join("\n");
            script =
              script.slice(0, start) +
              replaceOnce(script.slice(start, end), line, pause) +
              script.slice(end);
          }
          if (deleteWitness) {
            script = replaceOnce(
              script,
              "    'read' { 0 }",
              "    'read' { 0 }\n    'delete-witness' { 0x10000 }",
            );
          }
          return write(
            `${Buffer.from(script, "utf8").toString("base64")}\n`,
            ...parameters,
          );
        }
        let frame;
        try {
          frame = JSON.parse(data.slice(0, data.indexOf("\n")));
        } catch {
          return write(data, ...parameters);
        }
        const entry = logRequest(host, frame);
        requests.push(entry);
        if (frame.type === "state-flush" && host.stopArmed) {
          // Withhold the parent flush and lose the host instead.
          host.stopArmed = false;
          host.requests.delete(frame.id);
          entry.outcome = "stopped";
          stops++;
          child.kill();
          return true;
        }
        if (stopAfter?.(entry)) {
          stopAfter = undefined;
          host.stopArmed = true;
        }
        if (refuseAfter?.(entry)) {
          refuseAfter = undefined;
          flushRequested = true;
        }
        if (refuseParentAfter?.(entry)) {
          refuseParentAfter = undefined;
          parentFlushRequested = true;
        }
        if (!faulted) return write(data, ...parameters);
        if (nextRequest?.matches(frame)) {
          const { run } = nextRequest;
          nextRequest = undefined;
          run(frame);
        }
        if (
          injectReplacement &&
          frame.type === "state-replace" &&
          frame.destination === replacementToInterrupt
        ) {
          replacementToInterrupt = undefined;
          frame.type = "state-test-replace";
          return write(`${JSON.stringify(frame)}\n`, ...parameters);
        }
        if (
          createFlushRequested &&
          frame.type === "state-parent" &&
          frame.create === "yes"
        ) {
          createFlushRequested = false;
          entry.injected = true;
          frame.type = "state-test-parent";
          return write(`${JSON.stringify(frame)}\n`, ...parameters);
        }
        if (parentFlushRequested && frame.type === "state-flush-parents") {
          parentFlushRequested = false;
          entry.injected = true;
          frame.type = "state-test-flush-parents";
          return write(`${JSON.stringify(frame)}\n`, ...parameters);
        }
        if (flushRequested && frame.type === "state-flush") {
          flushRequested = false;
          flushAttempts++;
          entry.injected = true;
          frame.type = "state-test-flush";
          return write(`${JSON.stringify(frame)}\n`, ...parameters);
        }
        return write(data, ...parameters);
      };
    }
    return child;
  }
  const spawn = (...args) => spawnHost(undefined, ...args);

  // A held open waits after its host is ready, outside the host's bounds.
  async function afterStart() {
    const hold = holdStartup;
    holdStartup = undefined;
    if (hold === undefined) return;
    hold.reached.resolve();
    await hold.released.promise;
  }

  return withWindowsStateHostSpawn(
    spawn,
    () =>
      run({
        withHosts: (operation, onObservation) =>
          withWindowsStateHostSpawn(
            spawn,
            operation,
            afterStart,
            onObservation,
          ),
        retired: () => hosts.every((host) => host.retired),
        openFilesystem: (hold) =>
          openWindowsStateFilesystem({
            spawn: hold ? (...args) => spawnHost(hold, ...args) : spawn,
          }),
        nextReply(matches) {
          assert.equal(nextReply, undefined);
          const reply = Promise.withResolvers();
          nextReply = { matches, resolve: reply.resolve };
          return reply.promise;
        },
        async withDeleteWitness(stateRoot, runId, name, operation) {
          deleteWitnessNextHost = true;
          const filesystem = await openWindowsStateFilesystem({ spawn });
          try {
            const parent = await filesystem.openDirectory(dirname(stateRoot));
            const root = await parent.openState(
              basename(stateRoot),
              "directory",
              { root: true },
            );
            const runs = await root.openState("runs", "directory");
            const run = await runs.openState(runId, "directory");
            await run.openState(name, "file", { access: "delete-witness" });
            await assert.rejects(run.openState(name, "file"), {
              reason: "sharing",
            });
            return await operation();
          } finally {
            await filesystem.close();
          }
        },
        beforeRequest(matches, run) {
          assert.equal(nextRequest, undefined);
          nextRequest = { matches, run };
        },
        enableFlushFault: () => {
          injectFlush = true;
        },
        failNextFlush: () => {
          flushRequested = true;
        },
        flushAttempts: () => flushAttempts,
        interruptReplacement: (destination) => {
          replacementToInterrupt = destination;
        },
        replacementInterruptions: () => replacementInterruptions,
        // After a matched request, lose its host instead of its next flush.
        stopHostAfter(matches) {
          assert.equal(stopAfter, undefined);
          stopAfter = matches;
        },
        stops: () => stops,
        // After a matched request, refuse the next parent flush natively. Only
        // hosts spawned after this call carry the flush fault.
        refuseFlushAfter(matches) {
          assert.equal(refuseAfter, undefined);
          injectFlush = true;
          refuseAfter = matches;
        },
        // After a matched request, refuse the next parent-setup flush
        // natively. Only hosts spawned after this call carry the fault.
        refuseParentFlushAfter(matches) {
          assert.equal(refuseParentAfter, undefined);
          injectFlush = true;
          refuseParentAfter = matches;
        },
        // Refuse the parent flush of the next exclusive parent creation
        // natively, after the directory is created. Only hosts spawned after
        // this call carry the fault.
        refuseNextCreateFlush() {
          injectFlush = true;
          createFlushRequested = true;
        },
        // Pause the next open after its host starts, before it enters the
        // store gate.
        holdNextHostStartup() {
          assert.equal(holdStartup, undefined);
          holdStartup = {
            reached: Promise.withResolvers(),
            released: Promise.withResolvers(),
          };
          const { reached, released } = holdStartup;
          return { reached: reached.promise, release: released.resolve };
        },
        // The number of requests sent to every state host.
        requestCount: () => requests.length,
        // Every request from the given count, in host request order.
        requests: (from = 0) =>
          requests.slice(from).map(({ opened: _opened, ...entry }) => entry),
        // Every effect request, each mutation or creating open, in host
        // request order.
        effects: () =>
          requests
            .filter((entry) => MUTATIONS.has(entry.type) || entry.create)
            .map(({ opened: _opened, ...entry }) => entry),
        // Name changes and file flushes of the named files in host request
        // order. Each carries the next parent flush of the same host only when
        // no other mutation intervenes. A file flush is `reopened` when its
        // host opened the flushed handle after its own latest name change
        // into that file. Directories given by label mark each entry with the
        // label of its parent. With `witnesses`, a name change also carries
        // the pairing of the latest same-host flush of each exact witness
        // anchor it lists, or `null`.
        pairedFrames(names, directory, { witnesses = false } = {}) {
          const labels =
            typeof directory === "object" ? Object.entries(directory) : null;
          const paired = [];
          const pairing = (entry, index) => {
            const fileFlush = entry.type === "state-flush-file";
            if (!fileFlush && !NAME_CHANGES.has(entry.type)) return null;
            // A name change matches by its destination or its source.
            const name = fileFlush
              ? win32.basename(entry.path ?? "")
              : [entry.destination, entry.name].find((candidate) =>
                  names.includes(candidate),
                );
            const parent = fileFlush
              ? win32.dirname(entry.path ?? "")
              : entry.parent;
            const label = labels?.find(([, path]) => samePath(parent, path));
            if (
              !names.includes(name) ||
              (labels === null
                ? directory !== undefined && !samePath(parent, directory)
                : label === undefined)
            )
              return null;
            let flush = null;
            for (const next of requests.slice(index + 1)) {
              if (next.host !== entry.host) continue;
              if (next.type === "state-flush" && samePath(next.path, parent)) {
                flush = {
                  outcome: next.outcome,
                  ...(next.injected ? { injected: true } : {}),
                };
                break;
              }
              if (MUTATIONS.has(next.type) || next.create) break;
            }
            const changed = fileFlush
              ? requests.findLastIndex(
                  (change, at) =>
                    at < index &&
                    change.host === entry.host &&
                    change.outcome === "verified" &&
                    ["state-rename", "state-replace"].includes(change.type) &&
                    change.destination === name &&
                    samePath(change.parent, parent),
                )
              : -1;
            return {
              type: entry.type,
              name,
              ...(label === undefined ? {} : { at: label[0] }),
              ...(changed !== -1 && requests.indexOf(entry.opened) > changed
                ? { reopened: true }
                : {}),
              // A tracked source renamed to another name keeps its destination.
              ...(entry.destination !== undefined && entry.destination !== name
                ? { destination: entry.destination }
                : {}),
              outcome: entry.outcome,
              flush,
            };
          };
          requests.forEach((entry, index) => {
            const value = pairing(entry, index);
            if (value === null) return;
            if (witnesses && entry.witnesses !== undefined)
              value.witnesses = entry.witnesses.map((witness) => {
                const synced = requests.findLastIndex(
                  (sync, at) =>
                    at < index &&
                    sync.host === entry.host &&
                    sync.type === "state-flush-file" &&
                    sync.anchor === String(witness),
                );
                return synced === -1 ? null : pairing(requests[synced], synced);
              });
            paired.push(value);
          });
          return paired;
        },
        restrictNextHost: () => {
          restrictNextHost = true;
        },
      }),
    afterStart,
  );
}

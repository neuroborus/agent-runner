import assert from "node:assert/strict";
import { spawn as spawnChild } from "node:child_process";
import { basename, dirname } from "node:path";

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
  return replaceOnce(
    source,
    "(Invoke-Native FlushFileBuffers $opened.handle)[0] -ne 0",
    String.raw`(Invoke-Native FlushFileBuffers $(
      if ($Request['type'] -ceq 'state-test-flush') { $Zero } else { $opened.handle }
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

// Track host exit independently of the RunStore outcome and even if the host
// failed before opening a session. Faults use the real host and protocol.
export function withPrivateStateHosts(run) {
  const hosts = [];
  let flushRequested = false;
  let flushAttempts = 0;
  let restrictNextHost = false;
  let injectFlush = false;
  let nextRequest;
  let replacementToInterrupt;
  let replacementInterruptions = 0;
  let deleteWitnessNextHost = false;

  function spawn(...args) {
    const child = spawnChild(...args);
    const host = { retired: false };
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
    if (
      restrict ||
      injectFlush ||
      injectReplacement ||
      deleteWitness ||
      nextRequest !== undefined
    ) {
      const write = child.stdin.write.bind(child.stdin);
      let bootstrap = true;
      child.stdin.write = (data, ...parameters) => {
        if (bootstrap) {
          bootstrap = false;
          let script = Buffer.from(data.trim(), "base64").toString("utf8");
          if (restrict) script = lowIntegrityProbe(script);
          if (injectFlush) script = flushFault(script);
          if (injectReplacement) script = replacementFault(script);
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
        const frame = JSON.parse(data.slice(0, data.indexOf("\n")));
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
        if (flushRequested && frame.type === "state-flush") {
          flushRequested = false;
          flushAttempts++;
          frame.type = "state-test-flush";
          return write(`${JSON.stringify(frame)}\n`, ...parameters);
        }
        return write(data, ...parameters);
      };
    }
    return child;
  }

  return withWindowsStateHostSpawn(spawn, () =>
    run({
      withHosts: (operation) => withWindowsStateHostSpawn(spawn, operation),
      retired: () => hosts.every((host) => host.retired),
      openFilesystem: () => openWindowsStateFilesystem({ spawn }),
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
      restrictNextHost: () => {
        restrictNextHost = true;
      },
    }),
  );
}

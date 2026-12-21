import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { addAbortListener, once } from "node:events";
import { join } from "node:path";
import { createInterface } from "node:readline";

import { ownershipDiagnosticFrom } from "../../../src/platform/ownership-diagnostic.js";
import { HOST_SCRIPT } from "../../../src/platform/windows/job-host.js";
import { launchJobProcess } from "../../../src/platform/windows/job-launch.js";
import {
  resolveWindowsDirectory,
  windowsProcessIdentity,
} from "../../../src/platform/windows/process-facts/index.js";
import { observeNativeHost, within } from "./index.js";

const LAUNCH_BUDGET = 180_000;
const IO_LIMIT = 1024 * 1024;
const ADMISSION_DIAGNOSTIC =
  /(?:^|\n)(Runtime verification failed \(ERR_RUNTIME_ADMISSION\): Runtime admission or retirement state could not be verified; the specific cause is unavailable\.)\r?\n/u;
export const WITNESS_FAILURES = Object.freeze({
  mcpInitializationTimedOut: "MCP initialization timed out.",
  mcpDiscoveryTimedOut: "MCP discovery timed out.",
  mcpWaitProgressTimedOut: "The wait did not report the creation event.",
  mcpConcurrentStatusTimedOut: "Concurrent status timed out.",
  mcpWaitReplyTimedOut: "The bounded wait did not reply.",
  mcpRetirementAtEofTimedOut: "Installed MCP did not retire at EOF.",
  mcpRetiredBeforeStdinClose:
    "Installed MCP retired before the client closed stdin.",
  mcpRetiredBeforeStdinFinished: "Installed MCP retired before stdin finished.",
  mcpStdinDidNotFinish: "Installed MCP stdin did not finish.",
  liveNodeNotObserved: "The Job did not observe a live Node member.",
  exitAtEofTimedOut: "The installed process did not exit at EOF.",
});

function replaceOnce(source, marker, replacement) {
  assert.equal(source.split(marker).length, 2, "Job observation seam moved.");
  return source.replace(marker, () => replacement);
}

// Only the external Job owner is instrumented. The installed Node process
// receives the ordinary shim command, environment and streams.
function witnessScript(node, command) {
  const image = Buffer.from(node, "utf8").toString("base64");
  const marker = "function Send-Members {";
  const script = replaceOnce(
    HOST_SCRIPT,
    marker,
    `function Send-LiveNode([int]$Budget, [Diagnostics.Stopwatch]$Clock) {
  $expected = $Encoding.GetString([Convert]::FromBase64String('${image}'))
  do {
    Update-Members
    foreach ($member in $Members) {
      if (-not [string]::Equals($member.image, $expected, [StringComparison]::OrdinalIgnoreCase)) { continue }
      $created = Get-CreationTime $member.handle
      $actual = Get-ImageName $member.handle
      if ($null -eq $created -or $created -ne $member.creationTime -or
          -not [string]::Equals($actual, $expected, [StringComparison]::OrdinalIgnoreCase) -or
          (Invoke-Native WaitForSingleObject $member.handle 0)[0] -ne 258 -or
          $clock.ElapsedMilliseconds -gt $Budget) { continue }
      $record = [ordered]@{
        id = $member.id; pid = $member.pid; image = $actual
        creationTime = [string]$created; build = $S.boot.build; bootSequence = $S.boot.bootSequence
      }
      $bytes = $Encoding.GetBytes((ConvertTo-Json -InputObject $record -Compress) + [char]10)
      $output = [Console]::OpenStandardError()
      $output.Write($bytes, 0, $bytes.Length)
      $output.Flush()
      return
    }
    $remaining = $Budget - $clock.ElapsedMilliseconds
    if ($remaining -le 0 -or (Test-Signaled $Process)) { return }
    # Job notifications wake the bounded observation as children arrive.
    $null = Invoke-Native GetQueuedCompletionStatus $Port $PortScratchBuffer ([IntPtr]::Add($PortScratchBuffer, 8)) ([IntPtr]::Add($PortScratchBuffer, 16)) ([uint32][Math]::Min([long]50, $remaining))
  } while ($clock.ElapsedMilliseconds -lt $Budget)
}
${marker}${command === "mcp" ? "\n  Send-LiveNode 1000 ([Diagnostics.Stopwatch]::StartNew())" : ""}
`,
  );
  if (command === "mcp") return script;
  const resume = "$call = Invoke-Native ResumeThread $Thread";
  const armed = replaceOnce(
    script,
    resume,
    `$liveClock = [Diagnostics.Stopwatch]::StartNew()\n    ${resume}`,
  );
  const released = "Send-Frame ([ordered]@{ type = 'released' })";
  return replaceOnce(
    armed,
    released,
    `${released}\n    Send-LiveNode 10000 $liveClock`,
  );
}

function collect(stream, controller, label) {
  const chunks = [];
  let size = 0;
  let truncated = false;
  let ended = false;
  stream.on("data", (chunk) => {
    const remaining = IO_LIMIT - size;
    if (remaining > 0) {
      const captured =
        chunk.length <= remaining
          ? chunk
          : Buffer.from(chunk.subarray(0, remaining));
      chunks.push(captured);
      size += captured.length;
    }
    if (chunk.length > remaining && !truncated) {
      truncated = true;
      controller.abort(new Error(`${label} exceeded its output bound.`));
    }
  });
  stream.once("end", () => (ended = true));
  stream.on("error", (error) => controller.abort(error));
  const bytes = () => Buffer.concat(chunks, size);
  return {
    get ended() {
      return ended;
    },
    get truncated() {
      return truncated;
    },
    bytes,
    text() {
      assert.ok(ended, `${label} did not reach EOF.`);
      assert.ok(!truncated, `${label} exceeded its output bound.`);
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        bytes(),
      );
    },
  };
}

function summarizeJobError(error) {
  const { code, stage, reason, resume } = error ?? {};
  const nativeStatus = error?.nativeStatus ?? error?.error;
  return {
    code:
      code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" ||
      code === "ERR_WINDOWS_JOB_SETUP"
        ? code
        : null,
    site: ownershipDiagnosticFrom(error)?.site ?? null,
    stage: ["release", "wait", "stop"].includes(stage) ? stage : null,
    reason: ["deadline", "unsignaled-member"].includes(reason) ? reason : null,
    resume: ["not-attempted", "resumed", "uncertain"].includes(resume)
      ? resume
      : null,
    nativeStatus:
      Number.isInteger(nativeStatus) &&
      nativeStatus >= 0 &&
      nativeStatus <= 0xffffffff
        ? nativeStatus
        : null,
  };
}

function summarizeRetirement(receipt) {
  if (receipt === undefined) return null;
  const {
    resume,
    activeProcesses,
    totalProcesses,
    members,
    truncated,
    capped,
    unverified,
  } = receipt;
  return {
    resume,
    activeProcesses,
    totalProcesses,
    retainedMembers: members.length,
    truncated,
    capped,
    unverified,
  };
}

// Arm before release so an exit or EOF already seen by the client cannot be
// mistaken for retirement caused by closing stdin.
export function guardInputClose({ stdin, stdout, stderr }, processExit) {
  let early = false;
  let finished = false;
  const checkEarly = () => {
    if (!finished) early = true;
  };
  void processExit.then(checkEarly);
  for (const stream of [stdout, stderr]) {
    stream.once("end", checkEarly);
    stream.once("close", checkEarly);
  }
  return async () => {
    assert.ok(
      !early &&
        !stdin.writableEnded &&
        !stdin.destroyed &&
        !stdout.readableEnded &&
        !stdout.destroyed &&
        !stderr.readableEnded &&
        !stderr.destroyed,
      WITNESS_FAILURES.mcpRetiredBeforeStdinClose,
    );
    const closed = new Promise((resolve, reject) => {
      stdin.end((error) => {
        if (error) reject(error);
        else {
          finished = true;
          resolve();
        }
      });
    });
    await within(closed, 5_000, WITNESS_FAILURES.mcpStdinDidNotFinish);
    assert.ok(stdin.writableFinished, WITNESS_FAILURES.mcpStdinDidNotFinish);
    assert.ok(!early, WITNESS_FAILURES.mcpRetiredBeforeStdinFinished);
  };
}

export async function runInstalledShim(
  fixture,
  installation,
  command,
  signal,
  interact,
  {
    cmd = join(resolveWindowsDirectory(), "System32", "cmd.exe"),
    launch = launchJobProcess,
  } = {},
) {
  const shim = ".\\agent-run.cmd";
  const controller = new AbortController();
  const launchTimeout = AbortSignal.timeout(LAUNCH_BUDGET);
  const budget = AbortSignal.any([signal, controller.signal, launchTimeout]);
  let host;
  let witnessOutput;
  const source = witnessScript(installation.node, command);
  const job = await launch(cmd, ["/d", "/s", "/c", shim, command], {
    cwd: fixture.paths.prefix,
    env: {
      ...installation.env,
      ComSpec: cmd,
      PATHEXT: ".COM;.EXE;.BAT;.CMD",
    },
    streams: true,
    signal: budget,
    spawn(file, args, options) {
      const child = spawn(file, args, {
        ...options,
        stdio: ["pipe", "pipe", "pipe"],
      });
      host = observeNativeHost(child);
      witnessOutput = collect(child.stderr, controller, "Job witness");
      const write = child.stdin.write.bind(child.stdin);
      child.stdin.write = (chunk, ...rest) => {
        child.stdin.write = write;
        if (
          chunk !==
          Buffer.from(HOST_SCRIPT, "utf8").toString("base64") + "\n"
        ) {
          controller.abort(new Error("Job host script upload changed."));
          return write(chunk, ...rest);
        }
        return write(
          Buffer.from(source, "utf8").toString("base64") + "\n",
          ...rest,
        );
      };
      return child;
    },
  });
  const { stdin, stdout, stderr } = job.streams;
  const mcp = command === "mcp";
  const closeInput = mcp ? guardInputClose(job.streams, job.exited) : null;
  const witnesses = mcp ? createInterface({ input: host.child.stderr }) : null;
  const observations = [];
  async function inspectNode() {
    const line = once(witnesses, "line");
    const [inspection, [json]] = await within(
      Promise.all([job.inspect(), line]),
      10_000,
      WITNESS_FAILURES.liveNodeNotObserved,
    );
    const record = JSON.parse(json);
    const member = inspection.members.find(({ id }) => id === record.id);
    assert.equal(member?.pid, record.pid);
    assert.equal(member?.image, record.image);
    if (observations.length !== 0) assert.deepEqual(record, observations[0]);
    observations.push(record);
  }
  stdin.on("error", (error) => controller.abort(error));
  const output = collect(stdout, controller, "Installed stdout");
  const errors = collect(stderr, controller, "Installed stderr");
  let primaryExitObserved = false;
  const exited = Promise.all([
    job.exited.then(() => {
      primaryExitObserved = true;
    }),
    // Register the EOF listeners before release, even for the short CLI.
    new Promise((resolve) => stdout.once("end", resolve)),
    new Promise((resolve) => stderr.once("end", resolve)),
  ]);
  const aborted = Promise.withResolvers();
  const abortListener = addAbortListener(budget, () =>
    aborted.reject(budget.reason),
  );
  aborted.promise.catch(() => {});
  let result;
  let receipt;
  let startupOutcome = "interaction-failed";
  let interactionFailure = null;
  try {
    budget.throwIfAborted();
    result = await Promise.race([
      interact({
        streams: job.streams,
        release: () => job.release(budget),
        inspectNode,
        closeInput,
        fail: (error) => controller.abort(error),
        exited,
      }),
      aborted.promise,
    ]);
    startupOutcome = "exit-or-eof-failed";
    await within(
      Promise.race([exited, aborted.promise]),
      10_000,
      WITNESS_FAILURES.exitAtEofTimedOut,
    );
    budget.throwIfAborted();
    startupOutcome = "completed";
  } catch (error) {
    interactionFailure =
      Object.entries(WITNESS_FAILURES).find(
        ([, message]) => message === error?.message,
      )?.[0] ?? null;
    if (budget.aborted && error === budget.reason)
      startupOutcome =
        launchTimeout.aborted && error === launchTimeout.reason
          ? "launch-budget-expired"
          : "aborted";
  } finally {
    abortListener[Symbol.dispose]();
    witnesses?.close();
  }
  try {
    let startupJobError = null;
    let retirementError = null;
    try {
      receipt = await job.close();
    } catch (error) {
      // The launcher attaches a validated receipt to a retired command failure.
      if (
        error?.code === "ERR_WINDOWS_JOB_SETUP" &&
        ["release", "wait"].includes(error.stage) &&
        error.retirement != null
      ) {
        receipt = error.retirement;
        startupJobError = summarizeJobError(error);
        fixture.retain(
          "Installed Job failed before startup qualification completed.",
        );
      } else {
        retirementError = summarizeJobError(error);
        fixture.retain("Installed Job retirement is unproved.");
      }
    }
    const stderrBytes = errors.bytes();
    if (
      startupJobError !== null ||
      retirementError !== null ||
      startupOutcome !== "completed" ||
      stderrBytes.length !== 0
    ) {
      // EOF can also arrive during cleanup. Admission and retirement need
      // their own generation-bound receipts.
      const evidence = {
        startupOutcome,
        interactionFailure,
        failureStage: "unknown",
        admission: "unverified",
        primaryExitObserved,
        stdoutEof: output.ended,
        stderr: {
          eof: errors.ended,
          capturedBytes: stderrBytes.length,
          truncated: errors.truncated,
          runtimeDiagnostic:
            ADMISSION_DIAGNOSTIC.exec(stderrBytes.toString("utf8"))?.[1] ??
            null,
        },
        retirement: summarizeRetirement(receipt),
        startupJobError,
        retirementError,
      };
      throw new Error(
        `Installed ${command} witness failed: ${JSON.stringify(evidence)}`,
      );
    }
  } finally {
    for (const stream of Object.values(job.streams)) stream.destroy();
  }
  assert.equal(await within(host.closed, 5_000, "Job host did not close."), 0);
  assert.equal(host.child.signalCode, null);
  const raw = witnessOutput.text().trim();
  assert.ok(raw, `No live Node generation was observed for ${command}.`);
  const records = raw.split("\n").map((line) => JSON.parse(line));
  if (mcp) {
    assert.equal(observations.length, 2);
    assert.deepEqual(records, observations);
  } else assert.equal(records.length, 1);
  const { id, pid, image, ...facts } = records[0];
  assert.ok(Number.isInteger(id) && id > 0);
  assert.ok(Number.isInteger(pid) && pid > 0);
  assert.equal(image.toLowerCase(), installation.node.toLowerCase());
  assert.equal(facts.build, 26300);
  const identity = windowsProcessIdentity(facts);
  assert.equal(identity.bootId, job.identity.bootId);
  assert.equal(receipt.resume, "resumed");
  assert.equal(receipt.activeProcesses, 0);
  assert.equal(receipt.truncated, false);
  assert.equal(receipt.capped, false);
  const primary = receipt.members.find((member) => member.id === 0);
  assert.equal(primary.pid, job.pid);
  assert.equal(primary.image.toLowerCase(), cmd.toLowerCase());
  assert.equal(primary.exitedBeforeStop, true);
  assert.equal(primary.exitCode, 0);
  const member = receipt.members.find((candidate) => candidate.id === id);
  assert.equal(member.pid, pid);
  assert.equal(member.image, image);
  assert.equal(member.exitedBeforeStop, true);
  assert.equal(member.exitCode, 0);
  const text = output.text();
  if (mcp)
    assert.ok(text.endsWith("\n"), "MCP ended with an unterminated frame.");
  return {
    result,
    stdout: text,
    live: { id, pid, image, identity, samples: records.length },
    retirement: { hostPid: host.child.pid, hostExit: 0, ...receipt },
  };
}

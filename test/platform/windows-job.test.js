import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import { watch } from "node:fs";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";

import { ownershipDiagnosticFrom } from "../../src/platform/ownership-diagnostic.js";
import {
  launchJobProcess,
  quoteWindowsCommandLine,
} from "../../src/platform/windows/job-launch.js";
import {
  readProcessIdentity,
  SUPPORTED_BOOT_BUILDS,
} from "../../src/platform/windows/process-facts/index.js";
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/powershell.js";
import { validateProcessIdentity } from "../../src/state/validation.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";

function setupFailure(stage) {
  return (error) =>
    error.code === "ERR_WINDOWS_JOB_SETUP" &&
    ownershipDiagnosticFrom(error)?.site === "launcher-setup" &&
    error.stage === stage;
}

test(
  "the Job Object launcher refuses off Windows x64 before any spawn",
  { skip: windowsX64 },
  async (t) => {
    const spawn = t.mock.fn(() => assert.fail("Unexpected spawn."));
    await assert.rejects(
      launchJobProcess("C:\\Windows\\System32\\PING.EXE", [], {
        cwd: "C:\\",
        env: {},
        spawn,
      }),
      (error) =>
        error.code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" &&
        ownershipDiagnosticFrom(error)?.site === "launcher-setup",
    );
    assert.equal(spawn.mock.callCount(), 0);
  },
);

test("Windows command lines follow the C runtime quoting rules", () => {
  const program = "C:\\tool.exe";
  for (const [argument, expected] of [
    ["plain", "plain"],
    ["", '""'],
    ['a"b', String.raw`"a\"b"`],
    [String.raw`a\\"b`, String.raw`"a\\\\\"b"`],
    ["C:\\dir with space\\", '"C:\\dir with space\\\\"'],
    [String.raw`a\b`, String.raw`a\b`],
  ])
    assert.equal(
      quoteWindowsCommandLine(program, [argument]),
      `${program} ${expected}`,
    );
  assert.equal(
    quoteWindowsCommandLine("C:\\Program Files\\tool.exe", []),
    '"C:\\Program Files\\tool.exe"',
  );
});

function launchWithHost(onCommand) {
  const windowsDirectory = resolveWindowsDirectory();
  const commands = [];
  let host;
  const launched = launchJobProcess(join(windowsDirectory, "tool.exe"), [], {
    cwd: windowsDirectory,
    env: {},
    spawn() {
      const child = new EventEmitter();
      host = child;
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      let exitCode = null;
      child.stdout.once("end", () => {
        child.stdin.destroy();
        child.emit("close", exitCode, null);
      });
      const reply = (line) => child.stdout.write(line);
      // Ends stdout, then closes with the given exit status. Only the first
      // call counts, so a later queued stop cannot replace the status.
      const finish = (line, { code = 0 } = {}) => {
        if (exitCode !== null) return;
        exitCode = code;
        child.stdout.end(line);
      };
      child.stdin.on("data", (chunk) => {
        // The script and request arrive together before any protocol command.
        for (const command of chunk.toString().trimEnd().split("\n")) {
          if (!["ready", "release", "inspect", "stop"].includes(command))
            continue;
          commands.push(command);
          queueMicrotask(() => onCommand(command, reply, finish));
        }
      });
      queueMicrotask(() => {
        child.emit("spawn");
        onCommand(null, reply, finish);
      });
      return child;
    },
  });
  return { launched, commands, host };
}

const rejectAt = (site) => (error) =>
  error.code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" &&
  ownershipDiagnosticFrom(error)?.site === site;

const line = (frame) => `${JSON.stringify(frame)}\r\n`;
const PRIMARY_PID = 123;
const custodyFrame = (pid = PRIMARY_PID) => ({
  type: "custody",
  pid,
  limits: 0x2400,
  jobHandleInheritable: false,
  creationTime: "133000000000000000",
  build: SUPPORTED_BOOT_BUILDS[0],
  bootSequence: 7,
});

// A retirement receipt of the primary alone after release.
const primaryReceipt = ({ exitCode, exitedBeforeStop }) => ({
  resume: "resumed",
  terminationCode: 0x4a4f4221,
  activeProcesses: 0,
  totalProcesses: 1,
  truncated: false,
  capped: false,
  unverified: 0,
  members: [
    {
      id: 0,
      pid: PRIMARY_PID,
      image: null,
      imageOmitted: true,
      exitCode,
      exitedBeforeStop,
    },
  ],
});

// Answers ready with valid custody and passes every later command on. A stop
// that the script leaves unanswered ends the host without a terminal frame.
function launchInCustody(onCommand = () => {}) {
  return launchWithHost((command, reply, finish) => {
    if (command === null) return reply(line({ type: "ready" }));
    if (command === "ready") return reply(line(custodyFrame()));
    let ended = false;
    onCommand(command, reply, (...args) => {
      ended = true;
      finish(...args);
    });
    if (command === "stop" && !ended) finish();
  });
}

test(
  "bootstrap refusals and ready acknowledgements require unambiguous frames",
  { skip: !windowsX64 },
  async () => {
    const launchLine = (line) =>
      launchWithHost((command, _reply, finish) => {
        if (command === null) finish(line);
      });

    await assert.rejects(
      launchLine(
        '{"type":"refused","stage":"host","error":0,"reason":"language-mode"}\r\n',
      ).launched,
      setupFailure("host"),
    );
    for (const line of [
      '{"type":"refused","stage":"host","error":0,"reason":"unexpected"}\n',
      '\ufeff{"type":"ready"}\n',
      String.raw`{"type":"unexpected","ty\u0070e":"ready"}` + "\n",
    ]) {
      const { launched, commands } = launchLine(line);
      await assert.rejects(launched, rejectAt("parent-invalid-frame"));
      assert.equal(commands.includes("ready"), false);
    }
  },
);

test(
  "retirement preserves membership uncertainty and accounts for verified members",
  { skip: !windowsX64 },
  async () => {
    const primary = {
      id: 0,
      pid: PRIMARY_PID,
      image: null,
      imageOmitted: true,
    };
    const members = Array.from({ length: 64 }, (_, id) => ({
      ...primary,
      id,
      pid: primary.pid + id,
    }));
    const uncertainty = { truncated: true, capped: true, unverified: 3 };
    const retirement = {
      resume: "resumed",
      terminationCode: 0x4a4f4221,
      activeProcesses: 0,
      totalProcesses: 65,
      ...uncertainty,
      members: members.map((member) => ({
        ...member,
        exitCode: 0x4a4f4221,
        exitedBeforeStop: false,
      })),
    };

    const beforeCustody = launchWithHost((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready")
        finish(
          line({
            type: "failed",
            stage: "custody",
            error: 0,
            retirement: {
              ...retirement,
              resume: "not-attempted",
              totalProcesses: 0,
              truncated: false,
              capped: false,
              unverified: 0,
              members: retirement.members.slice(0, 1),
            },
          }),
        );
    });
    await assert.rejects(
      beforeCustody.launched,
      (error) =>
        setupFailure("custody")(error) && error.retirement.totalProcesses === 0,
    );

    for (const { report, receipt } of [
      {},
      { receipt: { truncated: false } },
      { receipt: { capped: false } },
      { receipt: { unverified: 2 } },
      { receipt: { totalProcesses: 0 } },
      {
        report: "skip",
        receipt: { members: retirement.members.slice(0, 1) },
      },
      { report: "incomplete" },
    ]) {
      const { launched } = launchWithHost((command, reply, finish) => {
        if (command === null) reply(line({ type: "ready" }));
        if (command === "ready") reply(line(custodyFrame(primary.pid)));
        if (command === "release") reply(line({ type: "released" }));
        if (command === "inspect")
          reply(
            line({
              type: "members",
              ...uncertainty,
              members: report === "incomplete" ? [primary] : members,
            }),
          );
        if (command === "stop")
          finish(line({ type: "settled", ...retirement, ...receipt }));
      });
      const job = await launched;
      try {
        await job.release();
        if (report === "incomplete")
          await assert.rejects(
            job.inspect(),
            rejectAt("parent-missing-descendant-proof"),
          );
        else if (report !== "skip")
          assert.deepEqual(await job.inspect(), { ...uncertainty, members });
        if (report === "incomplete" || receipt !== undefined)
          await assert.rejects(
            job.stop(),
            rejectAt("parent-missing-descendant-proof"),
          );
        else assert.deepEqual(await job.stop(), retirement);
      } finally {
        await job.close().catch(() => {});
      }
    }
  },
);

test(
  "custody requires exact identity evidence before any release",
  { skip: !windowsX64 },
  async () => {
    // An undefined value omits the field from the frame.
    for (const evidence of [
      { creationTime: undefined },
      { creationTime: "0" },
      { creationTime: "12a" },
      { creationTime: "18446744073709551616" },
      { build: undefined },
      { build: 0 },
      { build: SUPPORTED_BOOT_BUILDS[0] + 1 },
      { bootSequence: undefined },
      { bootSequence: 0 },
      { bootSequence: 2 ** 32 },
    ]) {
      const { launched, commands } = launchWithHost(
        (command, reply, finish) => {
          if (command === null) reply(line({ type: "ready" }));
          if (command === "ready")
            reply(line({ ...custodyFrame(), ...evidence }));
          if (command === "stop") finish();
        },
      );
      await assert.rejects(launched, rejectAt("parent-invalid-frame"));
      assert.equal(commands.includes("release"), false);
    }
  },
);

test(
  "a stdout failure closes the release gate before the host closes",
  { skip: !windowsX64 },
  async () => {
    const { launched, commands, host } = launchInCustody();
    const job = await launched;
    let hostClosed = false;
    host.once("close", () => {
      hostClosed = true;
    });
    assert.equal(job.retiring, false);
    host.stdout.emit("error", new Error("Synthetic stdout failure."));
    assert.equal(job.retiring, true);
    assert.equal(hostClosed, false);
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "retiring",
    });
    assert.equal(job.releaseSent, false);
    await assert.rejects(job.settled, rejectAt("parent-invalid-frame"));
    assert.equal(commands.includes("release"), false);
  },
);

test(
  "the primary exit is reported once after release",
  { skip: !windowsX64 },
  async () => {
    const released = line({ type: "released" });
    const exited = line({ type: "exited" });
    const receipt = primaryReceipt({ exitCode: 0, exitedBeforeStop: true });
    const settle = (command, finish) =>
      command === "stop" && finish(line({ type: "settled", ...receipt }));

    const early = launchWithHost((command, reply, finish) => {
      if (command === null) reply(line({ type: "ready" }));
      if (command === "ready") reply(line(custodyFrame()) + exited);
      if (command === "stop") finish();
    });
    const unreleased = await early.launched;
    await assert.rejects(unreleased.settled, rejectAt("parent-invalid-frame"));

    const releasing = await launchInCustody((command, reply) => {
      if (command === "release") reply(exited);
    }).launched;
    await assert.rejects(releasing.release(), rejectAt("parent-invalid-frame"));
    await assert.rejects(releasing.settled, rejectAt("parent-invalid-frame"));

    const repeated = await launchInCustody((command, reply) => {
      if (command === "release") reply(released + exited + exited);
    }).launched;
    await repeated.release();
    await repeated.exited;
    await assert.rejects(repeated.settled, rejectAt("parent-invalid-frame"));

    const single = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released + exited);
      settle(command, finish);
    }).launched;
    await single.release();
    await single.exited;
    assert.deepEqual(await single.stop(), receipt);
    assert.deepEqual(await single.settled, receipt);

    const contradictoryReceipt = primaryReceipt({
      exitCode: 0,
      exitedBeforeStop: false,
    });
    const contradictory = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released + exited);
      if (command === "stop")
        finish(line({ type: "settled", ...contradictoryReceipt }));
    }).launched;
    await contradictory.release();
    await contradictory.exited;
    await assert.rejects(
      contradictory.stop(),
      rejectAt("parent-missing-descendant-proof"),
    );

    const members = {
      truncated: false,
      capped: false,
      unverified: 0,
      members: [{ id: 0, pid: PRIMARY_PID, image: null, imageOmitted: true }],
    };
    const inspected = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released);
      if (command === "inspect")
        reply(exited + line({ type: "members", ...members }));
      settle(command, finish);
    }).launched;
    await inspected.release();
    const inspection = inspected.inspect();
    await inspected.exited;
    assert.deepEqual(await inspection, members);
    assert.deepEqual(await inspected.stop(), receipt);
  },
);

test(
  "a failed primary wait retires with its receipt and interrupts inspection",
  { skip: !windowsX64 },
  async () => {
    const released = line({ type: "released" });
    const receipt = primaryReceipt({
      exitCode: 0x4a4f4221,
      exitedBeforeStop: false,
    });
    const failedWait = line({
      type: "failed",
      stage: "wait",
      error: 6,
      retirement: receipt,
    });
    const waitFailure = (error) => {
      assert.ok(setupFailure("wait")(error));
      assert.equal(error.error, 6);
      assert.deepEqual(error.retirement, receipt);
      return true;
    };

    const idle = await launchInCustody((command, reply, finish) => {
      if (command === "release") {
        reply(released);
        finish(failedWait);
      }
    }).launched;
    await idle.release();
    await assert.rejects(idle.settled, waitFailure);

    const inspecting = await launchInCustody((command, reply, finish) => {
      if (command === "release") reply(released);
      if (command === "inspect") finish(failedWait);
    }).launched;
    await inspecting.release();
    const [inspection, settlement] = await Promise.allSettled([
      inspecting.inspect(),
      inspecting.settled,
    ]);
    assert.equal(inspection.status, "rejected");
    assert.equal(inspection.reason, settlement.reason);
    assert.ok(waitFailure(inspection.reason));

    // The host stops waiting once it reports the exit. Each frame closes with
    // the exit status its type requires, so only the ordering is rejected.
    for (const [frame, code] of [
      [failedWait, 0],
      [
        line({
          type: "unsettled",
          stage: "wait",
          reason: "deadline",
          resume: "resumed",
        }),
        1,
      ],
    ]) {
      const exited = await launchInCustody((command, reply, finish) => {
        if (command === "release") {
          reply(released + line({ type: "exited" }));
          finish(frame, { code });
        }
      }).launched;
      await exited.release();
      await exited.exited;
      await assert.rejects(exited.settled, rejectAt("parent-invalid-frame"));
    }
  },
);

test(
  "a lost release acknowledgement preserves the release attempt",
  { skip: !windowsX64 },
  async () => {
    const { launched, commands } = launchInCustody(
      (command, _reply, finish) => {
        if (command === "release") finish();
      },
    );
    const job = await launched;
    assert.equal(job.releaseSent, false);
    const release = job.release();
    assert.equal(job.releaseSent, true);
    await assert.rejects(release, rejectAt("parent-invalid-frame"));
    await assert.rejects(job.settled, rejectAt("parent-invalid-frame"));
    assert.equal(job.retiring, true);
    assert.equal(job.releaseSent, true);
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "retiring",
    });
    assert.equal(commands.filter((command) => command === "release").length, 1);
  },
);

test(
  "settlement reaches the owner without a stop or unhandled rejection",
  { skip: !windowsX64 },
  async (t) => {
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    t.after(() => process.off("unhandledRejection", onUnhandled));
    // The host closes after release without a further frame.
    const closeAfterRelease = async () => {
      const job = await launchInCustody((command, reply, finish) => {
        if (command === "release") {
          reply(line({ type: "released" }));
          finish();
        }
      }).launched;
      await job.release();
      return job;
    };

    const passive = await closeAfterRelease();
    await assert.rejects(passive.settled, rejectAt("parent-invalid-frame"));

    // Only close() observes the outcome, as the native teardown does.
    const closing = await closeAfterRelease();
    await assert.rejects(closing.close(), rejectAt("parent-invalid-frame"));

    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(unhandled, []);
  },
);

// Resolves once the file holds exactly the expected text; never polls.
function awaitEffect(path, expected, milliseconds) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    let watcher;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      watcher.close();
      if (error) reject(error);
      else resolve();
    };
    const check = () =>
      readFile(path, "utf8").then(
        (content) => content === expected && finish(),
        (error) => error.code !== "ENOENT" && finish(error),
      );
    watcher = watch(dirname(path), () => void check());
    watcher.on("error", finish);
    timer = setTimeout(
      () => finish(new Error("The payload effect was not observed.")),
      milliseconds,
    );
    void check();
  });
}

test(
  "a Windows Job Object withholds, releases and retires its payload",
  { skip: process.platform !== "win32", timeout: 120_000 },
  async (t) => {
    const windowsDirectory = resolveWindowsDirectory();
    const system32 = join(windowsDirectory, "System32");
    const fixture = await mkdtemp(join(tmpdir(), "agent-runner-windows-job-"));
    const launches = [];
    let uncertain = null;
    // Remove the fixture only after every attempt has a verified refusal or
    // retirement; otherwise keep it and rethrow.
    t.after(async () => {
      const closed = await Promise.allSettled(
        launches.map((job) => job.close()),
      );
      const failure = closed.find(({ status }) => status === "rejected");
      if (failure !== undefined) throw failure.reason;
      if (uncertain !== null) throw uncertain;
      await rm(fixture, { recursive: true, force: true });
    });
    const effect = join(fixture, "effect.txt");
    const nonce = randomBytes(16).toString("hex");
    const payload = [
      "$ErrorActionPreference = 'Stop'",
      "$info = [Diagnostics.ProcessStartInfo]::new()",
      "$info.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'PING.EXE')",
      "$info.Arguments = '-n 600 127.0.0.1'",
      "$info.UseShellExecute = $false",
      "$child = [Diagnostics.Process]::Start($info)",
      "if ($null -eq $child -or $child.HasExited) { exit 3 }",
      `[IO.File]::WriteAllText('effect.txt', '${nonce}')`,
      "$child.WaitForExit()",
    ].join("\n");
    const file = join(system32, "WindowsPowerShell", "v1.0", "powershell.exe");
    const args = [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-EncodedCommand",
      Buffer.from(payload, "utf16le").toString("base64"),
    ];
    const env = {
      SystemRoot: windowsDirectory,
      WINDIR: windowsDirectory,
      TEMP: fixture,
      TMP: fixture,
    };
    // Records each outcome before any assertion. Only a classified setup
    // refusal or proven retirement is verified; every returned handle is
    // retired in teardown.
    const attempt = async (testFailure) => {
      try {
        const job = await launchJobProcess(file, args, {
          cwd: fixture,
          env,
          testFailure,
        });
        launches.push(job);
        return { job };
      } catch (error) {
        if (error?.code !== "ERR_WINDOWS_JOB_SETUP") uncertain ??= error;
        return { error };
      }
    };
    const assertNoEffect = () =>
      assert.rejects(stat(effect), { code: "ENOENT" });

    // Native setup refuses after ready and before any process exists.
    const refused = await attempt("before-create");
    assert.ok(setupFailure("create")(refused.error));
    assert.equal(refused.error.error, 0);
    assert.equal(refused.error.retirement, null);
    await assertNoEffect();

    // A created but never resumed payload is aborted and retired.
    const failed = await attempt("after-create");
    assert.ok(setupFailure("custody")(failed.error));
    const { retirement } = failed.error;
    assert.equal(retirement.resume, "not-attempted");
    assert.equal(retirement.activeProcesses, 0);
    assert.equal(retirement.totalProcesses, 1);
    const primary = retirement.members.find((member) => member.id === 0);
    assert.equal(primary.exitedBeforeStop, false);
    assert.equal(primary.exitCode, retirement.terminationCode);
    await assertNoEffect();

    const { job, error } = await attempt();
    if (job === undefined) throw error;
    // The custody identity matches separate reads before and after release.
    assert.deepEqual(job.identity, await readProcessIdentity(job.pid));
    assert.deepEqual(validateProcessIdentity(job.identity), job.identity);
    await job.release();
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "already-released",
    });
    assert.equal(job.releaseSent, true);
    await awaitEffect(effect, nonce, 10_000);
    assert.deepEqual(await readProcessIdentity(job.pid), job.identity);
    const ping = join(system32, "PING.EXE").toLowerCase();
    const { members } = await job.inspect();
    const pings = members.filter(
      (member) => member.image?.toLowerCase() === ping,
    );
    assert.equal(pings.length, 1);
    const receipt = await job.stop();
    assert.equal(receipt.resume, "resumed");
    assert.equal(receipt.activeProcesses, 0);
    assert.equal(receipt.truncated, false);
    assert.equal(receipt.capped, false);
    for (const id of [0, pings[0].id]) {
      const member = receipt.members.find((entry) => entry.id === id);
      assert.equal(member?.exitedBeforeStop, false);
      assert.equal(member.exitCode, receipt.terminationCode);
    }
  },
);

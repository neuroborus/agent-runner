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
import { resolveWindowsDirectory } from "../../src/platform/windows/process-facts/powershell.js";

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
  const launched = launchJobProcess(join(windowsDirectory, "tool.exe"), [], {
    cwd: windowsDirectory,
    env: {},
    spawn() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      child.stdout.once("end", () => {
        child.stdin.destroy();
        child.emit("close", 0, null);
      });
      const reply = (line) => child.stdout.write(line);
      const finish = (line) => child.stdout.end(line);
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
  return { launched, commands };
}

const rejectAt = (site) => (error) =>
  error.code === "ERR_EXECUTION_PROCESS_UNVERIFIABLE" &&
  ownershipDiagnosticFrom(error)?.site === site;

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
    const primary = { id: 0, pid: 123, image: null, imageOmitted: true };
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
    const line = (frame) => `${JSON.stringify(frame)}\r\n`;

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
        if (command === "ready")
          reply(
            line({
              type: "custody",
              pid: primary.pid,
              limits: 0x2400,
              jobHandleInheritable: false,
            }),
          );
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
    await job.release();
    await assert.rejects(job.release(), {
      code: "ERR_WINDOWS_JOB_STATE",
      reason: "already-released",
    });
    await awaitEffect(effect, nonce, 10_000);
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

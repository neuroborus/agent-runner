import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { closeSync, constants, openSync } from "node:fs";
import {
  chmod,
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createClaudeCommandLauncher } from "../../src/agents/claude/command-launcher.js";
import {
  retireSandboxProcesses,
  runSandboxProducer,
  sandboxDeadline,
  sandboxProducerSource,
} from "./claude-descriptor-fixture.js";
import {
  createFakeBubblewrap,
  includesSequence,
} from "./claude-launcher-fixture.js";

test(
  "passes only Claude's sandbox info descriptor to bubblewrap under both policies",
  { skip: process.platform !== "linux" },
  async (t) => {
    // Track the producer and launcher as well as a held bubblewrap. A deadline
    // can interrupt any of their waits; fixtures require verified retirement.
    const held = new Set();
    const retireHeld = () => retireSandboxProcesses(held);
    const runProducer = (path, argumentsList, options) =>
      runSandboxProducer(path, argumentsList, { ...options, owned: held });
    const assertRetired = () =>
      assert.equal(
        held.size,
        0,
        "Unverified retirement; IPC fixtures retained.",
      );
    // An unrelated live control channel, which a producer could relay as its
    // info descriptor while the launcher itself has no control channel.
    const control = spawn(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000)"],
      {
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    const controlEnd = new Promise((done) => {
      control.once("exit", done);
      control.once("error", done);
    });
    t.after(async () => {
      try {
        await retireHeld();
      } finally {
        control.kill("SIGKILL");
        await sandboxDeadline(controlEnd, "Control process did not retire.");
      }
    });
    const fake = await createFakeBubblewrap(t, assertRetired);
    const foreignInterpreter = join(fake.directory, "foreign-node");
    await copyFile(
      process.execPath,
      foreignInterpreter,
      constants.COPYFILE_FICLONE,
    );
    await chmod(foreignInterpreter, 0o700);
    const descriptorLog = join(fake.directory, "descriptors.jsonl");
    const projectPath = await realpath(
      await mkdtemp(join(tmpdir(), "agent-runner-claude-ipc-project-")),
    );
    t.after(async () => {
      assertRetired();
      await rm(projectPath, { force: true, recursive: true });
    });
    const gitDirectory = join(projectPath, ".git");
    await mkdir(gitDirectory);
    const file = openSync(join(fake.directory, "package.json"), "r");
    t.after(() => closeSync(file));
    const records = async (path) =>
      (await readFile(path, "utf8").catch(() => ""))
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    const ipc = ["--sync-fd", "5", "--info-fd", "6"];
    for (const isolationPolicy of ["native", "runner-boundary"]) {
      const directory = await realpath(
        await mkdtemp(join(tmpdir(), "agent-runner-claude-ipc-")),
      );
      t.after(async () => {
        assertRetired();
        await rm(directory, { force: true, recursive: true });
      });
      const providerCwd = join(directory, "native");
      const temporaryPath = join(directory, "tmp", "claude-fixture");
      await mkdir(temporaryPath, { mode: 0o700, recursive: true });
      await mkdir(providerCwd, { mode: 0o700 });
      const launcherOptions = {
        access: "read-only",
        bubblewrapBinary: join(fake.directory, "bwrap"),
        cwd: projectPath,
        providerCwd,
        directory,
        environment: process.env,
        producerBinary: process.execPath,
        gitDirectories: [gitDirectory],
        isolationPolicy,
        unsetEnvironmentNames: [],
      };
      const launcher = await createClaudeCommandLauncher(launcherOptions);
      try {
        const env = launcher.environment({
          PATH: process.env.PATH,
          AGENT_RUNNER_FAKE_BWRAP_DESCRIPTORS: descriptorLog,
          AGENT_RUNNER_FAKE_BWRAP_LOG: fake.logPath,
          ...(isolationPolicy === "native"
            ? { AGENT_RUNNER_FAKE_BWRAP_NATIVE: "1" }
            : {}),
        });
        // Claude's producer order puts both descriptors after the session flags.
        const program = (descriptors) => [
          "--new-session",
          "--die-with-parent",
          ...descriptors,
          "--unshare-net",
          "--ro-bind",
          "/",
          "/",
          "--tmpfs",
          "/tmp",
          "--bind",
          temporaryPath,
          temporaryPath,
          "--ro-bind",
          projectPath,
          projectPath,
          "--ro-bind",
          gitDirectory,
          gitDirectory,
          "--dev",
          "/dev",
          "--unshare-pid",
          "--unshare-user",
          "--bind",
          "/proc",
          "/proc",
          "--",
          launcher.shell,
          "-c",
          "true",
        ];

        // The info descriptor follows the filter and the retained bind
        // descriptor; the end descriptor stays open until bubblewrap has exited.
        const transferred = isolationPolicy === "native" ? "3" : "5";
        const accepted = await runProducer(launcher.path, program(ipc), {
          env,
        });
        assert.deepEqual(
          [accepted.status, accepted.signal],
          [0, null],
          isolationPolicy,
        );
        assert.equal(
          accepted.record,
          `{\n    "child-pid": ${accepted.childPid}\n}\n`,
        );
        assert.equal(accepted.bubblewrapOutlivedEnd, false);
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: transferred,
          sockets: [transferred],
        });
        const args = (await records(fake.logPath)).at(-1);
        assert.equal(args.includes("--sync-fd"), false);
        assert.ok(includesSequence(args, ["--info-fd", transferred]));
        if (isolationPolicy === "runner-boundary") {
          assert.ok(includesSequence(args, ["--seccomp", "3"]));
          assert.ok(includesSequence(args, ["--bind-fd", "4", temporaryPath]));
        }

        // Aborting the launcher releases the end descriptor even while
        // bubblewrap still runs, since bubblewrap never received it.
        const interrupted = await runProducer(launcher.path, program(ipc), {
          env: { ...env, AGENT_RUNNER_FAKE_BWRAP_HOLD: "1" },
          onHeld: (bubblewrap) => held.add(bubblewrap),
        });
        assert.equal(held.size, 1);
        assert.equal(interrupted.signal, "SIGKILL");
        assert.equal(interrupted.bubblewrapOutlivedEnd, true);
        await retireHeld();
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: transferred,
          sockets: [transferred],
        });

        // Older producers omit both options; no descriptor is then forwarded.
        const legacy = await runProducer(launcher.path, program([]), {
          env,
        });
        assert.deepEqual([legacy.status, legacy.record], [0, ""]);
        assert.deepEqual((await records(descriptorLog)).at(-1), {
          info: null,
          sockets: [],
        });

        // Forged, standard, malformed, shared, repeated, unpaired, unsupported
        // and file descriptors are refused before bubblewrap starts, as is a
        // pair beside a control channel or another inherited socket, or one
        // naming the launcher's or a relayed unrelated control channel, whose
        // peer the producer does not hold; the producer still sees its
        // descriptors end.
        const started = (await records(descriptorLog)).length;
        for (const [descriptors, info, extra = []] of [
          [["--info-fd", "900"]],
          [["--info-fd", "2"]],
          [["--info-fd", "06"]],
          [["--sync-fd", "5", "--info-fd", "5"]],
          [["--sync-fd", "6", "--info-fd", "5"]],
          [["--info-fd", "6", "--info-fd", "6"]],
          [["--sync-fd", "5"], "ignore"],
          [["--json-status-fd", "6"]],
          [["--info-fd", "6"], file],
          [ipc, "ipc"],
          [ipc, control.channel.fd],
          [ipc, undefined, ["ipc"]],
          [ipc, undefined, ["pipe"]],
        ]) {
          const refused = await runProducer(
            launcher.path,
            program(descriptors),
            { env, info, extra },
          );
          assert.deepEqual(
            [refused.status, refused.record],
            [125, ""],
            [...descriptors, info, ...extra].join(" "),
          );
        }
        // Both peers belong to the enclosing supervisor, whose IPC control
        // endpoint is relayed beside its sync socket through the authenticated
        // producer. Shape, census and a common ancestor alone accept this.
        const relayed = await runProducer(launcher.path, program(ipc), {
          env,
          relay: true,
        });
        assert.deepEqual([relayed.status, relayed.record], [125, ""]);
        // A process with the right private proof still cannot impersonate the
        // configured CLI (including a configured shebang script).
        const otherDirectory = await mkdtemp(
          join(tmpdir(), "agent-runner-claude-producer-"),
        );
        t.after(async () => {
          assertRetired();
          await rm(otherDirectory, { force: true, recursive: true });
        });
        const otherTemporary = join(otherDirectory, "tmp", "claude-fixture");
        await mkdir(otherTemporary, { recursive: true, mode: 0o700 });
        const producerScript = join(otherDirectory, "producer.cjs");
        const interpreter =
          isolationPolicy === "native"
            ? process.execPath
            : `/usr/bin/env ${process.execPath}`;
        await writeFile(
          producerScript,
          `#!${interpreter}\n${sandboxProducerSource()}`,
          { mode: 0o700 },
        );
        const other = await createClaudeCommandLauncher({
          ...launcherOptions,
          directory: otherDirectory,
          producerBinary: producerScript,
        });
        try {
          const otherProgram = program(ipc).map((value) =>
            value === temporaryPath
              ? otherTemporary
              : value === launcher.shell
                ? other.shell
                : value,
          );
          const otherEnvironment = other.environment(env);
          for (const evalArgument of [undefined, producerScript]) {
            const refused = await runProducer(other.path, otherProgram, {
              env: otherEnvironment,
              evalArgument,
            });
            assert.deepEqual([refused.status, refused.record], [125, ""]);
          }
          // The correct script in argv[1] cannot authenticate a different
          // executable, even when it runs that script and holds both peers.
          const impersonated = await runProducer(other.path, otherProgram, {
            env: otherEnvironment,
            script: producerScript,
            binary: foreignInterpreter,
          });
          assert.deepEqual(
            [impersonated.status, impersonated.record],
            [125, ""],
          );
          assert.equal((await records(descriptorLog)).length, started);
          // The same pinned script is accepted when it actually runs as the
          // interpreter's script, rather than appearing as an eval argument.
          const scripted = await runProducer(other.path, otherProgram, {
            env: otherEnvironment,
            script: producerScript,
          });
          assert.deepEqual([scripted.status, scripted.signal], [0, null]);
          assert.equal(
            scripted.record,
            `{\n    "child-pid": ${scripted.childPid}\n}\n`,
          );
        } finally {
          await retireHeld();
          await other.remove();
        }
      } finally {
        await retireHeld();
        await launcher.remove();
      }
    }
  },
);

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

const MAX_OUTPUT = 2 * 1024 * 1024;

// Only these deliberately spawned children may be signaled. Every path, even
// an assertion or protocol failure, awaits their closure before fixture cleanup.
export function startProcess(command, args, options) {
  const child = spawn(command, args, {
    ...options,
    stdio: ["pipe", "pipe", "pipe"],
  });
  const stdout = [];
  const stderr = [];
  let bytes = 0;
  let failure = null;
  const stop = (error) => {
    failure ??= error;
    if (child.exitCode === null && child.signalCode === null)
      child.kill("SIGKILL");
  };
  const capture = (chunks) => (chunk) => {
    bytes += chunk.length;
    if (bytes > MAX_OUTPUT)
      stop(new Error("Package smoke output exceeded its bound."));
    else chunks.push(chunk);
  };
  child.stdout.on("data", capture(stdout));
  child.stderr.on("data", capture(stderr));
  child.stdin.on("error", stop);
  child.once("error", (error) => {
    failure ??= error;
  });
  const timer = setTimeout(
    () => stop(new Error("Package smoke process timed out.")),
    120_000,
  );
  const closed = new Promise((resolve) =>
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        code,
        signal,
        failure,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
      });
    }),
  );
  return {
    child,
    closed,
    stop,
    // The output captured so far, for a process that has not settled.
    output: () => ({
      stdout: Buffer.concat(stdout).toString("utf8"),
      stderr: Buffer.concat(stderr).toString("utf8"),
    }),
    async dispose() {
      if (child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
      await closed;
    },
  };
}

export function assertSuccess(result) {
  assert.equal(result.failure, null, result.failure?.stack);
  assert.deepEqual(
    { code: result.code, signal: result.signal },
    { code: 0, signal: null },
    result.stderr,
  );
}

export async function runCommand(executable, args, options) {
  const running = startProcess(executable, args, options);
  try {
    running.child.stdin.end();
    const result = await running.closed;
    assertSuccess(result);
    return result;
  } finally {
    await running.dispose();
  }
}

// Creates empty fixture-local npm configuration so no personal or global
// npmrc, cache or update notifier applies to an installation.
export async function npmEnvironment(directory, cache) {
  const userConfig = join(directory, "user.npmrc");
  const globalConfig = join(directory, "global.npmrc");
  for (const path of [userConfig, globalConfig])
    await writeFile(path, "", { flag: "wx", mode: 0o600 });
  return {
    npm_config_cache: cache,
    npm_config_userconfig: userConfig,
    npm_config_globalconfig: globalConfig,
    npm_config_update_notifier: "false",
  };
}

// Consume the documented vectors without running a shell or registering with
// real clients. Only their server command after `--` is launched in this fixture.
export function installExamples(document, prefix, candidate) {
  const section = document
    .split("### Isolated candidate installation\n")[1]
    ?.split("\n### ")[0];
  assert.ok(section, "Missing isolated-install examples.");
  const block = /```bash\n([\s\S]*?)\n```/u.exec(section)?.[1];
  assert.ok(block);
  const replacements = new Map([
    ['"$prefix"', prefix],
    ['"$candidate"', candidate],
    ['"$prefix/bin/agent-run"', join(prefix, "bin/agent-run")],
  ]);
  const vectors = block
    .split("\n")
    .filter((line) =>
      /^(?:npm |codex |claude |"\$prefix\/bin\/agent-run")/u.test(line),
    )
    .map((line) =>
      line.split(/\s+/u).map((word) => {
        const value = replacements.get(word);
        assert.ok(
          value !== undefined || !/["'$`;|&<>]/u.test(word),
          "Unsupported example syntax.",
        );
        return value ?? word;
      }),
    );
  assert.equal(vectors.length, 4);
  const install = vectors.find(([name]) => name === "npm");
  assert.deepEqual(install, [
    "npm",
    "install",
    "--global",
    "--prefix",
    prefix,
    "--offline",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    candidate,
  ]);
  const help = vectors.find(([name]) => name === join(prefix, "bin/agent-run"));
  assert.deepEqual(help, [join(prefix, "bin/agent-run"), "--help"]);
  const registrations = vectors.filter(([name]) =>
    ["codex", "claude"].includes(name),
  );
  assert.deepEqual(
    registrations.map(([name]) => name),
    ["codex", "claude"],
  );
  const launches = registrations.map((vector) =>
    vector.slice(vector.indexOf("--") + 1),
  );
  for (const launch of launches)
    assert.deepEqual(launch, [join(prefix, "bin/agent-run"), "mcp"]);
  return { install, help, launch: launches[0] };
}

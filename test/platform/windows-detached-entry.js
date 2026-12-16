// Test-only entry point for the native Windows detached controller fixture.
// `serve` runs a production MCP dispatcher, `resume` is the synthetic
// controller it launches and `payload` is the inert owned payload. Only this
// entry reads the fixture variable, and no product command reaches it.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync } from "node:fs";
import { hostname } from "node:os";
import { fileURLToPath } from "node:url";

const FIXTURE_ENV = "AGENT_RUNNER_TEST_WINDOWS_DETACHED_FIXTURE";
// Correlates every controller record with its launch, independently of PID reuse.
const LAUNCH_ENV = "AGENT_RUNNER_TEST_WINDOWS_DETACHED_LAUNCH";
const ENTRY = fileURLToPath(import.meta.url);
const POLL_MS = 50;

// Exits 0 once the run's gate file appears.
function payload(gate) {
  const timer = setInterval(() => {
    if (!existsSync(gate)) return;
    clearInterval(timer);
    process.exit(0);
  }, POLL_MS);
}

function fixture() {
  return JSON.parse(process.env[FIXTURE_ENV]);
}

// One appended JSON line per phase.
function report(record) {
  appendFileSync(fixture().report, `${JSON.stringify(record)}\n`);
}

async function serve() {
  const [
    { readProcessIdentity },
    { createRunStore, parseRunnerConfiguration },
    { createDetachedLauncher, serveMcp },
  ] = await Promise.all([
    import("../../src/platform/index.js"),
    import("../../src/index.js"),
    import("../../src/mcp/index.js"),
  ]);
  const { stateRoot, runs } = fixture();
  report({
    phase: "dispatcher-start",
    pid: process.pid,
    identity: await readProcessIdentity(process.pid),
  });
  const store = createRunStore({ stateRoot });
  const blocked = new Set();
  const runStore = {
    ...store,
    // A blocked owner never becomes durable, so its child is never sent.
    inspectDispatchOwner(owner) {
      if (blocked.has(owner?.pid)) return new Promise(() => {});
      return store.inspectDispatchOwner(owner);
    },
  };
  const launchRun = createDetachedLauncher({
    executablePath: ENTRY,
    assertOwnedLaunchAvailable: () => {},
    spawnProcess(command, args, options) {
      const runId = args[args.indexOf("--run") + 1];
      // The intent precedes the spawn; the test retains the fixture until a
      // spawn record or a definite failure resolves it.
      const launch = randomUUID();
      report({ phase: "controller-launch", runId, launch });
      const child = spawn(command, args, {
        ...options,
        env: { ...options.env, [LAUNCH_ENV]: launch },
      });
      if (child.pid === undefined) {
        report({ phase: "controller-spawn-failed", runId, launch });
        return child;
      }
      report({ phase: "controller-spawn", runId, launch, pid: child.pid });
      if (runs[runId]?.blockRegistration === true) blocked.add(child.pid);
      child.on("message", (message) => {
        if (message?.type === "dispatch-listening")
          report({ phase: "listening", runId, launch, pid: child.pid });
      });
      return child;
    },
  });
  const handle = await serveMcp({
    runnerConfiguration: parseRunnerConfiguration('{"schemaVersion":1}'),
    runStore,
    launchRun,
  });
  // A closed STDIO transport ends this dispatcher, pending calls included.
  await handle.closed.catch(() => {});
  process.exit(0);
}

const keyCount = (name) =>
  Object.keys(process.env).filter((key) => key.toUpperCase() === name).length;

// The synthetic controller. Every record carries its pid, and the `finally`
// appends exactly one terminal record before the process exits.
async function controller(runId) {
  const [
    { readProcessIdentity, spawnOwnedProcess },
    { createRunStore, DETACHED_RUNTIME_COMPATIBILITY_TOKEN },
    { awaitDetachedDispatch, DETACHED_RUNTIME_COMPATIBILITY_ENV },
  ] = await Promise.all([
    import("../../src/platform/index.js"),
    import("../../src/index.js"),
    import("../../src/mcp/index.js"),
  ]);
  const note = (record) =>
    report({
      runId,
      launch: process.env[LAUNCH_ENV],
      controller: process.pid,
      ...record,
    });
  const abort = new AbortController();
  let watcher;
  let lease = null;
  let attempted = false;
  let registered = null;
  let terminal;
  try {
    note({
      phase: "controller-start",
      identity: await readProcessIdentity(process.pid),
    });
    const { stateRoot, runs } = fixture();
    const { gate, stop } = runs[runId];
    const store = createRunStore({ stateRoot });
    note({
      phase: "controller-environment",
      compatibility: keyCount(DETACHED_RUNTIME_COMPATIBILITY_ENV),
      compatibilityMatches:
        process.env[DETACHED_RUNTIME_COMPATIBILITY_ENV] ===
        DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
      dispatch: keyCount("AGENT_RUNNER_PARENT_DISPATCH"),
      dispatchValue: process.env.AGENT_RUNNER_PARENT_DISPATCH,
      stopCheckpoint: keyCount("AGENT_RUNNER_PARENT_STOP_CHECKPOINT"),
      payload: keyCount("AGENT_RUNNER_PARENT_PAYLOAD"),
    });
    // The host-wide monotonic clock lets the test bind dispatcher exit to the
    // same deadline.
    note({ phase: "receive-start", at: String(process.hrtime.bigint()) });
    const called = performance.now();
    let dispatch;
    try {
      dispatch = await awaitDetachedDispatch(process.env, {
        assertOwnedLaunchAvailable: () => {},
      });
    } catch (error) {
      terminal = {
        kind: "refused",
        code: error?.code ?? null,
        elapsedMs: performance.now() - called,
      };
      return;
    }
    note({
      phase: "admitted",
      dispatch,
      connected: process.connected,
      markers: keyCount("AGENT_RUNNER_PARENT_DISPATCH"),
    });
    watcher = setInterval(() => {
      if (existsSync(stop)) abort.abort(new Error("Fixture stop requested."));
    }, POLL_MS);
    lease = await store.acquireRunLease(runId);
    await store.recordRecoveryDispatch(lease, dispatch);
    note({ phase: "dispatch-started" });
    if (existsSync(stop)) {
      terminal = { kind: "no-attempt" };
      return;
    }
    // Written before the spawn call: without it no payload was created.
    attempted = true;
    note({ phase: "payload-attempt" });
    let child;
    try {
      child = spawnOwnedProcess(process.execPath, [ENTRY, "payload", gate], {
        stdio: "ignore",
        signal: abort.signal,
        async onProcess(pid, proof) {
          if (pid === null) {
            await store.recordExecutionProcess(lease, null);
            return;
          }
          await store.recordExecutionProcess(lease, pid, proof);
          registered = pid;
          note({
            phase: "payload-registered",
            payloadPid: pid,
            identity: proof.processIdentity,
          });
        },
      });
    } catch (error) {
      terminal = {
        kind: "payload-settled",
        synchronous: true,
        code: error?.code ?? null,
        retirement: null,
      };
      return;
    }
    let completed = null;
    let failure = null;
    try {
      completed = await child.ownedCompletion;
    } catch (error) {
      failure = error;
    }
    terminal = {
      kind: "payload-settled",
      synchronous: false,
      rejected: failure !== null,
      retirement: child.ownedRetirement,
      containmentRetained: child.ownedContainmentRetained,
      payloadRequested: child.ownedPayloadRequested,
      outcome: completed?.outcome ?? null,
      code: failure?.code ?? null,
      site: failure?.ownershipDiagnostic?.site ?? null,
      ready: false,
    };
    const { executionProcess } = await store.loadRun(runId);
    terminal.executionProcess = executionProcess;
    // Stop versus readiness is decided once, after the readback, and the
    // terminal record carries that same decision.
    const aborted = abort.signal.aborted || existsSync(stop);
    terminal.aborted = aborted;
    const primary = child.ownedRetirement?.members?.[0];
    // A teardown abort may prove retirement, but never publishes readiness.
    if (
      failure === null &&
      !aborted &&
      completed.outcome.type === "close" &&
      completed.outcome.exitCode === 0 &&
      primary?.id === 0 &&
      primary.pid === registered &&
      primary.exitedBeforeStop === true &&
      primary.exitCode === 0 &&
      executionProcess === null
    ) {
      try {
        await store.recordRecoveryDispatch(lease, dispatch, true);
        terminal.ready = true;
      } catch (error) {
        terminal.readyCode = error?.code ?? null;
      }
    }
  } catch (error) {
    // Admission and settlement keep their own terminal records.
    terminal ??= attempted
      ? { kind: "payload-settled", uncertain: true, code: error?.code ?? null }
      : { kind: "controller-failed", code: error?.code ?? null };
  } finally {
    clearInterval(watcher);
    try {
      if (lease !== null)
        note({
          phase: "controller-owner",
          hostname: hostname(),
          identity: await readProcessIdentity(process.pid),
        });
    } finally {
      let releaseCode;
      try {
        await lease?.release();
      } catch (error) {
        releaseCode = error?.code ?? "ERR_LEASE_RELEASE";
      }
      note({
        phase: "terminal",
        ...(terminal ?? { kind: "controller-failed", code: null }),
        ...(releaseCode === undefined ? {} : { releaseCode }),
      });
    }
  }
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === "payload") payload(rest[0]);
else if (mode === "serve") await serve();
else if (mode === "resume") {
  await controller(rest[rest.indexOf("--run") + 1]);
  process.exit(0);
}

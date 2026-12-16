import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

import { createRunStore, getPipeline } from "../../src/index.js";
import { processIsAlive } from "../../src/platform/index.js";

const windowsX64 = process.platform === "win32" && process.arch === "x64";
const ENTRY = fileURLToPath(
  new URL("./windows-detached-entry.js", import.meta.url),
);
// Read only by the test-only entry.
const FIXTURE_ENV = "AGENT_RUNNER_TEST_WINDOWS_DETACHED_FIXTURE";
const PRE_ADMISSION = "11111111-1111-4111-8111-111111111111";
const POST_ADMISSION = "22222222-2222-4222-8222-222222222222";
// Four seconds inside the 10 s receiver timeout: only peer loss satisfies it.
const REFUSAL_DEADLINE_MS = 6_000;
const BOUND_MS = 15_000;

async function waitFor(read, label, timeoutMs = BOUND_MS) {
  const deadline = performance.now() + timeoutMs;
  for (;;) {
    const value = await read();
    if (value) return value;
    if (performance.now() >= deadline)
      throw new Error(`Timed out waiting for ${label}.`);
    await delay(50);
  }
}

// Bounds a promise without keeping the process alive.
async function within(promise, label, timeoutMs = BOUND_MS) {
  const timeout = new AbortController();
  try {
    return await Promise.race([
      promise,
      delay(timeoutMs, undefined, { signal: timeout.signal }).then(() => {
        throw new Error(`Timed out waiting for ${label}.`);
      }),
    ]);
  } finally {
    timeout.abort();
  }
}

test(
  "Windows detached controllers outlive dispatcher loss with one execution owner",
  { skip: !windowsX64, timeout: 120_000 },
  async (t) => {
    const root = await mkdtemp(
      join(tmpdir(), "agent-runner-windows-detached-"),
    );
    const reportPath = join(root, "reports.jsonl");
    const stateRoot = join(root, "state");
    const runs = {
      [PRE_ADMISSION]: {
        gate: join(root, "pre.gate"),
        stop: join(root, "pre.stop"),
        blockRegistration: true,
      },
      [POST_ADMISSION]: {
        gate: join(root, "post.gate"),
        stop: join(root, "post.stop"),
      },
    };
    const fixture = JSON.stringify({ report: reportPath, stateRoot, runs });
    const store = createRunStore({ stateRoot });
    const dispatchers = [];
    // Scenario exit verifications and their failures; teardown awaits every
    // in-flight one and never clears a failure.
    const exitVerifications = [];
    const exitFailures = [];
    // Teardown or cancellation stops every later start and MCP call.
    let closing = false;
    const assertOpen = () => {
      if (closing || t.signal.aborted)
        throw new Error("Windows detached fixture teardown has begun.");
    };

    // Intact records and the count of malformed complete lines. Only
    // complete lines are records.
    async function parsedReports() {
      let text;
      try {
        text = await readFile(reportPath, "utf8");
      } catch (error) {
        if (error?.code === "ENOENT") return { records: [], malformed: 0 };
        throw error;
      }
      const records = [];
      let malformed = 0;
      for (const line of text.split("\n").slice(0, -1)) {
        try {
          records.push(JSON.parse(line));
        } catch {
          malformed += 1;
        }
      }
      return { records, malformed };
    }
    // The scenario accepts only a fully intact log.
    async function reports() {
      const { records, malformed } = await parsedReports();
      if (malformed > 0)
        throw new Error(`${malformed} malformed fixture report lines.`);
      return records;
    }
    const spawnsOf = async (runId) =>
      (await reports()).filter(
        (record) =>
          record.phase === "controller-spawn" &&
          (runId === undefined || record.runId === runId),
      );
    // Controller records are correlated by launch, never by a reusable PID.
    const findPhase = (records, launch, phase) =>
      records.find(
        (record) => record.launch === launch && record.phase === phase,
      );
    const phaseOf = async (launch, phase) =>
      findPhase(await reports(), launch, phase);
    // Teardown keeps cleaning up around malformed lines.
    const intactPhaseOf = async (launch, phase) =>
      findPhase((await parsedReports()).records, launch, phase);
    const exited = (pid) => processIsAlive(pid) === false;

    t.after(async () => {
      closing = true;
      const failures = [];
      const step = async (label, operation) => {
        try {
          await operation();
        } catch (error) {
          failures.push(`${label}: ${error?.message ?? error}`);
        }
      };
      // 1. Every registered dispatcher, with or without a startup report.
      await step("dispatcher close", async () => {
        await Promise.all(
          dispatchers.map(({ client }) => client.close().catch(() => {})),
        );
        await within(
          Promise.all(dispatchers.flatMap(({ calls }) => calls)),
          "pending MCP calls",
        );
      });
      for (const dispatcher of dispatchers)
        await step(`dispatcher ${dispatcher.pid} exit`, () =>
          verifyDispatcherExit(dispatcher),
        );
      // 2. Every launch intent resolves to a spawn or a definite failure,
      // then every spawned controller gets its gate, then its stop.
      let spawned = [];
      await step("spawn records", async () => {
        const { records } = await parsedReports();
        spawned = records.filter(({ phase }) => phase === "controller-spawn");
        const resolved = new Set(
          records
            .filter(({ phase }) =>
              ["controller-spawn", "controller-spawn-failed"].includes(phase),
            )
            .map(({ launch }) => launch),
        );
        const unresolved = records.filter(
          ({ phase, launch }) =>
            phase === "controller-launch" && !resolved.has(launch),
        );
        if (unresolved.length > 0)
          throw new Error(
            `unresolved controller launches ${unresolved.map(({ launch }) => launch).join(", ")}`,
          );
      });
      for (const { runId, pid, launch } of spawned)
        await step(`controller ${pid} settlement`, async () => {
          await writeFile(runs[runId].gate, "");
          const terminal = () => intactPhaseOf(launch, "terminal");
          try {
            await waitFor(terminal, `controller ${pid} terminal record`);
          } catch {
            await writeFile(runs[runId].stop, "");
            // A still missing record is classified with the proof below.
            await waitFor(terminal, "terminal record").catch(() => {});
          }
        });
      // 3-5. Exit is observed, never caused, by pid. Only after it is the
      // final attempt and terminal snapshot taken, so no record can follow.
      for (const { runId, pid, launch } of spawned)
        await step(`controller ${pid} proof`, async () => {
          await waitFor(() => exited(pid), `controller ${pid} exit`);
          const attempted =
            (await intactPhaseOf(launch, "payload-attempt")) !== undefined;
          const terminal = await intactPhaseOf(launch, "terminal");
          if ((await store.inspectRunLeaseOwner(runId))?.pid === pid)
            throw new Error("controller lease remains");
          if (terminal?.releaseCode !== undefined)
            throw new Error(`lease release failed: ${terminal.releaseCode}`);
          if (terminal === undefined) {
            // A missing attempt record proves that no payload was created.
            if (attempted)
              throw new Error("payload attempt without settlement");
            return;
          }
          if (terminal.kind === "no-attempt") return;
          if (["refused", "controller-failed"].includes(terminal.kind)) {
            if (attempted)
              throw new Error("payload attempt without settlement");
            return;
          }
          if (terminal.kind !== "payload-settled")
            throw new Error(`unknown terminal ${terminal.kind}`);
          if (terminal.synchronous === true) return;
          if (terminal.uncertain === true)
            throw new Error("uncertain payload settlement");
          if (
            terminal.rejected === true &&
            terminal.retirement === null &&
            terminal.containmentRetained === false
          )
            return;
          if (
            terminal.containmentRetained !== false ||
            terminal.retirement?.activeProcesses !== 0
          )
            throw new Error("payload retirement is unverified");
          if ((await store.loadRun(runId)).executionProcess !== null)
            throw new Error("execution process record is not cleared");
        });
      // Every payload PID from registration or a retirement receipt.
      const payloads = new Set();
      await step("payload records", async () => {
        for (const record of (await parsedReports()).records) {
          if (record.phase === "payload-registered")
            payloads.add(record.payloadPid);
          if (record.phase === "terminal")
            for (const { pid } of record.retirement?.members ?? [])
              payloads.add(pid);
        }
      });
      for (const pid of payloads)
        await step(`payload ${pid} exit`, () =>
          waitFor(() => exited(pid), `payload ${pid} exit`),
        );
      // Any malformed line may hide a record, so it keeps the fixture.
      await step("report integrity", async () => {
        const { malformed } = await parsedReports();
        if (malformed > 0)
          throw new Error(`${malformed} malformed report lines`);
      });
      // A scenario exit verification that failed keeps the fixture, even
      // when teardown later observes the exit.
      await step("in-flight dispatcher closes", () =>
        within(Promise.allSettled(exitVerifications), "dispatcher closes"),
      );
      failures.unshift(...exitFailures);
      // 6. Uncertain proof keeps the fixture.
      if (failures.length === 0) {
        await rm(root, { recursive: true, force: true });
        t.diagnostic(
          JSON.stringify({
            cleanup: "verified",
            dispatchers: dispatchers.length,
            controllers: spawned.length,
            payloads: payloads.size,
            leasesReleased: true,
            fixtureRemoved: true,
          }),
        );
        return;
      }
      throw new Error(
        `Retained Windows detached fixture ${root}; missing proof: ${failures.join("; ")}`,
      );
    });

    async function seed(runId) {
      const projectPath = join(root, `${runId}-project`);
      const taskPath = join(root, `${runId}-task`);
      await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
      // An action-free resumable CLARIFY run that no provider ever serves.
      const pipeline = getPipeline("plan-authoring");
      const settings = Object.fromEntries(
        Object.entries(pipeline.settings).map(([name, { defaultValue }]) => [
          name,
          defaultValue,
        ]),
      );
      const created = await store.createRun({
        runId,
        pipelineId: pipeline.id,
        pipelineStateVersion: pipeline.stateVersion,
        projectPath,
        taskPath,
        roles: Object.fromEntries(
          pipeline.roles.map((role) => [role, { backend: "codex" }]),
        ),
        counters: {},
        hashes: {},
        pause: null,
        sourceSession: null,
        sourceProfile: null,
        pipelineState: pipeline.workflow.createState({ settings }),
      });
      await created.lease.release();
    }

    async function startDispatcher() {
      assertOpen();
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [ENTRY, "serve"],
        env: {
          ...process.env,
          Agent_Runner_Parent_Runtime_Compatibility: "ambient-compatibility",
          agent_runner_parent_stop_checkpoint: "1",
          [FIXTURE_ENV]: fixture,
        },
        stderr: "pipe",
      });
      const client = new Client({
        name: "windows-detached-fixture",
        version: "1.0.0",
      });
      const dispatcher = { client, pid: null, closed: false, calls: [] };
      transport.stderr.resume();
      // The observer persists through closure; the client chains it.
      transport.onclose = () => {
        dispatcher.closed = true;
      };
      const start = transport.start.bind(transport);
      transport.start = () => {
        assertOpen();
        const started = start();
        // The spawn is synchronous, so an in-progress start is registered
        // before any await. A transport without a pid created no child.
        if (transport.pid !== null) {
          dispatcher.pid = transport.pid;
          dispatchers.push(dispatcher);
        }
        return started;
      };
      await client.connect(transport);
      const started = await waitFor(
        async () =>
          (await reports()).find(
            ({ phase, pid }) =>
              phase === "dispatcher-start" && pid === dispatcher.pid,
          ),
        "dispatcher startup report",
      );
      assert.equal(started.pid, dispatcher.pid);
      return dispatcher;
    }

    function call(dispatcher, name, args) {
      assertOpen();
      const result = dispatcher.client.callTool({ name, arguments: args });
      dispatcher.calls.push(
        result.then(
          () => {},
          () => {},
        ),
      );
      return result;
    }

    async function verifyDispatcherExit(dispatcher, timeoutMs) {
      await waitFor(
        () => dispatcher.closed && exited(dispatcher.pid),
        `dispatcher ${dispatcher.pid} exit`,
        timeoutMs,
      );
    }

    // The transport terminates its own retained child handle. An exit not
    // proven in time keeps the fixture, even if teardown observes it later.
    function closeDispatcher(dispatcher, timeoutMs, check = () => {}) {
      const verification = (async () => {
        try {
          await dispatcher.client.close();
          await verifyDispatcherExit(dispatcher, timeoutMs);
          check();
        } catch (error) {
          exitFailures.push(
            `dispatcher ${dispatcher.pid} exit: ${error.message}`,
          );
          throw error;
        }
      })();
      exitVerifications.push(verification);
      return verification;
    }

    // Host-wide monotonic milliseconds, comparable with the controller's.
    const monotonicMs = (from) =>
      Number(process.hrtime.bigint() - BigInt(from)) / 1e6;

    async function revisionOf(dispatcher, runId) {
      const status = await call(dispatcher, "run_status", { runId });
      assert.equal(status.isError, undefined);
      return status.structuredContent.revision;
    }

    const resumeIdentity = (key, args) => ({
      key,
      tool: "run_resume",
      arguments: args,
    });

    async function assertControllerEnvironment(launch) {
      const environment = await waitFor(
        () => phaseOf(launch, "controller-environment"),
        "controller environment report",
      );
      assert.deepEqual(
        {
          compatibility: environment.compatibility,
          compatibilityMatches: environment.compatibilityMatches,
          dispatch: environment.dispatch,
          dispatchValue: environment.dispatchValue,
          stopCheckpoint: environment.stopCheckpoint,
          payload: environment.payload,
        },
        {
          compatibility: 1,
          compatibilityMatches: true,
          dispatch: 1,
          dispatchValue: "1",
          stopCheckpoint: 0,
          payload: 0,
        },
      );
    }

    // Pre-admission loss: the dispatcher dies before registration.
    await seed(PRE_ADMISSION);
    const first = await startDispatcher();
    const preRevision = await revisionOf(first, PRE_ADMISSION);
    const preArgs = {
      runId: PRE_ADMISSION,
      expectedRevision: preRevision,
      action: null,
    };
    call(first, "run_resume", {
      ...preArgs,
      idempotencyKey: "pre-admission-request",
    }).catch(() => {});
    await waitFor(
      async () =>
        (await reports()).some(
          ({ phase, runId }) =>
            phase === "listening" && runId === PRE_ADMISSION,
        ),
      "pre-admission listening signal",
      30_000,
    );
    const [preSpawn] = await spawnsOf(PRE_ADMISSION);
    // The receiver announces listening only after this record is appended.
    const receiveStart = await phaseOf(preSpawn.launch, "receive-start");
    assert.ok(receiveStart, "The controller recorded no receive start.");
    // Dispatcher exit must be verified within the same refusal deadline.
    let dispatcherExitMs;
    await closeDispatcher(
      first,
      Math.max(0, REFUSAL_DEADLINE_MS - monotonicMs(receiveStart.at)),
      () => {
        // Only the diagnostic is rounded.
        const elapsed = monotonicMs(receiveStart.at);
        dispatcherExitMs = Math.round(elapsed);
        assert.ok(
          elapsed <= REFUSAL_DEADLINE_MS,
          `Dispatcher exit after ${elapsed} ms is inconclusive.`,
        );
      },
    );
    await assertControllerEnvironment(preSpawn.launch);
    const refused = await waitFor(
      () => phaseOf(preSpawn.launch, "terminal"),
      "pre-admission terminal record",
    );
    assert.equal(refused.kind, "refused");
    assert.equal(refused.code, "ERR_DETACHED_START_FAILED");
    assert.ok(
      refused.elapsedMs <= REFUSAL_DEADLINE_MS,
      `Refusal after ${refused.elapsedMs} ms is inconclusive.`,
    );
    await waitFor(() => exited(preSpawn.pid), "pre-admission controller exit");
    assert.equal((await store.loadRun(PRE_ADMISSION)).revision, preRevision);
    assert.equal(await store.inspectRunLeaseOwner(PRE_ADMISSION), null);
    const preAction = await store.readAction(
      resumeIdentity("pre-admission-request", preArgs),
    );
    assert.equal(preAction.status, "intent");
    assert.equal(preAction.context.dispatch.owner, null);
    const { id, expectedRevision } = preAction.context.dispatch;
    assert.equal(
      (
        await store.inspectRecoveryDispatch(PRE_ADMISSION, {
          id,
          expectedRevision,
        })
      ).started,
      false,
    );
    assert.equal(await phaseOf(preSpawn.launch, "payload-attempt"), undefined);
    assert.equal((await spawnsOf(PRE_ADMISSION)).length, 1);
    t.diagnostic(
      JSON.stringify({
        outcome: "pre-admission",
        refusal: refused.code,
        refusalMs: Math.round(refused.elapsedMs),
        dispatcherExitMs,
        deadlineMs: REFUSAL_DEADLINE_MS,
        revisionUnchanged: true,
        leaseOwner: null,
        dispatchStarted: false,
        payloadAttempt: false,
        spawns: 1,
      }),
    );

    // Post-admission loss: the dispatcher dies while the payload is owned.
    await seed(POST_ADMISSION);
    const second = await startDispatcher();
    const postArgs = {
      runId: POST_ADMISSION,
      expectedRevision: await revisionOf(second, POST_ADMISSION),
      action: null,
    };
    const postIdentity = resumeIdentity("post-admission-request", postArgs);
    call(second, "run_resume", {
      ...postArgs,
      idempotencyKey: postIdentity.key,
    }).catch(() => {});
    const registered = await waitFor(
      async () =>
        (await reports()).find(
          ({ phase, runId }) =>
            phase === "payload-registered" && runId === POST_ADMISSION,
        ),
      "payload registration",
      30_000,
    );
    const { launch } = registered;
    const [postSpawn] = await spawnsOf(POST_ADMISSION);
    assert.equal(postSpawn.launch, launch);
    const controller = postSpawn.pid;
    assert.equal(registered.controller, controller);
    await assertControllerEnvironment(launch);
    const sequence = (await reports())
      .filter((record) => record.launch === launch)
      .map(({ phase }) => phase);
    assert.ok(
      sequence.indexOf("dispatch-started") <
        sequence.indexOf("payload-registered"),
    );
    const admitted = await phaseOf(launch, "admitted");
    assert.equal(admitted.connected, false);
    assert.equal(admitted.markers, 0);
    // The durable custody record binds the registered payload generation.
    const custody = {
      pid: registered.payloadPid,
      processIdentity: registered.identity,
    };
    const heldPayload = ({ executionProcess }) => ({
      pid: executionProcess?.pid,
      processIdentity: executionProcess?.processIdentity,
    });
    const owned = await store.loadRun(POST_ADMISSION);
    assert.deepEqual(heldPayload(owned), custody);
    const ownedLease = await store.inspectRunLeaseOwner(POST_ADMISSION);
    assert.equal(ownedLease.pid, controller);
    await closeDispatcher(second);
    // The gate is still closed, so readiness cannot precede the exit.
    const afterExit = await store.loadRun(POST_ADMISSION);
    assert.equal(afterExit.revision, owned.revision);
    assert.deepEqual(heldPayload(afterExit), custody);
    assert.deepEqual(
      await store.inspectRunLeaseOwner(POST_ADMISSION),
      ownedLease,
    );
    assert.equal(await phaseOf(launch, "terminal"), undefined);

    const competitor = await startDispatcher();
    assert.equal(await revisionOf(competitor, POST_ADMISSION), owned.revision);
    const competing = await call(competitor, "run_resume", {
      runId: POST_ADMISSION,
      expectedRevision: owned.revision,
      action: null,
      idempotencyKey: "competing-request",
    });
    assert.equal(competing.isError, true);
    assert.match(
      JSON.stringify(competing.content),
      /already has a live execution owner/u,
    );
    assert.equal(
      (await store.inspectRunLeaseOwner(POST_ADMISSION)).pid,
      controller,
    );
    const afterCompetitor = await store.loadRun(POST_ADMISSION);
    assert.equal(afterCompetitor.revision, owned.revision);
    assert.deepEqual(heldPayload(afterCompetitor), custody);
    assert.equal((await spawnsOf(POST_ADMISSION)).length, 1);
    await closeDispatcher(competitor);

    // Native retirement, then readiness from the same controller generation.
    await writeFile(runs[POST_ADMISSION].gate, "");
    const settled = await waitFor(
      () => phaseOf(launch, "terminal"),
      "post-admission terminal record",
      60_000,
    );
    assert.equal(settled.kind, "payload-settled");
    assert.equal(settled.synchronous, false);
    assert.equal(settled.rejected, false);
    assert.equal(settled.aborted, false);
    assert.equal(settled.containmentRetained, false);
    assert.deepEqual(settled.outcome, {
      type: "close",
      exitCode: 0,
      signal: null,
    });
    assert.equal(settled.retirement.activeProcesses, 0);
    assert.deepEqual(
      settled.retirement.members
        .filter(({ id: member }) => member === 0)
        .map(({ pid, exitedBeforeStop, exitCode }) => ({
          pid,
          exitedBeforeStop,
          exitCode,
        })),
      [{ pid: registered.payloadPid, exitedBeforeStop: true, exitCode: 0 }],
    );
    assert.equal(settled.executionProcess, null);
    assert.equal(settled.ready, true);
    await waitFor(() => exited(controller), "post-admission controller exit");
    assert.equal(settled.releaseCode, undefined);
    assert.equal(await store.inspectRunLeaseOwner(POST_ADMISSION), null);
    assert.equal((await store.loadRun(POST_ADMISSION)).executionProcess, null);

    const original = await store.readAction(postIdentity);
    assert.equal(original.status, "intent");
    const owner = await phaseOf(launch, "controller-owner");
    assert.deepEqual(original.context.dispatch.owner, {
      pid: owner.controller,
      hostname: owner.hostname,
      processIdentity: owner.identity,
    });
    assert.equal(
      (
        await store.inspectRecoveryDispatch(POST_ADMISSION, {
          id: original.context.dispatch.id,
          expectedRevision: original.context.dispatch.expectedRevision,
        })
      ).ready,
      true,
    );

    // Receipt repair and replay from a fresh server launch nothing.
    const repair = await startDispatcher();
    const repaired = await call(repair, "run_resume", {
      ...postArgs,
      idempotencyKey: postIdentity.key,
    });
    assert.equal(repaired.isError, undefined);
    assert.deepEqual(repaired.structuredContent, { runId: POST_ADMISSION });
    const completed = await store.readAction(postIdentity);
    assert.equal(completed.status, "completed");
    assert.deepEqual(completed.result, { runId: POST_ADMISSION });
    const replayed = await call(repair, "run_resume", {
      ...postArgs,
      idempotencyKey: postIdentity.key,
    });
    assert.deepEqual(replayed.structuredContent, repaired.structuredContent);
    assert.deepEqual(await store.readAction(postIdentity), completed);
    await closeDispatcher(repair);
    assert.equal((await spawnsOf(POST_ADMISSION)).length, 1);
    t.diagnostic(
      JSON.stringify({
        outcome: "post-admission",
        competingResume: "live execution owner",
        payloadPid: registered.payloadPid,
        activeProcesses: settled.retirement.activeProcesses,
        primaryExitCode: 0,
        aborted: settled.aborted,
        clearedBeforeReady: settled.executionProcess === null && settled.ready,
        sameControllerGeneration: true,
        leaseReleased: true,
        repairedReceipt: repaired.structuredContent,
        replayIdentical: true,
        spawns: 1,
      }),
    );
  },
);

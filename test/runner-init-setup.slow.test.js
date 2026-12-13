import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";

import { InitProposalError, initPipeline } from "@agent-runner/init";
import { main } from "../src/index.js";
import { createMcpControlPlane } from "../src/mcp/index.js";
import { createRunStore } from "../src/state/index.js";
import { initFixture as fixture } from "./support/runner-init.js";

test("external setup reuses its held enclosing-worktree exclusion without changing target controls", async (t) => {
  const f = await fixture(t, "external", "lazy", { enclosingWorktree: true });
  const inspection = await f.workspace.inspect({
    workspacePath: f.projectPath,
    stateRoot: f.runStore.rootPath,
  });
  const before = await f.workspace.snapshot({ inspection });
  const result = await f.start();
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.workspace.leasePath, f.workspacePath);
  assert.equal(
    dirname(result.run.pipelineState.selection.rootPath),
    f.workspacePath,
  );
  f.workspace.assertUnchanged({
    before,
    after: await f.workspace.snapshot({ inspection }),
  });
});

test("invalid setup content retains corrective diagnosis before publication and on resume", async (t) => {
  for (const [placement, kind, content, proposalNumber, constraint, code] of [
    [
      "external",
      "configuration",
      '{"schemaVersion":2}',
      1,
      "configuration_version",
      "ERR_UNSUPPORTED_CONFIGURATION_VERSION",
    ],
    [
      "integrated",
      "finalization",
      "Omit the reviewed checks.\n",
      2,
      "finalization_procedure",
      "ERR_INIT_PROPOSAL",
    ],
  ])
    await t.test(`${placement}/${kind}`, async (t) => {
      let proposals = 0;
      let reconstructed = false;
      let feedbackRequests = 0;
      let expectedFeedback;
      const f = await fixture(t, placement, "combined", {
        async beforeRun(request) {
          if (
            !expectedFeedback ||
            !request.prompt.includes('"correctiveFeedback":{')
          )
            return false;
          feedbackRequests++;
          assert.ok(request.prompt.includes(JSON.stringify(expectedFeedback)));
          assert.ok(
            request.recoveryPrompt.includes(JSON.stringify(expectedFeedback)),
          );
          if (proposalNumber === 2 && !reconstructed) {
            reconstructed = true;
            assert.equal(await request.onFreshSession(), true);
            return true;
          }
          return false;
        },
        transformResult(result) {
          if (result.status === "PROPOSAL" && ++proposals === proposalNumber) {
            result.resources.find(
              (resource) => resource.kind === kind,
            ).content = content;
          }
          return result;
        },
      });
      const original = await fs.readdir(f.projectPath);
      const paused = await f.start();
      assert.equal(paused.run.pause.reason, "invalid_result");
      assert.equal(
        paused.run.pause.resumeState,
        proposalNumber === 1 ? "PROPOSE" : "CHECK_AND_FIX",
      );
      if (proposalNumber === 1)
        assert.equal(paused.run.pipelineState.proposal, null);
      else
        assert.notEqual(
          paused.run.pipelineState.proposal.resources.find(
            (resource) => resource.kind === kind,
          ).content,
          content,
        );
      assert.equal(paused.run.pipelineState.publication, null);
      const saved = await createRunStore({
        stateRoot: f.runStore.rootPath,
      }).loadRun(paused.run.runId);
      assert.deepEqual(
        saved.pipelineState.correctiveFeedback,
        paused.run.pipelineState.correctiveFeedback,
      );
      const feedback = saved.pipelineState.correctiveFeedback;
      assert.equal(feedback.constraint, constraint);
      assert.equal(feedback.code, code);
      assert.equal(feedback.reservation.phase, saved.pause.resumeState);
      assert.equal(feedback.reservation.id, saved.pipelineState.sequence);
      const control = createMcpControlPlane({
        runner: f.runner,
        runStore: f.runStore,
      });
      const status = await control.runStatus({ runId: saved.runId });
      expectedFeedback = status.pause.correctiveFeedback;
      assert.equal(status.pause.code, code);
      assert.equal(expectedFeedback.constraint, constraint);
      const waited = await control.runWait({
        runId: saved.runId,
        cursor: status.revision,
        timeoutMs: 0,
      });
      assert.deepEqual(waited.pause, status.pause);
      const activity = (await f.runStore.readPublicActivity(saved.runId))
        .activities;
      assert.ok(
        activity.some(
          ({ message }) => message === expectedFeedback.explanation,
        ),
      );
      let output = "";
      await main(["status", "--run", saved.runId], {
        runner: f.runner,
        stdout: {
          write: (text) => {
            output += text;
          },
        },
        stderr: { write: assert.fail },
      });
      assert.ok(output.includes(expectedFeedback.explanation));
      assert.deepEqual(await fs.readdir(f.projectPath), original);
      const result = await f.runner.resume({ runId: paused.run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.revisionRounds, 0);
      assert.equal(result.run.pipelineState.correctiveFeedback, null);
      assert.ok(feedbackRequests > 0);
      assert.equal(reconstructed, proposalNumber === 2);
      assert.deepEqual(
        result.run.pipelineState.settings,
        saved.pipelineState.settings,
      );
    });
});

test("terminal semantic rejection retains published proof and binds feedback to that fingerprint", async (t) => {
  let rejected = false;
  let expected;
  const f = await fixture(t, "external", "lazy", {
    beforeRun(request) {
      if (
        expected &&
        request.prompt.includes("Distinct terminal confirmation:")
      )
        assert.ok(request.prompt.includes(JSON.stringify(expected)));
      return false;
    },
    transformResult(result, request) {
      if (
        !rejected &&
        request.prompt.includes("Distinct terminal confirmation:")
      ) {
        rejected = true;
        result.proposalHash = "b".repeat(64);
      }
      return result;
    },
  });
  const paused = (await f.start()).run;
  assert.equal(paused.pause.reason, "invalid_result");
  assert.equal(paused.pause.resumeState, "PROPOSAL_ACCEPTED");
  assert.equal(
    paused.pipelineState.correctiveFeedback.reservation.phase,
    "CONFIRM",
  );
  assert.equal(paused.pipelineState.terminal.status, "PENDING");
  const changed = structuredClone(paused);
  changed.pipelineState.terminal.fingerprint = "b".repeat(64);
  assert.throws(
    () => initPipeline.workflow.validateRun(changed),
    /corrective feedback/u,
  );
  expected = initPipeline.projections.pause(paused).correctiveFeedback;
  const result = (await f.runner.resume({ runId: paused.runId })).run;
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.correctiveFeedback, null);
  for (const key of [
    "publication",
    "guidanceIntent",
    "guidanceReceipt",
    "sequence",
    "revisionRounds",
    "sourceForks",
  ])
    assert.deepEqual(result.pipelineState[key], paused.pipelineState[key]);
});

test("result acceptance and diagnosis persistence cannot forge semantic failures by code collision", async (t) => {
  for (const rejecting of [false, true])
    await t.test(String(rejecting), async (t) => {
      const failure = new InitProposalError("Private callback failure");
      const f = await fixture(t, "external", "combined", {
        transformResult(result) {
          if (rejecting && result.status === "PROPOSAL")
            result.resources[0].beforeHash = "b".repeat(64);
          return result;
        },
        beforeTransition(patch) {
          if (
            rejecting
              ? patch.pause?.reason === "invalid_result"
              : patch.pipelineState?.workflowState === "CHECK_AND_FIX"
          )
            throw failure;
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        (cause) => cause === failure,
      );
      const saved = await f.runStore.loadRun(run.runId);
      assert.equal(saved.pipelineState.workflowState, "PROPOSE");
      assert.equal(saved.pipelineState.pendingTurn.phase, "PROPOSE");
      assert.equal(saved.pipelineState.correctiveFeedback, null);
      assert.equal(saved.pipelineState.proposal, null);
      assert.equal(saved.pause, null);
    });
});

test("init merges existing local guidance through its atomic publication", async (t) => {
  const f = await fixture(t, "integrated", "independent");
  const path = join(
    f.projectPath,
    "LOCAL_ARTIFACTS",
    "agent-runner",
    "rules.md",
  );
  await fs.mkdir(dirname(path), { recursive: true });
  const original = "Keep the project's existing validation instructions.\n";
  await fs.writeFile(path, original);
  const result = await f.start();
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.ok((await fs.readFile(path, "utf8")).startsWith(original));
  assert.equal(result.run.pipelineState.guidanceReceipt.receipt.updated, true);
});

test("terminal findings repair created procedures through renewed gates without renewing correction accounting", async (t) => {
  for (const placement of ["integrated", "external"])
    await t.test(placement, async (t) => {
      let terminalSeen = false;
      let interrupted = false;
      const f = await fixture(t, placement, "combined", {
        terminalFinding: true,
        repairChecks: true,
        boundary(phase) {
          if (phase === "terminal") terminalSeen = true;
        },
        beforeFinish(active) {
          if (terminalSeen && active.phase === "propose" && !interrupted) {
            interrupted = true;
            throw new Error("Interrupted proposal repair");
          }
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(
        f.runner.resume({ runId: run.runId }),
        /Interrupted proposal repair/u,
      );
      const saved = (await f.runner.status(run.runId)).run;
      assert.equal(saved.pipelineState.publication, null);
      assert.ok(saved.pipelineState.setupBaseline);
      assert.equal(saved.pipelineState.setupBaseline.snapshot.schemaVersion, 2);
      assert.ok(
        saved.pipelineState.setupBaseline.snapshot.entries.some(
          ({ path, kind }) =>
            path === saved.pipelineState.createdFinalizationPath &&
            kind === "file",
        ),
      );
      const result = await f.runner.resume({ runId: run.runId });
      assert.equal(result.run.pipelineState.workflowState, "DONE");
      assert.equal(result.run.pipelineState.revisionRounds, 1);
      assert.equal(
        f.calls.filter(({ prompt }) =>
          prompt.includes("Distinct terminal confirmation:"),
        ).length,
        2,
      );
      const procedure = result.run.pipelineState.proposal.resources.find(
        ({ kind }) => kind === "finalization",
      );
      assert.match(
        await fs.readFile(procedure.path, "utf8"),
        /node --test --test-reporter=spec/u,
      );
      assert.match(
        await fs.readFile(result.run.pipelineState.guidanceIntent.path, "utf8"),
        /node --test --test-reporter=spec/u,
      );
    });
});

test("root resume reconciles pending ignore publication before requiring its exclusions", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "integrated", "independent", {
    beforeFile({ intent }) {
      if (!interrupted && intent.path.endsWith("/.gitignore")) {
        interrupted = true;
        throw Object.assign(
          new Error("Interrupted before ignore publication"),
          { code: "ERR_INIT_PROPOSAL" },
        );
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted before ignore publication/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(
    saved.pipelineState.publication.pending.path,
    join(f.projectPath, ".gitignore"),
  );
  assert.equal(saved.pipelineState.correctiveFeedback, null);
  assert.notEqual(saved.pause?.reason, "invalid_result");
  await assert.rejects(fs.readFile(join(f.projectPath, ".gitignore")), {
    code: "ENOENT",
  });
  const calls = f.calls.length;
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.pipelineState.revisionRounds, 0);
  assert.equal(f.calls.length, calls + 1);
});

test("root resume reconciles a published prerequisite before continuing guidance and terminal confirmation", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "lazy", {
    afterFile(request) {
      if (!interrupted && request.intent.path.endsWith("/agent-runner.json")) {
        interrupted = true;
        throw new Error("Interrupted after configuration publication");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted after configuration publication/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(
    saved.pipelineState.publication.pending.path,
    saved.pipelineState.selection.configurationPath,
  );
  assert.equal(saved.pipelineState.guidanceIntent, null);
  const published = await fs.stat(
    saved.pipelineState.selection.configurationPath,
  );
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(
    (await fs.stat(saved.pipelineState.selection.configurationPath)).ino,
    published.ino,
  );
  assert.equal(result.run.pipelineState.revisionRounds, 0);
});

test("external setup retains failed infrastructure release for resume and stop settlement", async (t) => {
  for (const action of ["resume", "cancel"])
    await t.test(action, async (t) => {
      let interrupted = false;
      let releaseBlocked = true;
      const f = await fixture(t, "external", "lazy", {
        beforeFinish(active) {
          if (active.phase === "confirm" && !interrupted) {
            interrupted = true;
            throw new Error("Interrupted terminal retirement");
          }
        },
        beforeInfrastructureRelease() {
          if (releaseBlocked)
            throw Object.assign(new Error("Infrastructure release pending"), {
              code: "ERR_EXECUTION_PROCESS_ACTIVE",
            });
        },
      });
      const { run } = await f.runner.create({
        pipelineId: "init",
        projectPath: f.projectPath,
        taskPath: f.taskPath,
      });
      await assert.rejects(f.runner.resume({ runId: run.runId }), {
        code: "ERR_EXECUTION_PROCESS_ACTIVE",
      });
      const saved = await f.runStore.loadRun(run.runId);
      const infrastructurePath = saved.pipelineState.selection.rootPath;
      await assert.rejects(
        f.runStore.acquireInfrastructureLease(infrastructurePath, run.runId),
        { code: "ERR_WORKTREE_LEASED" },
      );
      releaseBlocked = false;
      if (action === "cancel")
        await f.runner.requestOperatorStop({
          runId: run.runId,
          kind: "cancel_requested",
          expectedRevision: saved.revision,
          idempotencyKey: "cancel-retained-setup",
          timing: "immediate",
        });
      const completed = await f.runner.resume({ runId: run.runId });
      assert.equal(
        completed.run.pipelineState.workflowState,
        action === "resume" ? "DONE" : "CANCELED",
      );
      const released = await f.runStore.acquireInfrastructureLease(
        infrastructurePath,
        run.runId,
      );
      await released.release();
    });
});

test("intervening prepared-file changes cannot be adopted during root resume", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "independent", {
    beforeFinish(active) {
      if (active.phase === "confirm" && !interrupted) {
        interrupted = true;
        throw new Error("Interrupted terminal confirmation");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted terminal confirmation/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  const path = saved.pipelineState.guidanceIntent.path;
  await fs.appendFile(path, "Intervening operator instructions.\n");
  const calls = f.calls.length;
  const rejected = await f.runner.resume({ runId: run.runId });
  assert.equal(rejected.run.pause.reason, "init_inspection_failed");
  assert.deepEqual(rejected.run.pause.inspectionFailure, {
    phase: "recovery",
    constraint: "workspace_changed",
  });
  assert.equal(f.calls.length, calls);
  assert.match(
    await fs.readFile(path, "utf8"),
    /Intervening operator instructions/u,
  );
});

test("authorized clarification can select bound external infrastructure before read scopes freeze", async (t) => {
  const f = await fixture(t, "external", "lazy");
  const selectedRoot = join(f.root, "selected-infrastructure");
  await fs.mkdir(selectedRoot);
  const configurationPath = join(selectedRoot, "agent-runner.json");
  await fs.writeFile(
    configurationPath,
    JSON.stringify({
      schemaVersion: 1,
      artifactRoot: "artifacts",
      infrastructure: {
        schemaVersion: 1,
        placement: "external",
        projectPath: f.projectPath,
        rootPath: selectedRoot,
      },
    }),
  );
  const guidePath = join(selectedRoot, "artifacts", "agent-runner", "rules.md");
  await fs.mkdir(dirname(guidePath), { recursive: true });
  await fs.writeFile(
    guidePath,
    "Preserve the selected setup's local instructions.\n",
  );
  const first = await f.start({
    proactiveClarification: true,
    settingOverrides: { placement: null },
  });
  assert.equal(first.run.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(f.calls.length, 0);
  assert.deepEqual(first.run.workspace.policy.infrastructurePaths, []);
  await fs.appendFile(
    first.run.pipelineState.pendingEdit.transcriptPath,
    `\nconfigurationPath: ${configurationPath}\n`,
  );
  const result = await f.runner.resume({ runId: first.run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.equal(result.run.pipelineState.completion.placement, "external");
  assert.equal(result.run.pipelineState.selection.rootPath, selectedRoot);
  assert.deepEqual(result.run.workspace.policy.infrastructurePaths, [
    result.run.pipelineState.selection.rootPath,
  ]);
  assert.deepEqual(result.run.workspace.policy.outputPaths, []);
  assert.equal(result.run.pipelineState.clarificationRounds, 0);
  assert.match(
    await fs.readFile(guidePath, "utf8"),
    /Preserve the selected setup's local instructions/u,
  );
});

test("retired terminal interruption preserves its child while rebinding Runner-created read identities", async (t) => {
  let interrupted = false;
  let version = "fixture";
  const f = await fixture(t, "external", "lazy", {
    beforeFinish(active) {
      if (active.phase === "confirm" && !interrupted) {
        interrupted = true;
        throw new Error("Interrupted before terminal retirement receipt");
      }
    },
    probeVersion: () => version,
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(
    f.runner.resume({ runId: run.runId }),
    /Interrupted before terminal retirement receipt/u,
  );
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(saved.activeTurn.phase, "confirm");
  const children = saved.sessionLineage.children;
  version = "changed-fixture";
  const calls = f.calls.length;
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_PROVIDER_POLICY_CHANGED",
  });
  assert.equal(f.calls.length, calls);
  version = "fixture";
  const result = await f.runner.resume({ runId: run.runId });
  assert.equal(result.run.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.run.sessionLineage.children, children);
  assert.equal(result.run.activeTurn, null);
  assert.equal(result.run.pipelineState.revisionRounds, 0);
});

test("lost guidance acknowledgement rejects a same-byte replacement without adopting its identity", async (t) => {
  let interrupted = false;
  const f = await fixture(t, "external", "lazy", {
    afterGuideReceipt() {
      if (!interrupted) {
        interrupted = true;
        throw new Error("Interrupted guidance acknowledgement");
      }
    },
  });
  const { run } = await f.runner.create({
    pipelineId: "init",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  });
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_GUIDANCE_STORAGE",
  });
  const saved = (await f.runner.status(run.runId)).run;
  assert.equal(saved.pipelineState.guidanceReceipt, null);
  const path = saved.pipelineState.guidanceIntent.path;
  const content = await fs.readFile(path, "utf8");
  const replacement = join(f.root, "replacement.md");
  await fs.writeFile(replacement, content);
  const identity = await fs.stat(replacement);
  await fs.rename(replacement, path);
  const calls = f.calls.length;
  await assert.rejects(f.runner.resume({ runId: run.runId }), {
    code: "ERR_GUIDANCE_RECOVERY",
  });
  assert.equal(f.calls.length, calls);
  assert.equal((await fs.stat(path)).ino, identity.ino);
  assert.equal(
    (await f.runner.status(run.runId)).run.pipelineState.guidanceReceipt,
    null,
  );
});

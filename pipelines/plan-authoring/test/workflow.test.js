import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import {
  parseCustomPlan,
  serializeCustomPlan,
} from "@agent-runner/custom-plan";

import { createClarificationService as realClarificationService } from "../../../src/clarifications/index.js";
import { restoredAppendReadback } from "../../../test/support/clarification-readback.js";

import {
  attachOutputExhaustion,
  outputExhaustion,
} from "../../../test/support/output-exhaustion.js";

import {
  createPlanAuthoringState,
  migratePlanAuthoringStateV1,
  migratePlanAuthoringStateV2,
  migratePlanAuthoringStateV3,
  migratePlanAuthoringStateV4,
  planAuthoringPipeline,
  runPlanAuthoring,
  migratePlanAuthoringStateV6,
} from "../src/index.js";
import { ROLE_RESULT_RULES_INSTRUCTIONS } from "../src/prompts.js";
import {
  normalizePlannerResult,
  normalizeReviewResult,
} from "../src/workflow-contract.js";

import {
  ClaudeAdapterError,
  CodexAdapterError,
  normalizeAdapterFailure,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
  terminalAdapterDiagnostic,
} from "../../../src/agents/index.js";
import {
  attachAvailability,
  availabilityFailure,
} from "../../../test/support/availability.js";
import { attachInactivity } from "../../../test/support/inactivity.js";
import {
  attachAuthentication,
  authenticationFailure,
  interruptAuthenticationSettlement,
} from "../../../test/support/authentication.js";

const executeFile = promisify(execFile);

test("volatile absence requires a quiescent authoring checkpoint", () => {
  const { quiescentCheckpoint } = planAuthoringPipeline;
  const state = createPlanAuthoringState();
  assert.equal(quiescentCheckpoint({ pipelineState: state }), true);
  for (const field of ["pendingEdit", "pendingClarificationAppend"]) {
    assert.equal(
      quiescentCheckpoint({ pipelineState: { ...state, [field]: {} } }),
      false,
      field,
    );
  }
});

const SOURCE_SESSION = "11111111-1111-4111-8111-111111111111";
const ROLE_SESSIONS = Object.freeze({
  planner: "22222222-2222-4222-8222-222222222222",
  reviewer: "33333333-3333-4333-8333-333333333333",
  arbiter: "44444444-4444-4444-8444-444444444444",
});
const PLAN_DEFAULTS = Object.fromEntries(
  Object.entries(planAuthoringPipeline.settings).map(([key, definition]) => [
    key,
    definition.defaultValue,
  ]),
);
const PLAN = `## Commit 1: feat(test): add behavior

Implement the requested behavior.`;
const REVISED_PLAN = `## Commit 1: feat(test): add behavior

Implement and verify the requested behavior.`;

const CUSTOM_CRITERIA = [
  {
    id: "evidence",
    condition: "Identify the supplied evidence and its limits.",
  },
];
const CUSTOM_PLAN = serializeCustomPlan({
  kind: "custom",
  criteria: CUSTOM_CRITERIA,
  inputs: [],
  outputs: [],
  steps: [
    {
      number: 1,
      title: "Analyze the evidence",
      work: "Read the supplied material.",
      expectedResults: "An analysis with explicit evidence gaps.",
      criterionRefs: ["evidence"],
    },
  ],
});

function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

function ready() {
  return { status: "READY", questions: [] };
}

function questions() {
  return {
    status: "QUESTIONS",
    questions: [
      {
        question: "Which behavior is required?",
        whyItMatters: "The answer changes the commit boundary.",
      },
    ],
  };
}

function draft(plan = PLAN) {
  return {
    status: "DRAFT",
    plan,
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function productDecision(resultField = { plan: "" }) {
  return {
    status: "PRODUCT_DECISION_REQUIRED",
    question: "Which public behavior should be used?",
    options: ["Behavior A", "Behavior B"],
    whyBlocked: "Both choices are valid but incompatible.",
    evidence: ["The task does not select either behavior."],
    ...resultField,
  };
}

function approved() {
  return {
    status: "APPROVED",
    findings: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function checkChanged(plan = REVISED_PLAN) {
  return {
    status: "CHANGED",
    plan,
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function checkUnchanged() {
  return {
    status: "UNCHANGED",
    plan: "",
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function invalidUnchanged(plan = "provider-native rejected output") {
  return { ...checkUnchanged(), plan };
}

function clean() {
  return {
    status: "CLEAN",
    findings: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function findings(id) {
  return {
    status: "FINDINGS",
    findings: [
      {
        id,
        description: `Resolve finding ${id}.`,
        evidence: [`Evidence for ${id}.`],
      },
    ],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function continueRevision() {
  return {
    direction: "CONTINUE_REVISION",
    rationale: "The remaining finding has a direct correction.",
    findingIds: [],
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function reconsiderFindings(...findingIds) {
  return {
    direction: "RECONSIDER_FINDINGS",
    rationale: "The Reviewer should reassess the current findings.",
    findingIds,
    question: "",
    options: [],
    whyBlocked: "",
    evidence: [],
  };
}

function arbitrationProductDecision() {
  return {
    direction: "PRODUCT_DECISION_REQUIRED",
    rationale: "The remaining blocker requires a product decision.",
    findingIds: [],
    question: "Which public behavior should be used?",
    options: ["Behavior A", "Behavior B"],
    whyBlocked: "Both choices are valid but incompatible.",
    evidence: ["The task does not select either behavior."],
  };
}

function assertStrictSchema(schema) {
  if (schema === null || typeof schema !== "object") {
    return;
  }
  if (!Array.isArray(schema) && schema.type === "object") {
    assert.equal(schema.additionalProperties, false);
    assert.deepEqual(
      new Set(schema.required),
      new Set(Object.keys(schema.properties)),
    );
  }
  for (const child of Object.values(schema)) {
    assertStrictSchema(child);
  }
}

function assertFindingIdSchema(schema) {
  assert.deepEqual(schema, {
    type: "string",
    maxLength: 64,
    pattern: "^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$",
  });
}

async function repositoryFingerprint(
  root,
  ignoredPaths = ["task/clarifications.md"],
) {
  const entries = [];
  const ignored = new Set(ignoredPaths);

  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (entry.name === ".git") {
        continue;
      }
      const path = join(directory, entry.name);
      if (ignored.has(relative(root, path))) {
        continue;
      }
      if (entry.isDirectory()) {
        await visit(path);
      } else {
        entries.push([relative(root, path), hash(await readFile(path))]);
      }
    }
  }

  await visit(root);
  entries.sort(([left], [right]) => left.localeCompare(right));
  return hash(JSON.stringify(entries));
}

function createClarificationService({
  interactive = false,
  onEdit,
  onInspect,
} = {}) {
  let authorizationIndex = 0;

  function assertExpectedHash(snapshot, expectedHash) {
    if (snapshot.hash !== expectedHash) {
      const error = new Error("Clarifications changed.");
      error.code = "ERR_CLARIFICATIONS_CHANGED";
      throw error;
    }
  }

  async function inspectTranscript({ transcriptPath }) {
    await onInspect?.(transcriptPath);
    const content = await readFile(transcriptPath, "utf8");
    return Object.freeze({
      artifactRoot: join(transcriptPath, ".."),
      transcriptPath,
      content,
      hash: hash(content),
    });
  }

  async function ensureTranscript(options) {
    await writeFile(options.transcriptPath, "", { flag: "a" });
    return inspectTranscript(options);
  }

  async function append(options, section) {
    const snapshot = await inspectTranscript(options);
    if (
      options.resultHash !== undefined &&
      snapshot.hash === options.resultHash
    )
      return snapshot;
    assertExpectedHash(snapshot, options.expectedHash);
    const separator = snapshot.content.length === 0 ? "" : "\n\n";
    const content = `${snapshot.content}${separator}${section}\n`;
    const resultHash = hash(content);
    if (options.resultHash !== undefined)
      assert.equal(options.resultHash, resultHash);
    await options.persistAppend?.({
      expectedHash: snapshot.hash,
      hash: resultHash,
    });
    await writeFile(options.transcriptPath, content);
    return inspectTranscript(options);
  }

  async function appendQuestionRound(options) {
    return append(
      options,
      `## Round ${options.round}\n\n${options.questions[0].question}\n\n<!-- answer -->`,
    );
  }

  async function appendProductDecision(options) {
    return append(
      options,
      `## Product Decision ${options.number}\n\n${options.question}\n\n<!-- decision -->`,
    );
  }

  async function prepareEdit(options) {
    const snapshot = await inspectTranscript(options);
    assertExpectedHash(snapshot, options.expectedHash);
    const authorization = Object.freeze({
      schemaVersion: 1,
      id: `edit-${++authorizationIndex}`,
      artifactRoot: options.artifactRoot,
      transcriptPath: options.transcriptPath,
      suspendedState: options.suspendedState,
      action: options.action,
      preEditorHash: snapshot.hash,
    });
    await options.persistPendingEdit(authorization);
    return authorization;
  }

  async function acceptEdit(authorization, { consumePendingEdit }) {
    const snapshot = await inspectTranscript(authorization);
    const result = Object.freeze({
      authorizationId: authorization.id,
      suspendedState: authorization.suspendedState,
      action: authorization.action,
      transcriptPath: authorization.transcriptPath,
      preEditorHash: authorization.preEditorHash,
      hash: snapshot.hash,
      changed: snapshot.hash !== authorization.preEditorHash,
    });
    await consumePendingEdit(result);
    return result;
  }

  async function openEditor(authorization, options) {
    if (!interactive) {
      return Object.freeze({ status: "WAITING_FOR_USER", authorization });
    }
    await onEdit?.(authorization);
    return Object.freeze({
      status: "COMPLETED",
      result: await acceptEdit(authorization, options),
    });
  }

  return Object.freeze({
    acceptEdit,
    appendProductDecision,
    appendQuestionRound,
    ensureTranscript,
    freezeTranscript: async (options) => {
      const snapshot = await inspectTranscript(options);
      assertExpectedHash(snapshot, options.expectedHash);
      return snapshot;
    },
    inspectTranscript,
    openEditor,
    prepareEdit,
  });
}

function frozenCopy(value) {
  const freeze = (item) => {
    if (item !== null && typeof item === "object") {
      Object.values(item).forEach(freeze);
      Object.freeze(item);
    }
    return item;
  };
  return freeze(structuredClone(value));
}

async function createFixture(
  t,
  {
    arbiter = [],
    clarificationIgnored = true,
    criteriaPath = null,
    emptyClarification = false,
    externalTask = false,
    interactive = false,
    mode = "independent",
    planKind = "commit",
    models = {},
    onEdit,
    onInspectTranscript,
    onPreflight,
    onReadInputs,
    onRoleRun,
    planner = [ready(), draft()],
    proactiveClarification = false,
    reviewer = [approved()],
    sessionIds = ROLE_SESSIONS,
    sourceSession = null,
  } = {},
) {
  const projectPath = await mkdtemp(join(tmpdir(), "agent-runner-authoring-"));
  const taskRoot = externalTask
    ? await mkdtemp(join(tmpdir(), "agent-runner-authoring-task-"))
    : projectPath;
  const taskPath = join(taskRoot, "task");
  const clarificationPath = join(taskPath, "clarifications.md");
  const planPath = join(taskPath, "plan.md");
  if (planKind === "commit")
    await executeFile("git", ["init", "-q", projectPath]);
  await mkdir(taskPath);
  await writeFile(
    join(taskPath, "task.md"),
    "Implement the requested behavior.\n",
  );
  if (criteriaPath !== null)
    await writeFile(
      join(projectPath, criteriaPath),
      "Inspect the agreed behavior.\n",
    );
  await writeFile(
    join(projectPath, ".gitignore"),
    clarificationIgnored ? "/task/clarifications.md\n" : "",
  );
  if (emptyClarification) {
    await writeFile(clarificationPath, "");
  }
  t.after(() =>
    Promise.all(
      [projectPath, taskRoot].map((path) =>
        rm(path, { recursive: true, force: true }),
      ),
    ),
  );

  const queues = {
    planner: [...planner],
    reviewer: [...reviewer],
    arbiter: [...arbiter],
  };
  const calls = { planner: [], reviewer: [], arbiter: [] };
  const freshSessionCounts = { planner: 0, reviewer: 0, arbiter: 0 };
  const adapters = Object.fromEntries(
    Object.keys(queues).map((role) => [
      role,
      {
        async run(request) {
          calls[role].push(request);
          assert.match(request.prompt, /Do not delegate/u);
          assert.match(request.recoveryPrompt, /Do not delegate/u);
          await onRoleRun?.(role, request, calls[role].length);
          assert.ok(queues[role].length > 0, `Unexpected ${role} turn.`);
          const freshSessionCount = freshSessionCounts[role];
          if (request.session?.mode !== "continue") {
            freshSessionCounts[role] += 1;
          }
          return {
            output: "structured",
            structured: queues[role].shift(),
            sessionId:
              request.session?.mode === "continue"
                ? request.session.id
                : freshSessionCount === 0
                  ? sessionIds[role]
                  : `${sessionIds[role]}-${freshSessionCount}`,
          };
        },
      },
    ]),
  );

  async function gitSnapshot({ allowedPaths = [] } = {}) {
    const normalizedAllowedPaths = allowedPaths
      .map((path) => relative(projectPath, path))
      .sort();
    const ignoredPaths = ["task/clarifications.md", ...normalizedAllowedPaths];
    return {
      schemaVersion: 1,
      projectPath,
      allowedPaths: normalizedAllowedPaths,
      fingerprint: await repositoryFingerprint(projectPath, ignoredPaths),
      ignoredPaths,
    };
  }

  let currentRun = {
    revision: 1,
    pipelineId: "plan-authoring",
    pipelineStateVersion: planAuthoringPipeline.stateVersion,
    ...(planKind === "custom"
      ? { workspace: { kind: "directory", lease: "exclusive" } }
      : {}),
    projectPath,
    taskPath,
    roles: Object.fromEntries(
      (mode === "lazy" ? ["planner"] : ["planner", "reviewer", "arbiter"]).map(
        (role) => [role, { backend: "codex", model: models[role] ?? null }],
      ),
    ),
    counters: {},
    hashes: {},
    pause: null,
    activeTurn: null,
    preparation: null,
    executionProcess: null,
    executionResource: null,
    observations: null,
    sessionLineage: { source: sourceSession, children: [] },
    pipelineState: createPlanAuthoringState({
      proactiveClarification,
      settings: {
        ...PLAN_DEFAULTS,
        planKind,
        criteriaPath,
        maxRevisionRounds: 15,
        mode,
        preferredCommitLineLimit: 900,
        stagnationWindowRounds: 3,
      },
    }),
  };
  const transitions = [];
  const runtime = {
    adapters,
    clarifications: createClarificationService({
      interactive,
      onEdit,
      onInspect: onInspectTranscript,
    }),
    git: {
      async preflight({ allowedPaths, requiredIgnoredPaths }) {
        for (const path of requiredIgnoredPaths) {
          try {
            await executeFile("git", [
              "-C",
              projectPath,
              "check-ignore",
              "-q",
              "--",
              path,
            ]);
          } catch (cause) {
            const error = new Error("Artifact is not ignored.");
            error.code = "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED";
            error.cause = cause;
            throw error;
          }
        }
        const snapshot = await gitSnapshot({ allowedPaths });
        return { snapshot: (await onPreflight?.(snapshot)) ?? snapshot };
      },
      snapshot: gitSnapshot,
      async assertUnchanged(snapshot) {
        if (
          snapshot.fingerprint !==
          (await repositoryFingerprint(projectPath, snapshot.ignoredPaths))
        ) {
          const error = new Error("Read-only repository changed.");
          error.code = "ERR_READ_ONLY_REPOSITORY_CHANGED";
          throw error;
        }
      },
      async reconcileInterrupted(snapshot, { allowWorkspaceChanges }) {
        assert.equal(allowWorkspaceChanges, false);
        await this.assertUnchanged(snapshot);
        return gitSnapshot({ allowedPaths: snapshot.allowedPaths });
      },
    },
    async readInputs() {
      await onReadInputs?.(taskPath);
      const taskContent = await readFile(join(taskPath, "task.md"), "utf8");
      let context = null;
      try {
        const content = await readFile(join(taskPath, "context.md"), "utf8");
        context = {
          path: join(taskPath, "context.md"),
          content,
          hash: hash(content),
        };
      } catch (cause) {
        if (cause?.code !== "ENOENT") {
          throw cause;
        }
      }
      const criteriaContent =
        criteriaPath === null
          ? null
          : await readFile(join(projectPath, criteriaPath), "utf8");
      return {
        task: {
          path: join(taskPath, "task.md"),
          content: taskContent,
          hash: hash(taskContent),
        },
        context,
        ...(criteriaPath === null
          ? {}
          : {
              declaredInputsHash: hash(criteriaContent),
              criteria: {
                path: join(projectPath, criteriaPath),
                content: criteriaContent,
                hash: hash(criteriaContent),
              },
            }),
      };
    },
    terminalAdapterDiagnostic,
    async transition(patch, options) {
      const next = {
        ...currentRun,
        ...patch,
        revision: currentRun.revision + 1,
      };
      options?.validate?.(frozenCopy(next), frozenCopy(currentRun));
      currentRun = next;
      transitions.push({ patch, options });
      return currentRun;
    },
    async startAgentTurn(activeTurn, { pipelineState } = {}) {
      currentRun = {
        ...currentRun,
        ...(pipelineState === undefined ? {} : { pipelineState }),
        activeTurn,
        revision: currentRun.revision + 1,
      };
      transitions.push({ activeTurn, kind: "turn-started", options: {} });
      return currentRun;
    },
    async finishAgentTurn(activeTurn) {
      assert.deepEqual(currentRun.activeTurn, activeTurn);
      currentRun = {
        ...currentRun,
        activeTurn: null,
        revision: currentRun.revision + 1,
      };
      transitions.push({ activeTurn, kind: "turn-finished", options: {} });
      return currentRun;
    },
    async recordChildSession(child, options) {
      currentRun = {
        ...currentRun,
        revision: currentRun.revision + 1,
        sessionLineage: {
          ...currentRun.sessionLineage,
          children: [...currentRun.sessionLineage.children, child],
        },
      };
      transitions.push({ child, options });
      return currentRun;
    },
    async writePlan({ artifactRoot, path, content }) {
      assert.equal(artifactRoot, taskPath);
      assert.equal(path, planPath);
      const temporaryPath = join(taskPath, `.plan-${randomUUID()}.tmp`);
      await writeFile(temporaryPath, content);
      await rename(temporaryPath, path);
      return path;
    },
  };

  if (planKind === "custom") {
    const gitSafety = runtime.git;
    const ignoredPaths = (allowedPaths) => [
      "task/clarifications.md",
      ...allowedPaths.map((path) => relative(projectPath, path)),
    ];
    runtime.workspace = {
      kind: "directory",
      async snapshot(options) {
        return {
          ...(await gitSnapshot(options)),
          workspacePath: projectPath,
          entries: [],
        };
      },
      async baseline({ allowedPaths = [] } = {}) {
        const fingerprint = await repositoryFingerprint(
          projectPath,
          ignoredPaths(allowedPaths),
        );
        const baseline = {
          schemaVersion: 1,
          workspacePath: projectPath,
          outputPaths: [],
          entryCount: 0,
          entriesHash: fingerprint,
          contentFingerprint: fingerprint,
          identityFingerprint: fingerprint,
          allowedPaths,
          projectPath,
        };
        return (await onPreflight?.(baseline)) ?? baseline;
      },
      assertUnchanged: (baseline) =>
        gitSafety.assertUnchanged(
          Object.hasOwn(baseline, "entries")
            ? baseline
            : {
                fingerprint: baseline.entriesHash,
                ignoredPaths: ignoredPaths(baseline.allowedPaths),
              },
        ),
    };
    runtime.git = new Proxy(
      {},
      {
        get() {
          throw new Error("Custom authoring must not invoke Git.");
        },
      },
    );
  }

  async function run(settings = {}) {
    currentRun = await runPlanAuthoring({
      run: currentRun,
      runtime,
      settings: {
        ...PLAN_DEFAULTS,
        planKind,
        criteriaPath,
        maxRevisionRounds: 15,
        mode,
        preferredCommitLineLimit: 900,
        stagnationWindowRounds: 3,
        ...settings,
      },
    });
    return currentRun;
  }

  return {
    calls,
    runtime,
    clarificationPath,
    get currentRun() {
      return currentRun;
    },
    planPath,
    projectPath,
    run,
    restore(saved) {
      currentRun = JSON.parse(JSON.stringify(saved));
    },
    taskPath,
    transitions,
  };
}

test("carries saved effort through role turns and omits current", async (t) => {
  for (const effort of ["current", "xhigh", "max"]) {
    const fixture = await createFixture(t);
    fixture.currentRun.roles.planner.effort = effort;
    fixture.currentRun.roles.reviewer.effort = "medium";
    const result = await fixture.run();
    assert.equal(result.pipelineState.workflowState, "DONE");
    assert.ok(fixture.calls.planner.length > 0);
    assert.ok(fixture.calls.reviewer.length > 0);
    for (const request of fixture.calls.planner) {
      assert.equal(request.effort, effort === "current" ? undefined : effort);
    }
    assert.ok(
      fixture.calls.reviewer.every(({ effort }) => effort === "medium"),
    );
    assert.doesNotMatch(
      JSON.stringify(planAuthoringPipeline.projections.status(result)),
      /effort|xhigh|medium/u,
    );
  }
});

test("writes one validated plan through independent source-session forks", async (t) => {
  const fixture = await createFixture(t, {
    models: { planner: "planner-model", reviewer: "reviewer-model" },
    sourceSession: SOURCE_SESSION,
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.planPath, "utf8"), PLAN);
  assert.deepEqual(
    result.sessionLineage.children.map(({ role }) => role),
    ["planner", "planner", "reviewer"],
  );
  assert.deepEqual(fixture.calls.planner[0].session, {
    id: SOURCE_SESSION,
    mode: "fork",
  });
  assert.deepEqual(fixture.calls.planner[1].session, {
    id: SOURCE_SESSION,
    mode: "fork",
  });
  assert.match(fixture.calls.planner[0].prompt, /Task \(/u);
  assert.equal(
    fixture.calls.planner[0].recoveryPrompt,
    fixture.calls.planner[0].prompt,
  );
  assert.equal(
    fixture.calls.planner[1].recoveryPrompt,
    fixture.calls.planner[1].prompt,
  );
  assert.notEqual(
    result.sessionLineage.children[0].contextKey,
    result.sessionLineage.children[1].contextKey,
  );
  assert.deepEqual(fixture.calls.reviewer[0].session, {
    id: SOURCE_SESSION,
    mode: "fork",
  });
  assert.equal(fixture.calls.arbiter.length, 0);
  for (const child of result.sessionLineage.children) {
    assert.match(child.contextKey, /^[a-f0-9]{64}$/u);
  }
  for (const request of fixture.calls.planner) {
    assert.equal(request.access, "read-only");
    assert.equal(request.cwd, fixture.projectPath);
    assert.equal(request.model, "planner-model");
    assertStrictSchema(request.schema);
  }
  for (const request of fixture.calls.reviewer) {
    assert.equal(request.access, "read-only");
    assert.equal(request.cwd, fixture.projectPath);
    assert.equal(request.model, "reviewer-model");
    assertStrictSchema(request.schema);
    assertFindingIdSchema(
      request.schema.properties.findings.items.properties.id,
    );
  }
  await assert.rejects(
    executeFile("git", ["-C", fixture.projectPath, "rev-parse", "HEAD"]),
  );
});

test("selects lazy Planner-only mode and migrates legacy runs to independent", async (t) => {
  assert.equal(planAuthoringPipeline.stateVersion, 13);
  const currentState = createPlanAuthoringState();
  const legacyAuthenticationState = { ...currentState };
  delete legacyAuthenticationState.authenticationSourceForkRecovery;
  const authenticationMigration = planAuthoringPipeline.migrations[5]({
    pipelineState: legacyAuthenticationState,
  });
  assert.deepEqual(authenticationMigration, currentState);
  assert.ok(Object.isFrozen(authenticationMigration));
  assert.equal(
    planAuthoringPipeline.resolveActiveRoles(),
    planAuthoringPipeline.roles,
  );
  assert.deepEqual(
    planAuthoringPipeline.resolveActiveRoles({ mode: "independent" }),
    ["planner", "reviewer", "arbiter"],
  );
  assert.deepEqual(planAuthoringPipeline.resolveActiveRoles({ mode: "lazy" }), [
    "planner",
  ]);
  assert.equal(planAuthoringPipeline.settings.mode.defaultValue, "independent");

  const initial = createPlanAuthoringState({
    settings: {
      ...PLAN_DEFAULTS,
      maxRevisionRounds: 15,
      mode: "independent",
      preferredCommitLineLimit: 900,
      stagnationWindowRounds: 3,
    },
  });
  const {
    cleanConfirmationFingerprint: _activeConfirmation,
    lazySourceForkConsumed: _activeSourceFork,
    authenticationSourceForkRecovery: _activeAuthenticationSourceFork,
    ...activeState
  } = initial;
  const { mode: _activeMode, ...activeSettings } = activeState.settings;
  const migratedActive = migratePlanAuthoringStateV1({
    pipelineState: { ...activeState, settings: activeSettings },
  });
  assert.equal(migratedActive.workflowState, "CLARIFY");
  assert.equal(migratedActive.settings.mode, "independent");

  const fixture = await createFixture(t);
  const completed = await fixture.run();
  const {
    cleanConfirmationFingerprint: _confirmation,
    lazySourceForkConsumed: _sourceFork,
    authenticationSourceForkRecovery: _authenticationSourceFork,
    ...legacyState
  } = completed.pipelineState;
  const { mode: _mode, ...legacySettings } = legacyState.settings;
  const migrated = migratePlanAuthoringStateV1({
    pipelineState: { ...legacyState, settings: legacySettings },
  });

  assert.equal(migrated.workflowState, "DONE");
  assert.equal(migrated.planPath, completed.pipelineState.planPath);
  assert.equal(migrated.settings.mode, "independent");
  assert.equal(migrated.cleanConfirmationFingerprint, null);

  const {
    lazyCorrections: _lazyCorrections,
    pendingLazyCorrection: _pendingLazyCorrection,
    ...versionTwoState
  } = completed.pipelineState;
  const migratedVersionTwo = migratePlanAuthoringStateV2({
    pipelineState: versionTwoState,
  });
  assert.equal(migratedVersionTwo.workflowState, "DONE");
  assert.equal(migratedVersionTwo.planPath, completed.pipelineState.planPath);
  assert.deepEqual(migratedVersionTwo.lazyCorrections, []);
  assert.equal(migratedVersionTwo.pendingLazyCorrection, null);

  const inProgress = await createFixture(t, { planner: [questions()] });
  await inProgress.run();
  const failed = await createFixture(t, { reviewer: [null] });
  await assert.rejects(failed.run(), /no structured result/u);
  const diagnosed = await createFixture(t, {
    onRoleRun(role) {
      if (role === "planner")
        throw normalizeAdapterFailure(
          "codex",
          new CodexAdapterError("Delegated.", {
            code: "ERR_CODEX_ISOLATION",
            diagnosticClass: "operation_multi_agent",
          }),
        );
    },
    reviewer: [],
  });
  await assert.rejects(diagnosed.run(), { code: "ERR_CODEX_ISOLATION" });
  assert.equal(
    diagnosed.currentRun.pause.diagnosticClass,
    "operation_multi_agent",
  );
  for (const run of [
    inProgress.currentRun,
    failed.currentRun,
    diagnosed.currentRun,
  ]) {
    const versionNine = { ...structuredClone(run), pipelineStateVersion: 9 };
    const migratedNine = planAuthoringPipeline.migrations[9](versionNine);
    assert.deepEqual(migratedNine, versionNine.pipelineState);
    assert.ok(Object.isFrozen(migratedNine));
    const versionTen = {
      ...versionNine,
      pipelineStateVersion: 10,
      pipelineState: migratedNine,
    };
    const migratedTen = planAuthoringPipeline.migrations[10](versionTen);
    assert.deepEqual(migratedTen, versionNine.pipelineState);
    assert.ok(Object.isFrozen(migratedTen));
    const versionEleven = {
      ...versionTen,
      pipelineStateVersion: 11,
      pipelineState: migratedTen,
    };
    const migratedEleven = planAuthoringPipeline.migrations[11](versionEleven);
    assert.deepEqual(migratedEleven, versionNine.pipelineState);
    assert.ok(Object.isFrozen(migratedEleven));
    const versionTwelve = {
      ...versionEleven,
      pipelineStateVersion: 12,
      pipelineState: migratedEleven,
    };
    const migratedTwelve = planAuthoringPipeline.migrations[12](versionTwelve);
    assert.deepEqual(migratedTwelve, versionTwelve.pipelineState);
    planAuthoringPipeline.workflow.validateRun({
      ...versionTwelve,
      pipelineStateVersion: 13,
      pipelineState: migratedTwelve,
    });
  }
  assert.equal(failed.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(failed.currentRun.pause.reason, "internal_failure");
});

test("migrates legacy line targets without changing progress or null settings", async (t) => {
  const fixture = await createFixture(t);
  const completed = await fixture.run();
  for (const state of [createPlanAuthoringState(), completed.pipelineState]) {
    const legacy = structuredClone(state);
    if (legacy.settings !== null)
      delete legacy.settings.preferredCommitLineLimit;
    const before = structuredClone(legacy);
    const migrated = migratePlanAuthoringStateV3({ pipelineState: legacy });
    assert.deepEqual(legacy, before);
    assert.deepEqual(migrated, {
      ...legacy,
      settings:
        legacy.settings === null
          ? null
          : {
              ...legacy.settings,
              preferredCommitLineLimit: 900,
            },
    });
  }
  for (const invalid of [
    undefined,
    0,
    -1,
    1.5,
    "900",
    null,
    Number.MAX_SAFE_INTEGER + 1,
  ]) {
    const run = structuredClone(completed);
    run.pipelineState.settings.preferredCommitLineLimit = invalid;
    assert.throws(
      () => planAuthoringPipeline.workflow.validateRun(run),
      /preferredCommitLineLimit/u,
    );
  }
});

for (const mode of ["independent", "lazy"]) {
  test(`${mode} planning and recovery prompts carry a soft persisted line target`, async (t) => {
    const largePlan = `${PLAN}\n\n${"Describe the cohesive change.\n".repeat(10)}`;
    const fixture = await createFixture(t, {
      mode,
      planner:
        mode === "lazy"
          ? [ready(), draft(largePlan), checkUnchanged(), clean()]
          : [ready(), draft(largePlan), draft(largePlan)],
      reviewer: [findings("scope"), approved()],
    });
    const result = await fixture.run({ preferredCommitLineLimit: 1 });
    assert.equal(result.pipelineState.workflowState, "DONE");
    assert.equal(result.pipelineState.settings.preferredCommitLineLimit, 1);
    assert.equal(await readFile(fixture.planPath, "utf8"), largePlan);
    const requests = [
      ...fixture.calls.planner.slice(1),
      ...fixture.calls.reviewer,
    ];
    assert.ok(requests.some(({ session }) => session?.mode === "continue"));
    for (const request of requests) {
      for (const prompt of [request.prompt, request.recoveryPrompt]) {
        assert.match(prompt, /at or below 1 anticipated changed lines/u);
        assert.match(
          prompt,
          /additions plus deletions, including tests and documentation/u,
        );
        assert.match(prompt, /planning heuristic, not a hard maximum/u);
        assert.match(
          prompt,
          /state a concise reason in the plan identifying the indivisible change/u,
        );
      }
    }
  });
}

test("converges a lazy plan with one source fork and no review roles", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkChanged(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
    sourceSession: SOURCE_SESSION,
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
  assert.deepEqual(Object.keys(result.roles), ["planner"]);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(
    fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.deepEqual(fixture.calls.planner[0].session, {
    id: SOURCE_SESSION,
    mode: "fork",
  });
  assert.ok(
    fixture.calls.planner
      .slice(1)
      .every(({ session }) => ["continue", undefined].includes(session?.mode)),
  );
  assert.match(
    fixture.calls.planner[0].prompt,
    /\.agents.*unless the user's task explicitly requires them.*not a user question/u,
  );
  assert.match(
    fixture.calls.planner[0].prompt,
    /Do not modify the resolved project configuration during a run/u,
  );
  const compactCall = fixture.calls.planner.find(
    ({ prompt, recoveryPrompt }) => prompt !== recoveryPrompt,
  );
  assert.ok(compactCall);
  assert.doesNotMatch(compactCall.prompt, /\.agents/u);
  assert.match(
    compactCall.recoveryPrompt,
    /\.agents.*unless the user's task explicitly requires them.*not a user question/u,
  );
  assert.match(
    compactCall.recoveryPrompt,
    /Do not modify the resolved project configuration during a run/u,
  );
  assert.match(
    fixture.calls.planner[2].prompt,
    /If you find any problems, fix the plan idiomatically and minimally/u,
  );
  assert.match(fixture.calls.planner[3].prompt, /Plan to check and fix/u);
  assert.match(fixture.calls.planner[4].prompt, /Return CLEAN only/u);
  assert.equal(result.counters.revisionRounds, 2);
  assert.equal(result.counters.correctionRounds, 0);
  assert.equal(
    result.pipelineState.cleanConfirmationFingerprint,
    result.pipelineState.draftFingerprint,
  );
  assert.equal(result.pipelineState.lazySourceForkConsumed, true);
});

test("routes lazy confirmation findings back through fixing", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [
      ready(),
      draft(),
      checkUnchanged(),
      findings("missing-detail"),
      checkChanged(),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [],
    arbiter: [],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
  assert.equal(result.counters.revisionRounds, 3);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.match(fixture.calls.planner[4].prompt, /missing-detail/u);
});

test("corrects a provider-rejected lazy checkpoint in one fresh read-only session", async (t) => {
  let rejected = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkChanged(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
    sourceSession: SOURCE_SESSION,
    onRoleRun(role, _request, callNumber) {
      if (role === "planner" && callNumber === 3 && !rejected) {
        rejected = true;
        const error = new Error("provider-native structured-output secret");
        error.code = "ERR_PROVIDER_STRUCTURED_OUTPUT";
        error.failureClass = "structured-output";
        throw error;
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 2);
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(result.pipelineState.pendingLazyCorrection, null);
  assert.deepEqual(result.pipelineState.lazyCorrections[0].diagnostics, [
    {
      role: "planner",
      phase: "check-and-fix",
      contract: "lazy-check-and-fix",
      field: "result",
      constraint: "provider-structured-output",
    },
  ]);
  const correctionRequest = fixture.calls.planner[3];
  assert.equal(correctionRequest.access, "read-only");
  assert.equal(correctionRequest.session, undefined);
  assert.equal(correctionRequest.schema, fixture.calls.planner[2].schema);
  assert.match(
    correctionRequest.prompt,
    /Pending correction diagnostic batch/u,
  );
  for (const prompt of [
    correctionRequest.prompt,
    correctionRequest.recoveryPrompt,
  ]) {
    assert.match(prompt, /at or below 900 anticipated changed lines/u);
  }
  assert.match(
    correctionRequest.prompt,
    /Plan to check and fix:\n## Commit 1/u,
  );
  assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
  assert.doesNotMatch(
    JSON.stringify({
      state: result.pipelineState,
      transitions: fixture.transitions,
    }),
    /provider-native structured-output secret/u,
  );
});

test("pauses after one invalid lazy correction and resumes the exact checkpoint", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [
      ready(),
      draft(),
      invalidUnchanged("provider-native first rejected output"),
      invalidUnchanged("provider-native second rejected output"),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [],
    arbiter: [],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(paused.counters.revisionRounds, 0);
  assert.equal(paused.counters.correctionRounds, 0);
  assert.equal(paused.pipelineState.lazyCorrections.length, 1);
  assert.notEqual(paused.pipelineState.pendingLazyCorrection, null);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
  const projected = planAuthoringPipeline.projections.pause(paused);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.equal(projected.resumeState, "CHECK_AND_FIX");
  assert.deepEqual(projected.evidence, [
    "Planner field plan violated empty-for-unchanged.",
  ]);
  assert.doesNotMatch(JSON.stringify(paused), /provider-native/u);
  const {
    lazyCorrections: _lazyCorrections,
    pendingLazyCorrection: _pendingLazyCorrection,
    ...versionTwoState
  } = paused.pipelineState;
  const migrated = migratePlanAuthoringStateV2({
    pipelineState: versionTwoState,
  });
  assert.equal(migrated.workflowState, "WAITING_FOR_USER");
  assert.equal(migrated.draft, PLAN);

  const acceptedPause = fixture.currentRun.pause;
  fixture.currentRun.pause = {
    ...acceptedPause,
    evidence: ["provider-native secret"],
  };
  assert.doesNotMatch(
    JSON.stringify(planAuthoringPipeline.projections.pause(fixture.currentRun)),
    /provider-native/u,
  );
  await assert.rejects(fixture.run(), /lazy output pause is invalid/u);
  fixture.currentRun.pause = acceptedPause;

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.revisionRounds, 1);
  assert.equal(completed.counters.correctionRounds, 0);
  assert.equal(completed.pipelineState.lazyCorrections.length, 1);
  assert.equal(fixture.calls.planner[4].session, undefined);
});

test("rejects pending lazy correction scope after draft fingerprint drift", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), invalidUnchanged(), invalidUnchanged()],
    reviewer: [],
    arbiter: [],
  });
  await fixture.run();
  fixture.currentRun.pipelineState = {
    ...fixture.currentRun.pipelineState,
    draft: REVISED_PLAN,
    draftFingerprint: hash(REVISED_PLAN),
  };

  await assert.rejects(
    fixture.run(),
    /pending lazy correction is inconsistent/u,
  );
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
});

test("preserves a pending lazy correction across backend interruption", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), invalidUnchanged(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
    onRoleRun(role, request) {
      if (
        role === "planner" &&
        request.prompt.includes("Pending correction diagnostic batch") &&
        !interrupted
      ) {
        interrupted = true;
        const error = new Error("provider-native interruption secret");
        error.code = "ERR_TEST_INTERRUPTED";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.resumeState, "CHECK_AND_FIX");
  assert.notEqual(paused.pipelineState.pendingLazyCorrection, null);
  assert.equal(paused.counters.revisionRounds, 0);
  assert.doesNotMatch(JSON.stringify(paused), /interruption secret/u);
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "planner", phase: "check-and-fix" },
    pause: null,
    pipelineState: {
      ...paused.pipelineState,
      workflowState: "CHECK_AND_FIX",
    },
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.revisionRounds, 1);
  assert.equal(completed.pipelineState.pendingLazyCorrection, null);
  assert.equal(fixture.calls.planner[4].session, undefined);
});

test("accepts findings only after invalid clean confirmation is corrected", async (t) => {
  const rejected = {
    ...clean(),
    findings: [
      {
        id: "provider-native-secret",
        description: "provider-native rejected finding",
        evidence: ["provider-native rejected evidence"],
      },
    ],
  };
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [
      ready(),
      draft(),
      checkUnchanged(),
      rejected,
      findings("after-correction"),
      checkChanged(),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [],
    arbiter: [],
  });

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.lazyCorrections.length, 1);
  assert.equal(
    completed.pipelineState.lazyCorrections[0].phase,
    "CLEAN_CONFIRM",
  );
  assert.equal(completed.counters.revisionRounds, 3);
  assert.equal(completed.counters.correctionRounds, 1);
  assert.equal(fixture.calls.planner[4].session, undefined);
  assert.match(fixture.calls.planner[5].prompt, /after-correction/u);
  assert.doesNotMatch(
    JSON.stringify(completed.pipelineState),
    /provider-native/u,
  );
});

test("invalidates a pending correction after read-only repository mutation", async (t) => {
  let mutated = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), invalidUnchanged(), checkUnchanged()],
    reviewer: [],
    arbiter: [],
    async onRoleRun(role, request) {
      if (
        role === "planner" &&
        request.prompt.includes("Pending correction diagnostic batch") &&
        !mutated
      ) {
        mutated = true;
        await writeFile(
          join(fixture.projectPath, "contamination.txt"),
          "bad\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pause.reason, "read_only_mutation");
  assert.equal(result.pipelineState.draft, null);
  assert.deepEqual(result.pipelineState.lazyCorrections, []);
  assert.equal(result.pipelineState.pendingLazyCorrection, null);
  assert.equal(result.counters.revisionRounds, 0);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
});

test("does not refork a lazy source after an interrupted first turn", async (t) => {
  let interrupt = true;
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
    sourceSession: SOURCE_SESSION,
    onRoleRun(role) {
      if (role === "planner" && interrupt) {
        interrupt = false;
        const error = new Error("Provider interrupted.");
        error.code = "ERR_TEST_INTERRUPTED";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pipelineState.lazySourceForkConsumed, true);
  assert.deepEqual(paused.sessionLineage.children, []);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.equal(fixture.calls.planner[1].session, undefined);
  assert.deepEqual(
    completed.sessionLineage.children.map(({ role }) => role),
    ["planner"],
  );
});

for (const checkpoint of ["check-and-fix", "clean-confirm"]) {
  test(`reconstructs an interrupted lazy ${checkpoint} without recounting`, async (t) => {
    let interrupted = false;
    const targetCall = checkpoint === "check-and-fix" ? 3 : 4;
    const fixture = await createFixture(t, {
      mode: "lazy",
      planner: [ready(), draft(), checkUnchanged(), clean()],
      reviewer: [],
      arbiter: [],
      sourceSession: SOURCE_SESSION,
      onRoleRun(role, _request, callNumber) {
        if (role === "planner" && callNumber === targetCall && !interrupted) {
          interrupted = true;
          const error = new Error("Provider interrupted.");
          error.code = "ERR_TEST_INTERRUPTED";
          error.recoverable = true;
          throw error;
        }
      },
    });

    const paused = await fixture.run();
    const workflowState =
      checkpoint === "check-and-fix" ? "CHECK_AND_FIX" : "CLEAN_CONFIRM";
    assert.equal(paused.pause.reason, "backend_unavailable");
    assert.equal(paused.pause.resumeState, workflowState);
    Object.assign(fixture.currentRun, {
      activeTurn: { role: "planner", phase: checkpoint },
      pause: null,
      pipelineState: { ...paused.pipelineState, workflowState },
    });

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(completed.counters.revisionRounds, 1);
    assert.equal(
      fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
        .length,
      1,
    );
    assert.equal(fixture.calls.planner[targetCall].session, undefined);
  });
}

test("rejects repository mutation during lazy clean confirmation", async (t) => {
  let mutated = false;
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
    async onRoleRun(role, request) {
      if (
        role === "planner" &&
        request.prompt.includes("Return CLEAN only") &&
        !mutated
      ) {
        mutated = true;
        await writeFile(
          join(fixture.projectPath, "contamination.txt"),
          "bad\n",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "read_only_mutation");
  assert.equal(result.pipelineState.cleanConfirmationFingerprint, null);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
});

test("rejects lazy clean evidence for a different draft fingerprint", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [],
    arbiter: [],
  });
  const completed = await fixture.run();
  fixture.currentRun.pipelineState = {
    ...completed.pipelineState,
    cleanConfirmationFingerprint: "0".repeat(64),
  };

  await assert.rejects(
    fixture.run(),
    /clean confirmation fingerprint is not applicable/u,
  );
});

test("bounds lazy confirmation findings without invoking an Arbiter", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [ready(), draft(), checkUnchanged(), findings("still-blocked")],
    reviewer: [],
    arbiter: [],
  });

  const result = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "plan_revision_not_converging");
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("reconstructs an interrupted read-only turn in a fresh session", async (t) => {
  let interrupt = true;
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "reviewer" && interrupt) {
        interrupt = false;
        const error = new Error("Provider interrupted.");
        error.code = "ERR_TEST_INTERRUPTED";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "reviewer", phase: "review" },
    pause: null,
    pipelineState: {
      ...paused.pipelineState,
      workflowState: "REVIEW",
    },
  });

  const completed = await fixture.run();
  const recoveredRequest = fixture.calls.reviewer.at(-1);
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.activeTurn, null);
  assert.equal(recoveredRequest.session, undefined);
  assert.equal(recoveredRequest.prompt, recoveredRequest.recoveryPrompt);
  assert.match(recoveredRequest.prompt, /Task \(/u);
});

test("rejects repository mutation before replaying an interrupted read-only turn", async (t) => {
  let interrupt = true;
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "reviewer" && interrupt) {
        interrupt = false;
        const error = new Error("Provider interrupted.");
        error.recoverable = true;
        throw error;
      }
    },
  });
  const paused = await fixture.run();
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "reviewer", phase: "review" },
    pause: null,
    pipelineState: { ...paused.pipelineState, workflowState: "REVIEW" },
  });
  await writeFile(join(fixture.projectPath, "unexpected.txt"), "mutation\n");
  const reviewerCalls = fixture.calls.reviewer.length;

  const rejected = await fixture.run();
  assert.equal(rejected.pause.reason, "read_only_mutation");
  assert.deepEqual(rejected.activeTurn, {
    role: "reviewer",
    phase: "review",
  });
  assert.equal(fixture.calls.reviewer.length, reviewerCalls);
});

test("rejects a fork response that reuses the source session", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [],
    sessionIds: { ...ROLE_SESSIONS, planner: SOURCE_SESSION },
    sourceSession: SOURCE_SESSION,
  });

  await assert.rejects(
    fixture.run(),
    /returned the source session ID instead of a child session/u,
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.deepEqual(fixture.currentRun.sessionLineage.children, []);
});

test("rejects persisted child lineage that reuses the source session", async (t) => {
  const fixture = await createFixture(t, { sourceSession: SOURCE_SESSION });
  await fixture.run();
  fixture.currentRun.sessionLineage = {
    ...fixture.currentRun.sessionLineage,
    children: fixture.currentRun.sessionLineage.children.map((child, index) =>
      index === 0 ? { ...child, sessionId: SOURCE_SESSION } : child,
    ),
  };

  await assert.rejects(fixture.run(), /child session is invalid/u);
});

test("rejects duplicate persisted child sessions", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  fixture.currentRun.sessionLineage = {
    ...fixture.currentRun.sessionLineage,
    children: [
      ...fixture.currentRun.sessionLineage.children,
      fixture.currentRun.sessionLineage.children[0],
    ],
  };

  await assert.rejects(fixture.run(), /child sessions must be unique/u);
});

test("rejects a persisted write state that bypasses review", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  Object.assign(fixture.currentRun.pipelineState, {
    workflowState: "WRITE_PLAN",
    planPath: null,
    reviewApproved: false,
  });

  await assert.rejects(fixture.run(), /completion state is inconsistent/u);
});

test("never writes a canonical plan that differs from the reviewed draft", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  Object.assign(fixture.currentRun.pipelineState, {
    workflowState: "WRITE_PLAN",
    planPath: null,
    canonicalPlan: REVISED_PLAN,
  });

  await assert.rejects(
    fixture.run(),
    /Canonical plan does not match the reviewed draft/u,
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "WRITE_PLAN");
  assert.equal(await readFile(fixture.planPath, "utf8"), PLAN);
});

test("rejects a completed state whose canonical plan differs from its draft", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  fixture.currentRun.pipelineState.canonicalPlan = REVISED_PLAN;

  await assert.rejects(
    fixture.run(),
    /Canonical plan does not match the reviewed draft/u,
  );
  assert.equal(fixture.currentRun.pipelineState.workflowState, "DONE");
});

test("rejects explicit null persisted counters", async (t) => {
  const fixture = await createFixture(t);
  fixture.currentRun.counters.revisionRounds = null;

  await assert.rejects(fixture.run(), /counter revisionRounds is invalid/u);
});

test("rejects inconsistent persisted correction progress", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  fixture.currentRun.counters = {
    ...fixture.currentRun.counters,
    revisionRounds: 1,
    correctionRounds: 1,
  };

  await assert.rejects(fixture.run(), /persisted progress is invalid/u);
});

test("rejects stale persisted correction history", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), draft(REVISED_PLAN), draft(PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b"), approved()],
  });
  await fixture.run();
  fixture.currentRun.counters = {
    ...fixture.currentRun.counters,
    revisionRounds: 2,
    correctionRounds: 2,
  };
  fixture.currentRun.pipelineState = {
    ...fixture.currentRun.pipelineState,
    lastCountedRevision: 2,
  };

  await assert.rejects(fixture.run(), /persisted progress is invalid/u);
});

test("rejects persisted progress outside configured budgets", async (t) => {
  const corruptions = [
    (run) => {
      run.counters = { ...run.counters, revisionRounds: 16 };
      run.pipelineState = { ...run.pipelineState, lastCountedRevision: 16 };
    },
    (run) => {
      run.pipelineState = { ...run.pipelineState, arbitrationUsed: true };
    },
    (run) => {
      run.counters = {
        ...run.counters,
        correctionRounds: 4,
        revisionRounds: 4,
      };
      run.pipelineState = {
        ...run.pipelineState,
        blockedSinceArbitration: 4,
        lastCountedRevision: 4,
      };
    },
  ];

  for (const corrupt of corruptions) {
    const fixture = await createFixture(t);
    await fixture.run();
    corrupt(fixture.currentRun);

    await assert.rejects(fixture.run(), /persisted progress is invalid/u);
  }
});

test("preserves an empty proactive clarification", async (t) => {
  const fixture = await createFixture(t, {
    emptyClarification: true,
    interactive: true,
    proactiveClarification: true,
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.clarificationPath, "utf8"), "");
  assert.equal(result.counters.clarificationRounds, 0);
  assert.equal("model" in fixture.calls.planner[0], false);
});

test("rejects inconsistent persisted proactive clarification state", async (t) => {
  const completedFixture = await createFixture(t, {
    interactive: true,
    proactiveClarification: true,
  });
  await completedFixture.run();
  completedFixture.currentRun.pipelineState.proactiveClarificationComplete = false;

  await assert.rejects(
    completedFixture.run(),
    /proactive clarification state is invalid/u,
  );

  const waitingFixture = await createFixture(t, {
    proactiveClarification: true,
  });
  await waitingFixture.run();
  waitingFixture.currentRun.pipelineState.proactiveClarificationComplete = true;

  await assert.rejects(
    waitingFixture.run(),
    /proactive clarification state is invalid/u,
  );
});

test("pauses for questions and resumes after an authorized edit", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions(), ready(), draft()],
  });

  const waiting = await fixture.run();

  assert.equal(waiting.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(waiting.pause.reason, "clarification_answers_required");
  assert.equal(waiting.counters.clarificationRounds, 1);
  const roundTransitions = fixture.transitions.filter(
    ({ patch }) => patch?.counters?.clarificationRounds === 1,
  );
  assert.equal(roundTransitions.length, 1);
  assert.equal(
    roundTransitions[0].patch.pipelineState.workflowState,
    "WAITING_FOR_USER",
  );
  assert.equal(
    roundTransitions[0].patch.pipelineState.pendingEdit.preEditorHash,
    roundTransitions[0].patch.hashes.clarifications,
  );
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pause, null);
  assert.equal(fixture.calls.planner[1].session, undefined);
  assert.match(fixture.calls.planner[1].prompt, /Task \(/u);
  assert.notEqual(
    completed.sessionLineage.children[0].contextKey,
    completed.sessionLineage.children[1].contextKey,
  );
});

test("atomically replaces an unanswered edit authorization", async (t) => {
  const fixture = await createFixture(t, {
    interactive: true,
    planner: [questions()],
    reviewer: [],
  });

  const firstWaiting = await fixture.run();

  assert.equal(firstWaiting.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(firstWaiting.pipelineState.pendingEdit.id, "edit-2");
  assert.equal(firstWaiting.pause.authorizationId, "edit-2");
  assert.equal(fixture.calls.planner.length, 1);

  const secondWaiting = await fixture.run();

  assert.equal(secondWaiting.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(secondWaiting.pipelineState.pendingEdit.id, "edit-3");
  assert.equal(secondWaiting.pause.authorizationId, "edit-3");
  assert.equal(fixture.calls.planner.length, 1);
});

async function interruptedClarification(
  t,
  {
    boundary = "replacement",
    kind = "questions",
    mode = "independent",
    planKind = "commit",
    arbitrated = false,
    criteriaPath = null,
  } = {},
) {
  const fixture = await createFixture(t, {
    mode,
    planKind,
    criteriaPath,
    planner: arbitrated
      ? [ready(), draft(), draft(REVISED_PLAN), draft(PLAN)]
      : kind === "questions"
        ? [
            {
              ...questions(),
              ...(planKind === "custom" ? { criteria: [] } : {}),
            },
          ]
        : [ready(), productDecision()],
    reviewer: arbitrated
      ? [findings("scope-a"), findings("scope-b"), findings("scope-c")]
      : [],
    arbiter: arbitrated ? [arbitrationProductDecision()] : [],
  });
  const service = realClarificationService({ env: {}, interactive: false });
  const transition = fixture.runtime.transition;
  const method =
    kind === "questions" ? "appendQuestionRound" : "appendProductDecision";
  fixture.runtime.clarifications = {
    ...service,
    [method]: async (request) => {
      const snapshot = await service[method](request);
      if (boundary === "replacement")
        throw new Error("Lost replacement receipt");
      return snapshot;
    },
  };
  fixture.runtime.transition = async (patch, options) => {
    const intent = patch.pipelineState.pendingClarificationAppend !== null;
    const edit = patch.pipelineState.pendingEdit !== null;
    if (
      (boundary === "failed-intent" && intent) ||
      (boundary === "before-publication" && edit)
    )
      throw new Error("Lost publication before transition");
    const saved = await transition(patch, options);
    if (
      (boundary === "intent" && intent) ||
      (boundary === "publication" && edit)
    )
      throw new Error("Lost publication receipt");
    return saved;
  };
  await assert.rejects(fixture.run({ stagnationWindowRounds: 2 }), /Lost /u);
  fixture.runtime.transition = transition;
  fixture.runtime.clarifications = realClarificationService({
    env: {},
    interactive: false,
  });
  fixture.restore(fixture.currentRun);
  return fixture;
}

test("journaled authoring appends reconstruct exact requests once without another role turn", async (t) => {
  for (const selection of [
    { boundary: "intent", kind: "questions", mode: "independent" },
    { boundary: "replacement", kind: "questions", mode: "lazy" },
    {
      boundary: "before-publication",
      kind: "product-decision",
      mode: "combined",
    },
    { boundary: "publication", kind: "product-decision", mode: "independent" },
    { boundary: "replacement", kind: "questions", planKind: "custom" },
  ]) {
    await t.test(JSON.stringify(selection), async (t) => {
      const f = await interruptedClarification(t, selection);
      const saved = structuredClone(f.currentRun);
      const counter =
        selection.kind === "questions"
          ? "clarificationRounds"
          : "productDecisions";
      const pending = saved.pipelineState.pendingClarificationAppend;
      const before = await readFile(f.clarificationPath, "utf8");
      if (selection.boundary !== "publication") {
        assert.equal(saved.counters[counter], 0);
        assert.equal(saved.pipelineState.pendingEdit, null);
        assert.equal(pending.expectedHash, saved.hashes.clarifications);
      }
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const result = await f.run();
        assert.equal(result.pipelineState.pendingClarificationAppend, null);
        assert.equal(result.counters[counter], 1);
        assert.equal(
          result.hashes.clarifications,
          result.pipelineState.pendingEdit.preEditorHash,
        );
        assert.deepEqual(result.sessionLineage, saved.sessionLineage);
        assert.deepEqual(
          result.pipelineState.settings,
          saved.pipelineState.settings,
        );
        assert.equal(result.pause.inputRequest.questions.length, 1);
        assert.equal(
          f.calls.planner.length,
          selection.kind === "questions" ? 1 : 2,
        );
        assert.equal(f.calls.reviewer.length + f.calls.arbiter.length, 0);
        f.restore(result);
      }
      const after = await readFile(f.clarificationPath, "utf8");
      if (selection.boundary !== "intent") assert.equal(after, before);
      assert.equal(
        after.split(
          selection.kind === "questions"
            ? "## Round 1"
            : "## Product Decision 1",
        ).length,
        2,
      );
    });
  }
});

test("authoring service-readback rejection survives workflow reconstruction and verification-only stops", async (t) => {
  const f = await createFixture(t, { planner: [ready(), productDecision()] });
  const service = realClarificationService({ env: {}, interactive: false });
  let proof;
  let producing;
  f.runtime.clarifications = {
    ...service,
    appendProductDecision: restoredAppendReadback(
      t,
      service,
      "appendProductDecision",
      (bytes) => {
        proof = bytes;
        producing = structuredClone(f.currentRun);
      },
    ),
    prepareEdit() {
      assert.fail("Rejected readback cannot authorize an editor");
    },
    openEditor() {
      assert.fail("Rejected readback cannot open an editor");
    },
  };
  const blocked = await f.run();
  assert.deepEqual(blocked.pause, { reason: "clarifications_changed" });
  assert.deepEqual(blocked.pipelineState, {
    ...producing.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });
  assert.deepEqual(blocked.counters, producing.counters);
  assert.deepEqual(blocked.hashes, producing.hashes);
  assert.equal(blocked.counters.productDecisions, 0);
  assert.equal(blocked.pipelineState.pendingEdit, null);
  assert.throws(() =>
    planAuthoringPipeline.validateResumeAction(blocked, null),
  );
  for (const bytes of [proof.priorBytes, proof.resultBytes]) {
    await writeFile(proof.transcriptPath, bytes);
    f.restore(blocked);
    f.runtime.clarifications = {
      ...realClarificationService({ env: {}, interactive: false }),
      appendProductDecision() {
        assert.fail("Rejected append cannot replay");
      },
      prepareEdit() {
        assert.fail("Rejected append cannot authorize an editor");
      },
      openEditor() {
        assert.fail("Rejected append cannot open an editor");
      },
    };
    assert.deepEqual(await f.run(), blocked);
    assert.deepEqual(
      await runPlanAuthoring({
        run: JSON.parse(JSON.stringify(blocked)),
        runtime: f.runtime,
        operatorStop: true,
      }),
      blocked,
    );
    assert.deepEqual(await readFile(proof.transcriptPath), bytes);
  }
  assert.equal(f.calls.planner.length, 2);
  assert.equal(f.calls.reviewer.length + f.calls.arbiter.length, 0);
});

test("failed authoring append intent publication leaves transcript untouched", async (t) => {
  const f = await interruptedClarification(t, { boundary: "failed-intent" });
  assert.equal(f.currentRun.pipelineState.pendingClarificationAppend, null);
  assert.equal(
    hash(await readFile(f.clarificationPath)),
    f.currentRun.hashes.clarifications,
  );
  assert.equal(f.currentRun.counters.clarificationRounds, 0);
});

test("authoring append recovery rejects third-party bytes and changed protected bindings before replay", async (t) => {
  for (const changed of [
    "transcript",
    "task",
    "source",
    "criteria",
    "declarations",
  ]) {
    await t.test(changed, async (t) => {
      const f = await interruptedClarification(t, {
        boundary: "intent",
        criteriaPath: changed === "criteria" ? "criteria.md" : null,
      });
      const intent = structuredClone(
        f.currentRun.pipelineState.pendingClarificationAppend,
      );
      if (changed === "declarations") {
        const readInputs = f.runtime.readInputs;
        f.runtime.readInputs = async () => ({
          ...(await readInputs()),
          declaredInputsHash: hash("changed"),
        });
      } else
        await writeFile(
          changed === "transcript"
            ? f.clarificationPath
            : changed === "task"
              ? join(f.taskPath, "task.md")
              : join(
                  f.projectPath,
                  changed === "criteria" ? "criteria.md" : "source.txt",
                ),
          "Unexpected content.\n",
        );
      let effects = 0;
      f.runtime.clarifications = {
        ...f.runtime.clarifications,
        appendQuestionRound: async () => {
          effects += 1;
          throw new Error("Unexpected replay");
        },
        prepareEdit: async () => {
          effects += 1;
          throw new Error("Unexpected editor authorization");
        },
      };
      const result = await f.run();
      assert.ok(
        [
          "clarifications_changed",
          "input_changed",
          "read_only_mutation",
        ].includes(result.pause.reason),
      );
      assert.deepEqual(result.pipelineState.pendingClarificationAppend, intent);
      assert.equal(result.pipelineState.pendingEdit, null);
      assert.equal(result.counters.clarificationRounds, 0);
      assert.throws(() =>
        planAuthoringPipeline.validateResumeAction(result, null),
      );
      const blocked = structuredClone(result);
      f.runtime.clarifications.inspectTranscript = async () => {
        throw Object.assign(new Error("Unreadable"), {
          code: "ERR_CLARIFICATION_READ",
        });
      };
      const stopped = await runPlanAuthoring({
        run: blocked,
        runtime: f.runtime,
        operatorStop: true,
      });
      assert.deepEqual(stopped, blocked);
      assert.equal(effects, 0);
    });
  }
});

test("authoring operator-stop reconciliation inspects append proof without settlement or editor effects", async (t) => {
  for (const boundary of ["intent", "replacement"]) {
    const f = await interruptedClarification(t, { boundary });
    const saved = structuredClone(f.currentRun);
    f.runtime.clarifications = {
      ...f.runtime.clarifications,
      appendQuestionRound: async () => assert.fail("Stop cannot append"),
      prepareEdit: async () => assert.fail("Stop cannot authorize an editor"),
      acceptEdit: async () => assert.fail("Stop cannot accept an answer"),
    };
    for (let attempt = 0; attempt < 2; attempt += 1)
      assert.deepEqual(
        await runPlanAuthoring({
          run: saved,
          runtime: f.runtime,
          operatorStop: true,
        }),
        saved,
      );
    assert.equal(f.calls.planner.length, 1);
  }
});

test("authoring append I/O failures preserve resumable intent and expose bounded diagnostics", async (t) => {
  const f = await interruptedClarification(t, { boundary: "intent" });
  const saved = structuredClone(f.currentRun);
  for (const [method, code] of [
    ["inspectTranscript", "ERR_CLARIFICATION_READ"],
    ["appendQuestionRound", "ERR_CLARIFICATION_WRITE"],
    ["prepareEdit", "ERR_CLARIFICATION_READ"],
  ]) {
    f.runtime.clarifications = {
      ...realClarificationService({ env: {}, interactive: false }),
      [method]: async () => {
        throw Object.assign(new Error("Private I/O detail"), { code });
      },
    };
    const result = await f.run();
    assert.equal(result.pause.reason, "clarification_append_interrupted");
    assert.deepEqual(
      result.pipelineState.pendingClarificationAppend,
      saved.pipelineState.pendingClarificationAppend,
    );
    assert.equal(result.counters.clarificationRounds, 0);
    const projection = planAuthoringPipeline.projections.pause(result);
    assert.deepEqual(projection.nextActions, [
      { type: "resume", action: null },
    ]);
    assert.doesNotMatch(JSON.stringify(projection), /Private I\/O detail/u);
    f.restore(result);
  }
  f.runtime.clarifications = realClarificationService({
    env: {},
    interactive: false,
  });
  assert.equal((await f.run()).counters.clarificationRounds, 1);
  assert.equal(f.calls.planner.length, 1);
});

test("unsafe authoring transcript proof remains blocking at inspection, replacement and editor publication", async (t) => {
  for (const [method, code] of [
    ["inspectTranscript", "ERR_INVALID_CLARIFICATION"],
    ["appendQuestionRound", "ERR_UNSAFE_CLARIFICATION_PATH"],
    ["prepareEdit", "ERR_CLARIFICATION_NOT_FOUND"],
    ["prepareEdit", "ERR_CLARIFICATIONS_CHANGED"],
  ]) {
    const f = await interruptedClarification(t, { boundary: "intent" });
    const intent = structuredClone(
      f.currentRun.pipelineState.pendingClarificationAppend,
    );
    f.runtime.clarifications = {
      ...f.runtime.clarifications,
      [method]: async () => {
        throw Object.assign(new Error("Unsafe transcript"), { code });
      },
    };
    const result = await f.run();
    assert.equal(result.pause.reason, "clarifications_changed");
    assert.deepEqual(result.pipelineState.pendingClarificationAppend, intent);
    assert.equal(result.pipelineState.pendingEdit, null);
    assert.equal(result.counters.clarificationRounds, 0);
    assert.throws(() =>
      planAuthoringPipeline.validateResumeAction(result, null),
    );
    assert.equal(f.calls.planner.length, 1);
  }
});

test("recovered Arbiter product decisions preserve cumulative accounting and retire prior review evidence", async (t) => {
  const f = await interruptedClarification(t, {
    kind: "product-decision",
    arbitrated: true,
  });
  const saved = structuredClone(f.currentRun);
  assert.equal(saved.pipelineState.arbitrationUsed, false);
  assert.equal(
    saved.pipelineState.pendingClarificationAppend.checkpoint.arbitrationUsed,
    true,
  );
  const result = await f.run();
  assert.equal(result.pipelineState.arbitrationUsed, true);
  assert.equal(result.pipelineState.blockedSinceArbitration, 0);
  assert.deepEqual(result.pipelineState.correctionHistory, []);
  assert.equal(
    result.pipelineState.lastCountedRevision,
    saved.counters.revisionRounds,
  );
  for (const field of [
    "draft",
    "draftFingerprint",
    "canonicalPlan",
    "cleanConfirmationFingerprint",
  ])
    assert.equal(result.pipelineState[field], null);
  assert.deepEqual(result.pipelineState.findings, []);
  assert.equal(result.pipelineState.reviewApproved, false);
  assert.equal(result.counters.revisionRounds, saved.counters.revisionRounds);
  assert.equal(
    result.counters.correctionRounds,
    saved.counters.correctionRounds,
  );
  assert.equal(result.counters.productDecisions, 1);
  assert.equal(f.calls.arbiter.length, 1);
});

test("authoring append contracts reject malformed and stale intent; version eight migration grants no authority", async (t) => {
  const f = await interruptedClarification(t, { boundary: "intent" });
  const saved = structuredClone(f.currentRun);
  for (const mutate of [
    (r) => {
      r.pipelineState.pendingClarificationAppend.extra = true;
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.number += 1;
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.resultHash = "invalid";
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.resultHash = [hash("other")];
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.expectedHash = hash("other");
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.questions[0].question =
        " Unnormalized question";
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.questions[0].extra = true;
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.checkpoint.workflowState =
        "DRAFT";
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.checkpoint.fingerprint =
        hash("other");
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.checkpoint.arbitrationUsed = true;
    },
    (r) => {
      r.sessionLineage.children = [];
    },
    (r) => {
      delete r.activeTurn;
    },
    (r) => {
      r.counters.revisionRounds += 1;
    },
    (r) => {
      r.pipelineState.pendingEdit = {};
    },
  ]) {
    const invalid = structuredClone(saved);
    mutate(invalid);
    assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
  }
  const legacy = structuredClone(saved);
  delete legacy.pipelineState.pendingClarificationAppend;
  assert.throws(() => planAuthoringPipeline.workflow.validateRun(legacy));
  const migrated = planAuthoringPipeline.migrations[8](legacy);
  assert.deepEqual(migrated, {
    ...legacy.pipelineState,
    pendingClarificationAppend: null,
  });
  assert.throws(() => planAuthoringPipeline.migrations[8](saved));
  assert.doesNotThrow(() =>
    planAuthoringPipeline.workflow.validateRun({
      ...legacy,
      pipelineState: migrated,
    }),
  );
  const decision = await interruptedClarification(t, {
    kind: "product-decision",
    boundary: "intent",
  });
  for (const mutate of [
    (r) => {
      r.pipelineState.pendingClarificationAppend.decision.extra = true;
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.decision.question =
        " Unnormalized decision";
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.decision.options =
        Array(17).fill("Choice");
    },
    (r) => {
      r.pipelineState.pendingClarificationAppend.checkpoint.arbitrationUsed = true;
    },
  ]) {
    const invalid = structuredClone(decision.currentRun);
    mutate(invalid);
    assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
  }
});

test("rejects a persisted edit authorization outside the task", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions()],
    reviewer: [],
  });
  await fixture.run();
  fixture.currentRun.pipelineState.pendingEdit = {
    ...fixture.currentRun.pipelineState.pendingEdit,
    transcriptPath: join(fixture.projectPath, "outside.md"),
  };

  await assert.rejects(fixture.run(), /pending edit path is invalid/u);
});

test("rejects a persisted edit authorization for another transcript version", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions()],
    reviewer: [],
  });
  await fixture.run();
  fixture.currentRun.pipelineState.pendingEdit = {
    ...fixture.currentRun.pipelineState.pendingEdit,
    preEditorHash: hash("stale transcript"),
  };

  await assert.rejects(fixture.run(), /pending edit hash is invalid/u);
});

test("rejects a persisted pause outside a paused state", async (t) => {
  const fixture = await createFixture(t);
  await fixture.run();
  fixture.currentRun.pause = { reason: "stale_pause" };

  await assert.rejects(fixture.run(), /pause state is invalid/u);
});

test("rejects a persisted pause for another edit authorization", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions()],
    reviewer: [],
  });
  await fixture.run();
  fixture.currentRun.pause = {
    ...fixture.currentRun.pause,
    authorizationId: "different-edit",
  };

  await assert.rejects(fixture.run(), /pending edit pause is invalid/u);
});

test("rejects malformed persisted structured input", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions()],
    reviewer: [],
  });
  await fixture.run();
  fixture.currentRun.pause.inputRequest.questions[0].id = "q2";

  await assert.rejects(fixture.run(), /input request is invalid/u);
});

test("pauses after three clarification question rounds", async (t) => {
  const fixture = await createFixture(t, {
    interactive: true,
    onEdit: async ({ transcriptPath }) => {
      await writeFile(
        transcriptPath,
        `${await readFile(transcriptPath, "utf8")}Answer.\n`,
      );
    },
    planner: [questions(), questions(), questions(), questions()],
    reviewer: [],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "clarification_limit_reached");
  assert.equal(result.counters.clarificationRounds, 3);
  assert.equal(fixture.calls.reviewer.length, 0);
});

test("invalid deterministic plans return to the Planner", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft("not a plan"), draft(REVISED_PLAN)],
    reviewer: [approved(), approved()],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(result.counters.correctionRounds, 0);
  assert.match(fixture.calls.planner[2].prompt, /must contain at least one/u);
  assert.deepEqual(fixture.calls.planner[2].session, {
    id: fixture.currentRun.sessionLineage.children[1].sessionId,
    mode: "continue",
  });
  for (const heading of [/Task \(/u, /Context \(/u, /Clarifications \(/u]) {
    assert.doesNotMatch(fixture.calls.planner[2].prompt, heading);
    assert.match(fixture.calls.planner[2].recoveryPrompt, heading);
  }
});

test("lazy validation failures require another fix and clean confirmation", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    planner: [
      ready(),
      draft("not a plan"),
      checkUnchanged(),
      clean(),
      checkChanged(),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [],
    arbiter: [],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.match(fixture.calls.planner[4].prompt, /must contain at least one/u);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(
    fixture.calls.planner.filter(({ prompt }) =>
      prompt.includes("Return CLEAN only"),
    ).length,
    2,
  );
});

test("rejects reviewer finding IDs that are not kebab-case", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft()],
    reviewer: [findings("scope-")],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "review_output_invalid");
  assert.deepEqual(planAuthoringPipeline.projections.pause(paused).evidence, [
    "Reviewer field findings[0].id violated finding-id.",
  ]);
});

test("custom independent review rejection pauses for one explicit read-only retry", async (t) => {
  const invalid = findings("scope-a");
  invalid.findings[0].evidence = ["Synthetic rejected line\nSecond line."];
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [{ ...ready(), criteria: CUSTOM_CRITERIA }, draft(CUSTOM_PLAN)],
    reviewer: [invalid, approved()],
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.pause, {
    reason: "review_output_invalid",
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
    resumeState: "REVIEW",
    role: "reviewer",
    diagnostics: [
      {
        role: "reviewer",
        phase: "review",
        contract: "review",
        field: "findings[0].evidence[0]",
        constraint: "plain-text",
      },
    ],
  });
  assert.equal(paused.activeTurn, null);
  assert.equal(paused.pipelineState.draft, CUSTOM_PLAN);
  assert.equal(paused.counters.revisionRounds ?? 0, 0);
  assert.equal(paused.counters.correctionRounds ?? 0, 0);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
  const projected = planAuthoringPipeline.projections.pause(paused);
  assert.deepEqual(projected.evidence, [
    "Reviewer field findings[0].evidence[0] violated plain-text.",
  ]);
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.equal(projected.resumeState, "REVIEW");
  assert.doesNotMatch(JSON.stringify(paused), /Synthetic rejected/u);
  assert.ok(
    fixture.calls.reviewer[0].prompt.includes(ROLE_RESULT_RULES_INSTRUCTIONS),
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.planner.length, 2);
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("review output pauses survive lost pause and resume acknowledgements", async (t) => {
  const fixture = await createFixture(t, {
    reviewer: [findings("scope-"), approved()],
  });
  const transition = fixture.runtime.transition;
  let lost = (patch) => patch.pause?.reason === "review_output_invalid";
  fixture.runtime.transition = async (patch, options) => {
    const saved = await transition(patch, options);
    if (lost(patch)) throw new Error("Lost publication receipt");
    return saved;
  };

  await assert.rejects(fixture.run(), /Lost publication receipt/u);

  const paused = fixture.currentRun;
  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "review_output_invalid");
  assert.ok(
    fixture.transitions.every(
      ({ patch }) => patch?.pipelineState?.workflowState !== "FAILED",
    ),
  );
  assert.deepEqual(
    planAuthoringPipeline.projections.pause(paused).nextActions,
    [{ type: "resume", action: null }],
  );

  lost = (patch) =>
    patch.pause === null && patch.pipelineState.workflowState === "REVIEW";
  await assert.rejects(fixture.run(), /Lost publication receipt/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "REVIEW");
  assert.equal(fixture.currentRun.pause, null);
  fixture.runtime.transition = transition;

  assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("review output pause contracts admit only retired valid checkpoints", async (t) => {
  const review = await createFixture(t, { reviewer: [findings("scope-")] });
  await review.run();
  const arbitration = await createFixture(t, {
    planner: [ready(), draft(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b")],
    arbiter: [reconsiderFindings("different-finding")],
  });
  await arbitration.run({ stagnationWindowRounds: 1 });
  const combined = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [findings("scope-")],
  });
  await combined.run();
  const forged = (field, constraint) => (run) => {
    run.pause.diagnostics = [
      {
        role: "reviewer",
        phase: "review",
        contract: "review",
        field,
        constraint,
      },
    ];
  };
  for (const [saved, mutate] of [
    [review, (run) => (run.pause.resumeState = "REVISE")],
    [arbitration, (run) => (run.pause.role = "reviewer")],
    [arbitration, (run) => (run.pipelineState.arbitrationUsed = true)],
    [review, (run) => (run.activeTurn = { role: "reviewer", phase: "review" })],
    [review, (run) => (run.pipelineState.clarificationFrozen = false)],
    [
      combined,
      (run) => (run.pipelineState.cleanConfirmationFingerprint = null),
    ],
    [review, forged("findings", "plain-text")],
    [review, forged("findings[32].id", "finding-id")],
    [review, forged("findings[01].id", "finding-id")],
  ]) {
    const invalid = structuredClone(saved.currentRun);
    mutate(invalid);
    assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
    assert.deepEqual(
      planAuthoringPipeline.projections.pause(invalid).nextActions,
      [],
    );
  }
  for (const saved of [review, arbitration, combined])
    planAuthoringPipeline.workflow.validateRun(saved.currentRun);

  assert.throws(() => normalizeReviewResult({ ...approved(), evidence: "" }), {
    diagnostic: { field: "evidence", constraint: "empty-for-status" },
  });
  for (const result of [
    approved(),
    findings("scope-a"),
    productDecision({ findings: [] }),
  ])
    assert.equal(normalizeReviewResult(result).status, result.status);

  const historical = structuredClone(review.currentRun);
  historical.pipelineState.workflowState = "FAILED";
  historical.pause = {
    reason: "internal_failure",
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
  };
  planAuthoringPipeline.workflow.validateRun(historical);
  const historicalPause = planAuthoringPipeline.projections.pause(historical);
  assert.deepEqual(historicalPause.nextActions, []);
  assert.equal(historicalPause.resumeState, null);

  const unstructured = await createFixture(t, { reviewer: [null] });
  await assert.rejects(unstructured.run(), /no structured result/u);
  const terminal = await unstructured.run();
  assert.equal(terminal.pipelineState.workflowState, "FAILED");
  assert.equal(terminal.pause.reason, "internal_failure");
  assert.equal(unstructured.calls.reviewer.length, 1);
});

const REVISION_SENTINEL = "Synthetic rejected revision";

function invalidRevision() {
  return { ...draft(`${REVISION_SENTINEL} plan`), status: REVISION_SENTINEL };
}

function revisionDiagnostic(field, constraint) {
  return {
    role: "planner",
    phase: "revise",
    contract: "revise",
    field,
    constraint,
  };
}

test("rejected Planner revisions pause at the observed checkpoint and retry once", async (t) => {
  let beforeRevision;
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), invalidRevision(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), approved()],
    onRoleRun(role, _request, count) {
      if (role === "planner" && count === 3)
        beforeRevision = structuredClone(fixture.currentRun);
    },
  });
  const settings = { maxRevisionRounds: 1, stagnationWindowRounds: 10 };

  const paused = await fixture.run(settings);

  assert.deepEqual(paused.pause, {
    reason: "revision_output_invalid",
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
    resumeState: "REVISE",
    role: "planner",
    diagnostics: [revisionDiagnostic("status", "allowed-value")],
  });
  assert.equal(paused.activeTurn, null);
  assert.deepEqual(paused.pipelineState, {
    ...beforeRevision.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });
  assert.equal(paused.pipelineState.draft, PLAN);
  assert.deepEqual(
    paused.pipelineState.findings.map(({ id }) => id),
    ["scope-a"],
  );
  assert.deepEqual(paused.counters, beforeRevision.counters);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
  planAuthoringPipeline.workflow.validateRun(paused);
  const projected = planAuthoringPipeline.projections.pause(paused);
  assert.deepEqual(projected.evidence, [
    "Planner field status violated allowed-value.",
  ]);
  assert.equal(projected.resumeState, "REVISE");
  assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
  assert.doesNotMatch(
    JSON.stringify([paused, fixture.transitions]),
    new RegExp(REVISION_SENTINEL, "u"),
  );

  const completed = await fixture.run(settings);

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.revisionRounds, 1);
  assert.equal(fixture.calls.planner.length, 4);
  assert.equal(fixture.calls.reviewer.length, 2);
  assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
});

test("unmeasurable Planner revisions pause with only the semantic fallback", async (t) => {
  const fixture = await createFixture(t, {
    planner: [
      ready(),
      draft(),
      { ...draft(REVISED_PLAN), toJSON: () => undefined },
    ],
    reviewer: [findings("scope-a")],
  });

  const paused = await fixture.run();

  assert.equal(paused.pause.reason, "revision_output_invalid");
  assert.deepEqual(paused.pause.diagnostics, [
    revisionDiagnostic("result", "semantic-contract"),
  ]);
  assert.deepEqual(planAuthoringPipeline.projections.pause(paused).evidence, [
    "Planner field result violated semantic-contract.",
  ]);
});

test("Planner revision pauses survive lost acknowledgements in every review mode", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), invalidRevision(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), approved()],
  });
  const transition = fixture.runtime.transition;
  let lost = (patch) => patch.pause?.reason === "revision_output_invalid";
  fixture.runtime.transition = async (patch, options) => {
    const saved = await transition(patch, options);
    if (lost(patch)) throw new Error("Lost publication receipt");
    return saved;
  };

  await assert.rejects(fixture.run(), /Lost publication receipt/u);
  assert.equal(fixture.currentRun.pause.reason, "revision_output_invalid");
  lost = (patch) =>
    patch.pause === null && patch.pipelineState.workflowState === "REVISE";
  await assert.rejects(fixture.run(), /Lost publication receipt/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "REVISE");
  fixture.runtime.transition = transition;
  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.counters.revisionRounds, 1);
  assert.ok(
    fixture.transitions.every(
      ({ patch }) => patch?.pipelineState?.workflowState !== "FAILED",
    ),
  );

  const combined = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean(), invalidRevision()],
    reviewer: [findings("scope-a")],
  });
  const combinedPause = await combined.run();
  assert.equal(combinedPause.pause.reason, "revision_output_invalid");
  planAuthoringPipeline.workflow.validateRun(combinedPause);

  const unstructured = await createFixture(t, {
    planner: [ready(), draft(), []],
    reviewer: [findings("scope-a")],
  });
  await assert.rejects(unstructured.run(), /no structured result/u);
  assert.equal(unstructured.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(unstructured.currentRun.pause.reason, "internal_failure");
});

test("Planner revision normalization names the observed failing check", () => {
  const code = "ERR_INVALID_PLAN_AUTHORING_OUTPUT";
  const rejects = (payload, diagnostic) =>
    assert.throws(
      () => normalizePlannerResult(payload),
      (error) =>
        error.code === code &&
        assert.deepEqual(error.diagnostic, diagnostic) === undefined,
    );
  for (const [payload, field, constraint] of [
    [{ ...draft(), plan: 7 }, "plan", "string-type"],
    [draft(" \n "), "plan", "non-empty"],
    [draft("x".repeat(100_001)), "plan", "maximum-100000-characters"],
    [productDecision({ plan: PLAN }), "plan", "empty-for-product-decision"],
    [
      productDecision({ plan: "", evidence: ["First line\nSecond line."] }),
      "evidence[0]",
      "plain-text",
    ],
    [
      { ...draft(), whyBlocked: "Not applicable.", options: ["A"] },
      "whyBlocked",
      "empty-for-status",
    ],
    [draft("x".repeat(2 * 1024 * 1024)), "result", "maximum-2-mebibytes"],
  ])
    rejects(payload, { field, constraint });
  for (const payload of [[draft()], { ...draft(), extra: 1n }])
    rejects(payload, undefined);
  for (const result of [draft(), productDecision()])
    assert.equal(normalizePlannerResult(result).status, result.status);
});

test("Planner revision pause contracts refuse forged checkpoints", async (t) => {
  const saved = await createFixture(t, {
    planner: [ready(), draft(), invalidRevision()],
    reviewer: [findings("scope-a")],
  });
  await saved.run({ maxRevisionRounds: 1, stagnationWindowRounds: 10 });
  planAuthoringPipeline.workflow.validateRun(saved.currentRun);
  for (const mutate of [
    (run) => (run.pause.role = "reviewer"),
    (run) => (run.pause.resumeState = "REVIEW"),
    (run) => {
      run.pipelineState.blockerKind = null;
      run.pipelineState.findings = [];
    },
    (run) => (run.counters = { ...run.counters, revisionRounds: 1 }),
    (run) => (run.activeTurn = { role: "planner", phase: "revision" }),
    (run) =>
      (run.pause.diagnostics = [revisionDiagnostic("findings", "item-count")]),
    (run) =>
      (run.pause.diagnostics = [
        {
          ...revisionDiagnostic("status", "allowed-value"),
          contract: "review",
        },
      ]),
  ]) {
    const invalid = structuredClone(saved.currentRun);
    mutate(invalid);
    assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
    assert.deepEqual(
      planAuthoringPipeline.projections.pause(invalid).nextActions,
      [],
    );
  }

  const initial = await createFixture(t, {
    planner: [ready(), invalidRevision()],
    reviewer: [],
  });
  await assert.rejects(initial.run(), {
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
  });
  assert.equal(initial.currentRun.pipelineState.workflowState, "FAILED");
  const historical = planAuthoringPipeline.projections.pause(
    initial.currentRun,
  );
  assert.deepEqual(historical.nextActions, []);
  assert.equal(historical.resumeState, null);
});

test("routes product decisions through the transcript and invalidates inputs", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision(), draft()],
  });

  const waiting = await fixture.run();

  assert.equal(waiting.pause.reason, "product_decision_required");
  assert.deepEqual(waiting.pause.inputRequest, {
    id: waiting.pipelineState.pendingEdit.id,
    kind: "product-decision",
    questions: [
      {
        id: "decision",
        question: "Which public behavior should be used?",
        options: ["Behavior A", "Behavior B"],
      },
    ],
    rationale: "Both choices are valid but incompatible.",
    artifactPath: fixture.clarificationPath,
  });
  assert.equal(waiting.counters.productDecisions, 1);
  const decisionTransitions = fixture.transitions.filter(
    ({ patch }) => patch?.counters?.productDecisions === 1,
  );
  assert.equal(decisionTransitions.length, 1);
  assert.equal(
    decisionTransitions[0].patch.pipelineState.workflowState,
    "WAITING_FOR_USER",
  );
  assert.equal(
    decisionTransitions[0].patch.pipelineState.pendingEdit.preEditorHash,
    decisionTransitions[0].patch.hashes.clarifications,
  );
  assert.match(
    await readFile(fixture.clarificationPath, "utf8"),
    /Product Decision 1/u,
  );
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.planner.length, 3);
  assert.equal(fixture.calls.planner[2].session, undefined);
  assert.equal(
    fixture.calls.planner[2].prompt,
    fixture.calls.planner[2].recoveryPrompt,
  );
  const planningKeys = completed.sessionLineage.children
    .filter(({ role }) => role === "planner")
    .slice(-2)
    .map(({ contextKey }) => contextKey);
  assert.notEqual(planningKeys[0], planningKeys[1]);
});

test("rejects product decisions that exceed the transcript contract", async (t) => {
  const decision = productDecision();
  decision.options = Array.from(
    { length: 17 },
    (_, index) => `Behavior ${index + 1}`,
  );
  const fixture = await createFixture(t, {
    planner: [ready(), decision],
    reviewer: [],
  });

  await assert.rejects(
    fixture.run(),
    /product decision options has an invalid number of items/u,
  );

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.counters.productDecisions, 0);
});

test("does not count a pre-decision revision after replanning", async (t) => {
  const fixture = await createFixture(t, {
    planner: [
      ready(),
      draft(),
      draft(REVISED_PLAN),
      draft(PLAN),
      draft(REVISED_PLAN),
      draft(REVISED_PLAN),
    ],
    reviewer: [
      findings("scope-a"),
      findings("scope-b"),
      productDecision({ findings: [] }),
      findings("scope-c"),
      approved(),
    ],
  });

  const waiting = await fixture.run();
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );

  const result = await fixture.run();

  assert.equal(waiting.pause.reason, "product_decision_required");
  assert.equal(waiting.counters.correctionRounds, 1);
  assert.equal(waiting.pipelineState.blockedSinceArbitration, 0);
  assert.deepEqual(waiting.pipelineState.correctionHistory, []);
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 3);
  assert.equal(result.counters.correctionRounds, 1);
});

test("records finding churn and invokes one fresh stagnation Arbiter", async (t) => {
  const fixture = await createFixture(t, {
    sourceSession: SOURCE_SESSION,
    planner: [
      ready(),
      draft(),
      draft(REVISED_PLAN),
      draft(PLAN),
      draft(REVISED_PLAN),
    ],
    reviewer: [
      findings("scope-a"),
      findings("scope-b"),
      findings("scope-c"),
      approved(),
    ],
    arbiter: [continueRevision()],
  });

  const result = await fixture.run({ stagnationWindowRounds: 2 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.correctionRounds, 2);
  assert.deepEqual(
    result.pipelineState.correctionHistory.map(({ findingIds }) => findingIds),
    [["scope-b"], ["scope-c"]],
  );
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.equal(fixture.calls.arbiter[0].access, "read-only");
  assert.equal(fixture.calls.arbiter[0].cwd, fixture.projectPath);
  assert.equal(fixture.calls.arbiter[0].session, undefined);
  assertStrictSchema(fixture.calls.arbiter[0].schema);
  assertFindingIdSchema(
    fixture.calls.arbiter[0].schema.properties.findingIds.items,
  );
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /^Diagnose why the plan revision loop is not converging/u,
  );
  assert.match(fixture.calls.arbiter[0].prompt, /"currentPlan":/u);
  assert.match(
    fixture.calls.arbiter[0].prompt,
    /Implement the requested behavior/u,
  );
});

test("restarts the Arbiter after an interrupted result transition", async (t) => {
  const fixture = await createFixture(t, {
    planner: [
      ready(),
      draft(),
      draft(REVISED_PLAN),
      draft(PLAN),
      draft(REVISED_PLAN),
    ],
    reviewer: [
      findings("scope-a"),
      findings("scope-b"),
      findings("scope-c"),
      approved(),
    ],
    arbiter: [continueRevision(), arbitrationProductDecision()],
  });
  await fixture.run({ stagnationWindowRounds: 2 });
  const interrupted = fixture.transitions.find(
    ({ patch }) =>
      patch?.pipelineState?.workflowState === "REVISE" &&
      patch.pipelineState.blockedSinceArbitration === 2 &&
      !patch.pipelineState.arbitrationUsed,
  );
  assert.ok(interrupted);
  Object.assign(fixture.currentRun, {
    counters: interrupted.patch.counters,
    hashes: interrupted.patch.hashes,
    pause: interrupted.patch.pause,
    pipelineState: interrupted.patch.pipelineState,
  });

  const result = await fixture.run({ stagnationWindowRounds: 2 });

  assert.equal(result.pause.reason, "product_decision_required");
  assert.equal(fixture.calls.arbiter[1].session, undefined);
  assert.notEqual(
    result.sessionLineage.children.at(-2).sessionId,
    result.sessionLineage.children.at(-1).sessionId,
  );
});

test("routes applicable finding reconsideration back to the Reviewer", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b"), approved()],
    arbiter: [reconsiderFindings("scope-b")],
  });

  const result = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.planner.length, 3);
  assert.equal(fixture.calls.reviewer.length, 3);
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.match(fixture.calls.reviewer[2].prompt, /"id": "scope-b"/u);
});

test("rejects an inapplicable stagnation direction", async (t) => {
  const boundaryIds = Array.from({ length: 33 }, (_, index) => `id-${index}`);
  for (const [findingIds, evidence] of [
    [
      ["different-finding"],
      "Arbiter field findingIds violated current-open-findings.",
    ],
    [boundaryIds, "Arbiter field findingIds violated item-count."],
  ]) {
    const fixture = await createFixture(t, {
      planner: [ready(), draft(), draft(REVISED_PLAN)],
      reviewer: [findings("scope-a"), findings("scope-b")],
      arbiter: [reconsiderFindings(...findingIds)],
    });

    const paused = await fixture.run({ stagnationWindowRounds: 1 });

    assert.equal(paused.pause.reason, "arbitration_output_invalid");
    planAuthoringPipeline.workflow.validateRun(paused);
    const projected = planAuthoringPipeline.projections.pause(paused);
    assert.deepEqual(projected.evidence, [evidence]);
    assert.deepEqual(projected.nextActions, [{ type: "resume", action: null }]);
    await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
  }
});

test("custom independent Arbiter rejection pauses without spending its allowance", async (t) => {
  const revisedCustomPlan = CUSTOM_PLAN.replace(
    "Read the supplied material.",
    "Read and cite the supplied material.",
  );
  let beforeArbiter;
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [
      { ...ready(), criteria: CUSTOM_CRITERIA },
      draft(CUSTOM_PLAN),
      draft(revisedCustomPlan),
      draft(CUSTOM_PLAN),
    ],
    reviewer: [findings("scope-a"), findings("scope-b"), approved()],
    arbiter: [reconsiderFindings("scope-a"), continueRevision()],
    onRoleRun(role) {
      if (role === "arbiter")
        beforeArbiter ??= structuredClone(fixture.currentRun);
    },
  });

  const paused = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(paused, fixture.currentRun);
  assert.equal(fixture.calls.planner.length, 3);
  assert.equal(fixture.calls.reviewer.length, 2);
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.ok(
    fixture.transitions.every(
      ({ patch }) => patch?.pipelineState?.workflowState !== "FAILED",
    ),
  );
  assert.equal(paused.pause.reason, "arbitration_output_invalid");
  assert.equal(paused.pause.resumeState, "REVISE");
  assert.equal(paused.pipelineState.arbitrationUsed, false);
  assert.deepEqual(paused.counters, beforeArbiter.counters);
  assert.deepEqual(paused.pipelineState, {
    ...beforeArbiter.pipelineState,
    workflowState: "WAITING_FOR_USER",
  });
  assert.deepEqual(planAuthoringPipeline.projections.pause(paused).evidence, [
    "Arbiter field findingIds violated current-open-findings.",
  ]);

  const completed = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(completed.pipelineState.arbitrationUsed, true);
  assert.equal(fixture.calls.arbiter.length, 2);
  assert.equal(fixture.calls.arbiter[1].session, undefined);
  const arbiterSessions = completed.sessionLineage.children
    .filter(({ role }) => role === "arbiter")
    .map(({ sessionId }) => sessionId);
  assert.equal(new Set(arbiterSessions).size, 2);
});

test("pauses when plan corrections stagnate again", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), draft(REVISED_PLAN), draft(PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b"), findings("scope-c")],
    arbiter: [continueRevision()],
  });

  const result = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "plan_revision_not_converging");
  assert.equal(fixture.calls.arbiter.length, 1);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
});

test("enforces the configured revision budget", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b")],
  });

  const result = await fixture.run({
    maxRevisionRounds: 1,
    stagnationWindowRounds: 10,
  });

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "plan_revision_limit_reached");
  assert.equal(result.counters.revisionRounds, 1);
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
});

test("keeps resolved settings stable across resume", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision(), draft(), draft(REVISED_PLAN)],
    reviewer: [findings("scope-a"), findings("scope-b")],
  });

  await fixture.run({
    maxRevisionRounds: 1,
    stagnationWindowRounds: 10,
    preferredCommitLineLimit: 650,
  });
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );

  const resumed = await fixture.run({
    maxRevisionRounds: 2,
    stagnationWindowRounds: 10,
    preferredCommitLineLimit: 1200,
  });
  assert.equal(resumed.pause.reason, "plan_revision_limit_reached");
  assert.equal(resumed.counters.revisionRounds, 1);
  assert.deepEqual(resumed.pipelineState.settings, {
    ...PLAN_DEFAULTS,
    maxRevisionRounds: 1,
    mode: "independent",
    preferredCommitLineLimit: 650,
    stagnationWindowRounds: 10,
  });
});

test("requires repository-local clarifications to be ignored before creation", async (t) => {
  const fixture = await createFixture(t, { clarificationIgnored: false });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
  );

  await assert.rejects(readFile(fixture.clarificationPath, "utf8"), /ENOENT/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

test("rechecks artifact safety from the canonical repository root", async (t) => {
  const fixture = await createFixture(t, { clarificationIgnored: false });
  const projectSubdirectory = join(fixture.projectPath, "src");
  await mkdir(projectSubdirectory);
  fixture.currentRun.projectPath = projectSubdirectory;

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_REPOSITORY_ARTIFACT_NOT_IGNORED",
  );

  await assert.rejects(readFile(fixture.clarificationPath, "utf8"), /ENOENT/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

test("rejects an unstable canonical repository root before artifact creation", async (t) => {
  let preflights = 0;
  const fixture = await createFixture(t, {
    onPreflight(snapshot) {
      preflights += 1;
      return preflights === 2
        ? { ...snapshot, projectPath: tmpdir() }
        : snapshot;
    },
  });
  const projectSubdirectory = join(fixture.projectPath, "src");
  await mkdir(projectSubdirectory);
  fixture.currentRun.projectPath = projectSubdirectory;

  await assert.rejects(fixture.run(), /unstable repository root/u);

  await assert.rejects(readFile(fixture.clarificationPath, "utf8"), /ENOENT/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
});

test("invalidates dependent work after a read-only repository mutation", async (t) => {
  let mutated = false;
  const fixture = await createFixture(t, {
    async onRoleRun(role) {
      if (role === "reviewer" && !mutated) {
        mutated = true;
        await writeFile(
          join(fixture.projectPath, "unexpected.txt"),
          "mutation",
        );
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "read_only_mutation");
  assert.equal(result.pause.code, "ERR_READ_ONLY_REPOSITORY_CHANGED");
  assert.equal(result.pipelineState.draft, null);
  assert.equal(result.pipelineState.reviewApproved, false);
  assert.equal(fixture.calls.reviewer.length, 1);
});

test("reconstructs an allowlisted failed Claude read-only turn", async (t) => {
  let unavailable = true;
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "reviewer" && unavailable) {
        unavailable = false;
        const error = new Error("provider-native secret text");
        error.code = "ERR_CLAUDE_READ_ONLY_TURN_FAILED";
        error.recoverable = true;
        throw error;
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_CLAUDE_READ_ONLY_TURN_FAILED");
  assert.equal(paused.pause.resumeState, "REVIEW");
  assert.notEqual(paused.pipelineState.draft, null);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /provider-native/u);

  const completed = await fixture.run();
  const resumedRequest = fixture.calls.reviewer.at(-1);

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(resumedRequest.session, undefined);
  assert.equal(resumedRequest.prompt, resumedRequest.recoveryPrompt);
});

test("pauses plan authoring before writing a plan after an explicit Codex overload", async (t) => {
  let overloaded = true;
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "planner" && overloaded) {
        overloaded = false;
        throw Object.assign(new Error("provider-native overload secret"), {
          code: "ERR_CODEX_TURN_FAILED",
          diagnosticClass: "turn_server_overloaded",
          recoverable: true,
        });
      }
    },
  });

  const paused = await fixture.run();

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(paused.pause.reason, "backend_unavailable");
  assert.equal(paused.pause.code, "ERR_CODEX_TURN_FAILED");
  assert.equal(paused.pause.resumeState, "CLARIFY");
  await assert.rejects(readFile(fixture.planPath, "utf8"), /ENOENT/u);
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /overload secret/u);

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.planPath, "utf8"), PLAN);
  assert.equal(fixture.calls.planner[1].session, undefined);
});

test("keeps Claude authentication terminal for a read-only turn", async (t) => {
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "planner") {
        const error = new Error("provider-native authentication secret");
        error.code = "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE";
        throw error;
      }
    },
    reviewer: [],
  });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
  );

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
  assert.equal(
    fixture.currentRun.pause.code,
    "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
  );
  assert.doesNotMatch(
    JSON.stringify(fixture.transitions),
    /authentication secret/u,
  );
});

test("preserves a legacy authentication checkpoint across read-only turn-retirement interruption", async (t) => {
  let authenticationRequired = true;
  const fixture = await createFixture(t, {
    sourceSession: SOURCE_SESSION,
    onRoleRun(role) {
      if (role === "planner" && authenticationRequired) {
        authenticationRequired = false;
        throw authenticationFailure();
      }
    },
  });
  attachAuthentication(fixture);
  interruptAuthenticationSettlement(fixture);

  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const paused = fixture.currentRun;

  assert.equal(paused.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.deepEqual(paused.pause, {
    reason: "authentication_required",
    code: "ERR_AUTHENTICATION_REQUIRED",
    resumeState: "CLARIFY",
  });
  const invalid = structuredClone(paused);
  invalid.pause.providerMessage = "DO_NOT_RETAIN_PROVIDER_MESSAGE";
  assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
  assert.equal(paused.availabilityRetry, undefined);
  const recovery = paused.pipelineState.authenticationSourceForkRecovery;
  assert.deepEqual(Object.keys(recovery).sort(), ["contextKey", "role"]);
  assert.equal(recovery.role, "planner");
  assert.match(recovery.contextKey, /^[a-f0-9]{64}$/u);
  const invalidRecovery = structuredClone(paused);
  invalidRecovery.pipelineState.authenticationSourceForkRecovery.providerData =
    "DO_NOT_RETAIN_PROVIDER_AUTHENTICATION_EVIDENCE";
  assert.throws(() =>
    planAuthoringPipeline.workflow.validateRun(invalidRecovery),
  );
  const invalidRecoveryRole = structuredClone(paused);
  invalidRecoveryRole.pipelineState.authenticationSourceForkRecovery.role =
    "arbiter";
  assert.throws(() =>
    planAuthoringPipeline.workflow.validateRun(invalidRecoveryRole),
  );

  const legacyClarifications = await readFile(
    fixture.clarificationPath,
    "utf8",
  );
  const legacyContext = `Task (${join(fixture.taskPath, "task.md")}):
${await readFile(join(fixture.taskPath, "task.md"), "utf8")}

Context (${join(fixture.taskPath, "context.md")}):
(not provided)

Clarifications (${fixture.clarificationPath}):
${legacyClarifications || "(empty)"}`;
  paused.pipelineState.authenticationSourceForkRecovery = {
    ...recovery,
    contextKey: hash(`planner\0clarification\0${legacyContext}`),
  };

  const completed = await fixture.run();

  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(await readFile(fixture.planPath, "utf8"), PLAN);
  assert.equal(fixture.calls.planner[0].session.mode, "fork");
  assert.equal(fixture.calls.planner[1].session, undefined);
  assert.equal(completed.pipelineState.authenticationSourceForkRecovery, null);
});

test("authentication preserves an unrecorded source fork after interrupted pause publication", async (t) => {
  let failures = 2;
  const fixture = await createFixture(t, {
    sourceSession: SOURCE_SESSION,
    onRoleRun(role) {
      if (role === "planner" && failures > 0) {
        failures -= 1;
        throw authenticationFailure({
          effect: failures === 1 ? "possible" : "none",
        });
      }
    },
  });
  attachAuthentication(fixture);
  interruptAuthenticationSettlement(fixture, { beforePublication: true });

  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  assert.equal(fixture.currentRun.activeTurn.role, "planner");

  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "authentication_required");

  const completed = await fixture.run();
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.deepEqual(
    fixture.calls.planner.slice(0, 3).map(({ session }) => session?.mode),
    ["fork", undefined, undefined],
  );
  assert.equal(completed.pipelineState.authenticationSourceForkRecovery, null);
});

test("uses authentication effect evidence for lazy source-fork recovery", async (t) => {
  for (const effect of ["possible", "none"]) {
    let authenticationRequired = true;
    const fixture = await createFixture(t, {
      mode: "lazy",
      sourceSession: SOURCE_SESSION,
      planner: [ready(), draft(), checkUnchanged(), clean()],
      reviewer: [],
      arbiter: [],
      onRoleRun(role) {
        if (role === "planner" && authenticationRequired) {
          authenticationRequired = false;
          throw authenticationFailure({ effect });
        }
      },
    });
    attachAuthentication(fixture);

    const paused = await fixture.run();

    assert.equal(paused.pause.reason, "authentication_required");
    assert.equal(
      paused.pipelineState.authenticationSourceForkRecovery?.role ?? null,
      effect === "possible" ? "planner" : null,
    );
    assert.equal(
      paused.pipelineState.lazySourceForkConsumed,
      effect === "possible",
    );
    if (effect === "possible") {
      const invalidConsumedFork = structuredClone(paused);
      invalidConsumedFork.pipelineState.lazySourceForkConsumed = false;
      assert.throws(
        () => planAuthoringPipeline.workflow.validateRun(invalidConsumedFork),
        /authentication source-fork recovery/u,
      );
    }

    const completed = await fixture.run();

    assert.equal(completed.pipelineState.workflowState, "DONE");
    assert.equal(fixture.calls.planner[0].session.mode, "fork");
    assert.equal(
      fixture.calls.planner[1].session?.mode,
      effect === "none" ? "fork" : undefined,
    );
    assert.equal(
      fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
        .length,
      effect === "none" ? 2 : 1,
    );
  }
});

test("acknowledged children override ambiguous or no-turn-effect source-fork recovery", async (t) => {
  for (const mode of ["independent", "lazy", "combined"])
    for (const effect of ["none", "possible"])
      for (const exhausted of [false, true]) {
        const f = await createFixture(t, {
          mode,
          sourceSession: SOURCE_SESSION,
          async onRoleRun(role, request, count) {
            assert.equal(role, "planner");
            if (count === 1)
              await request.onSessionCreated(ROLE_SESSIONS.planner);
            else {
              assert.deepEqual(request.session, {
                mode: "continue",
                id: ROLE_SESSIONS.planner,
              });
              assert.equal(request.prompt, request.recoveryPrompt);
            }
            throw exhausted
              ? outputExhaustion({ effect })
              : authenticationFailure({ effect });
          },
        });
        attachAuthentication(f);
        attachOutputExhaustion(f);
        const paused = await f.run();
        assert.equal(
          paused.pause.reason,
          exhausted ? "output_exhausted" : "authentication_required",
        );
        assert.equal(
          paused.pipelineState.authenticationSourceForkRecovery,
          null,
        );
        assert.equal(
          paused.pipelineState.lazySourceForkConsumed,
          mode === "lazy",
        );
        assert.equal((await f.run()).sessionLineage.children.length, 1);
        assert.equal(f.calls.planner.length, 2);
      }
});

const PERMISSION_CODE = "ERR_CLAUDE_PERMISSION_DENIED";
const PERMISSION_CLASS = "permission_bash_unclassified";
const DENIED_MARKER = "DO_NOT_PERSIST_DENIED_COMMAND";
const REVIEWER_FAILURE = Object.freeze({
  reason: "internal_failure",
  code: PERMISSION_CODE,
  diagnosticClass: PERMISSION_CLASS,
  role: "reviewer",
});

function reviewerDenial() {
  return normalizeAdapterFailure(
    "claude",
    new ClaudeAdapterError(`Denied ${DENIED_MARKER}.`, {
      code: PERMISSION_CODE,
      diagnosticClass: PERMISSION_CLASS,
    }),
  );
}

test("attributes a terminal Reviewer permission denial without approving the saved draft", async (t) => {
  const denial = reviewerDenial();
  let reviewing;
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role !== "reviewer") return;
      reviewing = structuredClone(fixture.currentRun);
      throw denial;
    },
    reviewer: [],
  });

  await assert.rejects(fixture.run(), (cause) => cause === denial);

  const failed = fixture.currentRun;
  assert.deepEqual(failed.pause, REVIEWER_FAILURE);
  assert.equal(failed.activeTurn, null);
  const settlement = fixture.transitions.at(-1);
  assert.deepEqual(settlement.patch.pause, REVIEWER_FAILURE);
  assert.equal(settlement.patch.activeTurn, null);
  assert.equal(settlement.options.retireTurnObservation, true);
  assert.deepEqual(reviewing.activeTurn, { role: "reviewer", phase: "review" });
  assert.deepEqual(failed.pipelineState, {
    ...reviewing.pipelineState,
    workflowState: "FAILED",
  });
  assert.notEqual(failed.pipelineState.draft, null);
  assert.equal(failed.pipelineState.reviewApproved, false);
  assert.deepEqual(failed.counters, reviewing.counters);
  await assert.rejects(readFile(fixture.planPath, "utf8"), { code: "ENOENT" });
  assert.doesNotMatch(
    JSON.stringify({ failed, transitions: fixture.transitions }),
    new RegExp(DENIED_MARKER, "u"),
  );
  assert.deepEqual(planAuthoringPipeline.projections.pause(failed), {
    reason: "internal_failure",
    code: PERMISSION_CODE,
    explanation: `The read-only Reviewer turn ended with a terminal provider permission diagnostic. The saved draft was preserved without Reviewer approval and no plan was written; this run cannot resume, so start a new run. Adapter diagnostic: ${PERMISSION_CLASS}.`,
    evidence: [
      "Failed role: reviewer.",
      `Adapter diagnostic: ${PERMISSION_CLASS}.`,
      "Saved draft: preserved without Reviewer approval.",
    ],
    resumeState: null,
    nextActions: [],
  });

  const turns = { planner: fixture.calls.planner.length, reviewer: 1 };
  const transitions = fixture.transitions.length;
  assert.deepEqual(await fixture.run(), failed);
  assert.equal(fixture.calls.planner.length, turns.planner);
  assert.equal(fixture.calls.reviewer.length, turns.reviewer);
  assert.equal(fixture.transitions.length, transitions);
});

test("attributes a Reviewer permission denial over recorded provider recovery", async (t) => {
  for (const recovery of ["availabilityRetry", "inactivityRecovery"]) {
    const denial = reviewerDenial();
    let started, recorded;
    const fixture = await createFixture(t, {
      async onRoleRun(role, request, count) {
        if (role !== "reviewer") return;
        if (recovery === "availabilityRetry" && count === 1)
          throw availabilityFailure();
        started = structuredClone(fixture.currentRun[recovery]);
        // Reconstruction is reserved inside the invocation that is denied.
        if (recovery === "inactivityRecovery")
          assert.equal(await request.onFreshSession(), true);
        recorded = structuredClone(fixture.currentRun[recovery]);
        throw denial;
      },
      reviewer: [],
    });
    if (recovery === "availabilityRetry") attachAvailability(fixture);
    else await attachInactivity(fixture);

    await assert.rejects(fixture.run(), (cause) => cause === denial);

    assert.deepEqual(fixture.currentRun.pause, REVIEWER_FAILURE);
    if (recovery === "inactivityRecovery") {
      assert.equal(started, null);
      assert.equal(recorded.status, "reconstructing");
    } else assert.equal(recorded.attempt, 1);
    assert.deepEqual(fixture.currentRun[recovery], recorded);
    assert.equal(
      fixture.calls.reviewer.length,
      recovery === "availabilityRetry" ? 2 : 1,
    );
  }
});

test("an unmet leased precondition leaves the interrupted REVIEW checkpoint", async (t) => {
  for (const [retained, marked] of [
    ["observations", false],
    ["executionResource", false],
    // The Runner marks a failure whose storage cleanup is still pending.
    ["executionResource", true],
  ]) {
    const denial = reviewerDenial();
    if (marked) denial.executionResourceRetained = true;
    let reviewing;
    const fixture = await createFixture(t, {
      onRoleRun(role, _request, count) {
        if (role !== "reviewer" || count > 1) return;
        fixture.currentRun[retained] =
          retained === "observations"
            ? {
                schemaVersion: 2,
                omittedAttempts: 0,
                attempts: [{ role: "reviewer", status: "active" }],
              }
            : { id: "retained-resource" };
        reviewing = structuredClone(fixture.currentRun);
        throw denial;
      },
    });

    await assert.rejects(fixture.run(), (cause) => cause === denial);

    assert.ok(
      fixture.transitions.every(
        ({ patch }) => patch?.pause?.role === undefined,
      ),
    );
    assert.deepEqual(fixture.currentRun, reviewing);
    assert.equal(fixture.currentRun.pipelineState.workflowState, "REVIEW");
    // Leased recovery retires the retained observation or resource.
    fixture.currentRun[retained] = null;
    const recovered = await fixture.run();
    assert.equal(recovered.pipelineState.workflowState, "DONE");
    assert.equal(fixture.calls.reviewer.length, 2);
  }
});

test("default commit input drift before Reviewer attribution invalidates the draft", async (t) => {
  const fixture = await createFixture(t, {
    externalTask: true,
    async onRoleRun(role) {
      if (role !== "reviewer") return;
      await writeFile(join(fixture.taskPath, "task.md"), "Changed task.\n");
      throw reviewerDenial();
    },
    reviewer: [],
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "input_changed");
  assert.equal(result.pipelineState.draft, null);
});

test("other terminal failures keep their generic record", async (t) => {
  const lookalike = (fields) =>
    normalizeAdapterFailure(
      "claude",
      Object.assign(new Error("denied"), { code: PERMISSION_CODE, ...fields }),
    );
  for (const [role, failure, pause] of [
    [
      "reviewer",
      lookalike({ diagnosticClass: PERMISSION_CLASS }),
      { reason: "internal_failure", code: PERMISSION_CODE },
    ],
    [
      "reviewer",
      lookalike({
        failure: {
          failureClass: PERMISSION_CLASS,
          checkpoint: "turn",
          outcome: "rejected",
          effect: "none",
          retry: "transient",
        },
      }),
      { reason: "internal_failure", code: PERMISSION_CODE },
    ],
    [
      "planner",
      reviewerDenial(),
      {
        reason: "internal_failure",
        code: PERMISSION_CODE,
        diagnosticClass: PERMISSION_CLASS,
      },
    ],
    [
      "reviewer",
      normalizeAdapterFailure(
        "codex",
        new CodexAdapterError("Delegated.", {
          code: "ERR_CODEX_ISOLATION",
          diagnosticClass: "operation_multi_agent",
        }),
      ),
      {
        reason: "internal_failure",
        code: "ERR_CODEX_ISOLATION",
        diagnosticClass: "operation_multi_agent",
      },
    ],
    [
      "reviewer",
      normalizeAdapterFailure(
        "claude",
        new ClaudeAdapterError("Capacity.", {
          code: "ERR_CLAUDE_SETTINGS_CAPACITY",
          diagnosticClass: "operation_settings_capacity",
        }),
      ),
      {
        reason: "internal_failure",
        code: "ERR_CLAUDE_SETTINGS_CAPACITY",
        diagnosticClass: "operation_settings_capacity",
      },
    ],
    [
      "reviewer",
      normalizeAdapterFailure(
        "claude",
        new ClaudeAdapterError("Claude returned invalid structured output.", {
          code: "ERR_CLAUDE_STRUCTURED_OUTPUT",
          failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
        }),
      ),
      { reason: "internal_failure", code: "ERR_CLAUDE_STRUCTURED_OUTPUT" },
    ],
  ]) {
    const fixture = await createFixture(t, {
      onRoleRun(current, _request, count) {
        if (current === role && (role === "reviewer" || count === 2))
          throw failure;
      },
      reviewer: [],
    });
    await assert.rejects(fixture.run());
    assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
    assert.deepEqual(fixture.currentRun.pause, pause);
  }
});

test("validates the attributed Reviewer failure only at a settled REVIEW checkpoint", async (t) => {
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "reviewer") throw reviewerDenial();
    },
    reviewer: [],
  });
  await assert.rejects(fixture.run());
  const failed = fixture.currentRun;
  const { validateRun } = planAuthoringPipeline.workflow;
  validateRun(failed);
  // Validation and projection share the bounded 64-character class limit.
  const longest = `permission_${"a".repeat(53)}`;
  const bounded = {
    ...failed,
    pause: { ...failed.pause, diagnosticClass: longest },
  };
  validateRun(bounded);
  assert.deepEqual(planAuthoringPipeline.projections.pause(bounded).evidence, [
    "Failed role: reviewer.",
    `Adapter diagnostic: ${longest}.`,
    "Saved draft: preserved without Reviewer approval.",
  ]);
  assert.throws(() =>
    validateRun({
      ...bounded,
      pause: { ...bounded.pause, diagnosticClass: `${longest}a` },
    }),
  );
  const active = {
    schemaVersion: 2,
    omittedAttempts: 0,
    attempts: [{ role: "reviewer", status: "active" }],
  };
  const variant = (change) => {
    const run = structuredClone(failed);
    change(run);
    return run;
  };
  for (const change of [
    (run) => (run.pause.diagnosticClass = "operation_settings_capacity"),
    (run) => {
      run.pipelineState.settings.mode = "lazy";
      run.roles = { planner: run.roles.planner };
    },
    (run) => (run.pipelineState.reviewApproved = true),
    (run) => (run.activeTurn = { role: "reviewer", phase: "review" }),
    (run) => (run.preparation = { phase: "retained" }),
    (run) => (run.executionProcess = { pid: 1 }),
    (run) => (run.executionResource = { id: "retained-resource" }),
    (run) => (run.observations = active),
    (run) => (run.pipelineState.settings.mode = "combined"),
    (run) => (run.pipelineState.clarificationFrozen = false),
  ])
    assert.throws(() => validateRun(variant(change)), {
      message: "Plan-authoring Reviewer failure is invalid.",
    });
  for (const pause of [
    { reason: "internal_failure", code: PERMISSION_CODE },
    {
      reason: "internal_failure",
      code: PERMISSION_CODE,
      diagnosticClass: PERMISSION_CLASS,
    },
  ])
    for (const change of [
      (run) => (run.executionResource = { id: "retained-resource" }),
      (run) => (run.observations = active),
    ])
      validateRun(variant((run) => change(Object.assign(run, { pause }))));
});

test("persists a forbidden-delegation diagnostic without provider data", async (t) => {
  const sensitiveMarker = "DO_NOT_PERSIST_DELEGATED_TURN_DATA";
  const fixture = await createFixture(t, {
    onRoleRun(role) {
      if (role === "planner") {
        const error = new Error(sensitiveMarker);
        error.code = "ERR_CODEX_ISOLATION";
        error.diagnosticClass = "operation_multi_agent";
        error.subAgentActivity = sensitiveMarker;
        error.transcript = sensitiveMarker;
        throw error;
      }
    },
    reviewer: [],
  });

  await assert.rejects(
    fixture.run(),
    (error) => error.code === "ERR_CODEX_ISOLATION",
  );

  assert.deepEqual(fixture.currentRun.pause, {
    reason: "internal_failure",
    code: "ERR_CODEX_ISOLATION",
    diagnosticClass: "operation_multi_agent",
  });
  assert.doesNotMatch(JSON.stringify(fixture.transitions), /DO_NOT_PERSIST/u);
});

test("pauses when an agent changes ignored clarifications", async (t) => {
  let mutated = false;
  const fixture = await createFixture(t, {
    async onRoleRun(role) {
      if (role === "planner" && !mutated) {
        mutated = true;
        await writeFile(fixture.clarificationPath, "unauthorized\n");
      }
    },
  });

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "clarifications_changed");
  assert.equal(fixture.calls.reviewer.length, 0);
});

test("detects task drift before resuming dependent work", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision()],
  });
  await fixture.run();
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );
  await writeFile(join(fixture.taskPath, "task.md"), "Changed task.\n");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "input_changed");
  assert.equal(result.pipelineState.draft, null);
});

test("fails when the required task is missing before preflight", async (t) => {
  let preflights = 0;
  const fixture = await createFixture(t, {
    onPreflight() {
      preflights += 1;
    },
    reviewer: [],
  });
  await rm(join(fixture.taskPath, "task.md"));

  await assert.rejects(fixture.run(), (error) => error.code === "ENOENT");

  assert.equal(preflights, 0);
  await assert.rejects(readFile(fixture.clarificationPath, "utf8"), /ENOENT/u);
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
});

test("does not mask unexpected input reader failures as drift", async (t) => {
  let reads = 0;
  const fixture = await createFixture(t, {
    async onReadInputs(taskPath) {
      reads += 1;
      if (reads > 1) {
        const error = new Error("Input reader failed.");
        error.code = "EIO";
        error.path = join(taskPath, "task.md");
        throw error;
      }
    },
    reviewer: [],
  });

  await assert.rejects(fixture.run(), /Input reader failed/u);

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
});

test("does not mask unexpected clarification reader failures as drift", async (t) => {
  let reads = 0;
  const fixture = await createFixture(t, {
    onInspectTranscript(transcriptPath) {
      reads += 1;
      if (reads > 1) {
        const error = new Error("Clarification reader failed.");
        error.code = "ERR_CLARIFICATION_READ";
        error.cause = { code: "EIO", path: transcriptPath };
        throw error;
      }
    },
    reviewer: [],
  });

  await assert.rejects(fixture.run(), /Clarification reader failed/u);

  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pause.reason, "internal_failure");
});

test("treats a deleted task as input drift", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision()],
  });
  await fixture.run();
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );
  await rm(join(fixture.taskPath, "task.md"));

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "input_changed");
  assert.equal(result.pipelineState.draft, null);
});

test("treats an unreadable task path as input drift", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision()],
  });
  await fixture.run();
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );
  await rm(join(fixture.taskPath, "task.md"));
  await mkdir(join(fixture.taskPath, "task.md"));

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "input_changed");
  assert.equal(result.pipelineState.draft, null);
});

test("treats a deleted clarification transcript as input drift", async (t) => {
  const fixture = await createFixture(t, {
    planner: [questions()],
    reviewer: [],
  });
  await fixture.run();
  await rm(fixture.clarificationPath);

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "clarifications_changed");
  assert.equal(result.pipelineState.pendingEdit, null);
});

test("detects repository changes made between turns", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), productDecision(), draft()],
  });
  await fixture.run();
  await writeFile(
    fixture.clarificationPath,
    `${await readFile(fixture.clarificationPath, "utf8")}Behavior A.\n`,
  );
  await writeFile(join(fixture.projectPath, "unexpected.txt"), "mutation\n");

  const result = await fixture.run();

  assert.equal(result.pipelineState.workflowState, "WAITING_FOR_USER");
  assert.equal(result.pause.reason, "read_only_mutation");
  assert.equal(fixture.calls.reviewer.length, 0);
});

test("draft review policy preserves mode ordering and structural write guards", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    await t.test(mode, async (t) => {
      const turns = [];
      const fixture = await createFixture(t, {
        mode,
        sourceSession: SOURCE_SESSION,
        planner:
          mode === "independent"
            ? [ready(), draft("not a plan"), draft(REVISED_PLAN)]
            : [
                ready(),
                draft("not a plan"),
                checkUnchanged(),
                clean(),
                checkChanged(),
                checkUnchanged(),
                clean(),
              ],
        reviewer: mode === "independent" ? [approved(), approved()] : [],
        async onRoleRun(role, request) {
          const state = fixture.currentRun.pipelineState;
          turns.push([role, state.workflowState]);
          assert.equal(request.access, "read-only");
          await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
          if (["REVIEW", "CHECK_AND_FIX"].includes(state.workflowState)) {
            assert.equal(state.reviewApproved, false);
            assert.equal(state.cleanConfirmationFingerprint, null);
            assert.equal(state.canonicalPlan, null);
          }
        },
      });
      const result = await fixture.run();
      assert.deepEqual(
        turns,
        mode === "independent"
          ? [
              ["planner", "CLARIFY"],
              ["planner", "DRAFT"],
              ["reviewer", "REVIEW"],
              ["planner", "REVISE"],
              ["reviewer", "REVIEW"],
            ]
          : [
              ["planner", "CLARIFY"],
              ["planner", "DRAFT"],
              ["planner", "CHECK_AND_FIX"],
              ["planner", "CLEAN_CONFIRM"],
              ["planner", "CHECK_AND_FIX"],
              ["planner", "CHECK_AND_FIX"],
              ["planner", "CLEAN_CONFIRM"],
            ],
      );
      const states = fixture.transitions.flatMap(({ patch }) =>
        patch?.pipelineState ? [patch.pipelineState] : [],
      );
      const rejected = states.find(
        (state) => state.blockerKind === "validation",
      );
      assert.equal(rejected.draftFingerprint, hash("not a plan"));
      assert.equal(rejected.reviewApproved, false);
      assert.equal(rejected.cleanConfirmationFingerprint, null);
      assert.ok(rejected.validationIssues.length > 0);
      const writing = states.filter(
        (state) => state.workflowState === "WRITE_PLAN",
      );
      assert.equal(writing.length, 1);
      assert.equal(writing[0].draftFingerprint, hash(REVISED_PLAN));
      assert.equal(writing[0].reviewApproved, true);
      assert.equal(
        writing[0].cleanConfirmationFingerprint,
        mode === "lazy" ? hash(REVISED_PLAN) : null,
      );
      assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
      assert.equal(result.counters.revisionRounds, mode === "lazy" ? 3 : 1);
      assert.equal(result.counters.correctionRounds, mode === "lazy" ? 1 : 0);
      assert.equal(fixture.calls.arbiter.length, 0);
      assert.equal(
        Object.values(fixture.calls)
          .flat()
          .filter(({ session }) => session?.mode === "fork").length,
        mode === "lazy" ? 1 : 3,
      );
    });
  }
});

test("draft changes retain correction scopes when the same fingerprint returns", async (t) => {
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    reviewer: [],
    planner: [
      ready(),
      draft(),
      invalidUnchanged("first invalid output"),
      checkChanged(),
      checkChanged(PLAN),
      invalidUnchanged("repeated invalid output"),
    ],
  });
  const result = await fixture.run();
  assert.equal(result.pause.reason, "lazy_output_invalid");
  assert.equal(result.pause.resumeState, "CHECK_AND_FIX");
  assert.equal(result.counters.revisionRounds, 2);
  assert.equal(result.counters.correctionRounds, 0);
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(result.pipelineState.lazyCorrections[0].attempt, 1);
  assert.equal(
    result.pipelineState.lazyCorrections[0].draftFingerprint,
    hash(PLAN),
  );
  assert.deepEqual(
    result.pipelineState.pendingLazyCorrection,
    result.pipelineState.lazyCorrections[0],
  );
  assert.equal(result.pipelineState.cleanConfirmationFingerprint, null);
  assert.equal(fixture.calls.planner.length, 6);
  assert.equal(fixture.calls.planner[3].session, undefined);
  assert.equal(fixture.calls.planner[4].session.mode, "continue");
  assert.equal(
    fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.equal(fixture.calls.arbiter.length, 0);
  await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
});

test("revision exhaustion takes priority over stagnation in both supported modes", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    await t.test(mode, async (t) => {
      const fixture = await createFixture(t, {
        mode,
        planner:
          mode === "independent"
            ? [ready(), draft(), draft(REVISED_PLAN)]
            : [ready(), draft(), checkUnchanged(), findings("scope-b")],
        reviewer:
          mode === "independent"
            ? [findings("scope-a"), findings("scope-b")]
            : [],
      });
      const result = await fixture.run({
        maxRevisionRounds: 1,
        stagnationWindowRounds: 1,
      });
      assert.equal(result.pause.reason, "plan_revision_limit_reached");
      assert.equal(result.counters.revisionRounds, 1);
      assert.equal(result.counters.correctionRounds, 1);
      assert.equal(result.pipelineState.lastCountedRevision, 1);
      assert.equal(result.pipelineState.blockedSinceArbitration, 1);
      assert.deepEqual(result.pipelineState.correctionHistory, [
        {
          round: 1,
          draftFingerprint: hash(mode === "lazy" ? PLAN : REVISED_PLAN),
          findingIds: ["scope-b"],
          validationIssues: [],
        },
      ]);
      assert.equal(fixture.calls.arbiter.length, 0);
      await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
    });
  }
});

test("combined converges before each independent review and invalidates revised approvals", async (t) => {
  const turns = [];
  const fixture = await createFixture(t, {
    mode: "combined",
    sourceSession: SOURCE_SESSION,
    planner: [
      ready(),
      draft(),
      checkUnchanged(),
      clean(),
      draft(REVISED_PLAN),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [findings("revise-behavior"), approved()],
    async onRoleRun(role, request) {
      const state = fixture.currentRun.pipelineState;
      turns.push(`${role}:${state.workflowState}`);
      assert.equal(request.access, "read-only");
      await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
      if (state.workflowState === "REVIEW") {
        assert.equal(
          state.cleanConfirmationFingerprint,
          state.draftFingerprint,
        );
        assert.equal(state.reviewApproved, false);
      }
      if (state.workflowState === "CHECK_AND_FIX") {
        assert.equal(state.cleanConfirmationFingerprint, null);
        assert.equal(state.reviewApproved, false);
      }
    },
  });
  const completed = await fixture.run();
  assert.deepEqual(turns, [
    "planner:CLARIFY",
    "planner:DRAFT",
    "planner:CHECK_AND_FIX",
    "planner:CLEAN_CONFIRM",
    "reviewer:REVIEW",
    "planner:REVISE",
    "planner:CHECK_AND_FIX",
    "planner:CLEAN_CONFIRM",
    "reviewer:REVIEW",
  ]);
  assert.equal(completed.pipelineState.workflowState, "DONE");
  assert.equal(
    completed.pipelineState.cleanConfirmationFingerprint,
    hash(REVISED_PLAN),
  );
  assert.equal(completed.counters.revisionRounds, 3);
  assert.equal(completed.counters.correctionRounds, 1);
  assert.equal(await readFile(fixture.planPath, "utf8"), REVISED_PLAN);
  assert.equal(fixture.calls.arbiter.length, 0);
  assert.equal(completed.pipelineState.lazySourceForkConsumed, false);
  assert.deepEqual(
    fixture.calls.planner.slice(0, 2).map(({ session }) => session),
    [
      { id: SOURCE_SESSION, mode: "fork" },
      { id: SOURCE_SESSION, mode: "fork" },
    ],
  );
  assert.deepEqual(fixture.calls.reviewer[0].session, {
    id: SOURCE_SESSION,
    mode: "fork",
  });
  assert.notEqual(
    fixture.calls.reviewer[0].session.id,
    fixture.calls.planner[2].session.id,
  );
});

test("combined self findings and structural failures pause without arbitration", async (t) => {
  for (const structural of [false, true]) {
    await t.test(structural ? "structural" : "self findings", async (t) => {
      const fixture = await createFixture(t, {
        mode: "combined",
        planner: [
          ready(),
          draft(structural ? "not a plan" : PLAN),
          checkUnchanged(),
          structural ? clean() : findings("self-finding"),
        ],
        reviewer: structural ? [approved()] : [],
        arbiter: [],
      });
      const result = await fixture.run({ stagnationWindowRounds: 1 });
      assert.equal(result.pause.reason, "plan_revision_not_converging");
      assert.ok(
        fixture.transitions.some(
          ({ patch }) =>
            patch?.pipelineState?.workflowState === "CHECK_AND_FIX",
        ),
      );
      assert.equal(result.pipelineState.reviewApproved, false);
      assert.equal(result.pipelineState.cleanConfirmationFingerprint, null);
      assert.equal(result.counters.revisionRounds, 1);
      assert.equal(result.counters.correctionRounds, 1);
      assert.equal(fixture.calls.arbiter.length, 0);
      await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
    });
  }
});

test("independent structural exhaustion pauses without invoking an Arbiter", async (t) => {
  const fixture = await createFixture(t, {
    planner: [ready(), draft("not a plan"), draft("still not a plan")],
    reviewer: [approved(), approved()],
    arbiter: [],
  });

  const result = await fixture.run({ stagnationWindowRounds: 1 });

  assert.equal(result.pause.reason, "plan_revision_not_converging");
  assert.equal(result.pipelineState.blockerKind, "validation");
  assert.equal(result.pipelineState.arbitrationUsed, false);
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(fixture.calls.arbiter.length, 0);
  await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
});

test("combined self repairs reconverge and accepted correction work counts once", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [
      ready(),
      draft(),
      invalidUnchanged("rejected"),
      checkUnchanged(),
      findings("self-finding"),
      checkChanged(),
      checkUnchanged(),
      clean(),
    ],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 3);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(fixture.calls.reviewer.length, 1);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("combined invokes a fresh Arbiter only for independent finding resolution", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    sourceSession: SOURCE_SESSION,
    planner: [
      ready(),
      draft(),
      checkUnchanged(),
      clean(),
      draft(REVISED_PLAN),
      checkUnchanged(),
      clean(),
    ],
    reviewer: [findings("review-finding"), approved()],
    arbiter: [continueRevision()],
  });
  const result = await fixture.run({ stagnationWindowRounds: 1 });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(fixture.calls.arbiter.length, 1);
  assert.equal(fixture.calls.arbiter[0].session, undefined);
  assert.equal(result.pipelineState.arbitrationUsed, true);
});

test("combined reconsideration retains confirmation without another primary turn", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [findings("review-finding"), approved()],
    arbiter: [reconsiderFindings("review-finding")],
  });
  const result = await fixture.run({ stagnationWindowRounds: 1 });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.cleanConfirmationFingerprint, hash(PLAN));
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(fixture.calls.planner.length, 4);
  assert.equal(fixture.calls.reviewer.length, 2);
});

test("combined revision exhaustion precedes arbitration and never writes a plan", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [findings("review-finding")],
    arbiter: [],
  });
  const result = await fixture.run({
    maxRevisionRounds: 1,
    stagnationWindowRounds: 1,
  });
  assert.equal(result.pause.reason, "plan_revision_limit_reached");
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(result.counters.correctionRounds, 1);
  assert.equal(fixture.calls.arbiter.length, 0);
  await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
});

test("combined correction exhaustion resumes the same durable attempt", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [
      ready(),
      draft(),
      invalidUnchanged("secret one"),
      invalidUnchanged("secret two"),
      checkUnchanged(),
      clean(),
    ],
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "lazy_output_invalid");
  assert.equal(paused.pipelineState.lazyCorrections.length, 1);
  assert.equal(paused.pipelineState.pendingLazyCorrection.attempt, 1);
  assert.equal(paused.counters.revisionRounds, 0);
  assert.equal(fixture.calls.reviewer.length, 0);
  assert.doesNotMatch(JSON.stringify(paused), /secret one|secret two/u);
  const result = await fixture.run({ mode: "independent" });
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.pipelineState.settings.mode, "combined");
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(result.pipelineState.lazyCorrections.length, 1);
  assert.equal(result.pipelineState.pendingLazyCorrection, null);
  assert.equal(fixture.calls.reviewer.length, 1);
  assert.equal(fixture.calls.arbiter.length, 0);
});

test("combined interrupted confirmation resumes with saved mode and no recounting", async (t) => {
  let interrupted = false;
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    sourceSession: SOURCE_SESSION,
    onRoleRun(role, _request, callNumber) {
      if (role === "planner" && callNumber === 4 && !interrupted) {
        interrupted = true;
        throw Object.assign(new Error("Provider interrupted."), {
          recoverable: true,
        });
      }
    },
  });
  const paused = await fixture.run();
  assert.equal(paused.pause.reason, "backend_unavailable");
  Object.assign(fixture.currentRun, {
    activeTurn: { role: "planner", phase: "clean-confirm" },
    pause: null,
    pipelineState: { ...paused.pipelineState, workflowState: "CLEAN_CONFIRM" },
  });
  const result = await fixture.run({ mode: "lazy" });
  assert.equal(result.pipelineState.settings.mode, "combined");
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 1);
  assert.equal(fixture.calls.planner[4].session, undefined);
  assert.equal(fixture.calls.reviewer.length, 1);
});

test("combined rejects mutation and missing primary approval before independent review", async (t) => {
  const fixture = await createFixture(t, {
    mode: "combined",
    planner: [ready(), draft(), checkUnchanged(), clean()],
    async onRoleRun(role, _request, callNumber) {
      if (role === "planner" && callNumber === 4) {
        await writeFile(
          join(fixture.projectPath, "contamination.txt"),
          "bad\n",
        );
      }
    },
  });
  const result = await fixture.run();
  assert.equal(result.pause.reason, "read_only_mutation");
  assert.equal(fixture.calls.reviewer.length, 0);
  const forged = structuredClone(result);
  forged.pause = null;
  Object.assign(forged.pipelineState, {
    workflowState: "REVIEW",
    draft: PLAN,
    draftFingerprint: hash(PLAN),
    blockerKind: null,
    findings: [],
    validationIssues: [],
    canonicalPlan: null,
  });
  assert.throws(
    () => planAuthoringPipeline.workflow.validateRun(forged),
    /primary confirmation/u,
  );
});

test("version four migration preserves progress and defaults only missing mode", async (t) => {
  for (const mode of ["independent", "lazy"]) {
    const fixture = await createFixture(t, {
      mode,
      planner:
        mode === "lazy"
          ? [ready(), draft(), checkUnchanged(), clean()]
          : [ready(), draft()],
    });
    const completed = await fixture.run();
    const before = structuredClone(completed.pipelineState);
    const migrated = migratePlanAuthoringStateV4(completed);
    assert.deepEqual(migrated, before);
    assert.deepEqual(completed.pipelineState, before);
  }
  const state = createPlanAuthoringState();
  assert.deepEqual(
    migratePlanAuthoringStateV4({ pipelineState: state }),
    state,
  );
  const initial = structuredClone(
    createPlanAuthoringState({
      settings: {
        ...PLAN_DEFAULTS,
        mode: "independent",
        maxRevisionRounds: 15,
        stagnationWindowRounds: 3,
        preferredCommitLineLimit: 900,
      },
    }),
  );
  delete initial.settings.mode;
  assert.equal(
    migratePlanAuthoringStateV4({ pipelineState: initial }).settings.mode,
    "independent",
  );
  assert.throws(
    () =>
      migratePlanAuthoringStateV4({
        pipelineState: {
          ...initial,
          settings: { ...initial.settings, mode: "combined" },
        },
      }),
    /Unsupported legacy/u,
  );
});

test("authoring resumes a failed source fork with a fresh same-role request and no extra correction", async (t) => {
  let fail = true;
  const fixture = await createFixture(t, {
    mode: "lazy",
    sourceSession: SOURCE_SESSION,
    planner: [ready(), draft(), checkUnchanged(), clean()],
    reviewer: [],
    onRoleRun() {
      if (fail) {
        fail = false;
        throw availabilityFailure();
      }
    },
  });
  const retry = attachAvailability(fixture);
  const run = await fixture.run();
  assert.equal(run.pipelineState.workflowState, "DONE");
  assert.deepEqual(retry.delays, [5000]);
  assert.equal(fixture.calls.planner[0].session.mode, "fork");
  assert.equal(fixture.calls.planner[1].session, undefined);
  assert.equal(
    fixture.calls.planner.filter(({ session }) => session?.mode === "fork")
      .length,
    1,
  );
  assert.equal(run.counters.correctionRounds, 0);
});

test("output exhaustion preserves the authoring checkpoint across interrupted pause settlement", async (t) => {
  let failures = 2;
  const fixture = await createFixture(t, {
    sourceSession: SOURCE_SESSION,
    onRoleRun(role) {
      if (role === "planner" && failures-- > 0) throw outputExhaustion();
    },
  });
  attachOutputExhaustion(fixture);
  interruptAuthenticationSettlement(fixture);
  await assert.rejects(fixture.run(), {
    code: "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
  });
  const first = fixture.currentRun;
  assert.equal(first.pause.reason, "output_exhausted");
  assert.equal(first.pause.resumeState, "CLARIFY");
  assert.equal(first.pause.role, "planner");
  assert.match(first.pause.checkpoint, /^clarify:read-only:/u);
  assert.equal(first.activeTurn, null);
  const invalid = structuredClone(first);
  invalid.pause.providerMessage = "Untrusted diagnostic";
  assert.throws(() => planAuthoringPipeline.workflow.validateRun(invalid));
  const second = await fixture.run();
  assert.deepEqual(second.pause, first.pause);
  assert.deepEqual(second.counters, first.counters);
  const publicPause = planAuthoringPipeline.projections.pause(second);
  assert.equal(publicPause.reason, "output_exhausted");
  assert.deepEqual(publicPause.nextActions, [{ type: "resume", action: null }]);
  assert.equal((await fixture.run()).pipelineState.workflowState, "DONE");
  assert.equal(
    fixture.calls.planner
      .slice(0, 3)
      .filter(({ session }) => session?.mode === "fork").length,
    1,
  );
});

test("custom authoring retains every mode gate without Git or coding defaults", async (t) => {
  for (const mode of ["independent", "lazy", "combined"]) {
    await t.test(mode, async (t) => {
      const fixture = await createFixture(t, {
        mode,
        planKind: "custom",
        planner: [
          { ...ready(), criteria: CUSTOM_CRITERIA },
          draft(CUSTOM_PLAN),
          ...(mode === "independent" ? [] : [checkUnchanged(), clean()]),
        ],
      });
      const result = await fixture.run();
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.deepEqual(result.pipelineState.agreedCriteria, CUSTOM_CRITERIA);
      assert.equal(await readFile(fixture.planPath, "utf8"), CUSTOM_PLAN);
      assert.equal(fixture.calls.reviewer.length, mode === "lazy" ? 0 : 1);
      assert.equal(
        fixture.calls.planner.length,
        mode === "independent" ? 2 : 4,
      );
      for (const request of [
        ...fixture.calls.planner,
        ...fixture.calls.reviewer,
      ]) {
        assert.equal(request.access, "read-only");
        assert.doesNotMatch(
          request.prompt,
          /anticipated changed lines|idiomatic implementation|## Commit N/u,
        );
        assert.match(request.prompt, /criteria|criterion/u);
      }
    });
  }
});

test("missing custom criteria stays in bounded clarification without drafting", async (t) => {
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [{ ...ready(), criteria: [] }],
  });
  const result = await fixture.run();
  assert.equal(result.pause.reason, "clarification_answers_required");
  assert.equal(result.pipelineState.clarificationFrozen, false);
  assert.equal(result.pipelineState.draft, null);
  assert.deepEqual(result.pipelineState.agreedCriteria, []);
  assert.equal(fixture.calls.planner.length, 1);
});

test("custom clarification freezes canonical conditions that survive publication", async (t) => {
  const criteria = [
    {
      id: "evidence",
      condition:
        "\r\n \r\nIdentify the evidence.\r\nDescribe its limits.\r\n\t\r\n",
    },
  ];
  const plan = serializeCustomPlan({
    ...parseCustomPlan(CUSTOM_PLAN),
    criteria,
  });
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [{ ...ready(), criteria }, draft(plan)],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.deepEqual(result.pipelineState.agreedCriteria, [
    {
      id: "evidence",
      condition: "Identify the evidence.\nDescribe its limits.",
    },
  ]);
  assert.equal(await readFile(fixture.planPath, "utf8"), plan);
  assert.equal(result.counters.revisionRounds, 0);
});

test("custom clarification rejects declarations that leave no draft headroom", async (t) => {
  const catalog = (count, condition) =>
    Array.from({ length: count }, (_, index) => ({
      id: `criterion-${index}`,
      condition,
    }));
  const paths = (prefix) =>
    Array.from({ length: 12 }, (_, index) =>
      `${prefix}-${index}/`.padEnd(4096, "a"),
    );
  for (const [name, criteria, settings] of [
    ["combined criteria", catalog(26, "a".repeat(4000)), {}],
    ["JSON escaping", catalog(13, '"'.repeat(4000)), {}],
    [
      "criteria, sources and outputs",
      CUSTOM_CRITERIA,
      { sourceReferences: paths("source"), outputPaths: paths("output") },
    ],
  ]) {
    await t.test(name, async (t) => {
      const fixture = await createFixture(t, {
        planKind: "custom",
        planner: [{ ...ready(), criteria }],
      });
      await assert.rejects(fixture.run(settings), {
        code: "ERR_INVALID_CUSTOM_PLAN",
      });
      assert.equal(fixture.currentRun.pipelineState.clarificationFrozen, false);
      assert.deepEqual(fixture.currentRun.pipelineState.agreedCriteria, []);
      assert.equal(fixture.calls.planner.length, 1);
      assert.equal(fixture.calls.reviewer.length, 0);
      await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
    });
  }
});

test("custom clarification rejects criteria attached to unresolved questions", async (t) => {
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [{ ...questions(), criteria: CUSTOM_CRITERIA }],
  });
  await assert.rejects(fixture.run(), {
    code: "ERR_INVALID_PLAN_AUTHORING_OUTPUT",
  });
  assert.equal(fixture.currentRun.pipelineState.workflowState, "FAILED");
  assert.equal(fixture.currentRun.pipelineState.pendingEdit, null);
  assert.equal(fixture.currentRun.pipelineState.clarificationFrozen, false);
  assert.deepEqual(fixture.currentRun.pipelineState.agreedCriteria, []);
  await assert.rejects(readFile(fixture.planPath), { code: "ENOENT" });
});

test("custom declaration mismatch requires correction before publishing", async (t) => {
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [
      { ...ready(), criteria: CUSTOM_CRITERIA },
      draft(
        CUSTOM_PLAN.replace('"outputs": []', '"outputs": ["undeclared.md"]'),
      ),
      draft(CUSTOM_PLAN),
    ],
    reviewer: [approved(), approved()],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 1);
  assert.match(
    fixture.calls.planner[2].prompt,
    /must match the frozen criteria, sources and outputs exactly/u,
  );
  assert.equal(await readFile(fixture.planPath, "utf8"), CUSTOM_PLAN);
});

test("canonical custom plan expansion is correctable without invalid persisted state", async (t) => {
  const work = parseCustomPlan(CUSTOM_PLAN).steps[0].work;
  const oversized = CUSTOM_PLAN.replace(
    work,
    "a".repeat(100_001 - CUSTOM_PLAN.length + work.length),
  );
  const headerEnd = oversized.indexOf("\n```");
  const header = JSON.parse(oversized.slice("```json\n".length, headerEnd));
  const compact = `\`\`\`json\n${JSON.stringify(header)}${oversized.slice(headerEnd)}`;
  assert.ok(compact.length < 100_000);
  assert.equal(serializeCustomPlan(parseCustomPlan(compact)).length, 100_001);
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [
      { ...ready(), criteria: CUSTOM_CRITERIA },
      draft(compact),
      draft(CUSTOM_PLAN),
    ],
    reviewer: [approved(), approved()],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  assert.equal(result.counters.revisionRounds, 1);
  assert.match(
    fixture.calls.planner[2].prompt,
    /Canonical custom plan exceeds/u,
  );
  assert.equal(await readFile(fixture.planPath, "utf8"), CUSTOM_PLAN);
});

test("legacy authoring gains only explicit commit defaults and no custom authority", () => {
  const current = createPlanAuthoringState({ settings: PLAN_DEFAULTS });
  const legacy = structuredClone(current);
  delete legacy.agreedCriteria;
  for (const name of [
    "planKind",
    "criteriaPath",
    "sourceReferences",
    "outputPaths",
  ])
    delete legacy.settings[name];
  const before = structuredClone(legacy);
  assert.deepEqual(
    migratePlanAuthoringStateV6({ pipelineState: legacy }),
    current,
  );
  assert.deepEqual(legacy, before);
  assert.equal(
    migratePlanAuthoringStateV6({
      pipelineState: { ...legacy, settings: null },
    }).settings,
    null,
  );
});

test("custom authoring persists a closed compact baseline and rejects malformed evidence", async (t) => {
  const fixture = await createFixture(t, {
    planKind: "custom",
    planner: [{ ...ready(), criteria: CUSTOM_CRITERIA }, draft(CUSTOM_PLAN)],
  });
  const result = await fixture.run();
  assert.equal(result.pipelineState.workflowState, "DONE");
  const baseline = result.pipelineState.repositoryBaseline;
  assert.equal(Object.hasOwn(baseline, "entries"), false);
  assert.deepEqual(baseline.allowedPaths, [
    fixture.clarificationPath,
    fixture.planPath,
  ]);
  const validate = (repositoryBaseline) =>
    planAuthoringPipeline.workflow.validateRun({
      ...result,
      pipelineState: { ...result.pipelineState, repositoryBaseline },
    });
  validate(baseline);
  const missingFingerprint = { ...baseline };
  delete missingFingerprint.contentFingerprint;
  for (const invalid of [
    { ...baseline, unexpected: true },
    { ...baseline, linkResolutions: [] },
    { ...baseline, inspectionPaths: [fixture.projectPath] },
    { ...baseline, excludePaths: [] },
    { ...baseline, schemaVersion: 2 },
    { ...baseline, workspacePath: fixture.taskPath },
    { ...baseline, projectPath: fixture.taskPath },
    { ...baseline, outputPaths: [join(fixture.projectPath, "reports")] },
    { ...baseline, entryCount: -1 },
    { ...baseline, entryCount: 1.5 },
    { ...baseline, entriesHash: "0".repeat(63) },
    { ...baseline, identityFingerprint: [baseline.identityFingerprint] },
    missingFingerprint,
    { ...baseline, allowedPaths: [...baseline.allowedPaths].reverse() },
    { ...baseline, allowedPaths: [fixture.clarificationPath] },
  ])
    assert.throws(
      () => validate(invalid),
      /Plan-authoring directory baseline is invalid/u,
    );
});

test("custom authoring resumes a legacy full baseline through its unchanged guards", async (t) => {
  for (const drift of [false, true]) {
    await t.test(drift ? "drift" : "unchanged", async (t) => {
      let interrupt = true;
      const fixture = await createFixture(t, {
        planKind: "custom",
        planner: [
          { ...ready(), criteria: CUSTOM_CRITERIA },
          draft(CUSTOM_PLAN),
        ],
        onPreflight: ({ allowedPaths }) =>
          fixture.runtime.workspace.snapshot({ allowedPaths }),
        onRoleRun(role) {
          if (role === "reviewer" && interrupt) {
            interrupt = false;
            const error = new Error("Provider interrupted.");
            error.recoverable = true;
            throw error;
          }
        },
      });
      const paused = await fixture.run();
      assert.equal(paused.pause.reason, "backend_unavailable");
      const legacy = paused.pipelineState.repositoryBaseline;
      assert.ok(Array.isArray(legacy.entries));
      planAuthoringPipeline.workflow.validateRun(paused);
      Object.assign(fixture.currentRun, {
        activeTurn: { role: "reviewer", phase: "review" },
        pause: null,
        pipelineState: { ...paused.pipelineState, workflowState: "REVIEW" },
      });
      if (drift)
        await writeFile(join(fixture.projectPath, "unexpected.txt"), "drift\n");

      const resumed = await fixture.run();
      assert.deepEqual(resumed.pipelineState.repositoryBaseline, legacy);
      if (drift) {
        assert.equal(resumed.pause.reason, "read_only_mutation");
        assert.equal(fixture.calls.reviewer.length, 1);
      } else {
        assert.equal(resumed.pipelineState.workflowState, "DONE");
        assert.equal(await readFile(fixture.planPath, "utf8"), CUSTOM_PLAN);
      }
    });
  }
});

test("version seven migration preserves state and legacy baselines", () => {
  const state = {
    ...createPlanAuthoringState({
      settings: { ...PLAN_DEFAULTS, planKind: "custom" },
    }),
    preflightComplete: true,
    repositoryBaseline: {
      schemaVersion: 1,
      workspacePath: "/workspace",
      entries: [],
    },
  };
  const before = structuredClone(state);
  const migrated = planAuthoringPipeline.migrations[7]({
    pipelineState: state,
  });
  assert.deepEqual(migrated, before);
  assert.notEqual(migrated, state);
  assert.ok(Object.isFrozen(migrated));
  assert.deepEqual(state, before);
});

test("the selected authoring kind rejects the other artifact format without coercion", async (t) => {
  for (const [planKind, plan] of [
    ["commit", CUSTOM_PLAN],
    ["custom", PLAN],
  ]) {
    await t.test(planKind, async (t) => {
      const fixture = await createFixture(t, {
        planKind,
        planner: [
          planKind === "commit"
            ? ready()
            : { ...ready(), criteria: CUSTOM_CRITERIA },
          draft(plan),
          draft(planKind === "commit" ? PLAN : CUSTOM_PLAN),
        ],
        reviewer: [approved(), approved()],
      });
      const result = await fixture.run();
      assert.equal(result.pipelineState.workflowState, "DONE");
      assert.equal(result.counters.revisionRounds, 1);
      assert.match(fixture.calls.planner[2].prompt, /validationIssues/u);
      assert.equal(
        await readFile(fixture.planPath, "utf8"),
        planKind === "commit" ? PLAN : CUSTOM_PLAN,
      );
    });
  }
});

import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
  lstat,
} from "node:fs/promises";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { serializeCustomPlan } from "@agent-runner/custom-plan";
import {
  planExecutionPipeline,
  runPlanExecution,
} from "@agent-runner/plan-execution";
import { createClarificationService } from "../../src/clarifications/index.js";
import {
  DEFAULT_ARTIFACT_ROOT,
  inspectFinalizationFile,
  parseRunnerConfiguration,
  PROJECT_CONFIG_FILENAME,
  resolvePipelineConfiguration,
} from "../../src/config/index.js";
import { createRunner } from "../../src/runner/index.js";
import { probeRequiredRoles } from "../../src/runner/roles.js";
import { createRunStore } from "../../src/pipeline-registry.js";
import {
  providerInactivityFingerprint,
  RUN_STATE_SCHEMA_VERSION,
  runRuntimeCompatibility,
} from "../../src/state/index.js";
import { normalizeRunState } from "../../src/state/validation.js";
import { trustedValidationFailureEvidence } from "../../src/trusted-validation/index.js";
import { createWorkspaceService } from "../../src/workspace/index.js";
import { inspectOutputDirectory } from "../../src/workspace/output-directory.js";
import { compactPaths } from "../../src/workspace/paths.js";
import { PROVIDER_REGISTRY } from "../../src/agents/index.js";
import { executeFile } from "./runner.js";

const empty = { question: "", options: [], whyBlocked: "", evidence: [] };
const criteria = [
  {
    id: "traceability",
    condition: "Trace each conclusion to the supplied evidence.",
  },
];
const digest = (value) =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");

// Policy tests start at the created checkpoint without writing a run journal.
// Admission and cold recovery use the real Runner in the callers that own them.
async function createdCustomRun({
  configuration,
  projectPath,
  taskPath,
  stateRoot,
  plan,
  adapters,
}) {
  const {
    id: pipelineId,
    stateVersion: pipelineStateVersion,
    workflow,
  } = planExecutionPipeline;
  const runId = randomUUID();
  const {
    settings,
    roles,
    artifactRoot,
    trustedValidation,
    availabilityPolicy,
    providerInactivityTimeoutMs,
    clientAttribution,
    clientAttributionFingerprint,
  } = resolvePipelineConfiguration(pipelineId, configuration);
  const selection = await planExecutionPipeline.resolveWorkspace({
    projectPath,
    runId,
    artifactRoot,
    settingOverrides: settings,
    readTaskInput: async () => plan,
  });
  const policy = {
    kind: selection.kind,
    workspacePath: projectPath,
    taskPath,
    stateRoot,
    inputPaths: ["plan.md", "task.md"].map((name) => join(taskPath, name)),
    sourcePaths: selection.sourcePaths,
    outputPaths: compactPaths(
      selection.outputPaths.map((path) => resolve(projectPath, path)),
    ),
    configurationPaths: [],
    infrastructurePaths: selection.infrastructurePaths,
    artifactPaths: selection.artifactPaths,
  };
  const providerPolicies = await probeRequiredRoles(
    planExecutionPipeline,
    roles,
    adapters,
    null,
    PROVIDER_REGISTRY,
    policy,
  );
  const timestamp = "2026-01-01T00:00:00.000Z";
  const run = normalizeRunState({
    schemaVersion: RUN_STATE_SCHEMA_VERSION,
    revision: 1,
    runId,
    pipelineId,
    pipelineStateVersion,
    runtimeCompatibility: runRuntimeCompatibility({
      pipelineId,
      pipelineStateVersion,
    }),
    projectPath,
    taskPath,
    workspace: {
      schemaVersion: 1,
      kind: selection.kind,
      lease: selection.lease,
      leasePath: projectPath,
      policy,
      bindingFingerprint: digest(policy),
      protectedFingerprint: digest(plan),
      ancestorBindings: [],
      absentInputPaths: ["clarifications.md", "context.md"].map((name) =>
        join(taskPath, name),
      ),
      retrievalPermissions: [],
    },
    workspacePreparation: null,
    projectConfigurationProtection: null,
    roles,
    providerPolicies,
    clientAttribution,
    clientAttributionFingerprint,
    availabilityPolicy,
    availabilityRetry: null,
    providerInactivityTimeoutMs,
    providerInactivityFingerprint: providerInactivityFingerprint(
      providerInactivityTimeoutMs,
    ),
    inactivityRecovery: null,
    observations: null,
    modelCompletionReceipts: {},
    counters: {},
    hashes: {},
    pause: null,
    sessionLineage: { source: null, sourceProfile: null, children: [] },
    activeTurn: null,
    executionProcess: null,
    executionResource: null,
    preparation: null,
    preservationRecords: [],
    stopRequest: null,
    pipelineState: workflow.createState({
      artifactRoot,
      clarificationRoot: projectPath,
      settings,
      trustedValidation,
    }),
    createdAt: timestamp,
    updatedAt: timestamp,
  });
  planExecutionPipeline.assertInitialRun(run);
  workflow.validateRun(run);
  return run;
}

export async function customExecutionFixture(
  t,
  mode,
  {
    beforeTurn,
    afterTransition,
    author = false,
    trusted = false,
    trustedValidation: trustedOverrides,
    durable = false,
    admit = true,
    contained = false,
    finalization = "auto",
    missingOutputRoot = false,
    outputDeclaration: selectedOutputDeclaration,
    outputDeclarations: selectedOutputDeclarations,
    assertOutputReady = (request) =>
      PROVIDER_REGISTRY.get("codex").assertWorkspaceReady(request),
    outputStep = 2,
    vendorFiles = 0,
    afterOutputPreparation,
    workspace,
    wrapRunStore = (runStore) => runStore,
    executionOverrides,
    maxFixRoundsPerStep,
    projectConfiguration,
    syntheticEntries = () => [],
    writablePolicy = () => "fixture",
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "custom-execution-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const repositoryPath = join(root, "repository");
  const projectPath = contained
    ? join(repositoryPath, "workspace")
    : join(root, "workspace");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  const output = join(projectPath, "reports", "summary.md");
  // A missing output root is declared as a directory for authoring and execution.
  const outputDeclaration =
    selectedOutputDeclaration ?? (missingOutputRoot ? "reports/" : "reports");
  const outputDeclarations = selectedOutputDeclarations ?? [outputDeclaration];
  await mkdir(missingOutputRoot ? projectPath : join(projectPath, "reports"), {
    recursive: true,
  });
  if (contained) {
    await executeFile("git", [
      "-c",
      "init.templateDir=",
      "init",
      "-q",
      repositoryPath,
    ]);
    await writeFile(
      join(repositoryPath, ".gitignore"),
      "/workspace/LOCAL_ARTIFACTS/\n",
    );
  }
  await mkdir(taskPath);
  if (projectConfiguration !== undefined) {
    const directory = join(projectPath, DEFAULT_ARTIFACT_ROOT);
    await mkdir(directory);
    await writeFile(
      join(directory, PROJECT_CONFIG_FILENAME),
      JSON.stringify(projectConfiguration),
    );
  }
  const selectedGuidance = !["auto", "none"].includes(finalization)
    ? join(projectPath, finalization)
    : null;
  if (selectedGuidance) {
    await mkdir(join(projectPath, "review"));
    await writeFile(
      selectedGuidance,
      "Inspect the result and criterion observations. No executable check is required.\n",
    );
  }
  await writeFile(join(projectPath, "source.md"), "Supplied evidence.\n");
  if (vendorFiles > 0) {
    // One ordinary dependency-like tree plus a small control file, written
    // before creation and shared by every inspection of the run.
    await mkdir(join(projectPath, ".agents"));
    await writeFile(join(projectPath, ".agents", "notes.md"), "Notes.\n");
    const packages = Array.from({ length: 50 }, (_, index) =>
      join(projectPath, "vendor", `package-${index}`),
    );
    await Promise.all(
      packages.map(async (directory, index) => {
        await mkdir(directory, { recursive: true });
        for (let file = index; file < vendorFiles; file += packages.length)
          await writeFile(join(directory, `module-${file}.js`), "");
      }),
    );
  }
  await writeFile(
    join(taskPath, "task.md"),
    `Analyze the evidence, then write a summary. Agreed result criterion: ${criteria[0].condition}\n`,
  );
  const plan = serializeCustomPlan({
    kind: "custom",
    criteria,
    inputs: ["source.md", "https://example.invalid/reference"],
    outputs: outputDeclarations,
    steps: [1, 2].map((number) => ({
      number,
      title: number === 1 ? "Analyze evidence" : "Write summary",
      work:
        number === 1
          ? "Compare the source."
          : "Write reports/summary.md from the analysis.",
      expectedResults: "A traceable result with explicit evidence gaps.",
      criterionRefs: ["traceability"],
    })),
  });
  if (!author) await writeFile(join(taskPath, "plan.md"), plan);
  const store = createRunStore({ stateRoot });
  const calls = [];
  const probes = [];
  const trustedCalls = [];
  let runId;
  let authoringRunId = null;
  let memoryRun;
  const result = (step) => ({
    analysis:
      "The supplied source supports the conclusion; the remote reference was not retrieved.",
    evidence: [
      {
        criterionId: "traceability",
        observations: [
          "The conclusion cites source.md; the unavailable reference is labeled.",
        ],
      },
    ],
    outputPaths: step === outputStep ? [output] : [],
  });
  const adapter = {
    async probe(options) {
      probes.push(options);
      return {
        version: "fixture",
        structuredOutput: true,
        readOnly: options.access === "read-only",
        autonomousWrite: options.access === "workspace-write",
        workspaceWrite: options.access === "workspace-write",
        declaredWorkspace: true,
        remoteWriteBlocked: true,
        gitMetadataWriteBlocked: true,
        nativeSessionContinuation: true,
        policyReceipt: {
          schemaVersion: 1,
          fingerprint: createHash("sha256")
            .update(
              JSON.stringify({
                options,
                writablePolicy:
                  options.access === "workspace-write"
                    ? writablePolicy()
                    : null,
              }),
            )
            .digest("hex"),
          supportedAccess: [options.access],
        },
      };
    },
    async run(request) {
      const saved = memoryRun ?? (await store.loadRun(runId));
      const state = saved.pipelineState;
      const step = state.currentStep ?? 1;
      const infrastructure = ["skill", "file"].includes(
        state.finalizationGuidance?.selection,
      )
        ? [state.finalizationGuidance.skillPath]
        : [];
      const checks =
        state.trustedValidation?.commands.map(({ command }, index) => ({
          id: `C${index + 1}`,
          command,
        })) ?? [];
      const assessment = {
        step,
        subject: step === 1 ? "Analyze evidence" : "Write summary",
        disposition: "CURRENT",
        evidence: [],
      };
      calls.push({
        phase: saved.activeTurn.phase,
        role: saved.activeTurn.role,
        step,
        request,
      });
      const override = await beforeTurn?.({ saved, request, calls, output });
      let structured;
      const properties = request.schema.properties;
      if (override !== undefined) structured = override;
      else if (saved.pipelineId === "plan-authoring") {
        if (state.workflowState === "CLARIFY")
          structured = { status: "READY", questions: [], criteria };
        else if (["ANALYZE", "DRAFT"].includes(state.workflowState))
          structured = { status: "DRAFT", plan, ...empty };
        else if (state.workflowState === "CHECK_AND_FIX")
          structured = { status: "UNCHANGED", plan: "", ...empty };
        else
          structured = {
            status:
              state.workflowState === "CLEAN_CONFIRM" ? "CLEAN" : "APPROVED",
            findings: [],
            ...empty,
          };
      } else if (saved.activeTurn.phase === "plan-context")
        structured = { stepAssessment: assessment };
      else if (
        properties.result?.anyOf?.some((branch) => branch.properties?.unitId)
      ) {
        const supplied = JSON.parse(
          /Applicability request \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
        );
        structured = {
          result: {
            status: "READY",
            unitId: supplied.unitId,
            assignments: checks.map(({ id }) => ({
              checkId: id,
              steps: supplied.steps.map(({ number }) => number),
            })),
            missingCommands: [],
            missingInfrastructure: [],
            capabilityRequirements: [],
            environmentBlockers: [],
          },
        };
      } else if (
        properties.result?.anyOf?.some(
          (branch) => branch.properties?.requiredChecks,
        )
      ) {
        structured = {
          result: {
            stepAssessment: assessment,
            summary:
              "Inspect the supplied evidence and agreed traceability criterion; any selected criterion checks remain required.",
            requiredChecks: checks,
            validationInfrastructure: infrastructure,
            capabilityRequirements: [],
            environmentBlockers: [],
          },
        };
      } else if (state.workflowState === "CLARIFY")
        structured = {
          status: "READY",
          questions: [],
          reason: "",
          stepAssessment: assessment,
          ...empty,
        };
      else if (state.workflowState === "BOOTSTRAP")
        structured = {
          status: "RESOLVED",
          summary:
            "The agreed criteria require traceability and explicit evidence gaps, with semantic review in the selected mode.",
          disagreement: "",
          reason: "",
          stepAssessment: assessment,
          ...empty,
        };
      else if (state.workflowState === "IMPLEMENT") {
        if (step === outputStep)
          await writeFile(
            output,
            "Conclusion: supplied evidence (source.md). Remote evidence unavailable.\n",
          );
        structured = {
          status: "COMPLETED",
          summary: "Produced the criterion-bound result.",
          customResult: result(step),
          reason: "",
          ...empty,
        };
      } else if (state.workflowState === "CHECK_AND_FIX")
        structured = {
          status: "UNCHANGED",
          summary: "All agreed criteria hold.",
          customResult: state.customCandidate,
          reason: "",
          ...empty,
        };
      else if (state.workflowState === "CLEAN_CONFIRM")
        structured = { status: "CLEAN", findings: [], ...empty };
      else if (state.workflowState === "REVIEW")
        structured = { status: "APPROVED", findings: [], ...empty };
      else if (state.workflowState === "FINALIZE")
        structured = {
          status: "PASS",
          summary: "Inspected the result against its criteria.",
          skillPath: state.finalizationGuidance.skillPath ?? "",
          requiredChecks: checks,
          validationInfrastructure: infrastructure,
          checks: checks.map(({ id, command }) => ({
            checkId: id,
            command,
            status: "NOT_RUN",
            evidence: ["Reserved for Runner execution."],
          })),
          issues: [],
          reason: "",
          ...empty,
        };
      else if (state.workflowState === "CONFIRM")
        structured = {
          status: mode === "lazy" ? "CLEAN" : "APPROVED",
          findings: [],
          finalizationFindingIds: [],
          validationChange: "UNCHANGED",
          validationEvidence: [],
          ...empty,
        };
      else assert.fail(`Unexpected state ${state.workflowState}`);
      if (properties.result && !Object.hasOwn(structured, "result")) {
        if (properties.customResult) {
          const { customResult, ...statusResult } = structured;
          structured = { result: statusResult, customResult };
        } else structured = { result: structured };
      }
      return {
        structured,
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : `child-${calls.length}`,
      };
    },
  };
  const trustedValidation = {
    failureEvidence: trustedValidationFailureEvidence,
    async preflight() {},
    async inspectRequirements() {
      return { status: "READY", blockers: [] };
    },
    async execute(request) {
      assert.ok(trusted, "Unexpected automatic coding check");
      if (!durable) {
        assert.equal(
          request.bindings.contentFingerprint,
          (await lightweight.snapshot()).contentFingerprint,
        );
        assert.equal(memoryRun.activeTurn, null);
      }
      trustedCalls.push(request);
      return {
        status: "PASS",
        commandIdentity: request.commandIdentity,
        exitCode: 0,
        signal: null,
        timedOut: false,
        evidence: ["The selected exact fixture vector passed."],
      };
    },
    ...trustedOverrides,
  };
  const runnerOptions = {
    adapters: { codex: adapter },
    runStore: store,
    ...(trusted ? { trustedValidation } : {}),
    ...(workspace === undefined ? {} : { workspace }),
    git: new Proxy(
      {},
      {
        get() {
          assert.fail("Custom execution invoked Git");
        },
      },
    ),
    clarifications: createClarificationService({ interactive: false }),
    loadConfiguration: async () =>
      parseRunnerConfiguration(
        JSON.stringify({
          schemaVersion: 1,
          defaultBackend: "codex",
          ...(trusted
            ? {
                trustedCommands: {
                  verify: {
                    command: "node verify-result.js",
                    executable: "node",
                    arguments: ["verify-result.js"],
                  },
                },
              }
            : {}),
          pipelines: {
            "plan-execution": {
              planKind: "custom",
              mode,
              finalization,
              ...(maxFixRoundsPerStep === undefined
                ? {}
                : { maxFixRoundsPerStep }),
              ...(trusted ? { trustedChecks: ["verify"] } : {}),
            },
            "plan-authoring": {
              planKind: "custom",
              mode,
              sourceReferences: [
                "source.md",
                "https://example.invalid/reference",
              ],
              outputPaths: outputDeclarations,
            },
          },
        }),
      ),
  };
  const openRunner = (runStore) =>
    createRunner({ ...runnerOptions, runStore: wrapRunStore(runStore) });
  const runner =
    durable || admit
      ? openRunner(
          durable && afterTransition
            ? {
                ...store,
                async transitionRun(...args) {
                  const saved = await store.transitionRun(...args);
                  await afterTransition(saved);
                  return saved;
                },
              }
            : store,
        )
      : null;
  if (author) {
    runId = authoringRunId = (
      await runner.create({
        pipelineId: "plan-authoring",
        projectPath,
        taskPath,
      })
    ).run.runId;
    const authored = await runner.resume({ runId });
    assert.equal(
      authored.run.pipelineState.workflowState,
      "DONE",
      JSON.stringify(authored.run.pause),
    );
    assert.equal(await readFile(join(taskPath, "plan.md"), "utf8"), plan);
    calls.length = 0;
  }
  const createdRun = runner
    ? (
        await runner.create({
          pipelineId: "plan-execution",
          projectPath,
          taskPath,
          executionOverrides,
        })
      ).run
    : await createdCustomRun({
        configuration: await runnerOptions.loadConfiguration(),
        projectPath,
        taskPath,
        stateRoot,
        plan,
        adapters: runnerOptions.adapters,
      });
  runId = createdRun.runId;
  if (!runner && missingOutputRoot) await mkdir(stateRoot, { mode: 0o700 });
  const workspaceService = createWorkspaceService();
  const { policy } = createdRun.workspace;
  // Mirror real capture: every entry under the workspace, with artifacts
  // filtered from entries but retained in the identity fingerprint.
  async function capture(path, entries = []) {
    let stat;
    try {
      stat = await lstat(path, { bigint: true });
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      return entries;
    }
    const entry = {
      path,
      kind: stat.isDirectory() ? "directory" : "file",
      mode: Number(stat.mode & 0o777n),
      size: stat.isDirectory() ? 0 : Number(stat.size),
      hash: stat.isDirectory() ? null : digest(await readFile(path, "utf8")),
      identity: {
        device: String(stat.dev),
        inode: String(stat.ino),
        mode: String(stat.mode),
      },
      ...(stat.isDirectory()
        ? {}
        : {
            modifiedNs: String(stat.mtimeNs),
            changedNs: String(stat.ctimeNs),
          }),
    };
    entries.push(entry);
    if (stat.isDirectory())
      for (const name of await readdir(path))
        await capture(join(path, name), entries);
    return entries;
  }
  async function snapshot({ allowedPaths = [] } = {}) {
    const entries = [
      ...(await capture(projectPath)),
      ...syntheticEntries(),
    ].sort((left, right) =>
      left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
    );
    return {
      schemaVersion: 1,
      projectPath,
      workspacePath: projectPath,
      outputPaths: policy.outputPaths,
      allowedPaths,
      entries: entries.filter(
        ({ path }) =>
          !allowedPaths.some(
            (root) => path === root || path.startsWith(`${root}/`),
          ),
      ),
      linkResolutions: [],
      contentFingerprint: digest(
        entries.map(({ path, kind, mode, size, hash }) => ({
          path,
          kind,
          mode,
          size,
          hash,
        })),
      ),
      identityFingerprint: digest(entries),
    };
  }
  const lightweight = {
    snapshot,
    async outputBaseline({ allowedPaths = [] } = {}) {
      const inspected = await snapshot({ allowedPaths });
      return {
        snapshot: inspected,
        baseline: {
          ...workspaceService.outputBaseline(inspected),
          allowedPaths,
          projectPath,
        },
      };
    },
    async assertUnchanged(before) {
      workspaceService.assertUnchanged({
        before,
        after: await snapshot({ allowedPaths: before.allowedPaths ?? [] }),
      });
    },
    inspectPath: workspaceService.inspectPath,
    inspectOutputDirectory: (path) => inspectOutputDirectory(fs, policy, path),
    async prepareOutputDirectory(intent) {
      if (missingOutputRoot) {
        if (!intent.before.exists) await mkdir(intent.path, { mode: 0o700 });
        const { before: prepared } = await lightweight.inspectOutputDirectory(
          intent.path,
        );
        await afterOutputPreparation?.({ output });
        return { prepared, run: memoryRun };
      }
      return { prepared: intent.before, run: memoryRun };
    },
  };
  const transition = async (patch, options = {}) => {
    if (options.expectedRevision !== undefined)
      assert.equal(options.expectedRevision, memoryRun.revision);
    memoryRun = structuredClone({
      ...memoryRun,
      ...patch,
      revision: memoryRun.revision + 1,
    });
    await afterTransition?.(memoryRun);
    return memoryRun;
  };
  const runtime = {
    finalization: {
      inspectFile: ({ path }) => inspectFinalizationFile({ path, projectPath }),
    },
    adapters: Object.fromEntries(
      Object.keys(createdRun.roles).map((role) => [
        role,
        {
          assertWorkspaceReady: ({ preparableOutputPaths }) =>
            assertOutputReady({
              access: "workspace-write",
              workspacePolicy: createdRun.workspace.policy,
              preparableOutputPaths,
            }),
          probe: async (options) =>
            options?.access
              ? adapter.probe(options)
              : {
                  version: "fixture",
                  structuredOutput: true,
                  readOnly: true,
                  declaredWorkspace: true,
                  remoteWriteBlocked: true,
                },
          run: adapter.run,
        },
      ]),
    ),
    clarifications: createClarificationService({ interactive: false }),
    workspace: lightweight,
    trustedValidation,
    async readInputs() {
      const entries = await Promise.all(
        Object.entries({
          task: "task.md",
          plan: "plan.md",
          taskClarifications: "clarifications.md",
          context: "context.md",
        }).map(async ([key, name]) => {
          const path = join(taskPath, name);
          try {
            const content = await readFile(path, "utf8");
            return [
              key,
              {
                path,
                content,
                hash: createHash("sha256").update(content).digest("hex"),
              },
            ];
          } catch (error) {
            if (error.code !== "ENOENT") throw error;
            return [key, null];
          }
        }),
      );
      return Object.fromEntries(entries);
    },
    transition,
    startAgentTurn: (
      activeTurn,
      { pipelineState, preparePipelineState } = {},
    ) => {
      pipelineState =
        preparePipelineState?.(
          pipelineState ?? memoryRun.pipelineState,
          memoryRun.revision,
        ) ?? pipelineState;
      return transition({
        ...(pipelineState === undefined ? {} : { pipelineState }),
        activeTurn,
      });
    },
    finishAgentTurn: () => transition({ activeTurn: null }),
    recordChildSession: (child) =>
      transition({
        sessionLineage: {
          ...memoryRun.sessionLineage,
          children: [...memoryRun.sessionLineage.children, child],
        },
      }),
    writeRunArtifact: async ({ path }) => join(root, "state", path),
  };
  if (!durable) memoryRun = structuredClone(createdRun);
  return {
    runner,
    store,
    runId,
    authoringRunId,
    calls,
    probes,
    trustedCalls,
    output,
    projectPath,
    repositoryPath,
    taskPath,
    plan,
    result,
    workspace: lightweight,
    get currentRun() {
      return memoryRun;
    },
    set currentRun(value) {
      memoryRun = value;
    },
    run: async ({ cold = false } = {}) => {
      if (durable) {
        const selectedRunner = cold
          ? openRunner(createRunStore({ stateRoot }))
          : runner;
        return selectedRunner.resume({ runId });
      }
      memoryRun = await runPlanExecution({ run: memoryRun, runtime });
      return { run: memoryRun };
    },
  };
}

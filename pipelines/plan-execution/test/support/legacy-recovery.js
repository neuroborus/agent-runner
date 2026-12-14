import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";

import {
  createClarificationService,
  createRunner,
  createRunStore,
  parseRunnerConfiguration,
} from "../../../../src/index.js";
import { isolateGitEnvironment } from "../../../../src/git/index.js";
import { planExecutionPipeline } from "../../src/index.js";
import {
  REPOSITORY_DISCOVERY_SCHEMA,
  APPLICABILITY_BATCH_SCHEMA,
  SINGLETON_APPLICABILITY_SCHEMA,
} from "../../src/bootstrap-unit-schemas.js";
import { SINGLETON_AFFIRMATION } from "../../src/bootstrap-units.js";
import * as schemas from "../../src/schemas.js";
import {
  bootstrapReady,
  checkAndFix,
  clarificationReady,
  cleanConfirmation,
  executeFile,
  finalizationPassed,
  implementationCompleted,
  reconciliationResolved,
  reviewApproved,
  reviewFindings,
  reviewRejected,
  cleanConfirmationFindings,
  resolution,
} from "./runtime.js";

export async function createLegacyRecoveryFixture(
  t,
  {
    mode = "lazy",
    pendingCorrection = true,
    steps = 2,
    format = false,
    source = false,
    onTransitionBoundary,
    onConfirmation,
    reuseFinalization = false,
    ignoredInfrastructure = false,
    trusted = false,
    pendingConfirmation = false,
    terminalOverride = false,
  } = {},
) {
  const root = await mkdtemp(
    join(tmpdir(), "agent-runner-legacy-confirmation-"),
  );
  t.after(() => rm(root, { recursive: true, force: true }));
  const projectPath = join(root, "project");
  const taskPath = join(root, "task");
  const stateRoot = join(root, "state");
  await Promise.all([mkdir(projectPath), mkdir(taskPath)]);
  const git = (...args) => executeFile("git", ["-C", projectPath, ...args]);
  await git("init", "-q");
  await git("config", "user.name", "Test");
  await git("config", "user.email", "test@example.com");
  await writeFile(join(projectPath, ".gitignore"), "LOCAL_ARTIFACTS/\n");
  await writeFile(
    join(projectPath, "package.json"),
    '{"scripts":{"test":"node --test"}}\n',
  );
  const infrastructure = ["package.json"];
  if (ignoredInfrastructure) {
    await mkdir(join(projectPath, "LOCAL_ARTIFACTS"));
    await writeFile(
      join(projectPath, "LOCAL_ARTIFACTS", "check-config.json"),
      "{}\n",
    );
    infrastructure.push("LOCAL_ARTIFACTS/check-config.json");
  }
  const checks = [
    { id: "C1", command: "npm test" },
    ...(trusted ? [{ id: "C2", command: "node --version" }] : []),
  ];
  await git("add", "-A");
  await git("commit", "-qm", "test: baseline");
  await writeFile(
    join(taskPath, "task.md"),
    "Implement the planned behavior.\n",
  );
  await writeFile(
    join(taskPath, "plan.md"),
    Array.from(
      { length: steps },
      (_, index) =>
        `## Commit ${index + 1}: feat(test): add behavior ${index + 1}\n\nImplement behavior ${index + 1}.`,
    ).join("\n\n"),
  );
  const calls = [];
  let legacyFailure = true;
  let providerFailures = 0;
  let changed = false;
  let terminalFindings = false;
  let trustedExecutions = 0;
  let invalidConfirmation = false;
  let evidenceRejections = 0;
  const adapter = {
    async probe() {
      return {
        version: "fake-1",
        structuredOutput: true,
        readOnly: true,
        autonomousWrite: true,
        gitMetadataWriteBlocked: true,
        workspaceWrite: true,
        localCommit: true,
        remoteWriteBlocked: true,
        nativeSessionContinuation: true,
        nativeSessionFork: true,
      };
    },
    async run(request) {
      const position = JSON.parse(
        /Runner-selected plan position[^\n]*\n([^\n]+)/u.exec(
          request.prompt,
        )?.[1] ?? "null",
      );
      const assessment = position && {
        step: position.step,
        subject: position.subject,
        disposition: "CURRENT",
        evidence: [],
      };
      if (request.schema === schemas.PLAN_CONTEXT_SCHEMA)
        return {
          structured: { stepAssessment: assessment },
          sessionId: request.session?.id ?? randomUUID(),
        };
      calls.push(request);
      const schema = request.schema;
      const step = Number(
        /Current planned commit:\n## Commit (\d+):/u.exec(request.prompt)?.[1],
      );
      if (request.access === "local-commit") {
        const options = { env: isolateGitEnvironment(process.env) };
        await executeFile("git", ["-C", projectPath, "add", "-A"], options);
        await executeFile(
          "git",
          ["-C", projectPath, "commit", "-qm", request.commit.message],
          options,
        );
        return {
          output: "committed",
          sessionId: request.session?.id ?? randomUUID(),
        };
      }
      let structured;
      if (schema === schemas.CLARIFICATION_SCHEMA)
        structured = clarificationReady();
      else if (schema === REPOSITORY_DISCOVERY_SCHEMA) {
        const ready = bootstrapReady("Role");
        structured = {
          result: {
            stepAssessment: ready.stepAssessment,
            summary: ready.summary,
            requiredChecks: checks,
            validationInfrastructure: infrastructure,
            capabilityRequirements: [],
            environmentBlockers: [],
          },
        };
      } else if (schema === SINGLETON_APPLICABILITY_SCHEMA) {
        const unit = JSON.parse(
          /Applicability request \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
        );
        structured = {
          result: {
            status: "READY",
            unitId: unit.unitId,
            catalogAffirmation: SINGLETON_AFFIRMATION,
          },
        };
      } else if (schema === APPLICABILITY_BATCH_SCHEMA) {
        const unit = JSON.parse(
          /Applicability request \(data\):\n([^\n]+)/u.exec(request.prompt)[1],
        );
        structured = {
          result: {
            status: "READY",
            unitId: unit.unitId,
            assignments: checks.map(({ id }) => ({
              checkId: id,
              steps: unit.steps.map(({ number }) => number),
            })),
            missingCommands: [],
            missingInfrastructure: [],
            capabilityRequirements: [],
            environmentBlockers: [],
          },
        };
      } else if (schema === schemas.BOOTSTRAP_RECONCILIATION_SCHEMA)
        structured = { result: reconciliationResolved() };
      else if (schema === schemas.IMPLEMENTATION_SCHEMA) {
        await writeFile(
          join(projectPath, `feature-${step}.js`),
          `export const value = ${step};\n`,
        );
        structured = { result: implementationCompleted() };
      } else if (schema === schemas.CHECK_AND_FIX_SCHEMA) {
        if (pendingCorrection && !changed && step === steps) {
          changed = true;
          await writeFile(
            join(projectPath, `feature-${steps}.js`),
            `export const fixed = ${steps};\n`,
          );
          structured = checkAndFix("CHANGED");
        } else structured = checkAndFix();
      } else if (
        schema === schemas.CANDIDATE_CLEAN_CONFIRM_SCHEMA ||
        schema === schemas.CANDIDATE_REVIEW_SCHEMA
      ) {
        const {
          validationChange,
          validationEvidence,
          finalizationFindingIds,
          ...candidate
        } =
          schema === schemas.CANDIDATE_CLEAN_CONFIRM_SCHEMA
            ? cleanConfirmation()
            : pendingCorrection && !changed && step === steps
              ? reviewFindings("R1")
              : reviewApproved();
        structured = candidate;
      } else if (schema === schemas.FINDING_RESOLUTION_SCHEMA) {
        changed = true;
        await writeFile(
          join(projectPath, `feature-${steps}.js`),
          `export const fixed = ${steps};\n`,
        );
        structured = { result: resolution({ id: "R1", decision: "FIX" }) };
      } else if (schema === schemas.FINALIZATION_SCHEMA) {
        if (format)
          await writeFile(
            join(projectPath, `feature-${step}.js`),
            `export const formatted = ${step};\n`,
          );
        structured = {
          ...finalizationPassed(""),
          requiredChecks: checks,
          validationInfrastructure: infrastructure,
          checks: checks.map(({ id, command }) => ({
            checkId: id,
            command,
            status: id === "C2" ? "NOT_RUN" : "PASS",
            evidence: ["Fixture check evidence."],
          })),
        };
      } else if (
        schema === schemas.REVIEW_SCHEMA ||
        schema === schemas.CLEAN_CONFIRM_SCHEMA
      ) {
        await onConfirmation?.(request);
        if (step === steps && terminalOverride && evidenceRejections < 3) {
          evidenceRejections += 1;
          structured = {
            ...reviewRejected("R1"),
            finalizationFindingIds: ["R1"],
          };
        } else if (
          step === steps &&
          pendingConfirmation &&
          !invalidConfirmation
        ) {
          invalidConfirmation = true;
          structured = { status: "INVALID" };
        } else if (step === steps && reuseFinalization && !terminalFindings) {
          terminalFindings = true;
          structured = cleanConfirmationFindings("R1");
        } else if (step === steps && (legacyFailure || providerFailures > 0)) {
          if (!legacyFailure) providerFailures -= 1;
          throw Object.assign(new Error("PRIVATE_LEGACY_PROVIDER_PAYLOAD"), {
            code: "ERR_CODEX_TURN_FAILED",
            diagnosticClass: "turn_other",
            recoverable: !legacyFailure,
          });
        } else
          structured =
            schema === schemas.REVIEW_SCHEMA
              ? reviewApproved()
              : cleanConfirmation();
      } else throw new Error("Unexpected fixture phase.");
      // Ordinary terminal Reviewer replies request no inventory change.
      if (
        schema === schemas.REVIEW_SCHEMA &&
        !Object.hasOwn(structured, "inventoryChangeRequest")
      )
        structured = { ...structured, inventoryChangeRequest: [] };
      if (
        (schema.properties?.result?.anyOf?.[0]?.properties ?? schema.properties)
          ?.stepAssessment
      )
        (structured.result ?? structured).stepAssessment = assessment;
      return {
        structured,
        output: "fixture result",
        sessionId:
          request.session?.mode === "continue"
            ? request.session.id
            : randomUUID(),
      };
    },
  };
  const openStore = (options = {}) => createRunStore({ stateRoot, ...options });
  const store = openStore({ onTransitionBoundary });
  const openRunner = (runStore = openStore(), services = {}) =>
    createRunner({
      adapters: { codex: adapter },
      runStore,
      clarifications: createClarificationService({ interactive: false }),
      loadConfiguration: async () =>
        parseRunnerConfiguration(
          JSON.stringify({
            schemaVersion: 1,
            defaultBackend: "codex",
            ...(trusted
              ? {
                  trustedCommands: {
                    "fixture-check": {
                      command: "node --version",
                      executable: "node",
                      arguments: ["--version"],
                    },
                  },
                  pipelines: {
                    "plan-execution": { trustedChecks: ["fixture-check"] },
                  },
                }
              : {}),
          }),
        ),
      ...(trusted
        ? {
            trustedValidation: {
              async inspectRequirements() {
                return { status: "READY", blockers: [] };
              },
              async preflight() {},
              async execute({ commandIdentity }) {
                trustedExecutions += 1;
                return {
                  status: "PASS",
                  commandIdentity,
                  exitCode: 0,
                  signal: null,
                  timedOut: false,
                  evidence: ["Runner fixture evidence."],
                };
              },
            },
          }
        : {}),
      ...services,
    });
  const runner = openRunner(store);
  const created = await runner.create({
    pipelineId: "plan-execution",
    projectPath,
    taskPath,
    roleOverrides: {},
    settingOverrides: { mode },
    ...(source
      ? { sourceSession: { backend: "codex", id: "legacy-source" } }
      : {}),
  });
  const runId = created.run.runId;
  let action;
  if (terminalOverride) {
    const { run } = await runner.resume({ runId });
    assert.equal(run.pause.reason, "finalization_evidence_rejected");
    action = { type: "override-finding", findingId: "R1" };
  }
  await assert.rejects(runner.resume({ runId, action }), {
    code: "ERR_CODEX_TURN_FAILED",
  });
  const failed = await store.loadRun(runId);
  assert.equal(failed.pipelineState.workflowState, "FAILED");
  legacyFailure = false;
  const directoryPath = await store.getRunDirectory(runId);
  return {
    calls,
    directoryPath,
    failed,
    git,
    mode,
    openRunner,
    openStore,
    get trustedExecutions() {
      return trustedExecutions;
    },
    projectPath,
    root,
    runId,
    runner,
    stateRoot,
    store,
    taskPath,
    failAgain(count = 1) {
      providerFailures = count;
    },
    async history() {
      return store.loadRunHistory(runId);
    },
    async rewrite(edit) {
      const history = structuredClone(await store.loadRunHistory(runId));
      await edit(history);
      await writeFile(
        join(directoryPath, "events.jsonl"),
        history.events.map((event) => JSON.stringify(event)).join("\n") + "\n",
      );
      await writeFile(
        join(directoryPath, "state.json"),
        JSON.stringify(history.events.at(-1).state) + "\n",
      );
    },
    async bytes() {
      return Promise.all(
        ["state.json", "events.jsonl", "progress.md"].map((name) =>
          readFile(join(directoryPath, name), "utf8"),
        ),
      );
    },
    async recoveryAction() {
      const { run } = await openRunner().status(runId);
      return planExecutionPipeline.projections.pause(run).nextActions;
    },
  };
}

// Downgrades remove transitions that only published fields absent in the old schema.
export function removeUnchangedEvents(events) {
  for (let index = events.length - 1; index > 0; index -= 1) {
    const comparable = ({ revision, updatedAt, ...state }) => state;
    if (
      events[index].activity === null &&
      isDeepStrictEqual(
        comparable(events[index - 1].state),
        comparable(events[index].state),
      )
    )
      events.splice(index, 1);
  }
  const attemptIds = new Map();
  events.forEach((event, index) => {
    event.revision = index + 1;
    event.state.revision = index + 1;
    if (event.state.observations != null) {
      event.state.observations = {
        ...event.state.observations,
        attempts: event.state.observations.attempts.map((attempt) => {
          if (!attemptIds.has(attempt.id))
            attemptIds.set(attempt.id, event.revision);
          return { ...attempt, id: attemptIds.get(attempt.id) };
        }),
      };
    }
  });
}

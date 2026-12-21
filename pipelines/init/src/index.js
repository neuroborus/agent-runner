import { join } from "node:path";

import { assertInit, within } from "./proposal.js";
import {
  assertInitRun,
  createInitState,
  INIT_MODES,
  assertInitCatalogTransition,
  matchesInitCatalogReservation,
} from "./workflow.js";
import { defaultExternalRoot } from "./inspection.js";
import {
  runInit,
  inspectInitWorkspace,
  recoverInitActions,
} from "./lifecycle.js";
import {
  initProjections,
  initStructuredInput,
  validateResumeAction,
} from "./projections.js";
import {
  initInspectionFailure,
  inspectInitOperation,
} from "./inspection-failure.js";

export { inspectInitSetup, selectInitPlacement } from "./inspection.js";
export { InitProposalError } from "./proposal.js";
export {
  publishIntegratedInit,
  publishExternalInit,
} from "./prerequisite-publication.js";
export {
  externalFinalizationContent,
  externalFinalizationPath,
} from "./external-policy.js";
export {
  integratedFinalizationContent,
  integratedFinalizationPath,
  integratedIgnoreContent,
  integratedIgnorePaths,
} from "./integrated-policy.js";
export {
  acceptInitEdit,
  acceptInitQuestionAppend,
  acceptInitResult,
  assertInitState,
  authorizeInitEdit,
  closeInitClarification,
  correctInitSelection,
  createInitState,
  prepareInitTurn,
} from "./workflow.js";
export { evaluateInitSelectors, summarizeSelectors } from "./selectors.js";

const ROLES = Object.freeze(["planner", "reviewer"]);
const LAZY_ROLES = Object.freeze(["planner"]);
export const initPipeline = Object.freeze({
  id: "init",
  quiescentCheckpoint: ({ pipelineState: state }) =>
    state.pendingEdit === null &&
    !state.questionAppendPending &&
    state.productDecision === null &&
    state.transcriptAppendHash === null &&
    (state.publication === null ||
      (state.publication.pending === null &&
        state.publication.prepared === true)) &&
    (state.guidanceIntent === null || state.guidanceReceipt !== null),
  stateVersion: 4,
  // Existing evidence and its binding algorithm remain authentic. Reinspection
  // follows the saved inspection version; migration grants no new allowance.
  migrations: Object.freeze({
    1: ({ pipelineState }) => structuredClone(pipelineState),
    2: ({ pipelineState }) => {
      assertInit(
        !Object.hasOwn(pipelineState, "correctiveFeedback"),
        "Legacy init cannot contain corrective feedback.",
      );
      return { ...structuredClone(pipelineState), correctiveFeedback: null };
    },
    // Legacy rounds stay unbound and legacy windows keep unknown baselines.
    3: ({ pipelineState }) => {
      assertInit(
        ["answerRound", "selectorBaseline", "selectorCorrection"].every(
          (key) => !Object.hasOwn(pipelineState, key),
        ),
        "Legacy init cannot contain selector provenance.",
      );
      return {
        ...structuredClone(pipelineState),
        answerRound: null,
        selectorBaseline: null,
        selectorCorrection: null,
      };
    },
  }),
  setup: true,
  inspectWorkspace: inspectInitWorkspace,
  recoverActions: recoverInitActions,
  inspectOperation: inspectInitOperation,
  inspectionFailure(run, cause, phase) {
    if (run.pause != null) {
      // Inspection retries retain submitted receipts. Blockers and operator
      // checkpoint restoration keep their original disposition.
      if (run.pause.reason === "operator_paused") return null;
      try {
        validateResumeAction(run, null);
      } catch {
        return null;
      }
    }
    return initInspectionFailure(run, cause, phase);
  },
  projections: initProjections,
  structuredInput: initStructuredInput,
  validateResumeAction,
  assertCatalogTransition: assertInitCatalogTransition,
  matchesCatalogReservation: matchesInitCatalogReservation,
  description:
    "Prepare reviewed integrated or external infrastructure without committing.",
  roles: ROLES,
  resolveActiveRoles: (settings) =>
    settings?.mode === "lazy" ? LAZY_ROLES : ROLES,
  roleAccess: Object.freeze({
    planner: Object.freeze(["read-only"]),
    reviewer: Object.freeze(["read-only"]),
  }),
  workspace: Object.freeze({ kind: "directory", lease: "exclusive" }),
  resolveWorkspace({
    projectPath,
    taskPath,
    settingOverrides = {},
    infrastructureRoot,
  }) {
    assertInit(
      !within(projectPath, taskPath),
      "Init needs external task artifacts before setup exists.",
    );
    return {
      kind: "directory",
      lease: "exclusive",
      artifactPaths: [join(taskPath, "clarifications.md")],
      infrastructurePaths: [
        ...new Set([
          ...(settingOverrides.placement === "external" &&
          (!infrastructureRoot || infrastructureRoot === projectPath)
            ? [defaultExternalRoot(projectPath)]
            : []),
          ...(infrastructureRoot && infrastructureRoot !== projectPath
            ? [infrastructureRoot]
            : []),
        ]),
      ],
    };
  },
  settings: Object.freeze({
    mode: Object.freeze({
      defaultValue: "independent",
      recommendedValue: "independent",
      values: INIT_MODES,
      validate: (value) => INIT_MODES.includes(value),
      errorMessage: "must be independent, lazy, or combined",
    }),
    placement: Object.freeze({
      defaultValue: null,
      option: "placement",
      values: Object.freeze(["integrated", "external"]),
      validate: (value) =>
        value === null || ["integrated", "external"].includes(value),
      errorMessage: "must be integrated or external",
    }),
    maxRevisionRounds: Object.freeze({
      defaultValue: 20,
      validate: (value) =>
        Number.isSafeInteger(value) && value > 0 && value <= 20,
      errorMessage: "must be an integer from 1 to 20",
    }),
  }),
  taskInputs: Object.freeze({
    task: Object.freeze({ filename: "task.md", optional: false }),
    context: Object.freeze({ filename: "context.md", optional: true }),
  }),
  runOptions: Object.freeze(["project", "task", "mode", "placement", ...ROLES]),
  requiredRunOptions: Object.freeze(["project", "task"]),
  workflow: Object.freeze({
    nonResumableStates: Object.freeze(["FAILED"]),
    createState: createInitState,
    run: runInit,
    validateRun: assertInitRun,
  }),
});

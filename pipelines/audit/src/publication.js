import { join } from "node:path";

import {
  AuditWorkflowError,
  hasIdentityOverlap,
  same,
} from "./discovery-contract.js";
import {
  publicationContent,
  reportPaths,
  samePublicationProjection,
} from "./publication-contract.js";
import { validateResumeAction } from "./projections.js";
import {
  assertAuditRun,
  AUDIT_IDENTITY_CONFLICT,
} from "./verification-contract.js";
import { runAuditDiscovery } from "./workflow.js";

const RENDERING_CHANGED = "ERR_AUDIT_REPORT_RENDERING_CHANGED";

function renderingChanged(state, binding) {
  const { pending, published } = state.publication;
  if (pending !== null || published === null) return false;
  binding ??= publicationContent(state).binding;
  return (
    samePublicationProjection(published, binding) &&
    published.contentHash !== binding.contentHash
  );
}

function publicationPause(run, reason, code) {
  const state = run.pipelineState;
  return {
    pipelineState: { ...state, workflowState: "WAITING_FOR_USER" },
    pause: {
      reason,
      resumeState:
        state.workflowState === "WAITING_FOR_USER"
          ? (run.pause?.resumeState ?? null)
          : state.workflowState,
      code,
    },
  };
}

/** Refuse an unreproducible receipt using durable state alone. */
export function renderingResumePause(run) {
  const state = run.pipelineState;
  // Saved state before audit version 4 has no publication evidence to refuse.
  if (
    state.publication === undefined ||
    state.report === null ||
    ["FAILED", "CANCELED"].includes(state.workflowState) ||
    !renderingChanged(state)
  )
    return null;
  return publicationPause(
    run,
    "audit_report_rendering_changed",
    RENDERING_CHANGED,
  );
}

/** Persist intent before Runner publication; recover it before any further discovery. */
export async function runAudit({ run, runtime, operatorStop = false }) {
  assertAuditRun(run);
  if (operatorStop) return runAuditDiscovery({ run, runtime, operatorStop });
  let current = run;
  let settlingRace = false;
  const [path, temporaryPath] = reportPaths(run.taskPath);
  const save = async (patch, options) => {
    current = await runtime.transition(patch, options);
    return current;
  };
  function requireBinding(
    condition,
    message,
    code = "ERR_AUDIT_REPORT_CHANGED",
  ) {
    if (!condition) throw new AuditWorkflowError(message, code);
  }
  async function inspectBindings() {
    const state = current.pipelineState;
    await runtime.workspace.assertUnchanged(state.repositoryBaseline);
    const inputs = await runtime.readInputs({ taskPath: run.taskPath });
    const clarification = await runtime.clarifications.inspectTranscript({
      artifactRoot: run.taskPath,
      transcriptPath: join(run.taskPath, "clarifications.md"),
    });
    requireBinding(
      inputs.task.hash === current.hashes.task &&
        (inputs.context?.hash ?? null) === current.hashes.context &&
        clarification.hash === current.hashes.clarifications,
      "Audit publication requires unchanged frozen inputs.",
      "ERR_AUDIT_INPUT_CHANGED",
    );
  }
  async function proveBaseline(prior, pending) {
    const expected = prior?.contentHash ?? null;
    const inspected = await runtime.workspace.reportArtifact(
      {
        path,
        temporaryPath,
        expectedHash: expected,
        intendedHash: pending?.contentHash,
      },
      { inspectOnly: true },
    );
    requireBinding(
      inspected.path === path && inspected.contentHash === expected,
      "Report destination does not match the last verified publication.",
    );
  }
  async function publish({ recovery = false } = {}) {
    const state = current.pipelineState;
    if (
      state.report === null ||
      ["FAILED", "CANCELED"].includes(state.workflowState)
    )
      return;
    const overlap = hasIdentityOverlap(state);
    if (!recovery && overlap) return;
    const { content, binding } = publicationContent(state);
    const { pending, published: prior, temporary } = state.publication;
    const alreadyPublished = same(prior, binding);
    // The same accepted projection must reproduce its published bytes; a new
    // rendering is a runtime incompatibility, never a fresh publication.
    requireBinding(
      !renderingChanged(state, binding),
      "Audit report rendering changed for an unchanged projection.",
      RENDERING_CHANGED,
    );
    await inspectBindings();
    if (recovery && pending !== null && temporary === null) {
      // No allocation was journaled. Retire only intent, even if its bytes are
      // already at the baseline. Further work uses the last verified receipt.
      await proveBaseline(prior, pending);
      await inspectBindings();
      await save({
        pipelineState: {
          ...state,
          publication: { ...state.publication, pending: null },
        },
      });
      return;
    }
    if (pending === null && (alreadyPublished || overlap)) {
      await proveBaseline(prior, null);
      return;
    }
    if (pending === null)
      await save({
        pipelineState: {
          ...state,
          publication: { ...state.publication, pending: binding },
        },
      });
    const result = await runtime.workspace.reportArtifact(
      {
        path,
        temporaryPath,
        content,
        expectedHash: state.publication.published?.contentHash ?? null,
      },
      {
        temporary: current.pipelineState.publication.temporary,
        recordTemporary: async (temporary) =>
          save({
            pipelineState: {
              ...current.pipelineState,
              publication: { ...current.pipelineState.publication, temporary },
            },
          }),
      },
    );
    requireBinding(
      result.path === path && result.contentHash === binding.contentHash,
      "Audit publication readback differs.",
    );
    await inspectBindings();
    await save({
      pipelineState: {
        ...current.pipelineState,
        publication: { pending: null, published: binding, temporary: null },
      },
    });
  }
  try {
    if (run.pipelineState.workflowState === "WAITING_FOR_USER") {
      try {
        validateResumeAction(run, null);
      } catch {
        return run;
      }
    }
    if (
      run.workspace?.policy &&
      ![path, temporaryPath].every((artifact) =>
        run.workspace.policy.artifactPaths.includes(artifact),
      )
    )
      throw new AuditWorkflowError(
        "Legacy audit lacks frozen report artifact bindings.",
        "ERR_AUDIT_REPORT_BINDING_REQUIRED",
      );
    // Settle pending publication before a subsequent pass changes its ledger.
    await publish({ recovery: true });
    const state = current.pipelineState;
    if (state.workflowState === "DONE") return current;
    if (
      state.workflowState === "DISCOVERY_CLEAN" &&
      hasIdentityOverlap(state)
    ) {
      // A combined successor has already closed the discovery gate. Other
      // modes can reopen discovery only within the original run-wide budget.
      const combined = state.settings.mode === "combined";
      if (combined || state.history.length >= state.settings.maxDiscoveryPasses)
        return save(
          {
            pipelineState: { ...state, workflowState: "WAITING_FOR_USER" },
            pause: {
              reason: combined
                ? AUDIT_IDENTITY_CONFLICT
                : "discovery_limit_reached",
              resumeState: "DISCOVERY_CLEAN",
            },
          },
          combined ? { validate: assertAuditRun } : undefined,
        );
      await save({ pipelineState: { ...state, workflowState: "DISCOVER" } });
    }
    current = await runAuditDiscovery({
      run: current,
      runtime: {
        ...runtime,
        finishAgentTurn: async (turn, options) => {
          settlingRace = options?.patch !== undefined;
          current = await runtime.finishAgentTurn(turn, options);
          settlingRace = false;
          return current;
        },
        transition: async (patch, options) => {
          settlingRace = Object.hasOwn(patch.pause ?? {}, "auditSnapshotRace");
          await save(patch, options);
          settlingRace = false;
          // Editor windows retain the last accepted projection without writes.
          const state = current.pipelineState;
          if (
            state.report !== null &&
            state.workflowState !== "WAITING_FOR_USER" &&
            !hasIdentityOverlap(state) &&
            !same(
              publicationContent(state).binding,
              state.publication.published,
            )
          )
            await publish();
          return current;
        },
      },
    });
    if (
      current.pipelineState.workflowState === "DISCOVERY_CLEAN" &&
      !hasIdentityOverlap(current.pipelineState)
    ) {
      await publish();
      await save({
        pipelineState: { ...current.pipelineState, workflowState: "DONE" },
        pause: null,
      });
    }
    return current;
  } catch (cause) {
    if (settlingRace) throw cause;
    const reason = {
      ERR_AUDIT_REPORT_CHANGED: "audit_report_changed",
      ERR_WORKSPACE_REPORT_CHANGED: "audit_report_changed",
      [RENDERING_CHANGED]: "audit_report_rendering_changed",
      ERR_WORKSPACE_REPORT_TEMPORARY_CONFLICT:
        "audit_report_temporary_conflict",
      ERR_AUDIT_REPORT_BINDING_REQUIRED: "audit_report_binding_required",
      ERR_AUDIT_INPUT_CHANGED: "input_changed",
      ERR_WORKSPACE_DRIFT: "workspace_changed",
    }[cause?.code];
    if (!reason) throw cause;
    return save(publicationPause(current, reason, cause.code));
  }
}

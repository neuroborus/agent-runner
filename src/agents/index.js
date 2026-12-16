import { ownershipDiagnosticFrom } from "../platform/index.js";
import {
  ADAPTER_FAILURE_CLASS,
  deriveEffectStarted,
  deriveLaunchRecovery,
  normalizeFailureRecord,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "./adapter-contract.js";
import { PROVIDER_REGISTRY } from "./registry.js";

const ERROR_CODE_PATTERN = /^[A-Z0-9_]{1,64}$/u;
const FAILURE_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;

// Compose only fixed text, a validated code, and a validated failure class.
function boundaryMessage(code, failureClass) {
  if (code === undefined) return "Agent backend turn failed.";
  return failureClass === ADAPTER_FAILURE_CLASS ||
    typeof failureClass !== "string" ||
    !FAILURE_CLASS_PATTERN.test(failureClass)
    ? `Agent backend turn failed: ${code}.`
    : `Agent backend turn failed: ${code} (${failureClass}).`;
}

export class AgentBoundaryError extends Error {
  constructor(cause, failure) {
    const code =
      typeof cause?.code === "string" && ERROR_CODE_PATTERN.test(cause.code)
        ? cause.code
        : undefined;
    super(boundaryMessage(code, failure.failureClass));
    this.name = "AgentBoundaryError";
    this.failure = failure;
    this.ownershipDiagnostic = ownershipDiagnosticFrom(cause);
    if (code !== undefined) this.code = code;
    this.ambiguous = failure.outcome === "ambiguous";
    this.recoverable = failure.retry === "transient";
    const effectStarted = deriveEffectStarted(failure);
    if (effectStarted !== undefined) this.effectStarted = effectStarted;
    const launchRecovery = deriveLaunchRecovery(failure);
    if (launchRecovery !== undefined) this.launchRecovery = launchRecovery;
    if (cause?.failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS) {
      this.failureClass = STRUCTURED_OUTPUT_FAILURE_CLASS;
    }
    if (failure.failureClass !== ADAPTER_FAILURE_CLASS) {
      this.diagnosticClass = failure.failureClass;
    }
  }
}

export function normalizeAdapterFailure(
  backend,
  cause,
  providers = PROVIDER_REGISTRY,
) {
  if (cause instanceof AgentBoundaryError) {
    return cause;
  }
  const failure =
    providers.classifyFailure(backend, cause) ??
    normalizeFailureRecord({
      failureClass: ADAPTER_FAILURE_CLASS,
      checkpoint: "turn",
      outcome: "rejected",
      effect: "possible",
      retry: "terminal",
    });
  return new AgentBoundaryError(cause, failure);
}

export function isAdapterDiagnosticClass(value, providers = PROVIDER_REGISTRY) {
  return providers.isDiagnosticClass(value);
}

// Recovery needs the bounded loss classification without native process facts.
export function normalizeNativeTurnLoss(
  backend,
  value,
  providers = PROVIDER_REGISTRY,
) {
  const failureClass = value?.failureClass;
  if (!providers.isNativeLossClass(backend, failureClass)) return null;
  const { checkpoint, outcome, effect, retry } = normalizeFailureRecord(value, [
    failureClass,
  ]);
  return checkpoint === "turn" &&
    outcome === "ambiguous" &&
    effect === "possible" &&
    retry === "terminal"
    ? { failureClass, checkpoint, outcome, effect, retry }
    : null;
}

// This diagnosis authorizes no retry without the pipeline's custody proof.
export function reviewTransportDiagnostic(backend, cause) {
  if (
    !(cause instanceof AgentBoundaryError) ||
    cause.ownershipDiagnostic !== null ||
    cause.executionResourceRetained === true ||
    cause.recoverable ||
    cause.launchRecovery !== undefined ||
    cause.disposition !== undefined ||
    cause.failureClass !== undefined
  )
    return null;
  try {
    const failure = normalizeNativeTurnLoss(backend, cause.failure);
    if (
      failure === null ||
      cause.failure.disposition !== undefined ||
      !PROVIDER_REGISTRY.isReviewTransportLoss(
        backend,
        cause.code,
        failure.failureClass,
      )
    )
      return null;
    return { code: cause.code, diagnosticClass: failure.failureClass };
  } catch {
    return null;
  }
}

// Only an actual normalized turn failure can supply a durable diagnosis.
export function terminalAdapterDiagnostic(
  cause,
  providers = PROVIDER_REGISTRY,
) {
  if (!(cause instanceof AgentBoundaryError)) return null;
  const failure = normalizeFailureRecord(cause.failure, [
    ...new Set(
      providers.list().flatMap(({ failures }) => [...failures.classes]),
    ),
  ]);
  if (failure.retry !== "terminal" || failure.disposition !== undefined)
    return null;
  return {
    code:
      typeof cause.code === "string" && ERROR_CODE_PATTERN.test(cause.code)
        ? cause.code
        : "ERR_AGENT_FAILED",
    ...(failure.failureClass === ADAPTER_FAILURE_CLASS
      ? {}
      : { diagnosticClass: failure.failureClass }),
  };
}

export {
  CLAUDE_BACKEND_ID,
  CLAUDE_FAILURE_CLASSES,
  CLAUDE_STORAGE_IDENTITY,
  ClaudeAdapterError,
  classifyClaudeFailure,
  createClaudeAdapter,
} from "./claude/index.js";
export {
  CODEX_APP_SERVER_PROCESS,
  CODEX_BACKEND_ID,
  CODEX_FAILURE_CLASSES,
  CodexAdapterError,
  classifyCodexFailure,
  createCodexAdapter,
} from "./codex/index.js";
export {
  ADAPTER_FAILURE_CLASS,
  AUTHENTICATION_REQUIRED_DISPOSITION,
  AVAILABILITY_REASONS,
  CATALOG_VALIDATED_MODEL,
  clientAttributionFingerprint,
  createCapabilityProof,
  DEFAULT_CLIENT_ATTRIBUTION,
  deriveEffectStarted,
  deriveLaunchRecovery,
  EFFECT_EVIDENCE,
  EFFORT_DIAGNOSTIC_CLASS,
  FAILURE_DISPOSITIONS,
  LAUNCH_CHECKPOINTS,
  LAUNCH_OUTCOMES,
  LAUNCH_RECOVERY_CHECKPOINTS,
  MODEL_CATALOG_INVALID_DIAGNOSTIC,
  MODEL_UNAVAILABLE_DIAGNOSTIC,
  normalizeClientAttribution,
  normalizeSessionNamingContext,
  normalizeSessionNamingDiagnostic,
  normalizeFailureRecord,
  OUTPUT_EXHAUSTED_DISPOSITION,
  PROVIDER_NEUTRAL_LAUNCH_FAILURE_CLASSES,
  RETRY_ELIGIBILITY,
  SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "./adapter-contract.js";
export {
  createProviderRegistry,
  PROVIDER_REGISTRY,
  ProviderRegistryError,
} from "./registry.js";

export const BACKEND_IDS = PROVIDER_REGISTRY.ids;

export {
  COMMAND_REFUSAL_STAGES,
  normalizeProviderObservation,
  normalizeTrueCommandReceipt,
} from "./observations.js";

export { CODEX_STORAGE_IDENTITY } from "./codex/index.js";

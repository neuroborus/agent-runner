import { execFile as executeFileCallback } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";

import {
  executeOwnedProcess,
  ownedArgumentCapacity,
  ownedArgumentVectorBytes,
  ownershipDiagnosticFrom,
} from "../../platform/index.js";
import { isolateGitEnvironment } from "../../git/index.js";
import { canReadFiles } from "../file-access.js";
import {
  ADAPTER_FAILURE_CLASS,
  createAdapterContract,
  DEFAULT_CLIENT_ATTRIBUTION,
  deepFreeze,
  EFFORT_DIAGNOSTIC_CLASS,
  isDefaultClientAttribution,
  isEnvironment,
  isRecord,
  sessionName,
  SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
  STRUCTURED_OUTPUT_FAILURE_CLASS,
} from "../adapter-contract.js";
import { allocateClaudeStorage } from "./storage.js";
import { environmentError } from "./storage-tree.js";
import { claudeAvailabilityReason } from "./availability.js";
import {
  CLAUDE_COMMAND_LAUNCHER_TOKEN,
  CLAUDE_COMMAND_SHELL_PROOF,
  canReadClaudeFiles,
  claudeCommandLauncherSettings,
  createClaudeCommandLauncher,
} from "./command-launcher.js";
import {
  executeClaudeLocalCommit,
  probeClaudeLocalCommit,
} from "./local-commit.js";
import { probeClaudeIsolationPolicies } from "./native-sandbox.js";
import { createClaudeSeccompFilter } from "./seccomp-filter.js";
import {
  CLAUDE_PERMISSION_REASON_CODES,
  CLAUDE_PROTOCOL_DIAGNOSTICS,
  createClaudeStream,
  isClaudeIdentifier,
} from "./stream.js";
import { createClaudeObservations } from "./observations.js";
import {
  assertDirectoryOutputSupport,
  directoryPolicyError,
  prepareDirectoryPolicy,
} from "./directory-policy.js";

export const CLAUDE_BACKEND_ID = "claude";

export function assertClaudeWorkspaceReady(request) {
  return assertDirectoryOutputSupport(request, ClaudeAdapterError);
}

const executeFileAsync = promisify(executeFileCallback);
const BUBBLEWRAP_BINARY = "bwrap";
const SOCAT_BINARY = "socat";
const MINIMUM_CLAUDE_VERSION = Object.freeze([2, 1, 233]);
const MAX_ARGUMENT_BYTES = 128 * 1024 - 1;
const MAX_PROCESS_OUTPUT_BYTES = 64 * 1024 * 1024;
const MAX_DIAGNOSTIC_INPUT_LENGTH = 4_096;
// Each class names only a matched closed native reason code.
const PERMISSION_REASON_CLASSES = Object.freeze(
  Object.fromEntries(
    CLAUDE_PERMISSION_REASON_CODES.map((code) => [
      code,
      `permission_reason_${code}`,
    ]),
  ),
);
const CLAUDE_DIAGNOSTIC_CLASSES = new Set([
  EFFORT_DIAGNOSTIC_CLASS,
  SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
  "isolation_workspace_policy",
  "output_root_missing",
  "authentication_unavailable",
  "backend_unavailable",
  "capability_unavailable",
  "commit_readiness_declined",
  "commit_readiness_extra_fields",
  "commit_readiness_not_boolean",
  "commit_readiness_not_object",
  "configuration_unavailable",
  "continuation_session_unavailable",
  "context_exhausted",
  "environment_preparation",
  "environment_cleanup",
  "permission_bash_required_check",
  "permission_bash_unclassified",
  "permission_capability",
  "permission_forbidden_operation",
  "permission_tool_unexposed",
  "permission_unclassified",
  ...Object.values(PERMISSION_REASON_CLASSES),
  // Legacy persisted diagnostic; no longer emitted by the stream parser.
  "protocol_record_after_result",
  "provider_unavailable",
  "read_only_execution_failed",
  "read_only_process_failed",
  "source_session_unavailable",
  "usage_limit",
  "writable_process_ambiguous",
  ...Object.values(CLAUDE_PROTOCOL_DIAGNOSTICS),
]);
export const CLAUDE_FAILURE_CLASSES = Object.freeze([
  ...CLAUDE_DIAGNOSTIC_CLASSES,
]);
const RECOVERABLE_CLAUDE_DIAGNOSTIC_CLASSES = new Set([
  "backend_unavailable",
  "capability_unavailable",
  "configuration_unavailable",
  "continuation_session_unavailable",
  "context_exhausted",
  "environment_preparation",
  "environment_cleanup",
  "permission_capability",
  "provider_unavailable",
  "read_only_execution_failed",
  "read_only_process_failed",
  "usage_limit",
]);
const DECIMAL_CONTEXT_SIZE_PATTERN = /^[1-9][0-9]*$/u;
const MINIMUM_CONTEXT_SIZE = 100_000n;
const MAXIMUM_CONTEXT_SIZE = 1_000_000n;
const SESSION_ID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const REQUIRED_HELP_FLAGS = Object.freeze([
  "--add-dir",
  "--append-system-prompt",
  "--autocompact",
  "--fork-session",
  "--json-schema",
  "--include-partial-messages",
  "--mcp-config",
  "--model",
  "--no-chrome",
  "--output-format",
  "--permission-mode",
  "--print",
  "--prompt-suggestions",
  "--resume",
  "--safe-mode",
  "--settings",
  "--strict-mcp-config",
  "--tools",
  "--verbose",
]);
const LOCAL_COMMIT_OUTPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: Object.freeze({
    ready: Object.freeze({ type: "boolean" }),
  }),
  required: Object.freeze(["ready"]),
  additionalProperties: false,
});
const BASE_OPTIONS = Object.freeze([
  "--output-format",
  "stream-json",
  "--verbose",
  "--include-partial-messages",
  "--prompt-suggestions",
  "false",
  "--safe-mode",
  "--no-chrome",
  "--strict-mcp-config",
  "--mcp-config",
  '{"mcpServers":{}}',
]);
const READ_ONLY_TOOLS = "Bash,Read,Glob,Grep";
const WORKSPACE_TOOLS = "Bash,Read,Edit,Write,Glob,Grep";
const COMMON_DENY_POLICY = Object.freeze([
  "Agent",
  "Task",
  "WebFetch",
  "WebSearch",
]);
// Claude resolves single-slash rules against the native startup directory, so
// file-tool denials bind each canonical protected path in its absolute form.
const PROTECTED_DIRECTORY_EDIT_DENIALS = Object.freeze([
  "Edit(//<protected-directory>)",
  "Edit(//<protected-directory>/**)",
]);
// Directory turns keep these denials; Git turns rely on the proved sandbox.
const DIRECTORY_DENY_POLICY = Object.freeze([
  ...COMMON_DENY_POLICY,
  "Bash(git add *)",
  "Bash(git branch *)",
  "Bash(git checkout *)",
  "Bash(git cherry-pick *)",
  "Bash(git clean *)",
  "Bash(git commit *)",
  "Bash(git merge *)",
  "Bash(git push *)",
  "Bash(git rebase *)",
  "Bash(git remote *)",
  "Bash(git reset *)",
  "Bash(git restore *)",
  "Bash(git revert *)",
  "Bash(git stash *)",
  "Bash(git switch *)",
  "Bash(git tag *)",
  "Bash(gh *)",
  "Bash(glab *)",
]);
const READ_ONLY_ACCESS = Object.freeze({
  autoAllowBashIfSandboxed: true,
  deny: COMMON_DENY_POLICY,
  permissionMode: "auto",
  tools: READ_ONLY_TOOLS,
});
const WORKSPACE_ACCESS = Object.freeze({
  autoAllowBashIfSandboxed: true,
  deny: COMMON_DENY_POLICY,
  permissionMode: "auto",
  tools: WORKSPACE_TOOLS,
});
const SYSTEM_INSTRUCTIONS =
  "Operate only inside the requested repository. Read and follow its agent " +
  "instructions and relevant SKILL.md files directly. Do not stage, restore, " +
  "or mutate Git state; perform remote writes; change Git remotes; create " +
  "commits; or ask for native permission approval. Use only the exposed tools.";
const COMPACTION_PREFIX =
  "Compact the existing Claude session context, preserving decisions and " +
  "valid progress. Then complete this durable request from the observed " +
  "current workspace without repeating completed work.";
const RECOVERY_PREFIX =
  "The previous Claude session could not continue. Reconstruct context from " +
  "this durable request and the observed current workspace. Preserve valid " +
  "progress and do not repeat completed work.";
const CONTEXT_ERROR_PATTERN =
  /(?:context(?:[_ -]window)?[^\n]{0,80}(?:exceed|full|limit)|prompt is too long)/iu;
const USAGE_LIMIT_ERROR_PATTERN =
  /(?:rate[_ -]?limit|(?:usage|spend(?:ing)?|credit)[_ -]?limit[^\n]{0,80}(?:exceed|exhaust|reach)|quota[^\n]{0,80}(?:exceed|exhaust|reach)|(?:exceed|exhaust|reach)[^\n]{0,80}(?:quota|(?:usage|spend(?:ing)?|credit)[_ -]?limit)|credits?[^\n]{0,80}(?:deplet|exhaust)|insufficient credits?|credit balance[^\n]{0,80}(?:deplet|exhaust|low)|out of credits?|you(?:'ve| have) hit (?:your|the) limit)/iu;
const AUTHENTICATION_ERROR_PATTERN =
  /(?:authentication[_ -](?:error|failed|required)|not authenticated|unauthenticated|unauthorized|invalid (?:api[_ -]?)?key|(?:api[_ -]?)?key[^\n]{0,80}(?:invalid|expired|revoked)|(?:oauth|access|auth|refresh) token[^\n]{0,80}(?:invalid|expired|revoked)|(?:log|sign) ?in required|please (?:log|sign) ?in|\b401\b)/iu;
const PROFILE_ERROR_PATTERN =
  /(?:(?:profile|configuration|config(?:uration)? directory)[^\n]{0,80}(?:not found|does not exist|cannot (?:be )?load|missing|unavailable|invalid|inaccessible|permission denied)|CLAUDE_CONFIG_DIR[^\n]{0,80}(?:not found|does not exist|missing|invalid|inaccessible))/iu;
const PROVIDER_ERROR_PATTERN =
  /(?:(?:provider|service|api|connection)[^\n]{0,80}(?:unavailable|overload|error|failed|refused|timed? ?out|unreachable)|(?:Anthropic|Claude)[^\n]{0,80}(?:network|connection)[^\n]{0,80}(?:unavailable|failed|refused|timed? ?out|unreachable)|overloaded[_ -]?error|unable to connect to (?:Anthropic|Claude)[^\n]*services?|internal server error|bad gateway|service unavailable|gateway timeout|\b5\d\d\b)/iu;
const SESSION_ERROR_PATTERN =
  /(?:no conversation found|(?:conversation|session)[^\n]{0,80}(?:not found|does not exist|expired|unavailable|cannot|could not|invalid))/iu;
const MODEL_ERROR_PATTERN =
  /(?:model)[^\n]{0,80}(?:not found|unavailable|invalid|unsupported|access)/iu;
const AUTO_ERROR_PATTERN =
  /(?:auto mode|permission mode[^\n]*auto)[^\n]{0,80}(?:unavailable|disabled|unsupported|invalid)/iu;
const PERMISSION_MODE_FALLBACK_PATTERN =
  /permission mode forced to (?:default|manual)/iu;
const BACKEND_ERROR_PATTERN =
  /(?:backend|runtime|turn setup)[^\n]{0,80}(?:unavailable|failed|error|timed? ?out)|failed to (?:initialize|start) (?:the )?(?:backend|runtime|turn)/iu;
const CAPABILITY_ERROR_PATTERN =
  /(?:(?:permission|safe|plan|auto) mode|sandbox|capabilit(?:y|ies))[^\n]{0,80}(?:unavailable|disabled|unsupported|invalid|failed)/iu;
const CONFIGURATION_ERROR_PATTERN =
  /(?:configuration|config(?:uration)? directory|profile|model)[^\n]{0,80}(?:not found|does not exist|cannot (?:be )?load|missing|unavailable|invalid|inaccessible|permission denied|unsupported)/iu;
const EFFORT_ERROR_PATTERN =
  /\beffort\b[^\n]{0,160}(?:not supported|unsupported|invalid|not available|only supported|must be|not allowed)|(?:unsupported|invalid|unknown|does not support)[^\n]{0,160}\beffort\b/iu;
const NAMING_ERROR_PATTERN =
  /^(?:error: )?(?:unknown option ['"]--name['"]|option ['"](?:-n, )?--name <name>['"] argument missing|(?:failed|unable) to (?:set|save) (?:the )?session name(?:[.:]|$))/imu;
const SAFE_BASH_INSPECTION_PATTERNS = Object.freeze([
  /^git status(?: (?:-s|-b|-sb|-bs|--short|--branch|--porcelain(?:=v[12])?|--untracked-files=(?:no|normal|all)|--ignored(?:=(?:traditional|matching|no))?|--no-ahead-behind))*$/u,
  /^git rev-parse (?:--git-dir|--show-toplevel|--is-inside-work-tree|--verify HEAD|HEAD)$/u,
  /^git diff (?:--check|--check HEAD|--cached --check|--staged --check)$/u,
  /^git remote(?: -v)?$/u,
]);
const PERMISSION_DIAGNOSTIC_PRECEDENCE = Object.freeze([
  "permission_tool_unexposed",
  "permission_bash_unclassified",
  "permission_unclassified",
  ...Object.values(PERMISSION_REASON_CLASSES),
  "permission_bash_required_check",
]);
const ERROR_RESULT_SUBTYPES = new Set([
  "error_during_execution",
  "error_max_budget_usd",
  "error_max_structured_output_retries",
  "error_max_turns",
]);
const STRUCTURED_OUTPUT_TERMINAL_REASONS = new Set([
  "structured_output_retry_exhausted",
]);
const IGNORED_CONTROL_ENVIRONMENT = new Set([
  "ARGV0",
  CLAUDE_COMMAND_LAUNCHER_TOKEN,
  "CLAUDE_AUTO_BACKGROUND_TASKS",
  "CLAUDE_CODE_AUTO_CONNECT_IDE",
  "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
  "CLAUDE_CODE_DEBUG_LOGS_DIR",
  "CLAUDE_CODE_ENABLE_TELEMETRY",
  "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
  "CLAUDE_CODE_RESUME_INTERRUPTED_TURN",
  "CLAUDE_CODE_SAFE_MODE",
  "CLAUDE_CODE_SIMPLE",
  "CLAUDE_CODE_SKIP_PROMPT_HISTORY",
  "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
  "CLAUDE_ENV_FILE",
  "DEBUG",
  "DISABLE_AUTO_COMPACT",
  "DISABLE_COMPACT",
]);

let buildClaudeFailure;

function claudeFailureRecord(cause) {
  const diagnosticClass = CLAUDE_DIAGNOSTIC_CLASSES.has(cause?.diagnosticClass)
    ? cause.diagnosticClass
    : undefined;
  const ambiguous = cause?.ambiguous === true;
  const checkpoint =
    (cause instanceof ClaudeAdapterError &&
      typeof cause.effectStarted === "boolean") ||
    (typeof cause?.code === "string" && cause.code.includes("LOCAL_COMMIT"))
      ? "commit"
      : "turn";
  const effect =
    ambiguous && cause?.effectStarted === false
      ? "possible"
      : cause?.effectStarted === false
        ? "none"
        : cause?.effectStarted === true
          ? "started"
          : "possible";
  return buildClaudeFailure({
    failureClass: diagnosticClass ?? ADAPTER_FAILURE_CLASS,
    checkpoint,
    outcome: ambiguous ? "ambiguous" : "rejected",
    effect,
    retry: cause?.recoverable === true ? "transient" : "terminal",
    ...(cause instanceof ClaudeAdapterError &&
    cause.availabilityReason !== undefined
      ? { availabilityReason: cause.availabilityReason }
      : {}),
    ...(checkpoint === "commit" && cause?.effectStarted === false
      ? { commitExecutor: "not_started" }
      : {}),
  });
}

// Only a typed adapter error proves a permission diagnosis.
function presentsPermissionClass(cause) {
  return [cause?.diagnosticClass, cause?.failure?.failureClass].some(
    (value) =>
      typeof value === "string" &&
      value.startsWith("permission_") &&
      CLAUDE_DIAGNOSTIC_CLASSES.has(value),
  );
}

export function classifyClaudeFailure(cause) {
  if (!(cause instanceof ClaudeAdapterError) && presentsPermissionClass(cause))
    return undefined;
  if (cause?.failure !== undefined) {
    return buildClaudeFailure(cause.failure);
  }
  if (
    !(cause instanceof ClaudeAdapterError) &&
    !CLAUDE_DIAGNOSTIC_CLASSES.has(cause?.diagnosticClass) &&
    cause?.recoverable !== true &&
    cause?.ambiguous !== true &&
    typeof cause?.effectStarted !== "boolean"
  ) {
    return undefined;
  }
  const failure = claudeFailureRecord(cause);
  if (cause instanceof ClaudeAdapterError) cause.failure = failure;
  return failure;
}

async function executeFile(
  file,
  argumentsList,
  { input, onStdout, ...options },
) {
  const execution = executeFileAsync(file, argumentsList, {
    ...options,
    ...(onStdout === undefined ? {} : { encoding: "buffer" }),
  });
  let outputError;
  if (onStdout !== undefined)
    execution.child.stdout.on("data", (chunk) => {
      if (outputError !== undefined) return;
      try {
        onStdout(chunk);
      } catch (cause) {
        outputError = cause;
        execution.child.kill();
      }
    });
  execution.child.stdin.once("error", () => execution.child.kill());
  execution.child.stdin.end(input);
  try {
    const result = await execution;
    if (outputError !== undefined) throw outputError;
    return result;
  } catch (cause) {
    throw outputError ?? cause;
  }
}

export class ClaudeAdapterError extends Error {
  constructor(
    message,
    {
      ambiguous = false,
      availabilityReason,
      cause,
      code = "ERR_CLAUDE_ADAPTER",
      diagnosticClass,
      effectStarted,
      failureClass,
      recoverable = false,
      sessionId,
    } = {},
  ) {
    super(message, { cause });
    this.name = "ClaudeAdapterError";
    this.code = code;
    this.ownershipDiagnostic = ownershipDiagnosticFrom(cause);
    this.ambiguous = ambiguous;
    this.recoverable =
      recoverable && RECOVERABLE_CLAUDE_DIAGNOSTIC_CLASSES.has(diagnosticClass);
    if (availabilityReason !== undefined)
      this.availabilityReason = availabilityReason;
    if (typeof effectStarted === "boolean") {
      this.effectStarted = effectStarted;
    }
    if (failureClass === STRUCTURED_OUTPUT_FAILURE_CLASS) {
      this.failureClass = failureClass;
    }
    const normalizedDiagnosticClass = CLAUDE_DIAGNOSTIC_CLASSES.has(
      diagnosticClass,
    )
      ? diagnosticClass
      : undefined;
    if (normalizedDiagnosticClass !== undefined) {
      this.diagnosticClass = normalizedDiagnosticClass;
    }
    if (sessionId !== undefined) {
      this.sessionId = sessionId;
    }
    this.failure = claudeFailureRecord(this);
  }

  setEffectStarted(value) {
    this.effectStarted = value;
    this.failure = claudeFailureRecord(this);
  }
}

const claudeContract = createAdapterContract({
  AdapterError: ClaudeAdapterError,
  backendName: "Claude",
  failureClasses: CLAUDE_FAILURE_CLASSES,
  declaredWorkspace: true,
});
buildClaudeFailure = claudeContract.failure;

const {
  assertFields,
  effortError,
  normalizeExecutionOptions: normalizeContractExecutionOptions,
  normalizeRequest: normalizeContractRequest,
  normalizeProbeOptions,
} = claudeContract;

function validateExecutionOptions(options) {
  const resolvedProfile =
    options.profile === undefined ? undefined : resolve(options.profile);
  const decimalContextSize =
    options.contextSize !== undefined &&
    DECIMAL_CONTEXT_SIZE_PATTERN.test(options.contextSize);
  const contextSize = decimalContextSize
    ? BigInt(options.contextSize)
    : undefined;
  if (
    (options.profile !== undefined &&
      (!isAbsolute(options.profile) ||
        resolvedProfile !== options.profile ||
        dirname(resolvedProfile) === resolvedProfile)) ||
    (options.model?.startsWith("-") ?? false) ||
    (options.contextSize !== undefined &&
      (!decimalContextSize ||
        contextSize < MINIMUM_CONTEXT_SIZE ||
        contextSize > MAXIMUM_CONTEXT_SIZE))
  ) {
    throw new ClaudeAdapterError("Claude execution options are invalid.", {
      code: "ERR_INVALID_CLAUDE_OPTIONS",
    });
  }
  return options;
}

function normalizeExecutionOptions(value) {
  return validateExecutionOptions(normalizeContractExecutionOptions(value));
}

export function validateClaudeExecutionOptions(value) {
  normalizeExecutionOptions(value);
  return value;
}

function normalizeRequest(value) {
  return validateExecutionOptions(normalizeContractRequest(value));
}

function executionOptionsFor(request) {
  return Object.freeze({
    contextSize: request.contextSize,
    effort: request.effort,
    model: request.model,
    profile: request.profile,
  });
}

function nativeEffort(effort) {
  return effort === "xhigh" ? "max" : effort;
}

function isCredentialEnvironmentName(name) {
  return (
    /(?:^|_)(?:AUTH|CREDENTIALS?|KEY|PASSWORD|SECRET|TOKEN)(?:_|$)/iu.test(
      name,
    ) ||
    /(?:^|_)PROXY$/iu.test(name) ||
    /(?:^|_)SOCK(?:ET)?$/iu.test(name) ||
    ["ANTHROPIC_CUSTOM_HEADERS", "DOCKER_HOST", "KUBECONFIG"].includes(
      name.toUpperCase(),
    )
  );
}

function isRuntimeInjectionEnvironmentName(name) {
  const normalizedName = name.toUpperCase();
  return (
    normalizedName.startsWith("LD_") ||
    normalizedName.startsWith("DYLD_") ||
    ["BASH_ENV", "ENV", "NODE_OPTIONS", "NODE_PATH", "SHELLOPTS"].includes(
      normalizedName,
    )
  );
}

function isolateRuntimeEnvironment(value) {
  const environment = { ...value };
  for (const name of Object.keys(environment)) {
    if (isRuntimeInjectionEnvironmentName(name)) {
      delete environment[name];
    }
  }
  return Object.freeze(environment);
}

function isolateCommandEnvironment(value) {
  const environment = { ...isolateRuntimeEnvironment(value) };
  for (const name of Object.keys(environment)) {
    if (isCredentialEnvironmentName(name)) {
      delete environment[name];
    }
  }
  return Object.freeze(environment);
}

function isolateProcessEnvironment(value) {
  const environment = {
    ...isolateRuntimeEnvironment(isolateGitEnvironment(value)),
  };
  for (const name of IGNORED_CONTROL_ENVIRONMENT) {
    delete environment[name];
  }
  for (const name of Object.keys(environment)) {
    if (name.toUpperCase().startsWith("OTEL_")) {
      delete environment[name];
    }
  }
  environment.CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS = "1";
  environment.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR = "1";
  environment.CLAUDE_CODE_AUTO_CONNECT_IDE = "false";
  environment.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS = "1";
  environment.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB = "0";
  return Object.freeze(environment);
}

function executionEnvironment(environment, executionOptions) {
  if (executionOptions.profile === undefined) {
    return environment;
  }
  return Object.freeze({
    ...environment,
    CLAUDE_CONFIG_DIR: executionOptions.profile,
  });
}

function parseVersion(value) {
  const match =
    /^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?(?:\s+\(Claude Code\))?\s*$/u.exec(
      String(value),
    );
  if (match === null) {
    throw new ClaudeAdapterError("Claude CLI returned an invalid version.", {
      code: "ERR_UNSUPPORTED_CLAUDE_VERSION",
    });
  }
  return Object.freeze({
    text:
      `${match[1]}.${match[2]}.${match[3]}${match[4] ?? ""}` + (match[5] ?? ""),
    parts: Object.freeze(match.slice(1, 4).map(Number)),
    prerelease: match[4] !== undefined,
  });
}

function versionAtLeast(actual, minimum) {
  if (actual.prerelease) {
    return false;
  }
  for (let index = 0; index < minimum.length; index += 1) {
    if (actual.parts[index] !== minimum[index]) {
      return actual.parts[index] > minimum[index];
    }
  }
  return true;
}

function processOutput(value) {
  if (typeof value === "string") {
    return value;
  }
  if (Buffer.isBuffer(value)) {
    return value.toString("utf8");
  }
  return "";
}

function outputSchemaFor(request) {
  return request.access === "local-commit"
    ? LOCAL_COMMIT_OUTPUT_SCHEMA
    : request.schema;
}

function accessConfigurationFor(request) {
  if (request.workspacePolicy !== undefined)
    return { ...READ_ONLY_ACCESS, deny: DIRECTORY_DENY_POLICY };
  return request.access === "workspace-write"
    ? WORKSPACE_ACCESS
    : READ_ONLY_ACCESS;
}

function isReadOnlyDirectory({ access, workspacePolicy }) {
  return workspacePolicy?.kind === "directory" && access === "read-only";
}

// Reject a protected path that could broaden or split its native rule.
function protectedDirectoryEditDenials(paths) {
  if (
    paths.some((path) => !isAbsolute(path) || /[*?[\]{}()\\\p{Cc}]/u.test(path))
  )
    throw directoryPolicyError(ClaudeAdapterError);
  return paths.flatMap((path) =>
    PROTECTED_DIRECTORY_EDIT_DENIALS.map((rule) =>
      rule.replace("/<protected-directory>", () => path),
    ),
  );
}

function policyIdentity(isolationPolicies, architecture, directory = false) {
  return Object.fromEntries(
    Object.entries(isolationPolicies).map(([access, isolationPolicy]) => {
      const configuration = accessConfigurationFor({
        access,
        ...(directory ? { workspacePolicy: {} } : {}),
      });
      return [
        access,
        {
          autoMode: { classifyAllShell: true },
          disableBypassPermissionsMode: "disable",
          permissionMode: configuration.permissionMode,
          permissions: {
            deny: configuration.deny,
            protectedDirectoryDeny: PROTECTED_DIRECTORY_EDIT_DENIALS,
          },
          sandbox: {
            allowUnsandboxedCommands: false,
            autoAllowBashIfSandboxed: configuration.autoAllowBashIfSandboxed,
            credentials: { denyDiscoveredEnvironment: true },
            enabled: true,
            enableWeakerNestedSandbox: isolationPolicy === "runner-boundary",
            excludedCommands: [],
            failIfUnavailable: true,
            filesystem: {
              disabled: false,
              gitMetadataWrite: false,
              outsideWrite: false,
              workspaceWrite: access === "workspace-write",
            },
            isolationPolicy,
            ...(isolationPolicy === "runner-boundary"
              ? {
                  seccompFilter:
                    createClaudeSeccompFilter(architecture).identity,
                }
              : {}),
            network: {
              allowedDomains: [],
              allowAllUnixSockets: isolationPolicy === "runner-boundary",
              deniedDomains: ["*"],
              strictAllowlist: true,
            },
          },
          tools: configuration.tools,
        },
      ];
    }),
  );
}

function turnPrompt(request, recovery) {
  const prefix =
    recovery === "compact"
      ? COMPACTION_PREFIX
      : recovery === "fresh"
        ? RECOVERY_PREFIX
        : undefined;
  let prompt =
    prefix === undefined
      ? request.prompt
      : `${prefix}\n\n${request.recoveryPrompt}`;
  if (request.access === "local-commit") {
    prompt +=
      `\n\nConfirm that HEAD is ${request.commit.expectedHead} and that the ` +
      "current workspace is ready for the authorized commit. Do not modify " +
      "files, stage changes, create a commit, or mutate Git state. The adapter " +
      "will perform the constrained commit after this turn. Return whether it " +
      'is safe to proceed as exactly { "ready": true } or { "ready": false }. ' +
      "The ready field must be boolean; include no other fields. Return false " +
      "if readiness cannot be confirmed. A refusal preserves the candidate " +
      "for separately authorized follow-up; this checkpoint has no output correction.";
  }
  return prompt;
}

function cliSettings(
  request,
  accessConfiguration,
  gitDirectories,
  protectedEditDenials,
  credentialEnvironmentNames,
  isolationPolicy,
  providerCwd,
) {
  // Keep Claude's mount preparation read-only so it neither creates nor
  // registers absent project paths for cleanup. The authenticated launcher,
  // selected through managed bwrapPath or PATH, replaces that reservation with
  // the exact runner-authorized workspace access and omitted protections.
  // Omitting providerCwd yields the capacity lower bound before allocation.
  const deniedWritePaths = [
    request.cwd,
    ...(providerCwd === undefined ? [] : [providerCwd]),
    ...gitDirectories,
  ];
  return JSON.stringify({
    attribution: { commit: "", pr: "", sessionUrl: false },
    autoCompactEnabled: true,
    autoMemoryEnabled: false,
    autoMode: { classifyAllShell: true },
    disableBypassPermissionsMode: "disable",
    env: {
      CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS: "1",
      // Keep per-command .claude/.cc-writes preparation in the private native
      // cwd instead of adopting Bash's projected workspace cwd via --add-dir.
      CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: "1",
      CLAUDE_CODE_AUTO_CONNECT_IDE: "false",
      CLAUDE_CODE_DISABLE_BACKGROUND_TASKS: "1",
      CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "0",
    },
    fallbackModel: [],
    fileCheckpointingEnabled: false,
    permissions: {
      deny: [...accessConfiguration.deny, ...protectedEditDenials],
    },
    sandbox: {
      enabled: true,
      failIfUnavailable: true,
      autoAllowBashIfSandboxed: accessConfiguration.autoAllowBashIfSandboxed,
      excludedCommands: [],
      allowUnsandboxedCommands: false,
      enableWeakerNestedSandbox: isolationPolicy === "runner-boundary",
      credentials: {
        // Claude removes the shell proof inside every sandbox it starts.
        envVars: [
          ...credentialEnvironmentNames,
          CLAUDE_COMMAND_SHELL_PROOF,
        ].map((name) => ({
          mode: "deny",
          name,
        })),
      },
      filesystem: {
        disabled: false,
        allowWrite: [],
        denyWrite: [...new Set(deniedWritePaths)],
      },
      network: {
        allowedDomains: [],
        deniedDomains: ["*"],
        allowAllUnixSockets: isolationPolicy === "runner-boundary",
        strictAllowlist: true,
      },
    },
  });
}

function commandArguments(request, settings, session, commandLauncherPath) {
  const accessConfiguration = accessConfigurationFor(request);
  const argumentsList = [
    "-p",
    ...BASE_OPTIONS,
    ...(commandLauncherPath === undefined
      ? []
      : [
          "--managed-settings",
          claudeCommandLauncherSettings(commandLauncherPath),
        ]),
    "--settings",
    settings,
    ...(isReadOnlyDirectory(request) ? [] : ["--add-dir", request.cwd]),
    "--append-system-prompt",
    `The task workspace is ${JSON.stringify(request.cwd)}. ` +
      "Native startup uses a separate private directory. Use absolute workspace paths " +
      "for file tools; sandboxed Bash starts in the task workspace. Read its applicable " +
      "workspace instructions before working. " +
      (request.workspacePolicy === undefined
        ? SYSTEM_INSTRUCTIONS
        : "Follow the workspace instructions and declared directory policy. " +
          "Only declared outputs may change, using sandboxed Bash. Inputs, sources, " +
          "configuration, infrastructure, artifacts and controls are read-only. " +
          "Never stage, commit, mutate Git state, perform remote writes or request permission approval."),
    "--permission-mode",
    accessConfiguration.permissionMode,
    "--tools",
    accessConfiguration.tools,
  ];
  if (request.model !== undefined) {
    argumentsList.push("--model", request.model);
  }
  if (request.effort !== undefined) {
    argumentsList.push("--effort", nativeEffort(request.effort));
  }
  if (request.contextSize !== undefined) {
    argumentsList.push("--autocompact", request.contextSize);
  }
  const schema = outputSchemaFor(request);
  if (schema !== undefined) {
    argumentsList.push("--json-schema", JSON.stringify(schema));
  }
  if (session !== undefined && session !== null) {
    argumentsList.push("--resume", session.id);
    if (session.mode === "fork") {
      argumentsList.push("--fork-session");
    }
  }
  if (request.sessionNaming !== undefined && session?.mode !== "continue")
    argumentsList.push("--name", sessionName(request.sessionNaming));
  return argumentsList;
}

function assertArgumentSizes(argumentsList) {
  if (
    argumentsList.some(
      (argument) => Buffer.byteLength(argument) > MAX_ARGUMENT_BYTES,
    )
  ) {
    throw new ClaudeAdapterError("Claude CLI argument is too large.", {
      code: "ERR_INVALID_CLAUDE_OPTIONS",
    });
  }
}

// Report only byte counts: settings contain protected and workspace paths.
function settingsCapacityError(bytes, limit, lowerBound) {
  return new ClaudeAdapterError(
    `Claude inline settings launch requires ${lowerBound ? "at least " : ""}${bytes} bytes; the argument capacity is ${limit} bytes.`,
    {
      code: "ERR_CLAUDE_SETTINGS_CAPACITY",
      diagnosticClass: SETTINGS_CAPACITY_DIAGNOSTIC_CLASS,
    },
  );
}

// Attribute an overflow to settings only when a minimal settings value fits.
function assertSettingsCapacity(argumentsList, { owned, capacity }) {
  const settingsIndex = argumentsList.indexOf("--settings") + 1;
  const settingsBytes = Buffer.byteLength(argumentsList[settingsIndex]);
  if (settingsBytes > MAX_ARGUMENT_BYTES)
    throw settingsCapacityError(settingsBytes, MAX_ARGUMENT_BYTES, false);
  if (!owned || capacity === null) return;
  const vectorBytes = ownedArgumentVectorBytes(argumentsList);
  if (
    vectorBytes > capacity &&
    ownedArgumentVectorBytes(argumentsList.with(settingsIndex, "{}")) <=
      capacity
  )
    throw settingsCapacityError(vectorBytes, capacity, false);
}

function diagnosticText(payload) {
  const values = [
    ...(typeof payload?.result === "string" ? [payload.result] : []),
    ...(Array.isArray(payload?.errors)
      ? payload.errors.filter((value) => typeof value === "string")
      : []),
  ];
  return values.join("\n").slice(0, MAX_DIAGNOSTIC_INPUT_LENGTH);
}

function payloadSessionId(payload) {
  return typeof payload?.session_id === "string" &&
    SESSION_ID_PATTERN.test(payload.session_id)
    ? payload.session_id
    : undefined;
}

function diagnosticError(message, options) {
  return new ClaudeAdapterError(message, options);
}

function usageLimitError(sessionId) {
  return diagnosticError("Claude usage capacity is unavailable.", {
    code: "ERR_CLAUDE_USAGE_LIMIT",
    diagnosticClass: "usage_limit",
    recoverable: true,
    sessionId,
  });
}

function providerUnavailableError(sessionId, availabilityReason) {
  return diagnosticError("Claude provider is unavailable.", {
    code: "ERR_CLAUDE_PROVIDER_UNAVAILABLE",
    diagnosticClass: "provider_unavailable",
    recoverable: true,
    availabilityReason,
    sessionId,
  });
}

function requestRejectedError(sessionId) {
  return diagnosticError("Claude rejected the request.", {
    code: "ERR_CLAUDE_REQUEST_REJECTED",
    sessionId,
  });
}

function authenticationUnavailableError(sessionId) {
  return diagnosticError("Claude authentication is unavailable.", {
    code: "ERR_CLAUDE_AUTHENTICATION_UNAVAILABLE",
    diagnosticClass: "authentication_unavailable",
    sessionId,
  });
}

function classifiedAvailabilityError(message, { profile, session, sessionId }) {
  if (AUTHENTICATION_ERROR_PATTERN.test(message)) {
    return authenticationUnavailableError(sessionId);
  }
  if (PROFILE_ERROR_PATTERN.test(message)) {
    return diagnosticError("Claude profile is unavailable.", {
      code: "ERR_CLAUDE_PROFILE_UNAVAILABLE",
      diagnosticClass: "configuration_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  const availabilityReason = claudeAvailabilityReason(message);
  if (
    availabilityReason !== undefined ||
    PROVIDER_ERROR_PATTERN.test(message)
  ) {
    return providerUnavailableError(sessionId, availabilityReason);
  }
  if (BACKEND_ERROR_PATTERN.test(message)) {
    return diagnosticError("Claude backend is unavailable.", {
      code: "ERR_CLAUDE_BACKEND_UNAVAILABLE",
      diagnosticClass: "backend_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (CAPABILITY_ERROR_PATTERN.test(message)) {
    return diagnosticError("Claude capability is unavailable.", {
      code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
      diagnosticClass: "capability_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (CONFIGURATION_ERROR_PATTERN.test(message)) {
    return diagnosticError("Claude configuration is unavailable.", {
      code: "ERR_CLAUDE_CONFIGURATION_UNAVAILABLE",
      diagnosticClass: "configuration_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (!SESSION_ERROR_PATTERN.test(message)) {
    return undefined;
  }
  if (session?.mode === "fork") {
    return diagnosticError("Claude source session is unavailable.", {
      code: "ERR_CLAUDE_SOURCE_SESSION_UNAVAILABLE",
      diagnosticClass: "source_session_unavailable",
      sessionId,
    });
  }
  if (session?.mode === "continue") {
    return diagnosticError("Claude continuation session is unavailable.", {
      code: "ERR_CLAUDE_CONTINUATION_SESSION_UNAVAILABLE",
      diagnosticClass: "continuation_session_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (profile !== undefined) {
    return diagnosticError("Claude profile is unavailable.", {
      code: "ERR_CLAUDE_PROFILE_UNAVAILABLE",
      diagnosticClass: "configuration_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  return providerUnavailableError(sessionId);
}

function structuredProviderError(payload, sessionId) {
  const status = payload?.api_error_status;
  if (payload?.subtype === "error_max_budget_usd") {
    return usageLimitError(sessionId);
  }
  if (
    payload?.subtype === "error_max_structured_output_retries" ||
    STRUCTURED_OUTPUT_TERMINAL_REASONS.has(payload?.terminal_reason)
  ) {
    return diagnosticError("Claude returned invalid structured output.", {
      code: "ERR_CLAUDE_STRUCTURED_OUTPUT",
      failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
      sessionId,
    });
  }
  if (status === 429) {
    return usageLimitError(sessionId);
  }
  if (status === 401 || status === 403) {
    return authenticationUnavailableError(sessionId);
  }
  const transientStatus =
    status === 408 ||
    status === 425 ||
    status === 529 ||
    (Number.isInteger(status) && status >= 500 && status <= 599);
  if (status !== undefined && !transientStatus) {
    return requestRejectedError(sessionId);
  }
  if (payload?.terminal_reason === "budget_exhausted") {
    return usageLimitError(sessionId);
  }
  if (transientStatus) {
    return providerUnavailableError(
      sessionId,
      claudeAvailabilityReason(diagnosticText(payload), status),
    );
  }
  if (payload?.terminal_reason === "api_error") {
    return requestRejectedError(sessionId);
  }
  if (payload?.terminal_reason === "turn_setup_failed") {
    return diagnosticError("Claude backend is unavailable.", {
      code: "ERR_CLAUDE_BACKEND_UNAVAILABLE",
      diagnosticClass: "backend_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (payload?.terminal_reason === "tool_deferred_unavailable") {
    return diagnosticError("Claude capability is unavailable.", {
      code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
      diagnosticClass: "capability_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  return undefined;
}

function outputError(payload, request, session) {
  const sessionId = payloadSessionId(payload);
  const diagnosticMessage = diagnosticText(payload);
  const structuredError = structuredProviderError(payload, sessionId);
  if (
    structuredError !== undefined &&
    !["ERR_CLAUDE_REQUEST_REJECTED", "ERR_CLAUDE_BACKEND_UNAVAILABLE"].includes(
      structuredError.code,
    )
  ) {
    return structuredError;
  }
  // A specific selection rejection also explains a generic turn-setup failure;
  // authentication, quota, and transient statuses retain their classifications.
  if (
    request.effort !== undefined &&
    [undefined, 400, 422].includes(payload?.api_error_status) &&
    EFFORT_ERROR_PATTERN.test(diagnosticMessage)
  ) {
    return effortError();
  }
  if (structuredError !== undefined) {
    return structuredError;
  }
  if (USAGE_LIMIT_ERROR_PATTERN.test(diagnosticMessage)) {
    return usageLimitError(sessionId);
  }
  if (CONTEXT_ERROR_PATTERN.test(diagnosticMessage)) {
    return diagnosticError("Claude context window is full.", {
      code: "ERR_CLAUDE_CONTEXT_EXHAUSTED",
      diagnosticClass: "context_exhausted",
      recoverable: true,
      sessionId,
    });
  }
  if (MODEL_ERROR_PATTERN.test(diagnosticMessage)) {
    return diagnosticError("Claude model is unavailable.", {
      code: "ERR_CLAUDE_MODEL_UNAVAILABLE",
      diagnosticClass: "configuration_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  if (AUTO_ERROR_PATTERN.test(diagnosticMessage)) {
    return diagnosticError("Claude auto mode is unavailable.", {
      code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
      diagnosticClass: "capability_unavailable",
      recoverable: true,
      sessionId,
    });
  }
  const availabilityError = classifiedAvailabilityError(diagnosticMessage, {
    profile: request.profile,
    session,
    sessionId,
  });
  if (availabilityError !== undefined) {
    return availabilityError;
  }
  if (request.access === "read-only") {
    return diagnosticError("Claude read-only execution failed.", {
      code: "ERR_CLAUDE_READ_ONLY_TURN_FAILED",
      diagnosticClass: "read_only_execution_failed",
      recoverable: true,
      sessionId,
    });
  }
  return diagnosticError("Claude turn failed.", {
    ambiguous: request.access === "workspace-write",
    code: "ERR_CLAUDE_TURN_FAILED",
    sessionId,
  });
}

function isClaudeErrorResult(payload) {
  return (
    isRecord(payload) &&
    payload.type === "result" &&
    payload.is_error === true &&
    typeof payload.session_id === "string" &&
    (payload.permission_denials == null ||
      Array.isArray(payload.permission_denials)) &&
    ((payload.subtype === "success" && typeof payload.result === "string") ||
      (ERROR_RESULT_SUBTYPES.has(payload.subtype) &&
        (typeof payload.result === "string" ||
          (Array.isArray(payload.errors) &&
            payload.errors.every((value) => typeof value === "string")))))
  );
}

function permissionDiagnostic(denials, request, sessionId, stream) {
  const permittedTools = new Set(
    accessConfigurationFor(request).tools.split(","),
  );
  const requiredChecks = new Set(request.requiredCheckCommands);
  const facts = new Set();
  // Reasons need one valid, unique authoritative id for every denial.
  const toolUseIds = denials.map((denial) => denial?.tool_use_id);
  const ownedIds =
    toolUseIds.every(isClaudeIdentifier) &&
    new Set(toolUseIds).size === toolUseIds.length;
  const reasons = [];
  for (const denial of denials) {
    if (!isRecord(denial) || typeof denial.tool_name !== "string") {
      facts.add("permission_unclassified");
    } else if (!permittedTools.has(denial.tool_name)) {
      facts.add("permission_tool_unexposed");
    } else if (denial.tool_name === "Bash") {
      const command = denial.tool_input?.command;
      if (typeof command !== "string" || command.length === 0) {
        facts.add("permission_unclassified");
      } else if (
        !SAFE_BASH_INSPECTION_PATTERNS.some((pattern) => pattern.test(command))
      ) {
        // Only byte-exact inventory equality identifies a required check.
        facts.add(
          requiredChecks.has(command)
            ? "permission_bash_required_check"
            : "permission_bash_unclassified",
        );
        reasons.push(
          stream.permissionReason(
            sessionId,
            denial.tool_use_id,
            denial.tool_name,
          ),
        );
      }
    }
  }
  // Only one matched code shared by every non-safe Bash denial names a reason.
  if (
    ownedIds &&
    reasons.length > 0 &&
    reasons.every((code) => code !== undefined && code === reasons[0])
  ) {
    facts.delete("permission_bash_unclassified");
    facts.add(PERMISSION_REASON_CLASSES[reasons[0]]);
  }
  return (
    PERMISSION_DIAGNOSTIC_PRECEDENCE.find((diagnosticClass) =>
      facts.has(diagnosticClass),
    ) ?? "permission_capability"
  );
}

function permissionError(denials, request, sessionId, stream) {
  const diagnosticClass = permissionDiagnostic(
    denials,
    request,
    sessionId,
    stream,
  );
  return diagnosticError("Claude requested denied permission.", {
    code: "ERR_CLAUDE_PERMISSION_DENIED",
    diagnosticClass,
    recoverable: diagnosticClass === "permission_capability",
    sessionId,
  });
}

function processFailureError(request, cause) {
  const isReadOnly = request.access === "read-only";
  const error = diagnosticError(
    isReadOnly
      ? "Claude read-only process failed."
      : "Claude process outcome requires repository reconciliation.",
    {
      ambiguous: !isReadOnly,
      code: "ERR_CLAUDE_PROCESS_INTERRUPTED",
      diagnosticClass: isReadOnly
        ? "read_only_process_failed"
        : "writable_process_ambiguous",
      recoverable: isReadOnly,
    },
  );
  error.ownershipDiagnostic = ownershipDiagnosticFrom(cause);
  return error;
}

function validateRequestedModel(payload, model) {
  if (model === undefined || !model.startsWith("claude-")) {
    return;
  }
  const usage = payload.modelUsage ?? payload.model_usage;
  const usedModels = isRecord(usage) ? Object.keys(usage) : [];
  if (usedModels.length !== 1 || usedModels[0] !== model) {
    throw new ClaudeAdapterError(
      `Claude substituted the requested model: ${model}.`,
      { code: "ERR_CLAUDE_MODEL_REROUTED" },
    );
  }
}

function normalizeResult(payload, request, session, stream) {
  const schema = outputSchemaFor(request);
  const hasValidOutput =
    typeof payload?.result === "string"
      ? payload.result.length > 0 || schema !== undefined
      : payload?.result == null && schema !== undefined;
  const hasValidPermissionDenials =
    payload?.permission_denials == null ||
    Array.isArray(payload.permission_denials);
  const sessionId = payloadSessionId(payload);
  if (hasValidPermissionDenials && payload.permission_denials?.length > 0) {
    if (sessionId === undefined) {
      throw new ClaudeAdapterError("Claude returned an invalid result.", {
        code: "ERR_CLAUDE_PROTOCOL",
        diagnosticClass: CLAUDE_PROTOCOL_DIAGNOSTICS.deniedResultSessionInvalid,
      });
    }
    throw permissionError(
      payload.permission_denials,
      request,
      sessionId,
      stream,
    );
  }
  if (isClaudeErrorResult(payload)) {
    throw outputError(payload, request, session);
  }
  if (
    !isRecord(payload) ||
    payload.type !== "result" ||
    payload.subtype !== "success" ||
    payload.is_error !== false ||
    !hasValidOutput ||
    typeof payload.session_id !== "string" ||
    !SESSION_ID_PATTERN.test(payload.session_id) ||
    !hasValidPermissionDenials
  ) {
    throw new ClaudeAdapterError("Claude returned an invalid result.", {
      code: "ERR_CLAUDE_TURN_FAILED",
    });
  }
  validateRequestedModel(payload, request.model);
  if (request.access === "local-commit") {
    const readiness = payload.structured_output;
    // Check the complete shape before interpreting a refusal or admitting effects.
    const diagnosticClass = !isRecord(readiness)
      ? "commit_readiness_not_object"
      : Object.keys(readiness).some((field) => field !== "ready")
        ? "commit_readiness_extra_fields"
        : !Object.hasOwn(readiness, "ready") ||
            typeof readiness.ready !== "boolean"
          ? "commit_readiness_not_boolean"
          : readiness.ready === false
            ? "commit_readiness_declined"
            : undefined;
    if (diagnosticClass !== undefined) {
      const messages = {
        commit_readiness_not_object:
          "Local commit readiness confirmation must be an object.",
        commit_readiness_extra_fields:
          "Local commit readiness confirmation permits only the ready field.",
        commit_readiness_not_boolean:
          "Local commit readiness confirmation requires a boolean ready field.",
        commit_readiness_declined:
          "Local commit readiness was declined; the reason is unknown.",
      };
      throw new ClaudeAdapterError(messages[diagnosticClass], {
        code: "ERR_CLAUDE_LOCAL_COMMIT_POLICY",
        diagnosticClass,
      });
    }
  }
  let structured = null;
  if (schema !== undefined) {
    if (!isRecord(payload.structured_output)) {
      throw new ClaudeAdapterError(
        "Claude returned invalid structured output.",
        {
          code: "ERR_CLAUDE_STRUCTURED_OUTPUT",
          failureClass: STRUCTURED_OUTPUT_FAILURE_CLASS,
        },
      );
    }
    structured = deepFreeze(payload.structured_output);
  }
  return Object.freeze({
    output:
      typeof payload.result === "string" && payload.result.length > 0
        ? payload.result
        : JSON.stringify(structured),
    structured,
    sessionId: payload.session_id,
  });
}

const STORAGE_EVIDENCE_FIELDS = ["readTopology", "readDescriptorInfo"];

// Snapshots only validated readers, including non-enumerable own fields, so
// no other allocation setting can pass through. Invalid input returns null.
function storageEvidenceReaders(value) {
  if (value === undefined) return {};
  if (!isRecord(value)) return null;
  const readers = {};
  for (const field of Reflect.ownKeys(value)) {
    const reader = STORAGE_EVIDENCE_FIELDS.includes(field)
      ? value[field]
      : undefined;
    if (typeof reader !== "function") return null;
    readers[field] = reader;
  }
  return readers;
}

export function createClaudeAdapter(options = {}) {
  assertFields(
    options,
    [
      "architecture",
      "claudeBinary",
      "clientAttribution",
      "createSocketServer",
      "env",
      "execute",
      "ownedLaunch",
      "platform",
      "storageEvidence",
    ],
    "Claude adapter options",
  );
  const {
    architecture = process.arch,
    claudeBinary = "claude",
    clientAttribution = DEFAULT_CLIENT_ATTRIBUTION,
    createSocketServer,
    env = process.env,
    execute = executeFile,
    // Test-only owned executor with a controlled per-string capacity.
    ownedLaunch,
    platform = process.platform,
    // Test-only mount table and descriptor readers for storage cleanup.
    storageEvidence,
  } = options;
  const storageReaders = storageEvidenceReaders(storageEvidence);
  if (
    typeof claudeBinary !== "string" ||
    claudeBinary.trim().length === 0 ||
    /[\0\r\n]/u.test(claudeBinary) ||
    (createSocketServer !== undefined &&
      typeof createSocketServer !== "function") ||
    !isEnvironment(env) ||
    typeof execute !== "function" ||
    typeof architecture !== "string" ||
    architecture.length === 0 ||
    /[\0\r\n]/u.test(architecture) ||
    typeof platform !== "string" ||
    platform.length === 0 ||
    /[\0\r\n]/u.test(platform) ||
    (ownedLaunch !== undefined &&
      (!isRecord(ownedLaunch) ||
        Object.keys(ownedLaunch).some(
          (field) => !["capacity", "execute"].includes(field),
        ) ||
        typeof ownedLaunch.execute !== "function" ||
        (ownedLaunch.capacity !== null &&
          (!Number.isSafeInteger(ownedLaunch.capacity) ||
            ownedLaunch.capacity <= 0)))) ||
    storageReaders === null
  ) {
    throw new ClaudeAdapterError("Claude adapter options are invalid.", {
      code: "ERR_INVALID_CLAUDE_OPTIONS",
    });
  }
  let customClientAttribution;
  try {
    customClientAttribution = !isDefaultClientAttribution(clientAttribution);
  } catch {
    throw new ClaudeAdapterError("Claude adapter options are invalid.", {
      code: "ERR_INVALID_CLAUDE_OPTIONS",
    });
  }
  const processEnvironment = isolateProcessEnvironment(env);
  const commandEnvironment = isolateCommandEnvironment(processEnvironment);
  const credentialEnvironmentNames = Object.freeze(
    Object.keys(processEnvironment)
      .filter(isCredentialEnvironmentName)
      .filter((name) => /^[A-Za-z_][A-Za-z0-9_]*$/u.test(name))
      .sort(),
  );
  let probePromise;
  const directoryProbePromises = new Map();
  const directoryIsolationPolicies = new Map();
  let isolationPolicies;
  let supportedEfforts = new Set();
  let namingSupported = false;

  async function inspectCapabilities(directoryAccess) {
    let versionResult;
    let helpResult;
    let socatAvailable = false;
    try {
      [versionResult, helpResult] = await Promise.all([
        execute(claudeBinary, ["--version"], {
          encoding: "utf8",
          env: processEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
        }),
        execute(claudeBinary, ["--help"], {
          encoding: "utf8",
          env: processEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
        }),
      ]);
    } catch (cause) {
      throw new ClaudeAdapterError("Claude CLI is unavailable.", {
        cause,
        code: "ERR_CLAUDE_UNAVAILABLE",
      });
    }
    if (platform === "linux") {
      try {
        await execute(SOCAT_BINARY, ["-V"], {
          encoding: "utf8",
          env: commandEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
        });
        socatAvailable = true;
      } catch {
        socatAvailable = false;
      }
    }
    const version = parseVersion(processOutput(versionResult.stdout).trim());
    const help =
      processOutput(helpResult.stdout) + processOutput(helpResult.stderr);
    namingSupported = /^[ \t]*(?:-n,[ \t]+)?--name(?:[ \t]|$)/mu.test(help);
    const cliSupported =
      versionAtLeast(version, MINIMUM_CLAUDE_VERSION) &&
      REQUIRED_HELP_FLAGS.every((flag) => help.includes(flag));
    const effortHelp =
      /(?:^|\n)[ \t]*--effort\b([\s\S]*?)(?=\n[ \t]*-\S|$)/u.exec(help)?.[1];
    if (cliSupported && effortHelp !== undefined) {
      supportedEfforts = new Set(
        effortHelp.match(/\b(?:low|medium|high|max)\b/gu) ?? [],
      );
    }
    let selectedPolicies = Object.freeze({
      "read-only": "unavailable",
      "workspace-write": "unavailable",
      "local-commit": "unavailable",
    });
    let localCommitExecutorAvailable = false;
    if (cliSupported && platform === "linux" && socatAvailable) {
      selectedPolicies = await probeClaudeIsolationPolicies({
        architecture,
        bubblewrapBinary: BUBBLEWRAP_BINARY,
        claudeBinary,
        credentialEnvironmentNames,
        ...(createSocketServer === undefined ? {} : { createSocketServer }),
        env: commandEnvironment,
        execute,
        ...(directoryAccess === undefined ? {} : { directoryAccess }),
      });
      if (directoryAccess === undefined)
        localCommitExecutorAvailable = await probeClaudeLocalCommit({
          bubblewrapBinary: BUBBLEWRAP_BINARY,
          env: commandEnvironment,
          execute,
        });
    }
    const resolvedPolicies = Object.freeze({
      ...selectedPolicies,
      "local-commit": localCommitExecutorAvailable
        ? selectedPolicies["local-commit"]
        : "unavailable",
    });
    if (directoryAccess === undefined) isolationPolicies = resolvedPolicies;
    else directoryIsolationPolicies.set(directoryAccess, resolvedPolicies);
    const supportedAccess = Object.freeze(
      Object.entries(resolvedPolicies)
        .filter(([, policy]) => policy !== "unavailable")
        .map(([access]) => access),
    );
    const policyReceipt = Object.freeze({
      schemaVersion: 1,
      fingerprint: createHash("sha256")
        .update(
          JSON.stringify({
            accessPolicies: policyIdentity(
              resolvedPolicies,
              architecture,
              directoryAccess !== undefined,
            ),
            contract: Object.values(resolvedPolicies).includes(
              "runner-boundary",
            )
              ? "claude-command-boundary-v15"
              : "claude-isolation-v6",
            policies: resolvedPolicies,
            version: version.text,
          }),
        )
        .digest("hex"),
      supportedAccess,
    });
    const readOnlyAvailable = resolvedPolicies["read-only"] !== "unavailable";
    const readOnlyPolicyAvailable =
      READ_ONLY_ACCESS.permissionMode === "auto" &&
      READ_ONLY_ACCESS.autoAllowBashIfSandboxed &&
      READ_ONLY_ACCESS.tools === READ_ONLY_TOOLS &&
      READ_ONLY_ACCESS.deny === COMMON_DENY_POLICY;
    const workspaceWriteAvailable =
      resolvedPolicies["workspace-write"] !== "unavailable";
    const remoteWriteBlocked = supportedAccess.length > 0;
    return Object.freeze({
      version: version.text,
      structuredOutput: cliSupported,
      readOnly: readOnlyAvailable && readOnlyPolicyAvailable,
      autonomousWrite: workspaceWriteAvailable,
      gitMetadataWriteBlocked: workspaceWriteAvailable,
      workspaceWrite: workspaceWriteAvailable,
      localCommit:
        resolvedPolicies["local-commit"] !== "unavailable" &&
        localCommitExecutorAvailable &&
        readOnlyPolicyAvailable,
      remoteWriteBlocked,
      nativeSessionContinuation: cliSupported,
      nativeSessionFork: cliSupported,
      policyReceipt,
    });
  }

  function probe(value) {
    const options = validateExecutionOptions(normalizeProbeOptions(value));
    if (customClientAttribution) {
      return Promise.reject(
        new ClaudeAdapterError(
          "Claude CLI does not support custom client attribution.",
          { code: "ERR_UNSUPPORTED_CLAUDE_CLIENT_ATTRIBUTION" },
        ),
      );
    }
    return (async () => {
      const boundary = await prepareDirectoryPolicy(
        { ...options, cwd: options.workspacePolicy?.workspacePath },
        ClaudeAdapterError,
      );
      let capabilities;
      if (boundary === undefined) {
        capabilities = await (probePromise ??= inspectCapabilities());
      } else {
        if (!directoryProbePromises.has(options.access))
          directoryProbePromises.set(
            options.access,
            inspectCapabilities(options.access),
          );
        capabilities = await directoryProbePromises.get(options.access);
        const supported = capabilities.policyReceipt.supportedAccess.includes(
          options.access,
        );
        capabilities = deepFreeze({
          ...capabilities,
          declaredWorkspace: supported,
          readOnly: supported && options.access === "read-only",
          workspaceWrite: supported && options.access === "workspace-write",
          autonomousWrite: supported && options.access === "workspace-write",
          gitMetadataWriteBlocked: supported,
          localCommit: false,
          policyReceipt: {
            schemaVersion: 1,
            fingerprint: createHash("sha256")
              .update(
                JSON.stringify({
                  policy: capabilities.policyReceipt.fingerprint,
                  directory: boundary.fingerprint,
                  ...(isReadOnlyDirectory(options)
                    ? { workspaceRegistration: "omitted" }
                    : {}),
                }),
              )
              .digest("hex"),
            supportedAccess: supported ? [options.access] : [],
          },
        });
      }
      if (options.effort !== undefined) {
        if (!supportedEfforts.has(nativeEffort(options.effort)))
          throw effortError();
      }
      return capabilities;
    })();
  }

  async function assertCapabilities(request) {
    const capabilities = await probe({
      ...executionOptionsFor(request),
      ...(request.workspacePolicy === undefined
        ? {}
        : {
            access: request.access,
            workspacePolicy: request.workspacePolicy,
          }),
    });
    const required = ["remoteWriteBlocked"];
    if (request.workspacePolicy !== undefined)
      required.push("declaredWorkspace");
    if (outputSchemaFor(request) !== undefined) {
      required.push("structuredOutput");
    }
    if (request.access === "workspace-write") {
      required.push(
        "autonomousWrite",
        "gitMetadataWriteBlocked",
        "workspaceWrite",
      );
    } else if (request.access === "read-only") {
      required.push("readOnly");
    }
    if (request.access === "local-commit") {
      required.push("localCommit");
    }
    if (request.session?.mode === "continue") {
      required.push("nativeSessionContinuation");
    }
    if (request.session?.mode === "fork") {
      required.push("nativeSessionFork");
    }
    if (required.some((capability) => capabilities[capability] !== true)) {
      throw new ClaudeAdapterError(
        "Installed Claude CLI cannot enforce the requested capability.",
        { code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY" },
      );
    }
    return capabilities;
  }

  // Monitored launches use the owned supervisor and its per-string capacity.
  function launchExecutor(request) {
    if (request.onProcess !== undefined && ownedLaunch !== undefined)
      return {
        run: ownedLaunch.execute,
        owned: true,
        capacity: ownedLaunch.capacity,
      };
    if (request.onProcess !== undefined && execute === executeFile)
      return {
        run: executeOwnedProcess,
        owned: true,
        capacity: ownedArgumentCapacity(),
      };
    return { run: execute, owned: false, capacity: null };
  }

  async function gitMetadataDirectories(request) {
    const launch = launchExecutor(request);
    let result;
    try {
      result = await launch.run(
        "git",
        [
          "-C",
          request.cwd,
          "rev-parse",
          "--absolute-git-dir",
          "--git-common-dir",
        ],
        {
          encoding: "utf8",
          env: processEnvironment,
          maxBuffer: 1024 * 1024,
          timeout: 10_000,
          ...(request.signal === undefined ? {} : { signal: request.signal }),
          ...(request.onProcess === undefined
            ? {}
            : { onProcess: request.onProcess }),
          ...(launch.owned ? { ownershipMode: "claude-git-metadata" } : {}),
        },
      );
    } catch (cause) {
      request.signal?.throwIfAborted();
      if (
        [
          "ERR_EXECUTION_PROCESS_ACTIVE",
          "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
        ].includes(cause?.code)
      )
        throw cause;
      throw new ClaudeAdapterError("Cannot resolve Git metadata paths.", {
        cause,
        code: "ERR_CLAUDE_ISOLATION",
      });
    }
    const directories = processOutput(result.stdout)
      .trim()
      .split(/\r?\n/u)
      .map((path) => (isAbsolute(path) ? path : resolve(request.cwd, path)));
    if (
      directories.length !== 2 ||
      directories.some(
        (path) =>
          !isAbsolute(path) || path.length === 0 || /[\0\r\n]/u.test(path),
      )
    ) {
      throw new ClaudeAdapterError("Git returned invalid metadata paths.", {
        code: "ERR_CLAUDE_ISOLATION",
      });
    }
    let canonicalDirectories;
    try {
      canonicalDirectories = await Promise.all(
        directories.map((path) => realpath(path)),
      );
    } catch (cause) {
      throw new ClaudeAdapterError("Cannot canonicalize Git metadata paths.", {
        cause,
        code: "ERR_CLAUDE_ISOLATION",
      });
    }
    return Object.freeze([
      ...new Set([
        resolve(request.cwd, ".git"),
        ...directories,
        ...canonicalDirectories,
      ]),
    ]);
  }

  async function runAttempt(
    request,
    { recovery, session, attempt, settlement } = {},
  ) {
    request.signal?.throwIfAborted();
    await request.directoryBoundary?.verify();
    const gitDirectories = [
      ...(request.directoryBoundary?.mounts.protectedPaths ??
        (await gitMetadataDirectories(request))),
      ...(request.readPaths ?? []),
    ];
    const protectedEditDenials = protectedDirectoryEditDenials(gitDirectories);
    const selectedSession = session === undefined ? request.session : session;
    const isolationPolicy =
      request.isolationPolicy ?? isolationPolicies?.[request.access];
    const baseEnvironment = executionEnvironment(processEnvironment, request);
    const settingsFor = (providerCwd) =>
      cliSettings(
        request,
        accessConfigurationFor(request),
        gitDirectories,
        protectedEditDenials,
        credentialEnvironmentNames,
        isolationPolicy,
        providerCwd,
      );
    // Settings without the storage path already prove an attributable overflow.
    const minimumSettingsBytes = Buffer.byteLength(settingsFor());
    if (minimumSettingsBytes > MAX_ARGUMENT_BYTES)
      throw settingsCapacityError(
        minimumSettingsBytes,
        MAX_ARGUMENT_BYTES,
        true,
      );
    const storage = await allocateClaudeStorage(request, storageReaders);
    const providerCwd = join(storage.directory, "native");
    const observations = createClaudeObservations(
      request.onObservation,
      attempt,
      recovery,
    );
    const stream = createClaudeStream(
      request.onProgress,
      (diagnosticClass) =>
        new ClaudeAdapterError("Claude returned an invalid JSON stream.", {
          code: "ERR_CLAUDE_PROTOCOL",
          diagnosticClass,
        }),
      observations,
      selectedSession,
    );
    let acknowledgedChild;
    async function acknowledgeChild(sessionId, status) {
      if (
        sessionId !== undefined &&
        selectedSession?.mode !== "continue" &&
        sessionId !== selectedSession?.id &&
        sessionId !== acknowledgedChild
      ) {
        await request.onSessionCreated?.(sessionId);
        acknowledgedChild = sessionId;
        if (request.sessionNaming !== undefined)
          await request.onSessionNaming?.({ status });
      }
    }
    async function rejectNaming(payload, standardError) {
      if (
        request.sessionNaming === undefined ||
        selectedSession?.mode === "continue" ||
        (payload !== null &&
          (!isClaudeErrorResult(payload) ||
            payload.permission_denials?.length ||
            payload.api_error_status !== undefined ||
            !["success", "error_during_execution"].includes(
              payload.subtype,
            ))) ||
        !NAMING_ERROR_PATTERN.test(
          `${standardError}\n${diagnosticText(payload)}`.slice(
            0,
            MAX_DIAGNOSTIC_INPUT_LENGTH,
          ),
        )
      )
        return;
      if (payload !== null) stream.assertValid();
      await acknowledgeChild(
        payload === null ? stream.sessionId : payloadSessionId(payload),
        "rejected",
      );
      throw new ClaudeAdapterError(
        "Claude session naming requires request recovery.",
        {
          code: "ERR_CLAUDE_SESSION_NAMING_UNAVAILABLE",
          diagnosticClass: "backend_unavailable",
          recoverable: true,
        },
      );
    }
    let processRetired = true;
    let primaryError;
    // Set only after a normally exited process yields a validated terminal.
    let acceptedSessionId;
    try {
      let commandLauncher;
      try {
        await mkdir(join(storage.directory, "tmp"), { mode: 0o700 });
        // Native sandbox initialization precedes sandboxed tools and creates
        // cwd-relative .claude/.cc-writes even for read-only work. Never start
        // that initialization in a project, input, or control tree.
        await mkdir(providerCwd, { mode: 0o700 });
        commandLauncher = await createClaudeCommandLauncher({
          access: request.access,
          architecture,
          bubblewrapBinary: BUBBLEWRAP_BINARY,
          cwd: request.cwd,
          providerCwd,
          directory: storage.directory,
          environment: baseEnvironment,
          producerBinary: claudeBinary,
          gitDirectories,
          directoryPolicy: await request.directoryBoundary?.bindMounts(),
          isolationPolicy,
          unsetEnvironmentNames: credentialEnvironmentNames,
        });
        await storage.verify();
      } catch {
        throw environmentError("preparation");
      }
      const settings = settingsFor(providerCwd);
      const argumentsList = commandArguments(
        request,
        settings,
        selectedSession,
        commandLauncher?.path,
      );
      const launch = launchExecutor(request);
      assertSettingsCapacity(argumentsList, launch);
      assertArgumentSizes(argumentsList);
      const turnEnvironment = commandLauncher.environment({
        ...baseEnvironment,
        TMPDIR: join(storage.directory, "tmp"),
        PWD: providerCwd,
      });
      let processResult;
      try {
        request.signal?.throwIfAborted();
        processResult = await launch.run(claudeBinary, argumentsList, {
          cwd: providerCwd,
          encoding: "utf8",
          env: turnEnvironment,
          input: turnPrompt(request, recovery),
          onStdout: stream.write,
          maxBuffer: MAX_PROCESS_OUTPUT_BYTES,
          ...(request.signal === undefined ? {} : { signal: request.signal }),
          ...(request.onProcess === undefined
            ? {}
            : {
                onProcess: async (pid, proof) => {
                  if (pid !== null) processRetired = false;
                  await request.onProcess(pid, proof);
                  if (pid === null) processRetired = true;
                },
                ownershipMode: "native-sandbox-provider",
              }),
        });
      } catch (cause) {
        if (
          [
            "ERR_EXECUTION_PROCESS_ACTIVE",
            "ERR_EXECUTION_PROCESS_UNVERIFIABLE",
          ].includes(cause?.code)
        )
          throw cause;
        request.signal?.throwIfAborted();
        if (cause instanceof ClaudeAdapterError) throw cause;
        if (cause?.signal != null || cause?.killed === true) {
          // Even a parseable diagnostic cannot prove a killed process completed.
          throw processFailureError(request, cause);
        }
        const standardError = processOutput(cause?.stderr);
        if (PERMISSION_MODE_FALLBACK_PATTERN.test(standardError)) {
          throw new ClaudeAdapterError(
            "Claude permission mode fell back to Manual mode.",
            {
              code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
              diagnosticClass: "capability_unavailable",
              recoverable: true,
            },
          );
        }
        const standardOutput = processOutput(cause?.stdout);
        const payload = stream.finish(standardOutput);
        await rejectNaming(payload, standardError);
        if (payload === null) {
          if (stream.hasRecords) stream.assertValid();
          const reportedError = outputError(
            { result: `${standardError}\n${standardOutput}`.trim() },
            request,
            selectedSession,
          );
          if (
            ![
              "ERR_CLAUDE_READ_ONLY_TURN_FAILED",
              "ERR_CLAUDE_TURN_FAILED",
            ].includes(reportedError.code)
          ) {
            throw reportedError;
          }
          throw processFailureError(request, cause);
        }
        const sessionId = payloadSessionId(payload);
        if (
          Array.isArray(payload.permission_denials) &&
          payload.permission_denials.length > 0
        ) {
          if (sessionId === undefined) {
            throw new ClaudeAdapterError("Claude returned an invalid result.", {
              code: "ERR_CLAUDE_PROTOCOL",
              diagnosticClass:
                CLAUDE_PROTOCOL_DIAGNOSTICS.deniedResultSessionInvalid,
            });
          }
          throw permissionError(
            payload.permission_denials,
            request,
            sessionId,
            stream,
          );
        }
        if (!isClaudeErrorResult(payload)) {
          // Only the exact success envelope proves success after a failed exit.
          throw new ClaudeAdapterError("Claude returned an invalid result.", {
            code: "ERR_CLAUDE_PROTOCOL",
            diagnosticClass:
              isRecord(payload) &&
              payload.type === "result" &&
              payload.subtype === "success" &&
              payload.is_error === false
                ? CLAUDE_PROTOCOL_DIAGNOSTICS.successAfterProcessFailure
                : CLAUDE_PROTOCOL_DIAGNOSTICS.errorResultInvalid,
          });
        }
        stream.assertValid();
        // Truncated or otherwise abnormal exits may have lost later records.
        if (
          sessionId !== undefined &&
          stream.sessionId === sessionId &&
          Number.isSafeInteger(cause?.code) &&
          cause.code >= 1 &&
          cause.code <= 255 &&
          cause.signal == null
        )
          acceptedSessionId = sessionId;
        await acknowledgeChild(sessionId, "unavailable");
        throw outputError(payload, request, selectedSession);
      }
      if (
        PERMISSION_MODE_FALLBACK_PATTERN.test(
          processOutput(processResult.stderr),
        )
      ) {
        throw new ClaudeAdapterError(
          "Claude permission mode fell back to Manual mode.",
          {
            code: "ERR_UNSUPPORTED_CLAUDE_CAPABILITY",
            diagnosticClass: "capability_unavailable",
            recoverable: true,
          },
        );
      }
      const payload = stream.finish(processOutput(processResult.stdout));
      await rejectNaming(payload, processOutput(processResult.stderr));
      if (
        !Array.isArray(payload?.permission_denials) ||
        payload.permission_denials.length === 0
      )
        stream.assertValid();
      if (isClaudeErrorResult(payload) && !payload.permission_denials?.length) {
        if (stream.sessionId === payload.session_id)
          acceptedSessionId = payload.session_id;
        await acknowledgeChild(payloadSessionId(payload), "unavailable");
      }
      const result = normalizeResult(payload, request, selectedSession, stream);
      if (
        selectedSession?.mode === "fork" &&
        result.sessionId === selectedSession.id
      ) {
        throw new ClaudeAdapterError("Claude returned invalid fork lineage.", {
          code: "ERR_CLAUDE_PROTOCOL",
          diagnosticClass: CLAUDE_PROTOCOL_DIAGNOSTICS.forkLineageInvalid,
        });
      }
      if (
        selectedSession?.mode === "continue" &&
        result.sessionId !== selectedSession.id
      ) {
        throw new ClaudeAdapterError(
          "Claude continued an unexpected session.",
          {
            code: "ERR_CLAUDE_PROTOCOL",
            diagnosticClass: CLAUDE_PROTOCOL_DIAGNOSTICS.continuationMismatch,
          },
        );
      }
      acceptedSessionId = result.sessionId;
      await acknowledgeChild(result.sessionId, "named");
      return result;
    } catch (cause) {
      primaryError = cause;
      throw cause;
    } finally {
      try {
        // An unretired process may still use its storage. Recovery owns cleanup
        // under the execution lease after proving that every descendant retired.
        if (processRetired) {
          try {
            await storage.remove();
          } catch (cause) {
            if (
              primaryError?.ambiguous === true ||
              primaryError?.failure?.retry === "terminal"
            ) {
              throw primaryError;
            }
            throw cause;
          }
          try {
            stream.retire();
          } catch (cause) {
            throw primaryError ?? cause;
          }
          await request.directoryBoundary?.verify();
          settlement.directoryVerified = true;
        }
        if (
          !processRetired &&
          primaryError === undefined &&
          request.directoryBoundary !== undefined
        )
          throw directoryPolicyError(ClaudeAdapterError);
      } catch (cause) {
        primaryError ??= cause;
        throw cause;
      } finally {
        try {
          observations?.seal(
            primaryError === undefined,
            acceptedSessionId !== undefined
              ? stream.trueCommandReceipt(acceptedSessionId)
              : stream.trueCommandObserved
                ? { result: "inconclusive", stages: [], otherOutput: false }
                : null,
          );
        } catch {
          if (primaryError === undefined)
            throw new ClaudeAdapterError(
              "Claude observation observer failed.",
              {
                code: "ERR_CLAUDE_PROTOCOL",
                diagnosticClass: CLAUDE_PROTOCOL_DIAGNOSTICS.observerFailed,
              },
            );
        }
      }
    }
  }

  async function createAuthorizedCommit(request) {
    let effectStarted = false;
    try {
      await request.onCommitExecution?.();
      request.signal?.throwIfAborted();
      await executeClaudeLocalCommit({
        bubblewrapBinary: BUBBLEWRAP_BINARY,
        cwd: request.cwd,
        env: commandEnvironment,
        execute: (file, args, executionOptions) => {
          const options =
            request.onProcess === undefined
              ? executionOptions
              : {
                  ...executionOptions,
                  signal: request.signal,
                  onProcess: request.onProcess,
                };
          return request.onProcess !== undefined && execute === executeFile
            ? executeOwnedProcess(file, args, options)
            : execute(file, args, options);
        },
        beforeEffect: () => {
          request.signal?.throwIfAborted();
          effectStarted = true;
        },
        expectedHead: request.commit.expectedHead,
        message: request.commit.message,
      });
    } catch (cause) {
      if (cause?.effectStarted === false) effectStarted = false;
      throw new ClaudeAdapterError(
        "Authorized local commit outcome requires Git-state verification.",
        {
          ambiguous: effectStarted,
          effectStarted,
          cause,
          code: "ERR_CLAUDE_LOCAL_COMMIT_INTERRUPTED",
        },
      );
    }
  }

  async function run(value) {
    const normalized = normalizeRequest(value);
    if (
      normalized.sessionNaming !== undefined &&
      normalized.onSessionCreated === undefined
    )
      throw new ClaudeAdapterError(
        "Session naming requires child acknowledgement.",
        {
          code: "ERR_INVALID_CLAUDE_OPTIONS",
        },
      );
    if (
      normalized.readPaths !== undefined &&
      !(await canReadFiles(normalized.readPaths))
    ) {
      throw directoryPolicyError(ClaudeAdapterError);
    }
    const directoryBoundary = await prepareDirectoryPolicy(
      normalized,
      ClaudeAdapterError,
    );
    let request =
      directoryBoundary === undefined
        ? normalized
        : Object.freeze({
            ...normalized,
            directoryBoundary,
            storageForbiddenPaths: Object.freeze([
              ...(normalized.storageForbiddenPaths ?? []),
              ...directoryBoundary.forbiddenPaths,
            ]),
          });
    let attempt = 0;
    const settlement = { directoryVerified: false };
    function assertNamingSupported(session) {
      request.signal?.throwIfAborted();
      if (
        request.sessionNaming !== undefined &&
        session?.mode !== "continue" &&
        !namingSupported
      ) {
        const cause = new ClaudeAdapterError(
          "Installed Claude CLI does not support session naming.",
          {
            code: "ERR_UNSUPPORTED_CLAUDE_SESSION_NAMING",
            diagnosticClass: "capability_unavailable",
            recoverable: true,
          },
        );
        if (attempt === 0)
          cause.failure = buildClaudeFailure({
            failureClass: "capability_unavailable",
            checkpoint: "initialize",
            outcome: "not_started",
            effect: "none",
            retry: "transient",
          });
        throw cause;
      }
    }
    const observedAttempt = (options = {}) => {
      assertNamingSupported(
        options.session === undefined ? request.session : options.session,
      );
      settlement.directoryVerified = false;
      return runAttempt(request, {
        ...options,
        attempt: ++attempt,
        settlement,
      });
    };
    if (
      request.session !== undefined &&
      !SESSION_ID_PATTERN.test(request.session.id)
    ) {
      throw new ClaudeAdapterError("Claude request is invalid.", {
        code: "ERR_INVALID_CLAUDE_OPTIONS",
      });
    }
    try {
      await assertCapabilities(request);
      // Access-specific probes share no mutable selection with another kind.
      request = Object.freeze({
        ...request,
        isolationPolicy:
          request.workspacePolicy === undefined
            ? isolationPolicies[request.access]
            : directoryIsolationPolicies.get(request.access)?.[request.access],
      });
    } catch (cause) {
      if (
        request.access === "local-commit" &&
        cause instanceof ClaudeAdapterError
      ) {
        cause.setEffectStarted(false);
      }
      throw cause;
    }
    let result;
    try {
      result = await observedAttempt();
    } catch (cause) {
      if (request.signal?.aborted) {
        if (request.access === "local-commit") {
          throw new ClaudeAdapterError(
            "Local commit stopped before execution.",
            {
              cause,
              code: cause?.code ?? "ERR_CLAUDE_LOCAL_COMMIT_INTERRUPTED",
              diagnosticClass:
                cause instanceof ClaudeAdapterError
                  ? cause.diagnosticClass
                  : undefined,
              effectStarted: false,
            },
          );
        }
        throw cause;
      }
      if (directoryBoundary !== undefined && !settlement.directoryVerified)
        throw cause;
      if (!(cause instanceof ClaudeAdapterError)) {
        if (
          request.access === "local-commit" &&
          [
            "ERR_AGENT_ENVIRONMENT_PREPARATION",
            "ERR_EXECUTION_RESOURCE_UNVERIFIABLE",
          ].includes(cause?.code)
        ) {
          cause.failure = {
            ...cause.failure,
            checkpoint: "commit",
            commitExecutor: "not_started",
          };
        }
        throw cause;
      }
      if (cause.code === "ERR_CLAUDE_USAGE_LIMIT") {
        if (request.access === "local-commit") {
          cause.setEffectStarted(false);
        }
        throw cause;
      }
      if (request.access === "local-commit") {
        cause.setEffectStarted(false);
        throw cause;
      }
      // One native turn: no compacted continuation or fresh-session recovery.
      if (request.singleNativeTurn === true) throw cause;
      if (cause.code === "ERR_CLAUDE_CONTEXT_EXHAUSTED") {
        const forkSourceId =
          request.session?.mode === "fork" ? request.session.id : undefined;
        const sessionId =
          cause.sessionId ??
          (request.session?.mode === "continue"
            ? request.session.id
            : undefined);
        if (
          forkSourceId !== undefined &&
          (sessionId === undefined || sessionId === forkSourceId)
        ) {
          throw new ClaudeAdapterError(
            "Claude did not report a recoverable forked session.",
            {
              cause,
              code: "ERR_CLAUDE_PROTOCOL",
              diagnosticClass:
                CLAUDE_PROTOCOL_DIAGNOSTICS.forkLineageUnavailable,
            },
          );
        }
        if (sessionId !== undefined) {
          try {
            return await observedAttempt({
              recovery: "compact",
              session: { id: sessionId, mode: "continue" },
            });
          } catch (recoveryCause) {
            if (
              (directoryBoundary !== undefined &&
                !settlement.directoryVerified) ||
              !(recoveryCause instanceof ClaudeAdapterError) ||
              recoveryCause.code !== "ERR_CLAUDE_CONTEXT_EXHAUSTED"
            ) {
              throw recoveryCause;
            }
            if (forkSourceId !== undefined) {
              throw new ClaudeAdapterError(
                "Claude forked session context is still full.",
                {
                  cause: recoveryCause,
                  code: "ERR_CLAUDE_CONTEXT_EXHAUSTED",
                  diagnosticClass: "context_exhausted",
                  recoverable: true,
                  sessionId,
                },
              );
            }
          }
        }
        assertNamingSupported(null);
        if ((await request.onFreshSession?.()) === false) throw cause;
        request.signal?.throwIfAborted();
        result = await observedAttempt({
          recovery: "fresh",
          session: null,
        });
      } else if (
        cause.code === "ERR_CLAUDE_CONTINUATION_SESSION_UNAVAILABLE" &&
        request.session?.mode === "continue"
      ) {
        assertNamingSupported(null);
        if ((await request.onFreshSession?.()) === false) throw cause;
        request.signal?.throwIfAborted();
        result = await observedAttempt({
          recovery: "fresh",
          session: null,
        });
      } else {
        throw cause;
      }
    }
    if (request.access === "local-commit") {
      await createAuthorizedCommit(request);
    }
    return result;
  }

  return Object.freeze({
    id: CLAUDE_BACKEND_ID,
    probe,
    async canReadFiles({ access, paths, workspacePolicy }) {
      await probe({ access, workspacePolicy });
      const policies =
        workspacePolicy === undefined
          ? isolationPolicies
          : directoryIsolationPolicies.get(access);
      const boundary = await prepareDirectoryPolicy(
        { access, workspacePolicy },
        ClaudeAdapterError,
      );
      return canReadClaudeFiles(
        paths,
        policies?.[access],
        boundary === undefined
          ? []
          : [workspacePolicy.workspacePath, ...boundary.mounts.protectedPaths],
      );
    },
    run,
  });
}

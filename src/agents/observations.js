import { isRecord } from "./adapter-contract.js";

const TOKEN_FIELDS = Object.freeze([
  "inputTokens",
  "cachedInputTokens",
  "cacheWriteInputTokens",
  "outputTokens",
  "reasoningOutputTokens",
  "totalTokens",
]);
const FIELDS = Object.freeze([
  "attempt",
  "turn",
  "kind",
  "outcome",
  "accounting",
  "last",
  "cumulative",
  "cumulativeScope",
  "inputIncludesCached",
  "outputIncludesReasoning",
  "contextCapacity",
  "commandCompletions",
  "compactions",
  "factsIncomplete",
]);
// Fixed predicates a provider command launcher or shell guard names when it
// refuses a command. A reported stage grants nothing and a missing one proves
// nothing; command output can imitate either.
export const COMMAND_REFUSAL_STAGES = Object.freeze([
  "token_absent",
  "token_mismatch",
  "projection",
  "grammar_prefix",
  "grammar_mounts",
  "mount_root",
  "mount_path_parent",
  "mount_path_resolve",
  "mount_path_stat",
  "mount_tmpfs_type",
  "mount_tmpfs_missing",
  "mount_tmpfs_in_tmpfs",
  "mount_tmpfs_prot_prot",
  "mount_tmpfs_prot_priv",
  "mount_tmpfs_prot_out",
  "mount_tmpfs_priv_prot",
  "mount_tmpfs_priv_priv",
  "mount_tmpfs_priv_out",
  "mount_tmpfs_out_prot",
  "mount_tmpfs_out_priv",
  "mount_tmpfs_out_out",
  "mount_tmpfs_not_directory",
  "mount_tmpfs_overlap",
  "mount_tmp_parent_stat",
  "mount_tmp_parent_type",
  "mount_tmp_parent_owner",
  "mount_tmp_parent_mode",
  "mount_tmp_parent_path",
  "mount_tmp_open",
  "mount_tmp_fd_stat",
  "mount_tmp_fd_owner",
  "mount_tmp_fd_target",
  "mount_self_missing",
  "mount_write_relocated",
  "mount_write_outside",
  "mount_write_git",
  "mount_write_ro_overlap",
  "mount_mask_source",
  "mount_ro_root",
  "mount_dir_mask_on_file",
  "mount_file_mask_on_dir",
  "mount_mask_overlap",
  "mount_ro_relocated",
  "mount_ro_null_nonfile",
  "mount_ro_ancestor",
  "mount_ro_reserved",
  "grammar_namespaces",
  "grammar_command",
  "seccomp_filter",
  "bubblewrap_spawn",
  "bubblewrap_signal",
  "bubblewrap_status_missing",
  "cleanup",
  "child_status_125",
  "shell_proof_absent",
  "shell_proof_mismatch",
]);
const RECEIPT_FIELDS = Object.freeze(["result", "stages", "otherOutput"]);
const RECEIPT_RESULTS = Object.freeze([
  "succeeded",
  "exit_125",
  "failed_other",
  "missing",
  "inconclusive",
]);
export const isObservationCount = (value) =>
  Number.isSafeInteger(value) && value >= 0;

function exact(value, fields) {
  return (
    isRecord(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

// A transient receipt for the turn's literal `true` command. It reports only
// what the provider returned and never enters a native observation record.
export function normalizeTrueCommandReceipt(value) {
  if (value === null) return null;
  const invalid = () => {
    throw new TypeError("True-command receipt is invalid.");
  };
  // Reject extra own fields and sparse stages. Read each stage once into a
  // bounded dense copy before validation.
  if (
    !exact(value, RECEIPT_FIELDS) ||
    Reflect.ownKeys(value).length !== RECEIPT_FIELDS.length
  )
    invalid();
  const { result, stages: source, otherOutput } = value;
  if (!Array.isArray(source)) invalid();
  const length = source.length;
  if (!Number.isSafeInteger(length) || length < 0 || length > 4) invalid();
  const stages = [];
  for (let index = 0; index < length; index++) {
    if (!Object.hasOwn(source, index)) invalid();
    stages.push(source[index]);
  }
  if (
    !RECEIPT_RESULTS.includes(result) ||
    !stages.every((stage) => COMMAND_REFUSAL_STAGES.includes(stage)) ||
    (stages.length > 0 && result !== "exit_125") ||
    typeof otherOutput !== "boolean" ||
    (otherOutput && !["exit_125", "failed_other"].includes(result))
  )
    invalid();
  return Object.freeze({
    result,
    stages: Object.freeze(stages),
    otherOutput,
  });
}

// Unknown counters remain null; native snapshots are never added together.
function normalizeUsageSnapshot(value) {
  if (
    !exact(value, TOKEN_FIELDS) ||
    TOKEN_FIELDS.some(
      (field) => value[field] !== null && !isObservationCount(value[field]),
    )
  ) {
    throw new TypeError("Provider usage snapshot is invalid.");
  }
  return Object.freeze({ ...value });
}

export function normalizeProviderObservation(value) {
  if (
    !exact(value, FIELDS) ||
    !isObservationCount(value.attempt) ||
    value.attempt < 1 ||
    value.attempt > 3 ||
    !isObservationCount(value.turn) ||
    value.turn < 1 ||
    value.turn > 3 ||
    !["primary", "recovery", "compaction"].includes(value.kind) ||
    !["completed", "failed", "incomplete"].includes(value.outcome) ||
    !["missing", "incomplete", "reported"].includes(value.accounting) ||
    !["thread", "attempt"].includes(value.cumulativeScope) ||
    typeof value.factsIncomplete !== "boolean" ||
    typeof value.inputIncludesCached !== "boolean" ||
    ![true, false, null].includes(value.outputIncludesReasoning) ||
    (value.contextCapacity !== null &&
      !isObservationCount(value.contextCapacity)) ||
    !isObservationCount(value.commandCompletions) ||
    value.commandCompletions > 16_384 ||
    !isObservationCount(value.compactions) ||
    value.compactions > 16_384 ||
    (value.accounting === "missing") !==
      (value.last === null && value.cumulative === null) ||
    (value.accounting === "reported" && value.outcome !== "completed")
  ) {
    throw new TypeError("Provider observation is invalid.");
  }
  const normalized = { ...value };
  for (const field of ["last", "cumulative"]) {
    normalized[field] =
      value[field] === null ? null : normalizeUsageSnapshot(value[field]);
    const usage = normalized[field];
    if (
      usage &&
      ((value.inputIncludesCached &&
        usage.inputTokens !== null &&
        usage.cachedInputTokens !== null &&
        usage.cachedInputTokens > usage.inputTokens) ||
        (value.outputIncludesReasoning === true &&
          usage.outputTokens !== null &&
          usage.reasoningOutputTokens !== null &&
          usage.reasoningOutputTokens > usage.outputTokens))
    ) {
      throw new TypeError("Provider observation subsets are invalid.");
    }
  }
  return Object.freeze(normalized);
}

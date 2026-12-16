import { createHash } from "node:crypto";
import { isRecord } from "../adapter-contract.js";
import { COMMAND_REFUSAL_STAGES } from "../observations.js";
import { createTurnProgress } from "../turn-progress.js";

const MAX_LINE_BYTES = 16 * 1024 * 1024;
const MAX_STREAM_BYTES = 64 * 1024 * 1024;
const SESSION_ID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const DELTA_FIELDS = new Map([
  ["text_delta", ["text", "text"]],
  ["thinking_delta", ["thinking", "thinking"]],
  ["input_json_delta", ["tool_use", "partial_json"]],
]);
const identifier = (value) =>
  typeof value === "string" && value.length > 0 && value.length <= 512;
export { identifier as isClaudeIdentifier };
// Each class names only the protocol predicate its guard proved violated.
export const CLAUDE_PROTOCOL_DIAGNOSTICS = Object.freeze({
  invalidJson: "protocol_invalid_json",
  invalidRecord: "protocol_invalid_record",
  invalidUtf8: "protocol_invalid_utf8",
  lineLimit: "protocol_line_limit",
  streamLimit: "protocol_stream_limit",
  trackingLimit: "protocol_tracking_limit",
  resultMissing: "protocol_result_missing",
  resultDuplicate: "protocol_result_duplicate",
  assistantAfterResult: "protocol_assistant_after_result",
  userAfterResult: "protocol_user_after_result",
  streamEventAfterResult: "protocol_stream_event_after_result",
  sessionMismatch: "protocol_session_mismatch",
  continuationMismatch: "protocol_continuation_mismatch",
  forkLineageInvalid: "protocol_fork_lineage_invalid",
  forkLineageUnavailable: "protocol_fork_lineage_unavailable",
  deniedResultSessionInvalid: "protocol_denied_result_session_invalid",
  successAfterProcessFailure: "protocol_success_after_process_failure",
  errorResultInvalid: "protocol_error_result_invalid",
  observerFailed: "protocol_observer_failed",
});
const DIAGNOSTICS = CLAUDE_PROTOCOL_DIAGNOSTICS;
const POST_RESULT_DIAGNOSTICS = new Map([
  ["assistant", DIAGNOSTICS.assistantAfterResult],
  ["user", DIAGNOSTICS.userAfterResult],
  ["stream_event", DIAGNOSTICS.streamEventAfterResult],
]);
// Closed native decision_reason_code values; free-text reasons are never read.
export const CLAUDE_PERMISSION_REASON_CODES = Object.freeze([
  "classifier_transcript_too_long",
  "outside_reads_blocked",
  "memory_paused",
  "auto_mode_no_check_in_session",
  "auto_mode_stop_no_check_in_session",
  "auto_mode_stop_no_result_for_calls",
  "auto_mode_stop_no_verdict",
]);
const PERMISSION_REASON_CODES = new Set(CLAUDE_PERMISSION_REASON_CODES);
const MAX_PERMISSION_REASONS = 16_384;
// A repeated event leaves its tool call without a known code.
const CONFLICTING_REASON = Object.freeze({});
const MAX_RECEIPT_IDS = 16_384;
const MAX_RECEIPT_UNITS = 4096;
const MAX_RECEIPT_DEPTH = 32;
// The fixed line the launchers and shell guard write before refusing.
const REFUSAL_MARKER = "agent-runner-claude-command: refused stage=";
const EXIT_HEADER = "Exit code ";
const DIGITS = "0123456789";
const EVIDENCE = Object.freeze({ use: 1, trueUse: 2, result: 4, task: 8 });
const receiptOf = (result, stages = [], otherOutput = false) =>
  Object.freeze({ result, stages: Object.freeze(stages), otherOutput });
const INCONCLUSIVE = receiptOf("inconclusive");

// A digest of the sorted-key canonical JSON of a bounded plain input, or
// undefined; no input text is retained. Every pending stack entry emits at
// least one unit, so the stack stays bounded.
function inputFingerprint(input) {
  try {
    let output = "";
    const remaining = () => MAX_RECEIPT_UNITS - output.length;
    const stack = [{ value: input, depth: 0 }];
    while (stack.length > 0) {
      const item = stack.pop();
      if (typeof item === "string") {
        if (item.length > remaining()) return undefined;
        output += item;
        continue;
      }
      const { value, depth } = item;
      if (depth > MAX_RECEIPT_DEPTH) return undefined;
      if (value === null || typeof value === "boolean") {
        stack.push(String(value));
      } else if (typeof value === "number") {
        if (!Number.isFinite(value)) return undefined;
        stack.push(JSON.stringify(value));
      } else if (typeof value === "string") {
        if (value.length > remaining()) return undefined;
        stack.push(JSON.stringify(value));
      } else if (Array.isArray(value) || isRecord(value)) {
        const array = Array.isArray(value);
        const keys = array ? undefined : Object.keys(value);
        const length = array ? value.length : keys.length;
        if (stack.length + length + 2 > remaining()) return undefined;
        keys?.sort();
        output += array ? "[" : "{";
        stack.push(array ? "]" : "}");
        for (let index = length - 1; index >= 0; index--) {
          if (array && !Object.hasOwn(value, index)) return undefined;
          const key = array ? index : keys[index];
          stack.push({ value: value[key], depth: depth + 1 });
          if (!array) stack.push(":", { value: key, depth: depth + 1 });
          if (index > 0) stack.push(",");
        }
      } else {
        return undefined;
      }
    }
    return createHash("sha256").update(output).digest("hex");
  } catch {
    return undefined;
  }
}

// Reads only the correlated result; command output can imitate a marker.
function classifyResult(block) {
  const { content, is_error: isError } = block;
  if (isError !== undefined && typeof isError !== "boolean")
    return INCONCLUSIVE;
  const blocks =
    typeof content === "string" ? [{ type: "text", text: content }] : content;
  if (!Array.isArray(blocks)) return INCONCLUSIVE;

  const texts = [];
  let units = 0;
  for (const item of blocks) {
    if (
      !isRecord(item) ||
      item.type !== "text" ||
      typeof item.text !== "string"
    )
      return INCONCLUSIVE;
    if (isError && item.text.length > 0) {
      units += item.text.length;
      if (units > MAX_RECEIPT_UNITS) return INCONCLUSIVE;
      texts.push(item.text);
    }
  }
  if (!isError) return receiptOf("succeeded");

  // String operations only: result text never enters shared RegExp state.
  const lines = texts
    .flatMap((text) =>
      text
        .split("\n")
        .map((line, index, all) =>
          index < all.length - 1 && line.endsWith("\r")
            ? line.slice(0, -1)
            : line,
        ),
    )
    .filter((text) => text.length > 0);
  const code = lines[0]?.startsWith(EXIT_HEADER)
    ? lines[0].slice(EXIT_HEADER.length)
    : "";
  if (code.length === 0 || ![...code].every((digit) => DIGITS.includes(digit)))
    return INCONCLUSIVE;
  const rest = lines.slice(1);
  if (code !== "125") return receiptOf("failed_other", [], rest.length > 0);
  const stages = [];
  let otherOutput = false;
  for (const text of rest) {
    // Keep the vocabulary constant, never a slice of the result text.
    const stage = COMMAND_REFUSAL_STAGES.find(
      (value) => text === REFUSAL_MARKER + value,
    );
    if (stage === undefined) otherOutput = true;
    else if (stages.push(stage) > 4) return INCONCLUSIVE;
  }
  return receiptOf("exit_125", stages, otherOutput);
}

export function createClaudeStream(
  onProgress,
  protocolError,
  observations,
  selectedSession,
) {
  const progress = createTurnProgress(onProgress);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const blocks = new Map();
  const commands = new Set();
  const tasks = new Set();
  const permissionReasons = new Map();
  let permissionReasonsOverflowed = false;
  let sessionId;
  let identityUncertain = false;
  let messageId;
  let buffer = "";
  let bytes = 0;
  // The first violated predicate classifies the stream rejection.
  let invalidClass;
  let trackingError;
  let hasRecords = false;
  let payload = null;
  let finished = false;
  const reject = (diagnosticClass) => {
    invalidClass ??= diagnosticClass;
  };
  const trackingLimit = () => {
    trackingError = protocolError(DIAGNOSTICS.trackingLimit);
    return trackingError;
  };
  // The unique foreground Bash `true` use, bound to the established session.
  // Receipt tracking keeps no text and never reaches the protocol-error path.
  const receiptEvidence = new Map();
  let candidate;
  let ambiguous = false;
  const receiptStep = (step) => {
    try {
      step();
    } catch {
      ambiguous = true;
    }
  };
  const noteEvidence = (id, kind) => {
    const seen = receiptEvidence.get(id);
    if (seen === undefined && receiptEvidence.size >= MAX_RECEIPT_IDS)
      ambiguous = true;
    else receiptEvidence.set(id, (seen ?? 0) | kind);
  };
  function receiptUses(recordType, message) {
    const eligible =
      recordType === "assistant" &&
      message.role === "assistant" &&
      identifier(message.id);
    for (const block of message.content) {
      if (
        !isRecord(block) ||
        block.type !== "tool_use" ||
        !identifier(block.id)
      )
        continue;
      const { id, name, input } = block;
      if (id === candidate?.id) {
        if (
          !eligible ||
          name !== "Bash" ||
          !isRecord(input) ||
          inputFingerprint(input) !== candidate.fingerprint
        )
          ambiguous = true;
        continue;
      }
      const trueUse =
        name === "Bash" && isRecord(input) && input.command === "true";
      if (trueUse) {
        const fingerprint =
          eligible &&
          candidate === undefined &&
          [undefined, false].includes(input.run_in_background) &&
          !receiptEvidence.has(id)
            ? inputFingerprint(input)
            : undefined;
        if (fingerprint === undefined) ambiguous = true;
        else candidate = { id, fingerprint, receipt: undefined };
      }
      noteEvidence(id, trueUse ? EVIDENCE.trueUse : EVIDENCE.use);
    }
  }
  function receiptResults(recordType, message) {
    const eligible = recordType === "user" && message.role === "user";
    for (const block of message.content) {
      if (
        !isRecord(block) ||
        block.type !== "tool_result" ||
        !identifier(block.tool_use_id)
      )
        continue;
      if (block.tool_use_id === candidate?.id) {
        if (!eligible || candidate.receipt !== undefined) ambiguous = true;
        else candidate.receipt = classifyResult(block);
      }
      noteEvidence(block.tool_use_id, EVIDENCE.result);
    }
  }
  function receiptTask(id) {
    if (!identifier(id)) return;
    if (id === candidate?.id) ambiguous = true;
    noteEvidence(id, EVIDENCE.task);
  }

  function observe(record) {
    const matchedObservations =
      (selectedSession?.mode === "continue" &&
        record.session_id !== selectedSession.id) ||
      (selectedSession?.mode === "fork" &&
        record.session_id === selectedSession.id)
        ? undefined
        : observations;
    if (record.type === "result") {
      if (payload !== null) reject(DIAGNOSTICS.resultDuplicate);
      if (sessionId !== undefined && record.session_id !== sessionId)
        reject(DIAGNOSTICS.sessionMismatch);
      payload = record;
      if (
        invalidClass === undefined &&
        SESSION_ID.test(record.session_id ?? "") &&
        typeof record.is_error === "boolean" &&
        typeof record.subtype === "string"
      ) {
        progress.semantic();
        matchedObservations?.result(record);
      }
      return;
    }
    if (!SESSION_ID.test(record.session_id ?? "")) return;
    if (record.type === "system" && record.subtype === "init") {
      if (payload !== null) {
        // Claude may re-emit its completed session's init after the result.
        if (record.session_id !== (sessionId ?? payload.session_id))
          reject(DIAGNOSTICS.sessionMismatch);
      } else if (sessionId === undefined) {
        sessionId = record.session_id;
        if (invalidClass === undefined) progress.semantic();
      } else if (sessionId !== record.session_id) {
        // Keep ordinary progress handling, but do not infer a new child's ID.
        identityUncertain = true;
      }
      return;
    }
    if (sessionId !== undefined && record.session_id !== sessionId) return;
    // Background lifetime evidence does not depend on the progress window.
    if (
      sessionId !== undefined &&
      record.type === "system" &&
      record.subtype === "task_started"
    )
      receiptStep(() => receiptTask(record.tool_use_id));
    const postResultDiagnostic = POST_RESULT_DIAGNOSTICS.get(record.type);
    if (payload !== null && postResultDiagnostic !== undefined) {
      reject(postResultDiagnostic);
      return;
    }
    if (
      sessionId === undefined ||
      invalidClass !== undefined ||
      payload !== null
    )
      return;
    if (record.type === "system") {
      if (
        record.subtype === "permission_denied" &&
        identifier(record.tool_use_id)
      ) {
        if (permissionReasons.has(record.tool_use_id))
          permissionReasons.set(record.tool_use_id, CONFLICTING_REASON);
        else if (permissionReasons.size >= MAX_PERMISSION_REASONS)
          permissionReasonsOverflowed = true;
        else
          permissionReasons.set(record.tool_use_id, {
            toolName: record.tool_name,
            code:
              !Object.hasOwn(record, "agent_id") &&
              PERMISSION_REASON_CODES.has(record.decision_reason_code)
                ? record.decision_reason_code
                : undefined,
          });
      }
      if (
        record.subtype === "compact_boundary" &&
        identifier(record.uuid) &&
        isRecord(record.compact_metadata) &&
        ["auto", "manual"].includes(record.compact_metadata.trigger) &&
        Number.isSafeInteger(record.compact_metadata.pre_tokens) &&
        record.compact_metadata.pre_tokens >= 0
      )
        matchedObservations?.compact(record.uuid);
      if (
        record.subtype === "task_started" &&
        record.task_type === "local_bash" &&
        identifier(record.task_id) &&
        commands.has(record.tool_use_id)
      ) {
        if (matchedObservations && tasks.size < 16_384)
          tasks.add(record.task_id);
        else if (!tasks.has(record.task_id))
          matchedObservations?.incompleteFacts();
        progress.start(JSON.stringify(["task", record.task_id]));
      } else if (
        record.subtype === "task_notification" &&
        identifier(record.task_id) &&
        ["completed", "failed", "stopped"].includes(record.status)
      ) {
        progress.complete(JSON.stringify(["task", record.task_id]));
        if (tasks.has(record.task_id))
          matchedObservations?.command(
            JSON.stringify(["task", record.task_id]),
          );
      }
      return;
    }
    if (record.type === "stream_event") {
      const event = record.event;
      if (!isRecord(event)) return;
      if (
        event.type === "message_start" &&
        isRecord(event.message) &&
        event.message.role === "assistant" &&
        identifier(event.message.id)
      ) {
        messageId = event.message.id;
        blocks.clear();
        progress.semantic();
      } else if (messageId !== undefined && event.type === "message_stop") {
        messageId = undefined;
        blocks.clear();
        progress.semantic();
      } else if (
        messageId !== undefined &&
        Number.isSafeInteger(event.index) &&
        event.index >= 0
      ) {
        if (
          event.type === "content_block_start" &&
          isRecord(event.content_block) &&
          ((event.content_block.type === "text" &&
            typeof event.content_block.text === "string") ||
            (event.content_block.type === "thinking" &&
              typeof event.content_block.thinking === "string") ||
            (event.content_block.type === "tool_use" &&
              identifier(event.content_block.id) &&
              typeof event.content_block.name === "string" &&
              isRecord(event.content_block.input)))
        ) {
          if (blocks.has(event.index)) return;
          if (blocks.size >= 1024) throw trackingLimit();
          blocks.set(event.index, event.content_block.type);
          progress.semantic();
        } else if (
          event.type === "content_block_stop" &&
          blocks.delete(event.index)
        ) {
          progress.semantic();
        } else if (
          event.type === "content_block_delta" &&
          isRecord(event.delta)
        ) {
          const { type } = event.delta;
          const field = DELTA_FIELDS.get(type);
          if (
            field &&
            blocks.get(event.index) === field[0] &&
            typeof event.delta[field[1]] === "string" &&
            event.delta[field[1]].length > 0
          )
            progress.semantic();
        }
      }
      return;
    }
    const message = record.message;
    if (!isRecord(message) || !Array.isArray(message.content)) return;
    if (record.type === "assistant" || record.type === "user") {
      // Misplaced blocks can conflict with either the candidate or its result.
      receiptStep(() => {
        receiptUses(record.type, message);
        receiptResults(record.type, message);
      });
    }
    if (
      record.type === "assistant" &&
      message.role === "assistant" &&
      identifier(message.id)
    ) {
      for (const block of message.content) {
        if (!isRecord(block)) continue;
        if (
          block.type === "tool_use" &&
          identifier(block.id) &&
          typeof block.name === "string" &&
          isRecord(block.input)
        ) {
          if (
            block.name === "Bash" &&
            typeof block.input.command === "string"
          ) {
            if (!commands.has(block.id) && commands.size >= 16_384)
              throw trackingLimit();
            commands.add(block.id);
            progress.start(JSON.stringify(["tool", block.id]));
          } else if (
            ["Read", "Edit", "Write", "Glob", "Grep"].includes(block.name)
          )
            progress.start(JSON.stringify(["tool", block.id]), false);
        } else if (
          (block.type === "text" &&
            typeof block.text === "string" &&
            block.text.length > 0) ||
          (block.type === "thinking" &&
            typeof block.thinking === "string" &&
            block.thinking.length > 0)
        )
          progress.semantic();
      }
    } else if (record.type === "user" && message.role === "user") {
      for (const block of message.content) {
        if (
          isRecord(block) &&
          block.type === "tool_result" &&
          identifier(block.tool_use_id) &&
          (block.is_error === undefined ||
            typeof block.is_error === "boolean") &&
          (block.content === undefined ||
            typeof block.content === "string" ||
            Array.isArray(block.content))
        ) {
          progress.complete(JSON.stringify(["tool", block.tool_use_id]));
          if (commands.has(block.tool_use_id))
            matchedObservations?.command(
              JSON.stringify(["tool", block.tool_use_id]),
            );
        }
      }
    }
  }

  function line(source) {
    if (Buffer.byteLength(source) > MAX_LINE_BYTES)
      throw protocolError(DIAGNOSTICS.lineLimit);
    if (source.trim().length === 0) return;
    let record;
    try {
      record = JSON.parse(source);
    } catch {
      reject(DIAGNOSTICS.invalidJson);
      return;
    }
    if (!isRecord(record) || typeof record.type !== "string") {
      hasRecords ||= isRecord(record);
      reject(DIAGNOSTICS.invalidRecord);
      return;
    }
    hasRecords = true;
    try {
      observe(record);
    } catch (cause) {
      // Progress callbacks and shared progress bounds remain unattributed.
      if (cause !== undefined && cause === trackingError) throw cause;
      throw protocolError();
    }
  }

  function write(chunk) {
    if (finished) throw protocolError();
    bytes += Buffer.byteLength(chunk);
    if (bytes > MAX_STREAM_BYTES) throw protocolError(DIAGNOSTICS.streamLimit);
    try {
      buffer += decoder.decode(
        Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk),
        { stream: true },
      );
    } catch {
      throw protocolError(DIAGNOSTICS.invalidUtf8);
    }
    let end;
    while ((end = buffer.indexOf("\n")) !== -1) {
      const source = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      line(source);
    }
    if (Buffer.byteLength(buffer) > MAX_LINE_BYTES)
      throw protocolError(DIAGNOSTICS.lineLimit);
  }

  return Object.freeze({
    get sessionId() {
      const id = sessionId ?? payload?.session_id;
      return invalidClass === undefined &&
        !identityUncertain &&
        SESSION_ID.test(id ?? "") &&
        (selectedSession?.mode !== "continue" || id === selectedSession.id) &&
        (selectedSession?.mode !== "fork" || id !== selectedSession.id)
        ? id
        : undefined;
    },
    // Re-binds a cached reason to the final stream state; unknown otherwise.
    permissionReason(expectedSessionId, toolUseId, toolName) {
      const id = this.sessionId;
      const entry = permissionReasons.get(toolUseId);
      return finished &&
        !permissionReasonsOverflowed &&
        id !== undefined &&
        id === payload?.session_id &&
        id === expectedSessionId &&
        entry?.code !== undefined &&
        typeof toolName === "string" &&
        entry.toolName === toolName
        ? entry.code
        : undefined;
    },
    // Conclusive only for the adapter-accepted, lineage-checked terminal.
    trueCommandReceipt(expectedSessionId) {
      try {
        if (
          !finished ||
          payload === null ||
          invalidClass !== undefined ||
          identityUncertain
        )
          return INCONCLUSIVE;
        const id = this.sessionId;
        if (
          id === undefined ||
          id !== payload.session_id ||
          id !== expectedSessionId ||
          ambiguous
        )
          return INCONCLUSIVE;
        if (candidate === undefined) return null;
        return candidate.receipt ?? receiptOf("missing");
      } catch {
        return INCONCLUSIVE;
      }
    },
    get trueCommandObserved() {
      return candidate !== undefined || ambiguous;
    },
    get hasRecords() {
      return hasRecords;
    },
    write,
    finish(fallback = "") {
      if (!finished) {
        // Injected process executors may provide only their bounded final output.
        if (bytes === 0) write(fallback);
        try {
          buffer += decoder.decode();
        } catch {
          throw protocolError(DIAGNOSTICS.invalidUtf8);
        }
        line(buffer);
        buffer = "";
        finished = true;
      }
      return payload;
    },
    assertValid() {
      if (invalidClass !== undefined) throw protocolError(invalidClass);
      if (payload === null) throw protocolError(DIAGNOSTICS.resultMissing);
    },
    retire() {
      try {
        progress.retire();
      } catch {
        throw protocolError(DIAGNOSTICS.observerFailed);
      }
    },
  });
}

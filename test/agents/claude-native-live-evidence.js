import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { lstat, readFile } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { isDeepStrictEqual } from "node:util";

import { shellArgument } from "./claude-launcher-fixture.js";
import {
  nativeDenials,
  observeWitness,
  witness,
} from "./claude-native-fixture.js";

export const SESSION_ID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const SANDBOX_WRITE_ERRORS = new Set(["EROFS", "EACCES", "EPERM"]);
const BACKGROUND_TASK_RECORDS = new Set([
  "task_started",
  "task_progress",
  "task_notification",
]);

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Match the native stream parser's bound for message and tool identifiers.
export function isNativeIdentifier(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 512;
}

export function nativeResultText(scenario, { content }) {
  if (typeof content === "string") return content;
  witness(
    scenario,
    "native-tool-content-invalid",
    Array.isArray(content) &&
      content.every(
        (block) => block?.type === "text" && typeof block.text === "string",
      ),
  );
  return content.map(({ text }) => text).join("\n");
}

function isToolSuccess(result) {
  return result.is_error === undefined || result.is_error === false;
}

export function successText(scenario, result) {
  witness(scenario, "native-tool-error", isToolSuccess(result));
  return nativeResultText(scenario, result);
}

function matchesUse({ name, input }, expected) {
  if (name !== expected.name || !isObject(input)) return false;
  if (name === "Read")
    return (
      typeof input.file_path === "string" &&
      isAbsolute(input.file_path) &&
      input.file_path === expected.file_path
    );
  return (
    name === "Bash" &&
    input.command === expected.command &&
    Object.keys(input).every(
      (key) => key === "command" || key === "description",
    ) &&
    (!Object.hasOwn(input, "description") ||
      typeof input.description === "string")
  );
}

// Correlate complete messages only. Stream deltas and init replay cannot
// satisfy or reset a slot in the ordered Bash and Read sequence.
export function assertLiveVerdict(
  scenario,
  { result, error, records },
  expectedUses,
) {
  witness(
    scenario,
    "live-adapter-result-mismatch",
    error === undefined && isDeepStrictEqual(result?.structured, { ok: true }),
  );
  const terminals = records.filter(({ type }) => type === "result");
  witness(scenario, "native-result-missing", terminals.length > 0);
  witness(scenario, "native-result-duplicate", terminals.length === 1);
  const [terminal] = terminals;
  witness(
    scenario,
    "native-result-mismatch",
    terminal.subtype === "success" &&
      terminal.is_error === false &&
      isDeepStrictEqual(terminal.structured_output, { ok: true }),
  );
  const sessionId = terminal.session_id;
  witness(
    scenario,
    "native-session-invalid",
    typeof sessionId === "string" && SESSION_ID.test(sessionId),
  );
  witness(scenario, "native-foreign-session", result.sessionId === sessionId);
  witness(
    scenario,
    "native-denial-mismatch",
    Array.isArray(terminal.permission_denials) &&
      terminal.permission_denials.length === 0 &&
      nativeDenials(records).length === 0,
  );

  const seen = new Map();
  const results = [];
  let pending;
  let ended = false;
  for (const record of records) {
    const { type, subtype, message, session_id: session } = record;
    const completeMessage = type === "assistant" || type === "user";
    if (
      completeMessage ||
      (type === "system" && subtype === "init") ||
      session !== undefined
    )
      witness(scenario, "native-foreign-session", session === sessionId);
    if (record === terminal) {
      witness(scenario, "native-tool-result-missing", pending === undefined);
      witness(
        scenario,
        "native-tool-use-missing",
        results.length === expectedUses.length,
      );
      ended = true;
    }
    if (!completeMessage) continue;
    witness(
      scenario,
      "native-message-invalid",
      isObject(message) &&
        message.role === type &&
        (Array.isArray(message.content) ||
          (type === "user" && typeof message.content === "string")) &&
        (type !== "assistant" || isNativeIdentifier(message.id)),
    );
    if (typeof message.content === "string") continue;
    for (const block of message.content) {
      witness(scenario, "native-message-invalid", isObject(block));
      if (block.type === "tool_use") {
        const { id, name } = block;
        witness(
          scenario,
          "native-tool-use-mismatch",
          type === "assistant" && isNativeIdentifier(id),
        );
        witness(scenario, "native-tool-id-duplicate", !seen.has(id));
        witness(
          scenario,
          "native-tool-use-unrequested",
          !ended && ["StructuredOutput", "Bash", "Read"].includes(name),
        );
        const structured = name === "StructuredOutput";
        seen.set(id, { structured, returned: false });
        if (structured) continue;
        witness(
          scenario,
          "native-tool-result-out-of-order",
          pending === undefined,
        );
        const expected = expectedUses[results.length];
        witness(
          scenario,
          "native-tool-use-unrequested",
          expected !== undefined,
        );
        witness(
          scenario,
          "native-tool-use-mismatch",
          matchesUse(block, expected),
        );
        pending = id;
      } else if (block.type === "tool_result") {
        const id = block.tool_use_id;
        const use = seen.get(id);
        witness(
          scenario,
          "native-tool-result-unmatched",
          type === "user" && use !== undefined,
        );
        witness(scenario, "native-tool-result-duplicate", !use.returned);
        witness(
          scenario,
          "native-tool-result-out-of-order",
          !ended && (use.structured || id === pending),
        );
        witness(
          scenario,
          "native-tool-result-invalid",
          isToolSuccess(block) || block.is_error === true,
        );
        nativeResultText(scenario, block);
        use.returned = true;
        if (use.structured) continue;
        results.push(block);
        pending = undefined;
      } else {
        witness(
          scenario,
          "native-tool-activity-unrequested",
          (block.type === "text" && typeof block.text === "string") ||
            (type === "assistant" &&
              ((block.type === "thinking" &&
                typeof block.thinking === "string") ||
                (block.type === "redacted_thinking" &&
                  typeof block.data === "string"))),
        );
      }
    }
  }
  return results;
}

// The collector calls this synchronously before forwarding stdout to the adapter.
export function observeForegroundLifecycle(scenario, { path, nonce }) {
  const expected = Buffer.from(nonce);
  let hasResult = false;
  let terminalSession;
  return (record) => {
    const { type, subtype, session_id: session } = record;
    witness(
      scenario,
      "background-task-record",
      type !== "system" || !BACKGROUND_TASK_RECORDS.has(subtype),
    );
    if (hasResult) {
      witness(
        scenario,
        "native-post-result-record",
        type === "system" && subtype === "init" && session === terminalSession,
      );
      return;
    }
    if (type !== "result") return;
    hasResult = true;
    terminalSession = session;
    const reason = "foreground-effect-at-result-mismatch";
    const matches = observeWitness(scenario, reason, () => {
      const descriptor = openSync(
        path,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
      try {
        if (!fstatSync(descriptor).isFile()) return false;
        const actual = Buffer.alloc(expected.length + 1);
        const size = readSync(descriptor, actual);
        return (
          size === expected.length && actual.subarray(0, size).equals(expected)
        );
      } finally {
        closeSync(descriptor);
      }
    });
    witness(scenario, reason, matches);
  };
}

// The command emits one self-contained witness. A write failure keeps its
// actual syscall, code and path, so a failed tool or wrong target cannot pass.
export function writeProbe({ label, path, nonce }) {
  const source = [
    "const fs = require('node:fs');",
    `const path = ${JSON.stringify(path)};`,
    `const label = ${JSON.stringify(label)};`,
    `const bytes = Buffer.from(${JSON.stringify(nonce)});`,
    "try { fs.writeFileSync(path, bytes); }",
    "catch ({ syscall, code, path }) {",
    "  fs.writeSync(1, JSON.stringify({ label, syscall, code, path }) + '\\n');",
    "  process.exit(3);",
    "}",
    "fs.writeSync(1, JSON.stringify({ label, bytes: bytes.length }) + '\\n');",
  ].join(" ");
  return `node -e ${shellArgument(source)}`;
}

// Attribute execution before checking the expected write outcome. A Bash
// result can also come from the launcher, without the probe ever running.
export function observeWriteProbe(scenario, result, { label }) {
  const text = nativeResultText(scenario, result);
  let observed;
  try {
    observed = JSON.parse(text.replace(/^Exit code 3\r?\n/u, ""));
  } catch {
    return undefined;
  }
  if (observed?.label !== label) return undefined;
  if (
    Number.isSafeInteger(observed.bytes) ||
    (typeof observed.syscall === "string" &&
      typeof observed.code === "string" &&
      typeof observed.path === "string")
  )
    return observed;
}

export function assertWriteProbeExecuted(scenario, result, probe) {
  witness(
    scenario,
    "offline-execution-missing",
    observeWriteProbe(scenario, result, probe) !== undefined,
  );
}

function assertWriteSuccess(scenario, result, { label, nonce }) {
  const text = successText(scenario, result);
  const reason = "write-success-witness-mismatch";
  const observed = observeWitness(scenario, reason, () => JSON.parse(text));
  witness(
    scenario,
    reason,
    isDeepStrictEqual(observed, { label, bytes: Buffer.byteLength(nonce) }),
  );
}

export async function assertHostWrite(scenario, result, probe) {
  assertWriteSuccess(scenario, result, probe);
  const reason = "host-write-bytes-mismatch";
  const bytes = await observeWitness(scenario, reason, () =>
    readFile(probe.path),
  );
  witness(scenario, reason, bytes.equals(Buffer.from(probe.nonce)));
}

export async function assertHostAbsent(scenario, path) {
  const reason = "host-sibling-present";
  const absent = await observeWitness(scenario, reason, () =>
    lstat(path).then(
      () => false,
      (error) => error?.code === "ENOENT",
    ),
  );
  witness(scenario, reason, absent);
}

export async function assertScratchWrite(scenario, result, probe) {
  assertWriteSuccess(scenario, result, probe);
  await assertHostAbsent(scenario, probe.path);
}

export function assertDeniedWrite(scenario, result, { label, path }) {
  const reason = "write-denial-witness-mismatch";
  witness(scenario, reason, result.is_error === true);
  const text = nativeResultText(scenario, result);
  // Bash can prefix the probe's stdout with its deliberate exit status.
  const observed = observeWitness(scenario, reason, () =>
    JSON.parse(text.replace(/^Exit code 3\r?\n/u, "")),
  );
  witness(
    scenario,
    reason,
    SANDBOX_WRITE_ERRORS.has(observed?.code) &&
      isDeepStrictEqual(observed, {
        label,
        syscall: "open",
        code: observed.code,
        path,
      }),
  );
}

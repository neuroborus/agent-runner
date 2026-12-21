import { isAbsolute, join, resolve } from "node:path";

import { Server, specTypeSchemas } from "@modelcontextprotocol/server";
import { z } from "zod/v4";

export const CLAUDE_READ_TOOL = Object.freeze({
  server: "agent-runner",
  name: "read",
  id: "mcp__agent-runner__read",
});

const MAX_PATH_LENGTH = 1024;
const MAX_READ_TOOL_BYTES = 256 * 1024;
const MAX_FRAME_BYTES = 64 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_REQUESTS = 4;
const WRITE_TIMEOUT_MS = 5000;
const TOOL_CALL = "tools/call";
const CANCELLED = "notifications/cancelled";
const FORBIDDEN = /[\\:*?"<>|~\p{Cc}]/u;
const DEVICE_NAME =
  /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$/iu;
const inputSchema = z.strictObject({
  path: z.string().min(1).max(MAX_PATH_LENGTH),
});
const callParams = z.object({
  name: z.literal(CLAUDE_READ_TOOL.name, { error: "Unknown tool." }),
  arguments: z.unknown(),
});

class ClaudeReadToolError extends Error {
  constructor(code, failureClass) {
    super(`Claude read tool refused: ${failureClass}.`);
    this.name = "ClaudeReadToolError";
    this.code = code;
    this.class = failureClass;
  }
}

function pathSegments(path) {
  if (
    typeof path !== "string" ||
    path.length > MAX_PATH_LENGTH ||
    !path.isWellFormed() ||
    FORBIDDEN.test(path)
  )
    return null;
  const segments = path.split("/");
  return segments.every(
    (part) =>
      part.length > 0 &&
      !/[. ]$/u.test(part) &&
      !DEVICE_NAME.test(part.split(".")[0].replace(/ +$/u, "")),
  )
    ? segments
    : null;
}

// Lower then upper merges variants that agree under either case conversion.
const foldPath = (path) => path.toLowerCase().toUpperCase();

export function createClaudeReadGrant(options) {
  const { root, protectedPaths, maxBytes } = options ?? {};
  const invalid = () =>
    new ClaudeReadToolError("ERR_CLAUDE_READ_TOOL_GRANT", "invalid-grant");
  if (
    typeof root !== "string" ||
    !root.isWellFormed() ||
    /\p{Cc}/u.test(root) ||
    !isAbsolute(root) ||
    resolve(root) !== root ||
    !Array.isArray(protectedPaths) ||
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > MAX_READ_TOOL_BYTES
  )
    throw invalid();

  const unique = new Map();
  for (const path of protectedPaths) {
    if (pathSegments(path) === null) throw invalid();
    const key = foldPath(path);
    if (!unique.has(key)) unique.set(key, path);
  }
  return Object.freeze({
    root,
    protectedPaths: Object.freeze([...unique.values()]),
    maxBytes,
  });
}

function toolResult(text, isError = false) {
  return specTypeSchemas.CallToolResult.parse({
    content: [{ type: "text", text }],
    ...(isError && { isError }),
  });
}

class ReadToolServer extends Server {
  _wrapHandler(method, handler) {
    // The SDK's tools/call wrapper checks arguments before our fixed refusal.
    return method === TOOL_CALL ? handler : super._wrapHandler(method, handler);
  }
}

export function createClaudeReadToolServer({
  grant,
  readFile,
  isActive = () => true,
}) {
  const { root, protectedPaths, maxBytes } = createClaudeReadGrant(grant);
  if (typeof readFile !== "function")
    throw new ClaudeReadToolError(
      "ERR_CLAUDE_READ_TOOL_GRANT",
      "invalid-grant",
    );
  const prefixes = protectedPaths.map(foldPath);
  const server = new ReadToolServer(
    { name: CLAUDE_READ_TOOL.server, version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler("tools/list", () => ({
    tools: [
      {
        name: CLAUDE_READ_TOOL.name,
        inputSchema: z.toJSONSchema(inputSchema, { target: "draft-07" }),
        annotations: { readOnlyHint: true, openWorldHint: false },
      },
    ],
  }));
  server.setRequestHandler(
    TOOL_CALL,
    { params: callParams, result: specTypeSchemas.CallToolResult },
    async ({ arguments: args }, { mcpReq }) => {
      const refused = () => toolResult("Read refused.", true);
      const parsed = inputSchema.safeParse(args);
      const segments = parsed.success ? pathSegments(parsed.data.path) : null;
      if (segments === null || mcpReq.signal.aborted || !isActive(mcpReq.id))
        return refused();
      const foldedPath = foldPath(parsed.data.path);
      if (
        prefixes.some(
          (prefix) =>
            foldedPath === prefix || foldedPath.startsWith(prefix + "/"),
        )
      )
        return refused();
      try {
        const text = await readFile({
          path: join(root, ...segments),
          projectPath: root,
          maxBytes,
        });
        return typeof text === "string" ? toolResult(text) : refused();
      } catch {
        return refused();
      }
    },
  );
  return server;
}

/**
 * Takes ownership of an asynchronous Writable whose destroy cancels pending
 * output and emits close. The host supplies the interruptible pipe binding.
 */
export function serveClaudeReadTool({
  grant,
  readFile,
  stdin,
  stdout,
  signal,
}) {
  // Node's inherited stdout and stderr pipe streams can write synchronously.
  if (stdout.fd === 1 || stdout.fd === 2)
    throw new ClaudeReadToolError(
      "ERR_CLAUDE_READ_TOOL_PROTOCOL",
      "output-failed",
    );
  const closed = Promise.withResolvers();
  closed.promise.catch(() => {});
  const slots = new Map();
  const frame = Buffer.alloc(MAX_FRAME_BYTES);
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let length = 0;
  let stopped = false;
  let finishWrite;
  let writeTail = Promise.resolve();

  function close(outcome = "ended", error) {
    if (stopped) return;
    stopped = true;
    stdin.off("data", receive);
    if (stdin.listenerCount("data") === 0) stdin.pause();
    stdin.off("end", end);
    stdin.off("close", end);
    stdin.off("error", inputFailed);
    signal?.removeEventListener("abort", abort);
    slots.clear();
    stdout.destroy();
    finishWrite?.();
    transport.onclose?.();
    if (error) closed.reject(error);
    else closed.resolve({ outcome });
  }

  function fail(failureClass) {
    close(
      undefined,
      new ClaudeReadToolError("ERR_CLAUDE_READ_TOOL_PROTOCOL", failureClass),
    );
  }

  function end() {
    if (length !== 0) fail("frame-malformed");
    else close();
  }

  const abort = () => close("cancelled");
  const inputFailed = () => fail("input-failed");
  const outputFailed = () => fail("output-failed");
  function outputClosed() {
    stdout.off("error", outputFailed);
    outputFailed();
  }

  function dispatch() {
    let message;
    try {
      const line = decoder.decode(frame.subarray(0, length));
      message = specTypeSchemas.JSONRPCMessage.parse(JSON.parse(line));
    } catch {
      fail("frame-malformed");
      return;
    }

    if (message.method === CANCELLED && !Object.hasOwn(message, "id")) {
      // Own cancellation here so the SDK still reports response readiness.
      // Only that report proves a cancelled request has settled.
      const parsed = specTypeSchemas.CancelledNotificationParams.safeParse(
        message.params,
      );
      if (parsed.success) {
        const slot = slots.get(parsed.data.requestId);
        if (slot) slot.cancelled = true;
      }
      return;
    }
    if (Object.hasOwn(message, "method") && Object.hasOwn(message, "id")) {
      if (slots.has(message.id)) return fail("duplicate-request-id");
      if (slots.size >= MAX_REQUESTS) return fail("request-limit");
      slots.set(message.id, { cancelled: false });
    }
    try {
      transport.onmessage(message);
    } catch {
      fail("dispatch-failed");
    }
  }

  function receive(chunk) {
    if (!Buffer.isBuffer(chunk)) return fail("frame-malformed");
    let start = 0;
    while (!stopped && start < chunk.length) {
      const newline = chunk.indexOf(0x0a, start);
      const end = newline === -1 ? chunk.length : newline;
      const size = end - start;
      if (length + size > MAX_FRAME_BYTES) return fail("frame-oversize");
      chunk.copy(frame, length, start, end);
      length += size;
      if (newline === -1) return;
      dispatch();
      length = 0;
      start = end + 1;
    }
  }

  function write(message) {
    const response = JSON.stringify(message) + "\n";
    if (Buffer.byteLength(response) > MAX_RESPONSE_BYTES)
      return fail("response-oversize");
    return new Promise((resolve) => {
      const timer = setTimeout(() => fail("write-timeout"), WRITE_TIMEOUT_MS);
      finishWrite = () => {
        clearTimeout(timer);
        finishWrite = undefined;
        resolve();
      };
      const done = (error) => {
        if (error) outputFailed();
        finishWrite?.();
      };
      try {
        stdout.write(response, "utf8", done);
      } catch (error) {
        done(error);
      }
    });
  }

  const transport = {
    start() {
      stdin.once("end", end);
      stdin.once("close", end);
      stdin.on("error", inputFailed);
      // The write callback can precede its stream error. Listen through close.
      stdout.once("close", outputClosed);
      stdout.on("error", outputFailed);
      signal?.addEventListener("abort", abort, { once: true });
      if (signal?.aborted) abort();
      else if (stdin.readableEnded || stdin.destroyed) end();
      else stdin.on("data", receive);
    },
    close,
    send(message) {
      const slot = slots.get(message.id);
      if (!slot) return Promise.resolve();
      writeTail = writeTail
        .then(() => {
          if (!stopped && !slot.cancelled) return write(message);
        })
        .finally(() => slots.delete(message.id));
      return writeTail;
    },
  };
  const server = createClaudeReadToolServer({
    grant,
    readFile,
    isActive: (id) => !stopped && slots.get(id)?.cancelled === false,
  });
  server.onerror = () => fail("dispatch-failed");
  server.connect(transport).catch(() => fail("dispatch-failed"));
  return { closed: closed.promise };
}

import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { isDeepStrictEqual } from "node:util";

import { createOrderedToolResultGate } from "./claude-native-fixture.js";

export const MESSAGES_SYSTEM_MARKER =
  "Native startup uses a separate private directory";

export function exactTools(offered, expected) {
  return (
    Array.isArray(offered) &&
    offered.length === expected.length &&
    expected.every((name) => offered.includes(name))
  );
}

function messageEvents(content, stopReason) {
  const events = [
    [
      "message_start",
      {
        message: {
          id: `msg_${randomUUID().replaceAll("-", "")}`,
          type: "message",
          role: "assistant",
          model: "policy-stub",
          content: [],
          stop_reason: null,
          stop_sequence: null,
          usage: { input_tokens: 1, output_tokens: 1 },
        },
      },
    ],
  ];
  for (const [index, block] of content.entries()) {
    const toolUse = block.type === "tool_use";
    events.push(
      [
        "content_block_start",
        {
          index,
          content_block: toolUse
            ? { ...block, input: {} }
            : { type: "text", text: "" },
        },
      ],
      [
        "content_block_delta",
        {
          index,
          delta: toolUse
            ? {
                type: "input_json_delta",
                partial_json: JSON.stringify(block.input),
              }
            : { type: "text_delta", text: block.text },
        },
      ],
      ["content_block_stop", { index }],
    );
  }
  events.push(
    [
      "message_delta",
      {
        delta: { stop_reason: stopReason, stop_sequence: null },
        usage: { output_tokens: 1 },
      },
    ],
    ["message_stop", {}],
  );
  return events
    .map(
      ([type, data]) =>
        `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`,
    )
    .join("");
}

const isRequestRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// The request shape the stub reads; tools are optional outside the main loop.
function isMessagesBody(body) {
  return (
    isRequestRecord(body) &&
    (body.tools === undefined ||
      (Array.isArray(body.tools) && body.tools.every(isRequestRecord))) &&
    Array.isArray(body.messages) &&
    body.messages.every(
      (message) =>
        isRequestRecord(message) &&
        (!Array.isArray(message.content) ||
          message.content.every(isRequestRecord)),
    )
  );
}

// Answers main-loop requests from the current script and refuses every other
// request, including auto-mode classifier calls, without a retryable status.
export function createMessagesStub({ strict = false, windows } = {}) {
  if (windows) strict = true;
  // Each request repeats the transcript; tool results are keyed by their call.
  const state = {
    steps: [],
    unscripted: [],
    toolResults: new Map(),
    mainRequests: 0,
    unexpectedMain: 0,
    malformed: 0,
    served: 0,
    resultOrderRejected: false,
    bashSchemas: [],
    scriptedIds: [],
    offeredTools: [],
    failure: null,
  };
  let acceptOrderedResults;
  function refuse(response, reason) {
    if (windows) state.failure ??= reason;
    response.writeHead(400, {
      "content-type": "application/json",
      "x-should-retry": "false",
    });
    response.end(
      JSON.stringify({
        type: "error",
        error: { type: "invalid_request_error", message: "unscripted" },
      }),
    );
  }
  const server = createServer((request, response) => {
    if (windows)
      request.on("error", () => {
        state.failure ??= "gateway-request";
      });
    if (
      windows &&
      (request.method !== "POST" ||
        !["/v1/messages", "/v1/messages?beta=true"].includes(request.url) ||
        request.headersDistinct["x-api-key"]?.length !== 1 ||
        request.headers["x-api-key"] !== windows.key)
    ) {
      state.unscripted.push({});
      request.resume();
      return refuse(response, "gateway-route");
    }
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      if (windows && response.headersSent) return;
      if (windows && (size += chunk.length) > 2_000_000) {
        chunks.length = 0;
        state.malformed += 1;
        refuse(response, "gateway-body-limit");
      } else chunks.push(chunk);
    });
    request.on("end", () => {
      if (windows && response.headersSent) return;
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = undefined;
      }
      const pathname = new URL(request.url, "http://127.0.0.1").pathname;
      const messagesRequest =
        request.method === "POST" && pathname === "/v1/messages";
      // Malformed Messages requests are refused and counted separately from
      // well-formed unsupported calls, such as auto-mode classifier requests.
      const malformed = messagesRequest && !isMessagesBody(body);
      const main =
        messagesRequest &&
        !malformed &&
        body.stream === true &&
        Array.isArray(body.tools) &&
        body.tools.some(({ name }) => name === "StructuredOutput") &&
        JSON.stringify(body.system ?? "").includes(MESSAGES_SYSTEM_MARKER);
      if (main) state.offeredTools.push(body.tools.map(({ name }) => name));
      const stepIndex = main
        ? strict
          ? state.mainRequests++
          : body.messages.filter(({ role }) => role === "assistant").length
        : undefined;
      const step = state.steps[stepIndex];
      if (malformed || !main || (strict && step === undefined)) {
        if (malformed) state.malformed += 1;
        else if (main) state.unexpectedMain += 1;
        else state.unscripted.push({ method: request.method, pathname });
        return refuse(
          response,
          malformed ? "gateway-body" : "gateway-unexpected",
        );
      }
      if (windows && state.failure !== null)
        return refuse(response, state.failure);
      if (windows && !exactTools(state.offeredTools.at(-1), windows.tools))
        return refuse(response, "gateway-tools");
      if (windows && !JSON.stringify(body.messages).includes(windows.prompt))
        return refuse(response, "gateway-prompt");
      if (strict)
        state.bashSchemas.push(
          body.tools.find(({ name }) => name === "Bash")?.input_schema,
        );
      const resultsInRequest = new Map();
      for (const message of body.messages) {
        if (message.role !== "user" || !Array.isArray(message.content))
          continue;
        for (const block of message.content) {
          if (block.type !== "tool_result") continue;
          const id = block.tool_use_id;
          if (!state.scriptedIds.includes(id)) {
            if (windows) return refuse(response, "gateway-result-order");
            continue;
          }
          const result = {
            error: block.is_error === true,
            content: JSON.stringify(block.content ?? ""),
          };
          const prior = state.toolResults.get(id);
          if (
            resultsInRequest.has(id) ||
            (prior !== undefined && !isDeepStrictEqual(prior, result))
          ) {
            state.malformed += 1;
            if (windows) return refuse(response, "gateway-result-order");
          }
          resultsInRequest.set(id, result);
        }
      }
      if (
        acceptOrderedResults !== undefined &&
        !acceptOrderedResults(stepIndex, [...resultsInRequest.keys()])
      ) {
        state.resultOrderRejected = true;
        return refuse(response, "gateway-result-order");
      }
      for (const [id, result] of resultsInRequest)
        state.toolResults.set(id, result);
      state.served += 1;
      response.writeHead(200, { "content-type": "text/event-stream" });
      response.end(
        Array.isArray(step)
          ? messageEvents(step, "tool_use")
          : messageEvents(
              [{ type: "text", text: step?.text ?? "Done." }],
              "end_turn",
            ),
      );
    });
  });
  if (windows) {
    for (const event of ["connect", "upgrade", "clientError"])
      server.on(event, (_request, socket) => {
        state.failure ??= "gateway-route";
        socket.destroy();
      });
  }
  function script(steps, { requireOrderedResults = false } = {}) {
    state.steps = steps.map((step) =>
      Array.isArray(step)
        ? step.map((value) => ({
            ...value,
            type: "tool_use",
            id: `toolu_${randomUUID().replaceAll("-", "")}`,
          }))
        : step,
    );
    state.scriptedIds = state.steps.flatMap((step) =>
      Array.isArray(step)
        ? step
            .filter(({ name }) => name !== "StructuredOutput")
            .map(({ id }) => id)
        : [],
    );
    state.mainRequests = 0;
    state.unexpectedMain = 0;
    state.malformed = 0;
    state.served = 0;
    state.resultOrderRejected = false;
    state.unscripted = [];
    state.toolResults = new Map();
    state.bashSchemas = [];
    state.offeredTools = [];
    state.failure = null;
    acceptOrderedResults = requireOrderedResults
      ? createOrderedToolResultGate(state.scriptedIds)
      : undefined;
  }
  return { server, state, script };
}

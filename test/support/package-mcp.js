import assert from "node:assert/strict";
import { createInterface } from "node:readline";

export class McpOutputClosedError extends Error {
  constructor() {
    super("MCP closed before responding.");
  }
}

// The caller owns the transport streams, time limits, and process retirement.
export function createMcpClient({ stdin, stdout, onFailure, onNotification }) {
  const lines = createInterface({ input: stdout, crlfDelay: Infinity });
  const pending = new Map();
  let nextId = 0;
  let failure = null;
  let ended = false;

  function fail(error) {
    if (failure !== null) return;
    failure = error;
    for (const request of pending.values()) request.reject(error);
    pending.clear();
    // EOF leaves the owner free to collect its process diagnostics.
    if (!(error instanceof McpOutputClosedError)) onFailure?.(error);
  }

  lines.on("line", (line) => {
    try {
      const message = JSON.parse(line);
      assert.equal(
        message.jsonrpc,
        "2.0",
        "STDIO must contain only MCP JSON-RPC messages.",
      );
      if (!Object.hasOwn(message, "id")) {
        assert.equal(typeof message.method, "string");
        onNotification?.(message);
        return;
      }
      const request = pending.get(message.id);
      assert.ok(request, "Unexpected or duplicate MCP response.");
      assert.ok(
        Object.hasOwn(message, "result") !== Object.hasOwn(message, "error") &&
          !Object.hasOwn(message, "method"),
        "Invalid MCP response envelope.",
      );
      pending.delete(message.id);
      if (message.error)
        request.reject(new Error(JSON.stringify(message.error)));
      else request.resolve(message.result);
    } catch (error) {
      fail(error);
    }
  });
  lines.on("error", fail);
  lines.once("close", () => {
    ended = true;
    if (pending.size) fail(new McpOutputClosedError());
  });
  stdout.once("close", () => lines.close());

  function send(message) {
    stdin.write(`${JSON.stringify(message)}\n`, (error) => {
      if (error) fail(error);
    });
  }

  function requestWithId(method, params) {
    if (failure) return { id: null, reply: Promise.reject(failure) };
    if (ended)
      return { id: null, reply: Promise.reject(new McpOutputClosedError()) };
    const id = ++nextId;
    const reply = Promise.withResolvers();
    pending.set(id, reply);
    send({ jsonrpc: "2.0", id, method, params });
    return { id, reply: reply.promise };
  }

  return {
    requestWithId,
    request(method, params) {
      return requestWithId(method, params).reply;
    },
    notify(method) {
      send({ jsonrpc: "2.0", method });
    },
    assertCleanEof() {
      assert.equal(failure, null, failure?.stack);
      assert.ok(stdout.readableEnded, "MCP output did not reach EOF.");
    },
  };
}

export async function initializePackageMcp(mcp, version) {
  const initialized = await mcp.request("initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "package-smoke", version: "1.0.0" },
  });
  assert.equal(initialized.protocolVersion, "2025-11-25");
  assert.equal(initialized.serverInfo.version, version);
  assert.ok(initialized.capabilities.tools);
  mcp.notify("notifications/initialized");
}

export async function assertPackageMcpDiscovery(mcp, pipelines) {
  const discovery = await mcp.request("tools/list", {});
  const names = discovery.tools.map(({ name }) => name);
  assert.equal(new Set(names).size, names.length);
  for (const name of [
    "pipelines_list",
    "guidance_read",
    "guidance_update",
    "run_start",
    "run_respond",
    "run_resume",
    "run_status",
    "run_wait",
    "run_activity",
    "run_pause",
    "run_cancel",
    "unexpected_issue_report",
    "update_check",
    "update_apply",
  ])
    assert.ok(names.includes(name), name);
  const listing = await mcp.request("tools/call", {
    name: "pipelines_list",
    arguments: {},
  });
  assert.notEqual(listing.isError, true);
  assert.deepEqual(
    listing.structuredContent.pipelines.map(({ id }) => id).sort(),
    pipelines,
  );
}

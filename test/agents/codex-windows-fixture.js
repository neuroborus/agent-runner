import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";

import { completedTurn, isolatedConfiguration } from "./codex-fixture.js";

export const HELP =
  "--disable --enable --listen --strict-config --print-startup-config";
export const PROFILE_ARGS = [
  "app-server",
  "--strict-config",
  "--print-startup-config",
];
export const INVALID_OPTIONS = { code: "ERR_INVALID_CODEX_OPTIONS" };
export const PROFILE = "agent_runner_directory";
export const RETIRED = Object.freeze({
  state: "retired",
  receipt: {},
  cleared: true,
});
export const SYSTEM_ENVIRONMENT = Object.freeze({ SYSTEMROOT: "C:\\Windows" });

export function appServer(options, messages, { respond, retainedFailure }) {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  const lines = createInterface({ input: child.stdin });
  const send = (message) => child.stdout.write(`${JSON.stringify(message)}\n`);

  lines.on("line", (line) => {
    const message = JSON.parse(line);
    messages.push(message);
    const { id, method, params } = message;
    if (id === undefined) return;

    let result;
    switch (method) {
      case "initialize":
        result = {};
        break;
      case "config/read":
        result = {
          config: {
            ...isolatedConfiguration(SYSTEM_ENVIRONMENT),
            windows: { sandbox: "mxc" },
            default_permissions: PROFILE,
            permissions: {
              [PROFILE]: {
                filesystem: {
                  ":root": "read",
                  ":workspace_roots": { ".": "read" },
                },
                network: { enabled: false },
              },
            },
          },
        };
        break;
      case "thread/start":
      case "thread/resume":
      case "thread/fork":
        result = {
          cwd: options.cwd,
          activePermissionProfile: { id: PROFILE, extends: null },
          thread:
            method === "thread/fork"
              ? { id: "child", forkedFromId: params.threadId }
              : { id: params.threadId ?? "fresh-thread" },
        };
        break;
      case "turn/start":
        result = { turn: { id: "turn" } };
        break;
      default:
        assert.fail(`Unexpected App Server request: ${method}`);
    }
    const reply = respond?.(message, result) ?? { result };
    send({ id, ...reply });
    if (method === "turn/start" && reply.result !== undefined)
      send(completedTurn(params.threadId, "turn"));
  });

  const eof = new Promise((resolve) => lines.once("close", resolve));
  child.kill = () => child.stdin.end();
  child.ownedCompletion = Promise.resolve().then(async () => {
    await options.onProcess(456);
    if (retainedFailure !== undefined) {
      child.ownedContainmentRetained = true;
      child.ownedDisposition = { state: "retained" };
      throw retainedFailure;
    }
    await eof;
    const outcome = { type: "close", exitCode: 0, signal: null };
    child.ownedOutcomeBeforeTermination = outcome;
    child.emit("exit", 0, null);
    await options.onProcess(null);
    child.stdout.end();
    child.stderr.end();
    child.emit("close", 0, null);
    child.ownedDisposition = RETIRED;
    return { outcome };
  });
  return child;
}

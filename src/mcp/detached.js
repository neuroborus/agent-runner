import { hostname } from "node:os";
import { fileURLToPath } from "node:url";
import {
  assertOwnedLaunchAvailable,
  launchDetachedProcess,
  readProcessIdentity,
  receiveDetachedDispatch,
} from "../platform/index.js";
import { DETACHED_RUNTIME_COMPATIBILITY_TOKEN } from "../pipeline-registry.js";
import { prepareRuntimeLaunch, RUNTIME_PAYLOAD_ENV } from "../runtime/index.js";
import { normalizeRecoveryDispatch, RunStoreError } from "../state/index.js";

const EXECUTABLE_PATH = fileURLToPath(
  new URL("../../bin/agent-run.js", import.meta.url),
);
export const DETACHED_RUNTIME_COMPATIBILITY_ENV =
  "AGENT_RUNNER_PARENT_RUNTIME_COMPATIBILITY";
export const DETACHED_STOP_CHECKPOINT_ENV =
  "AGENT_RUNNER_PARENT_STOP_CHECKPOINT";
const DISPATCH_ENV = "AGENT_RUNNER_PARENT_DISPATCH";
const HANDSHAKE_MS = 10_000;

export async function awaitDetachedDispatch(
  environment,
  {
    assertOwnedLaunchAvailable: assertLaunch = assertOwnedLaunchAvailable,
  } = {},
) {
  if (environment[DISPATCH_ENV] === undefined) return undefined;
  // A host that cannot own the dispatched execution refuses before listening
  // or any state effect, so the receiving end stays closed with the sender.
  try {
    assertLaunch();
  } catch (cause) {
    delete environment[DISPATCH_ENV];
    throw new RunStoreError(
      "Detached continuation cannot own its execution on this host.",
      { code: "ERR_DETACHED_OWNERSHIP_PENDING", cause },
    );
  }
  const received =
    environment[DISPATCH_ENV] === "1"
      ? receiveDetachedDispatch(HANDSHAKE_MS)
      : null;
  if (received === null)
    throw new RunStoreError("Detached dispatch channel is unavailable.", {
      code: "ERR_DETACHED_START_FAILED",
    });
  // This one-use channel must not leak into provider or validation children.
  delete environment[DISPATCH_ENV];
  try {
    return normalizeRecoveryDispatch(await received);
  } catch {
    throw new RunStoreError(
      "Detached dispatcher disconnected before admission.",
      { code: "ERR_DETACHED_START_FAILED" },
    );
  }
}

export function launchDetachedRun(runIdValue, action = null, options = {}) {
  return createDetachedLauncher()(runIdValue, action, options);
}

function detachedArguments(executablePath, runIdValue, action) {
  const args = [executablePath, "resume", "--run", runIdValue];
  if (action?.type === "extra-fix-rounds") {
    args.push("--extra-fix-rounds", String(action.amount));
  } else if (action?.type === "override-finding") {
    args.push("--override-finding", action.findingId);
  } else if (action !== null) {
    throw new Error("Detached resume action is invalid.");
  }
  return args;
}

export function createDetachedLauncher({
  detachedCompatibilityToken = DETACHED_RUNTIME_COMPATIBILITY_TOKEN,
  spawnProcess,
  executablePath = EXECUTABLE_PATH,
  environment = process.env,
  assertOwnedLaunchAvailable: assertLaunch = assertOwnedLaunchAvailable,
} = {}) {
  return async (
    runIdValue,
    action = null,
    {
      expectedRuntimeCompatibility = detachedCompatibilityToken,
      stopCheckpointRevision = null,
      onExit,
      dispatch = null,
      onSpawn,
    } = {},
  ) => {
    if (expectedRuntimeCompatibility !== detachedCompatibilityToken) {
      throw new RunStoreError(
        "Detached continuation runtime does not match this launcher; " +
          "restart the Agent Runner MCP server and retry.",
        { code: "ERR_RUNTIME_VERSION_SKEW" },
      );
    }
    if (
      stopCheckpointRevision !== null &&
      (!Number.isSafeInteger(stopCheckpointRevision) ||
        stopCheckpointRevision < 1 ||
        action !== null)
    ) {
      throw new RunStoreError("Detached stop checkpoint is invalid.", {
        code: "ERR_INVALID_RUNNER_INPUT",
      });
    }
    if (dispatch !== null) {
      normalizeRecoveryDispatch(dispatch);
      // A dispatched child would execute the workflow, so a host that cannot
      // own that execution refuses before any child starts.
      try {
        assertLaunch();
      } catch (cause) {
        throw new RunStoreError(
          "Detached continuation cannot own its execution on this host.",
          { code: "ERR_DETACHED_OWNERSHIP_PENDING", cause },
        );
      }
    }
    const runtime = await prepareRuntimeLaunch(executablePath);
    return new Promise((resolvePromise, rejectPromise) => {
      let settled = false;
      let registered = false;
      let listening = false;
      let sent = false;
      let timer = null;
      const finish = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        // An admitted child survives the control-plane lifetime. An inert child
        // gets no permission to run if registration or IPC admission failed.
        child.release(Boolean(error) && !sent);
        if (error) rejectPromise(error);
        else resolvePromise(child.pid);
      };
      const send = () => {
        if (settled || !registered || !listening || sent) return;
        sent = true;
        child.deliver(dispatch, (error) => finish(error));
      };
      // The selected platform adapter owns the spawn, IPC framing and handle
      // cleanup; bindings, ordering and registration stay here.
      const child = launchDetachedProcess(
        runtime.nodePath,
        detachedArguments(runtime.executablePath, runIdValue, action),
        {
          environment,
          removed: [
            DISPATCH_ENV,
            DETACHED_RUNTIME_COMPATIBILITY_ENV,
            DETACHED_STOP_CHECKPOINT_ENV,
            RUNTIME_PAYLOAD_ENV,
          ],
          bindings: {
            ...runtime.environment,
            ...(dispatch === null ? {} : { [DISPATCH_ENV]: "1" }),
            [DETACHED_RUNTIME_COMPATIBILITY_ENV]: expectedRuntimeCompatibility,
            ...(stopCheckpointRevision === null
              ? {}
              : {
                  [DETACHED_STOP_CHECKPOINT_ENV]: String(
                    stopCheckpointRevision,
                  ),
                }),
          },
          ipc: dispatch !== null,
          spawnProcess,
          onListening() {
            listening = true;
            send();
          },
          onError: finish,
          onExit(code, signal) {
            onExit?.(code, signal);
            if (dispatch !== null && !sent)
              finish(
                new RunStoreError("Detached child exited before admission.", {
                  code: "ERR_DETACHED_START_FAILED",
                }),
              );
          },
          async onStart() {
            if (dispatch === null) return finish();
            try {
              const processIdentity = await readProcessIdentity(child.pid);
              if (processIdentity === null || typeof onSpawn !== "function")
                throw new RunStoreError(
                  "Detached child identity is unavailable.",
                  { code: "ERR_DETACHED_OWNERSHIP_PENDING" },
                );
              await onSpawn({
                pid: child.pid,
                hostname: hostname(),
                processIdentity,
              });
              registered = true;
              send();
            } catch (error) {
              finish(error);
            }
          },
        },
      );
      if (dispatch !== null)
        timer = setTimeout(
          () =>
            finish(
              new RunStoreError(
                "Detached admission timed out; retry the same key.",
                { code: "ERR_DETACHED_OWNERSHIP_PENDING" },
              ),
            ),
          HANDSHAKE_MS,
        );
    });
  };
}

import { createInterface } from "node:readline";

const MAX_PROTOCOL_LINE_BYTES = 16 * 1024 * 1024;
const MAX_PROVENANCE_RECORDS = 1024;
const MAX_PROVENANCE_BYTES = 1024 * 1024;
const MAX_PROVENANCE_COMMAND_UNITS = 65_536;
const TERMINAL_COMMAND_STATUSES = new Set(["completed", "failed", "declined"]);
const TERMINAL_TURN_STATUSES = new Set(["completed", "failed", "interrupted"]);
const COMPLETED_ITEMS_VIEWS = new Set([
  undefined,
  "full",
  "summary",
  "notLoaded",
]);
export const APP_SERVER_LOSS = Object.freeze({
  unexpectedClose: "app_server_unexpected_close",
  stdinFault: "app_server_stdin_fault",
  stdoutFault: "app_server_stdout_fault",
  legacyIncompleteDrain: "app_server_incomplete_drain",
  stdoutUndrainedOnChildClose: "app_server_stdout_undrained_on_child_close",
  stdoutUndrainedBeforeTermination:
    "app_server_stdout_undrained_before_termination",
  closeTimeout: "app_server_close_timeout",
  modelSettlement: "app_server_model_settlement",
});

export const CODEX_APP_SERVER_PROCESS = "codex-app-server";
export const CODEX_REVIEW_TRANSPORT_LOSSES = Object.freeze([
  Object.freeze({
    code: "ERR_CODEX_PROCESS_EXITED",
    failureClass: APP_SERVER_LOSS.stdoutUndrainedBeforeTermination,
  }),
]);

function isRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function isTerminalTurn(turn) {
  return (
    isRecord(turn) &&
    typeof turn.id === "string" &&
    turn.id.length > 0 &&
    Array.isArray(turn.items) &&
    TERMINAL_TURN_STATUSES.has(turn.status)
  );
}

function hasDuplicateFields(source, message) {
  // The source is valid JSON. Each colon outside a string introduces a field,
  // and JSON.parse can only remove fields when it overwrites a duplicate.
  let fieldCount = 0;
  let isInString = false;
  for (const [token] of source.matchAll(/\\.|"|:/gsu)) {
    if (token === '"') isInString = !isInString;
    if (token === ":" && !isInString) fieldCount += 1;
  }
  const containers = [message];
  while (containers.length > 0) {
    const container = containers.pop();
    const values = Object.values(container);
    if (!Array.isArray(container)) fieldCount -= values.length;
    for (const value of values) {
      if (value !== null && typeof value === "object") containers.push(value);
    }
  }
  return fieldCount !== 0;
}

function isProvenanceId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 256 &&
    value.isWellFormed()
  );
}

function commandCompletionRecord(turnId, item) {
  const id = isProvenanceId(item.id) ? item.id : undefined;
  const { command, source, processId } = item;
  const eligible =
    id !== undefined &&
    TERMINAL_COMMAND_STATUSES.has(item.status) &&
    (item.pluginId === undefined || item.pluginId === null) &&
    source === "unifiedExecStartup" &&
    typeof processId === "string" &&
    /^\d{1,20}$/u.test(processId) &&
    typeof command === "string" &&
    command.length <= MAX_PROVENANCE_COMMAND_UNITS &&
    command.isWellFormed();
  return {
    kind: "item",
    turnId,
    id,
    eligible,
    ...(eligible ? { command, source, processId } : {}),
  };
}

function createCommandProvenanceTracker() {
  const results = new WeakSet();
  let ambiguous = false;
  let qualified = false;
  let scope;

  function isUnambiguousResult(result) {
    return !ambiguous && results.has(result);
  }

  function retain(record) {
    scope.count += 1;
    for (const value of [
      record.turnId,
      record.id,
      record.command,
      record.source,
      record.processId,
    ]) {
      if (value !== undefined) scope.bytes += Buffer.byteLength(value);
    }
    if (
      scope.count > MAX_PROVENANCE_RECORDS ||
      scope.bytes > MAX_PROVENANCE_BYTES
    ) {
      scope = undefined;
      return;
    }
    if (scope.turnId === undefined) {
      scope.pending.push(record);
    } else if (record.kind === "turn") {
      scope.sealed = true;
    } else if (scope.sealed || scope.items.has(record.id)) {
      scope = undefined;
    } else if (record.id !== undefined) {
      scope.items.set(record.id, record);
    }
  }

  return {
    markAmbiguous() {
      ambiguous = true;
      scope = undefined;
    },
    isUnambiguousResult,
    qualify() {
      qualified = true;
    },
    begin(method, params, requestId) {
      if (method !== "turn/start" || !qualified || ambiguous) return;
      scope = {
        requestId,
        threadId: params.threadId,
        turnId: undefined,
        pending: [],
        items: new Map(),
        sealed: false,
        count: 0,
        bytes: 0,
      };
    },
    response(id, result) {
      if (!ambiguous && isRecord(result)) results.add(result);
      if (scope === undefined || id !== scope.requestId) return;
      if (!isUnambiguousResult(result) || !isProvenanceId(result.turn?.id)) {
        scope = undefined;
        return;
      }
      const turnId = result.turn.id;
      const pending = scope.pending;
      // Recount only the selected turn, preserving its original frame order.
      scope.turnId = turnId;
      scope.pending = [];
      scope.count = 0;
      scope.bytes = 0;
      for (const record of pending) {
        if (scope === undefined) break;
        if (record.turnId === turnId) retain(record);
      }
    },
    notification({ method, params }) {
      if (
        scope === undefined ||
        (method !== "item/completed" && method !== "turn/completed") ||
        params?.threadId !== scope.threadId
      )
        return;
      const isTurn = method === "turn/completed";
      const turnId = isTurn ? params.turn?.id : params.turnId;
      if (!isProvenanceId(turnId)) {
        scope = undefined;
        return;
      }
      if (scope.turnId !== undefined && turnId !== scope.turnId) return;
      if (isTurn) {
        if (
          isTerminalTurn(params.turn) &&
          COMPLETED_ITEMS_VIEWS.has(params.turn.itemsView)
        )
          retain({ kind: "turn", turnId });
      } else if (params.item?.type === "commandExecution") {
        retain(commandCompletionRecord(turnId, params.item));
      }
    },
    lookup(threadId, turnId, itemId) {
      if (
        ambiguous ||
        scope?.sealed !== true ||
        scope.threadId !== threadId ||
        scope.turnId !== turnId
      )
        return undefined;
      const record = scope.items.get(itemId);
      if (!record?.eligible) return undefined;
      const { command, source, processId } = record;
      return Object.freeze({ command, source, processId });
    },
  };
}

export function createCodexAppServerClient(
  child,
  AdapterError,
  signal,
  classifyRequestError,
  progress,
  observations,
  { trackModelReroutes = false, trackCommandProvenance = false } = {},
) {
  if (
    child === null ||
    typeof child !== "object" ||
    child.stdin === undefined ||
    child.stdout === undefined ||
    child.stderr === undefined
  ) {
    throw new AdapterError("Codex app-server process is invalid.", {
      code: "ERR_CODEX_PROCESS_FAILED",
    });
  }
  let nextId = 0;
  let closedError;
  let closing = false;
  let exitOutcome;
  let exitBeforeTermination;
  let exitBeforeFailedCleanup;
  let cleaningFailedTransport = false;
  let terminationRequested = false;
  let turnMayHaveStarted = false;
  let hasModelReroute = false;
  let catalogLookupActive = false;
  const pending = new Map();
  const catalogResponseIds = new Set();
  const notifications = [];
  const waiters = [];
  const commandProvenance = trackCommandProvenance
    ? createCommandProvenanceTracker()
    : undefined;
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let resolveClosed;
  const closed = new Promise((resolvePromise) => {
    resolveClosed = resolvePromise;
  });

  function write(message) {
    if (closedError !== undefined) {
      throw closedError;
    }
    const line = `${JSON.stringify(message)}\n`;
    if (message.method === "turn/start") turnMayHaveStarted = true;
    try {
      child.stdin.write(line);
    } catch (cause) {
      rejectAll(stdinFault("Cannot write to Codex app-server.", cause));
      throw closedError;
    }
  }

  function terminate(signal) {
    terminationRequested = true;
    child.kill(signal);
  }

  function rejectAll(error) {
    if (closedError === undefined) {
      closedError = error;
    }
    for (const { reject } of pending.values()) {
      reject(closedError);
    }
    pending.clear();
    for (const waiter of waiters.splice(0)) {
      waiter.reject(closedError);
    }
  }

  function invalidProtocol(message, method) {
    // A reply can already be resolved when a later frame in its chunk fails.
    commandProvenance?.markAmbiguous();
    return new AdapterError(message, { code: "ERR_CODEX_PROTOCOL", method });
  }

  const abort = () => {
    rejectAll(signal.reason ?? new Error("Execution stopped."));
    terminate();
  };
  signal?.addEventListener("abort", abort, { once: true });
  if (signal?.aborted) abort();

  function dispatchNotification(message) {
    try {
      observations?.notification(message);
      if (closing) return;
      progress?.notification(message);
    } catch {
      rejectAll(
        invalidProtocol("Codex progress notification is invalid.", "progress"),
      );
      terminate();
      return;
    }
    const waiterIndex = waiters.findIndex(
      (waiter) =>
        waiter.method === message.method && waiter.predicate(message.params),
    );
    if (waiterIndex !== -1) {
      waiters.splice(waiterIndex, 1)[0].resolve(message.params);
    } else if (message.method === "turn/completed") {
      notifications.push(message);
    }
  }

  function dispatchLine(encodedLine) {
    if (encodedLine.length > MAX_PROTOCOL_LINE_BYTES) {
      rejectAll(invalidProtocol("Codex protocol message is too large."));
      terminate();
      return;
    }
    let source;
    let message;
    try {
      source = decoder.decode(Buffer.from(encodedLine, "latin1"));
      message = JSON.parse(source);
    } catch {
      // Parser diagnostics can embed the untrusted frame.
      rejectAll(invalidProtocol("Codex emitted invalid JSONL."));
      terminate();
      return;
    }
    if (!isRecord(message)) {
      rejectAll(invalidProtocol("Codex emitted an invalid protocol message."));
      terminate();
      return;
    }
    const operation = pending.get(message.id);
    const hasProvenanceDuplicates =
      commandProvenance === undefined
        ? undefined
        : hasDuplicateFields(source, message);
    if (hasProvenanceDuplicates) commandProvenance.markAmbiguous();
    const hasMethod = typeof message.method === "string";
    const isModelReroute =
      trackModelReroutes && message.method === "model/rerouted";
    const hasResponsePayload =
      Object.hasOwn(message, "result") || Object.hasOwn(message, "error");
    const isRepeatedCatalogResponse =
      catalogResponseIds.has(message.id) && (!hasMethod || hasResponsePayload);
    const isUnmatchedCatalogResponse =
      catalogLookupActive && !hasMethod && operation === undefined;
    const invalidCatalogResponse =
      isRepeatedCatalogResponse || isUnmatchedCatalogResponse;
    if (
      (isModelReroute && Object.hasOwn(message, "id")) ||
      (hasResponsePayload && Object.hasOwn(message, "method")) ||
      invalidCatalogResponse ||
      ((trackModelReroutes || operation?.method === "model/list") &&
        (hasProvenanceDuplicates ?? hasDuplicateFields(source, message)))
    ) {
      rejectAll(
        invalidProtocol(
          "Codex emitted an invalid protocol envelope.",
          invalidCatalogResponse
            ? "model/list"
            : isModelReroute
              ? "model/rerouted"
              : operation?.method,
        ),
      );
      terminate();
      return;
    }
    if (isModelReroute) hasModelReroute = true;
    if (message.id !== undefined && hasMethod) {
      if (closing) {
        rejectAll(invalidProtocol("Codex emitted a request during shutdown."));
        terminate();
        return;
      }
      write({
        id: message.id,
        error: {
          code: -32601,
          message: "Agent Runner does not accept server-initiated requests.",
        },
      });
      return;
    }
    if (message.id !== undefined) {
      if (operation === undefined) {
        return;
      }
      pending.delete(message.id);
      if (operation.method === "model/list") catalogResponseIds.add(message.id);
      commandProvenance?.response(
        message.id,
        message.error === undefined ? message.result : undefined,
      );
      if (message.error !== undefined && message.result !== undefined) {
        operation.reject(
          invalidProtocol(
            "Codex response has conflicting results.",
            operation.method,
          ),
        );
      } else if (message.error !== undefined) {
        operation.reject(
          classifyRequestError?.(message.error, operation.method) ??
            new AdapterError("Codex app-server request failed.", {
              code: "ERR_CODEX_RPC",
              method: operation.method,
            }),
        );
      } else if (message.result !== undefined) {
        try {
          observations?.response(operation.method, message.result);
          progress?.response(operation.method, message.result);
          operation.resolve(message.result);
        } catch {
          operation.reject(
            invalidProtocol("Codex progress response is invalid.", "progress"),
          );
        }
      } else {
        operation.reject(
          invalidProtocol(
            "Codex response is missing its result.",
            operation.method,
          ),
        );
      }
      return;
    }
    if (hasMethod) {
      // Honor completion and late evidence before resolving any waiter.
      commandProvenance?.notification(message);
      dispatchNotification(message);
    }
  }

  function handleLine(line) {
    if (closedError !== undefined || exitOutcome !== undefined) return;
    try {
      dispatchLine(line);
    } catch {
      rejectAll(invalidProtocol("Codex emitted an invalid protocol message."));
      terminate();
    }
  }

  function needsOutputDrain() {
    return trackModelReroutes && !child.stdout.readableEnded;
  }

  function stdinFault(message, cause) {
    const error = new AdapterError(message, {
      cause,
      code: "ERR_CODEX_PROCESS_EXITED",
      diagnosticClass: APP_SERVER_LOSS.stdinFault,
    });
    if (signal?.aborted) error.stopDriven = true;
    return error;
  }

  function rejectOutput(cause, diagnosticClass) {
    rejectAll(
      new AdapterError("Cannot read from Codex app-server.", {
        cause,
        code: "ERR_CODEX_PROCESS_EXITED",
        diagnosticClass,
      }),
    );
  }

  // Split on ASCII line endings while keeping the bytes for strict decoding.
  child.stdout.setEncoding("latin1");
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  // Listen on stdout because readline removes its input listener on close.
  lines.on("line", handleLine);
  lines.on("error", () => {});
  child.stdout.on("error", (cause) => {
    if (!closing || needsOutputDrain())
      rejectOutput(cause, APP_SERVER_LOSS.stdoutFault);
  });
  child.stderr.on("error", () => {});
  child.stderr.resume();
  child.stdin.on("error", (cause) => {
    if (!closing) {
      rejectAll(stdinFault("Cannot write to Codex app-server.", cause));
    }
  });
  child.once("error", (cause) => {
    rejectAll(
      new AdapterError("Cannot start Codex app-server.", {
        cause,
        code: "ERR_CODEX_PROCESS_FAILED",
      }),
    );
  });
  function observeExit(exitCode, signal) {
    if (!terminationRequested)
      exitBeforeTermination ??= { type: "close", exitCode, signal };
  }
  child.once("exit", observeExit);
  child.once("close", (exitCode, exitSignal) => {
    observeExit(exitCode, exitSignal);
    if (closing && needsOutputDrain())
      rejectOutput(undefined, APP_SERVER_LOSS.stdoutUndrainedOnChildClose);
    lines.close();
    signal?.removeEventListener("abort", abort);
    exitOutcome = { type: "close", exitCode, signal: exitSignal };
    if (!closing) {
      rejectAll(
        new AdapterError("Codex app-server exited unexpectedly.", {
          code: "ERR_CODEX_PROCESS_EXITED",
          diagnosticClass: APP_SERVER_LOSS.unexpectedClose,
        }),
      );
    }
    resolveClosed();
  });

  async function request(method, params) {
    observations?.begin(method, params);
    progress?.begin(method, params);
    // Keep validating unmatched responses between pages and while a miss settles.
    catalogLookupActive = method === "model/list";
    const id = nextId;
    nextId += 1;
    commandProvenance?.begin(method, params, id);
    return new Promise((resolvePromise, rejectPromise) => {
      pending.set(id, {
        method,
        reject: rejectPromise,
        resolve: resolvePromise,
      });
      try {
        write({ id, method, params });
      } catch (cause) {
        pending.delete(id);
        rejectPromise(cause);
      }
    });
  }

  function notify(method, params) {
    write({ method, params });
  }

  async function waitForNotification(method, predicate) {
    const index = notifications.findIndex(
      (message) => message.method === method && predicate(message.params),
    );
    if (index !== -1) {
      return notifications.splice(index, 1)[0].params;
    }
    if (closedError !== undefined) {
      throw closedError;
    }
    return new Promise((resolvePromise, rejectPromise) => {
      waiters.push({
        method,
        predicate,
        reject: rejectPromise,
        resolve: resolvePromise,
      });
    });
  }

  function waitForExit(timeout) {
    if (exitOutcome !== undefined) {
      return Promise.resolve(true);
    }
    return new Promise((resolvePromise) => {
      const timer = setTimeout(() => resolvePromise(false), timeout);
      closed.then(() => {
        clearTimeout(timer);
        resolvePromise(true);
      });
    });
  }

  function orderedExit() {
    return child.ownedCompletion === undefined
      ? exitBeforeTermination
      : child.ownedOutcomeBeforeTermination;
  }

  async function close({ retainProcess = false } = {}) {
    if (closing) {
      return closed;
    }
    closing = true;
    cleaningFailedTransport = closedError !== undefined;
    if (cleaningFailedTransport) exitBeforeFailedCleanup = orderedExit();
    if (observations === undefined && !trackModelReroutes) {
      lines.close();
      // Readline pauses its input, but owned close still needs stdout EOF.
      child.stdout.resume();
    }
    let streamError;
    try {
      child.stdin.end();
    } catch (cause) {
      streamError = stdinFault("Cannot close Codex app-server input.", cause);
    }
    if (retainProcess) {
      lines.close();
      signal?.removeEventListener("abort", abort);
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      return;
    }
    if (streamError === undefined && (await waitForExit(1_000))) {
      if (closedError !== undefined) throw closedError;
      return;
    }
    // EOF caused by termination cannot prove that pending reroutes drained.
    if (needsOutputDrain())
      rejectOutput(undefined, APP_SERVER_LOSS.stdoutUndrainedBeforeTermination);
    terminate();
    if (await waitForExit(1_000)) {
      if (streamError !== undefined) {
        throw streamError;
      }
      if (closedError !== undefined) throw closedError;
      return;
    }
    terminate("SIGKILL");
    if (!(await waitForExit(1_000))) {
      const error = new AdapterError("Codex app-server did not exit.", {
        code: "ERR_CODEX_PROCESS_EXITED",
        diagnosticClass: APP_SERVER_LOSS.closeTimeout,
      });
      if (signal?.aborted) error.stopDriven = true;
      throw error;
    }
    if (streamError !== undefined) {
      throw streamError;
    }
    if (closedError !== undefined) throw closedError;
  }

  return Object.freeze({
    get failure() {
      return closedError;
    },
    get usable() {
      return closedError === undefined && !closing && exitOutcome === undefined;
    },
    get exitOutcome() {
      return exitOutcome;
    },
    get orderedExit() {
      return cleaningFailedTransport ? exitBeforeFailedCleanup : orderedExit();
    },
    get turnMayHaveStarted() {
      return turnMayHaveStarted;
    },
    get hasModelReroute() {
      return hasModelReroute;
    },
    isUnambiguousResult: (result) =>
      commandProvenance?.isUnambiguousResult(result) ?? false,
    qualifyCommandProvenance: () => commandProvenance?.qualify(),
    commandProvenance: (threadId, turnId, itemId) =>
      commandProvenance?.lookup(threadId, turnId, itemId),
    selectCompaction: (threadId, turnId) =>
      observations?.selectCompaction(threadId, turnId),
    confirmCompaction: (threadId, turnId) =>
      observations?.confirmCompaction(threadId, turnId),
    close,
    notify,
    request,
    waitForNotification,
  });
}

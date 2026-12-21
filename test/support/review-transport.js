import { once } from "node:events";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  CODEX_APP_SERVER_PROCESS,
  CodexAdapterError,
} from "../../src/agents/index.js";
import {
  createClarificationService,
  createGitService,
  createRunner,
  createRunStore,
} from "../../src/index.js";
import { spawnOwnedProcess } from "../../src/platform/index.js";
import {
  configurationLoader,
  createExecutionAdapter,
  executeFile,
  operatorFixture,
  RUNNER_CONFIGURATION,
} from "./runner.js";
import {
  authoringFixture,
  emptyDecision,
  reviewTransportDiagnostic,
} from "./runner-authoring.js";

export async function reviewTransportFixture(
  t,
  { processKind = "app-server" } = {},
) {
  const simulated = processKind === "simulated-app-server";
  const f = await authoringFixture(
    t,
    {},
    {
      git: createGitService(),
      ...(simulated
        ? {
            storeOptions: {
              processIdentity: (pid) => ({
                bootId: "11111111-1111-4111-8111-111111111111",
                startTicks: String(pid),
              }),
            },
          }
        : {}),
    },
  );
  await executeFile("git", ["init", "-q", f.projectPath]);
  await writeFile(
    join(f.projectPath, ".gitignore"),
    "/task/clarifications.md\n/task/plan.md\n",
  );
  const plan =
    "## Commit 1: feat(test): add behavior\n\nImplement the requested behavior.\n";
  f.queue.push(
    { status: "READY", questions: [] },
    { status: "DRAFT", plan, ...emptyDecision },
    (request) => loseReviewTransport(request, processKind),
  );
  return { ...f, plan };
}

async function withReviewAppServer(request, processKind, operation) {
  const scope =
    processKind === "discovery"
      ? undefined
      : { purpose: CODEX_APP_SERVER_PROCESS };
  if (processKind === "simulated-app-server") {
    await request.onProcess(123456, null, undefined, scope);
    await request.onProcess(null, null, undefined, scope);
    return;
  }
  if (processKind === "none") return;
  const child = spawnOwnedProcess(
    process.execPath,
    [
      "-e",
      "require('node:fs').writeSync(1, 'ready'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);",
    ],
    {
      cwd: request.cwd,
      signal: request.signal,
      onProcess: (pid, proof, admission) =>
        pid === null && processKind === "held"
          ? undefined
          : request.onProcess(pid, proof, admission, scope),
    },
  );
  try {
    await Promise.race([
      once(child.stdout, "data"),
      child.ownedCompletion.then(() => {
        throw new Error("Owned fixture exited before session acknowledgement.");
      }),
    ]);
    await operation();
  } finally {
    child.kill();
    await child.ownedCompletion;
  }
}

async function loseReviewTransport(
  request,
  processKind,
  sessionId = "reviewer-before-loss",
) {
  await withReviewAppServer(request, processKind, () =>
    request.onSessionCreated(sessionId),
  );
  throw new CodexAdapterError("PRIVATE_NATIVE_TRANSPORT_DETAIL", {
    ...reviewTransportDiagnostic,
    ambiguous: true,
  });
}

export async function polishingReviewTransportFixture(
  t,
  { processKind = "app-server", trustedValidation } = {},
) {
  const f = await operatorFixture(t, "polishing");
  const adapter = createExecutionAdapter();
  const fallback = adapter.run.bind(adapter);
  const reviews = [];
  const replies = [(request) => loseReviewTransport(request, processKind)];
  const indexPath = join(f.projectPath, ".git", "index");
  const originalIndex = await readFile(indexPath);
  const observedIndexes = [];
  const fixtureCommand = "node fixture-check";
  adapter.run = async (request) => {
    observedIndexes.push(await readFile(indexPath));
    if (request.recoveryPrompt.includes("semantic candidate")) {
      reviews.push(request);
      const reply = replies.shift();
      if (reply !== undefined) return reply(request);
    }
    const response = await fallback(request);
    const result = response.structured.result ?? response.structured;
    if (
      trustedValidation !== undefined &&
      result.status === "READY" &&
      result.requiredChecks
    )
      result.requiredChecks = [{ id: "C1", command: fixtureCommand }];
    return response;
  };
  const input = {
    pipelineId: "polishing",
    projectPath: f.projectPath,
    taskPath: f.taskPath,
  };
  function reopen(
    wrap = (store) => store,
    { buildStore = createRunStore, buildRunner = createRunner } = {},
  ) {
    const runStore = wrap(buildStore({ stateRoot: f.stateRoot }));
    const runner = buildRunner({
      runStore,
      adapters: { codex: adapter },
      clarifications: createClarificationService({ interactive: false }),
      git: createGitService(),
      loadConfiguration: configurationLoader({
        ...RUNNER_CONFIGURATION,
        pipelines: {
          polishing: {
            finalization: "none",
            ...(trustedValidation === undefined
              ? {}
              : { trustedChecks: ["fixture-check"] }),
          },
        },
        ...(trustedValidation === undefined
          ? {}
          : {
              trustedCommands: {
                "fixture-check": {
                  command: fixtureCommand,
                  executable: process.execPath,
                  arguments: ["fixture-check"],
                },
              },
            }),
      }),
      ...(trustedValidation === undefined ? {} : { trustedValidation }),
    });
    return { runStore, runner };
  }
  return {
    ...f,
    ...reopen(),
    input,
    reopen,
    reviews,
    replies,
    indexPath,
    originalIndex,
    observedIndexes,
    loseAgain: (request) =>
      loseReviewTransport(request, processKind, "reviewer-after-resume"),
    withAppServer: (request, operation) =>
      withReviewAppServer(request, processKind, operation),
  };
}

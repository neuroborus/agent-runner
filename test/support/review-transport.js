import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  CODEX_APP_SERVER_PROCESS,
  CodexAdapterError,
} from "../../src/agents/index.js";
import { createGitService } from "../../src/git/index.js";
import { spawnOwnedProcess } from "../../src/platform/index.js";
import { executeFile } from "./index.js";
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
  const privateMessage = "PRIVATE_NATIVE_TRANSPORT_DETAIL";
  const loss = new CodexAdapterError(privateMessage, {
    ...reviewTransportDiagnostic,
    ambiguous: true,
  });
  f.queue.push(
    { status: "READY", questions: [] },
    { status: "DRAFT", plan, ...emptyDecision },
    async (request) => {
      const scope =
        processKind === "discovery"
          ? undefined
          : { purpose: CODEX_APP_SERVER_PROCESS };
      if (simulated) {
        await request.onProcess(123456, null, undefined, scope);
        await request.onProcess(null, null, undefined, scope);
      } else if (processKind !== "none") {
        const child = spawnOwnedProcess(
          process.execPath,
          ["-e", "process.stdin.resume(); process.stdout.write('ready');"],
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
              throw new Error(
                "Owned fixture exited before session acknowledgement.",
              );
            }),
          ]);
          await request.onSessionCreated("reviewer-before-loss");
        } finally {
          child.stdin.end();
          await child.ownedCompletion;
        }
      }
      throw loss;
    },
  );
  return { ...f, plan };
}

import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

import {
  CHECK_AND_FIX_SCHEMA,
  FINDING_RESOLUTION_SCHEMA,
  FINDING_RECOVERY_SCHEMA,
  IMPLEMENTATION_SCHEMA,
} from "../src/schemas.js";
import {
  REQUIRED_CHECKS,
  bootstrapReady,
  checkAndFix,
  checkResults,
  clarificationReady,
  createFixture,
  finalizationPassed,
  implementationCompleted,
  reconciliationResolved,
  resolution,
  trustedValidationSnapshot,
} from "./support/index.js";

for (const mode of ["independent", "lazy"]) {
  for (const [schema, checkpoint] of [
    [IMPLEMENTATION_SCHEMA, "IMPLEMENT"],
    ...(mode === "lazy" ? [[CHECK_AND_FIX_SCHEMA, "CHECK_AND_FIX"]] : []),
    [FINDING_RESOLUTION_SCHEMA, "RESOLVE_FINDINGS"],
  ]) {
    for (const stopKind of [
      "blocked",
      "interrupted",
      ...(checkpoint === "RESOLVE_FINDINGS" ? ["partial-blocked"] : []),
    ]) {
      test(`retains trusted delegation across ${mode} ${checkpoint} ${stopKind} recovery`, async (t) => {
        const command = "npm run test:service";
        const snapshot = trustedValidationSnapshot("service-check", command);
        const requiredChecks = [...REQUIRED_CHECKS, { id: "C2", command }];
        const bootstrap = (role) => ({
          ...bootstrapReady(role),
          requiredChecks,
        });
        const finalization = {
          ...finalizationPassed(),
          requiredChecks,
          checks: [
            ...checkResults("PASS"),
            {
              checkId: "C2",
              command,
              status: "NOT_RUN",
              evidence: ["Reserved for the runner."],
            },
          ],
        };
        const needsResolution = checkpoint === "RESOLVE_FINDINGS";
        const processLoss = new Error(
          "Simulated process loss before a role response.",
        );
        let stopped = false;
        let attempts = 0;
        let trustedCalls = 0;
        const targetCalls = [];
        const fixture = await createFixture(t, {
          mode,
          modeSettings: { trustedChecks: ["service-check"] },
          trustedValidation: snapshot,
          worker: [
            clarificationReady(),
            bootstrap("Worker"),
            ...(mode === "independent" ? [reconciliationResolved()] : []),
          ],
          reviewer: [bootstrap("Reviewer")],
          workWorker: [implementationCompleted(), finalization, finalization],
          onTrustedValidation(options) {
            trustedCalls += 1;
            assert.equal(
              fixture.currentRun.pipelineState.workflowState,
              "FINALIZE",
            );
            assert.deepEqual(options.snapshot, snapshot);
            const failed = needsResolution && trustedCalls === 1;
            return {
              ...options.bindings,
              commandIdentity: options.commandIdentity,
              status: failed ? "FAIL" : "PASS",
              exitCode: failed ? 1 : 0,
              signal: null,
              timedOut: false,
              evidence: ["The runner executed the persisted vector."],
            };
          },
        });
        const runWorker = fixture.runtime.adapters.worker.run;
        fixture.runtime.adapters.worker.run = async (request) => {
          if (
            request.schema === schema ||
            (schema === FINDING_RESOLUTION_SCHEMA &&
              request.schema === FINDING_RECOVERY_SCHEMA)
          ) {
            targetCalls.push(request);
            attempts += 1;
            for (const prompt of [request.prompt, request.recoveryPrompt]) {
              const match =
                /Exact runner-trusted commands reserved for FINALIZE:\n([^\n]+)/u.exec(
                  prompt,
                );
              const delegated = JSON.parse(match?.[1] ?? "[]");
              assert.deepEqual(delegated, [command]);
              assert.ok(!delegated.includes(`${command} -- --generate`));
              assert.ok(!delegated.includes("npm  run test:service"));
              assert.match(
                prompt,
                /work not delegated to a selected runner-trusted command/u,
              );
            }
            if (attempts === 1) {
              fixture.calls.worker.push(request);
              if (stopKind === "interrupted") {
                if (schema === IMPLEMENTATION_SCHEMA)
                  await writeFile(
                    join(request.cwd, "partial-implementation.txt"),
                    "owned partial candidate\n",
                  );
                stopped = true;
                throw processLoss;
              }
              if (stopKind === "partial-blocked") {
                await writeFile(
                  join(request.cwd, "partial-repair.txt"),
                  "safe partial repair\n",
                );
              }
              const blocked = {
                status: "BLOCKED",
                ...(schema === FINDING_RESOLUTION_SCHEMA
                  ? { decisions: [] }
                  : { summary: "" }),
                reason:
                  "An additional generation step requires an unavailable local service.",
                evidence: [
                  `${command} -- --generate is not delegated to the runner.`,
                ],
                question: "",
                whyBlocked: "",
                options: [],
              };
              return {
                sessionId: request.session?.id ?? "blocked-worker",
                structured:
                  schema === CHECK_AND_FIX_SCHEMA
                    ? blocked
                    : { result: blocked },
              };
            }
          }
          if (
            [
              CHECK_AND_FIX_SCHEMA,
              FINDING_RESOLUTION_SCHEMA,
              FINDING_RECOVERY_SCHEMA,
            ].includes(request.schema)
          ) {
            fixture.calls.worker.push(request);
            return {
              sessionId: request.session?.id ?? "recovered-worker",
              structured:
                request.schema === CHECK_AND_FIX_SCHEMA
                  ? checkAndFix()
                  : { result: resolution({ id: "F1", decision: "FIX" }) },
            };
          }
          return runWorker(request);
        };
        const transition = fixture.runtime.transition;
        const finishAgentTurn = fixture.runtime.finishAgentTurn;
        fixture.runtime.transition = async (...args) => {
          if (stopped) throw processLoss;
          return transition(...args);
        };
        fixture.runtime.finishAgentTurn = async (...args) => {
          if (stopped) throw processLoss;
          return finishAgentTurn(...args);
        };

        if (stopKind === "interrupted") {
          await assert.rejects(
            fixture.run({ trustedChecks: ["service-check"] }),
            (error) => error === processLoss,
          );
          assert.notEqual(fixture.currentRun.activeTurn, null);
          assert.equal(
            fixture.currentRun.pipelineState.workflowState,
            checkpoint,
          );
        } else {
          const paused = await fixture.run({
            trustedChecks: ["service-check"],
          });
          assert.equal(paused.pause.reason, "environment_blocked");
          assert.equal(
            paused.pause.resumeState,
            stopKind === "partial-blocked"
              ? mode === "lazy"
                ? "CHECK_AND_FIX"
                : "REVIEW"
              : checkpoint,
          );
          assert.equal(paused.pipelineState.cleanConfirmationFingerprint, null);
          if (stopKind === "partial-blocked") {
            assert.equal(paused.pipelineState.finalizationResult, null);
            assert.equal(
              await readFile(
                join(fixture.projectPath, "partial-repair.txt"),
                "utf8",
              ),
              "safe partial repair\n",
            );
          }
        }
        assert.equal(trustedCalls, needsResolution ? 1 : 0);
        stopped = false;
        fixture.runtime.transition = transition;
        fixture.runtime.finishAgentTurn = finishAgentTurn;

        const completed = await fixture.run();

        assert.equal(completed.pipelineState.workflowState, "DONE");
        assert.deepEqual(completed.pipelineState.trustedValidation, snapshot);
        assert.equal(trustedCalls, needsResolution ? 2 : 1);
        if (stopKind === "interrupted") {
          assert.equal(targetCalls.length, 2);
          if (schema === CHECK_AND_FIX_SCHEMA) {
            assert.equal(targetCalls[1].session?.mode, "continue");
          } else {
            assert.equal(targetCalls[1].session, undefined);
            assert.equal(targetCalls[1].prompt, targetCalls[1].recoveryPrompt);
          }
        }
      });
    }
  }
}

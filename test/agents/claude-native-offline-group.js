import { once } from "node:events";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { arch, release } from "node:os";
import { join } from "node:path";

import {
  NATIVE_CASES,
  OFFLINE_SCENARIOS,
  offlineVariants,
  resolveOfflineSelection,
} from "./claude-native-cases.js";
import {
  NATIVE_CANDIDATE_VARIABLES,
  bindClaudeBoundaries,
  createNativeTurn,
  createSetupTracker,
  installed,
  observeWitness,
  runNativeScenario,
  selectNativeCases,
  witness,
} from "./claude-native-fixture.js";

const SOCKET = "socket-attribution";
const PRODUCER = "producer-pair";
const LEAK_CONTROL = "socket-leak-control";
const UNOBSERVED = "unobserved";

const boundedField = (value, pattern) =>
  typeof value === "string" && pattern.test(value) ? value : UNOBSERVED;

async function unavailableHost() {
  if (process.platform !== "linux") return "non-linux-host";
  if (!(await installed("claude"))) return "claude-unavailable";
  if (!(await installed("bwrap"))) return "bwrap-unavailable";
}

function offlineIsolationPolicy(scenario, settings) {
  const weaker = settings.sandbox?.enableWeakerNestedSandbox;
  witness(scenario, "launch-policy-unobserved", typeof weaker === "boolean");
  return weaker ? "runner-boundary" : "native";
}

export function cliHasProducerPair(version) {
  const parts = /^(\d+)\.(\d+)\.(\d+)(?:\+[\w.-]+)?$/u.exec(version);
  if (parts === null) return undefined;
  const [major, minor, patch] = parts.slice(1).map(Number);
  return (
    major > 2 || (major === 2 && (minor > 1 || (minor === 1 && patch >= 326)))
  );
}

// Each parent owns a server, one active scenario and the storage they use.
export function offlineGroup(catalog, prefix, timeoutMs, prepare, leakControl) {
  return (t) =>
    runNativeScenario(prefix, async () => {
      let selection = selectNativeCases(t, catalog, NATIVE_CASES);
      if (selection.scenarios.length === 0)
        return t.skip("selected-case-elsewhere");

      let remaining = selectedRows(selection);
      let candidate = NATIVE_CANDIDATE_VARIABLES.some(
        (name) => process.env[name] !== undefined,
      )
        ? UNOBSERVED
        : "source-only";
      let root;
      let boundaries;
      let stub;
      let activeTurn;
      let activeRow;
      let caseSignal;
      let cliVersion = UNOBSERVED;
      let preflightFailed = false;
      let retirementUncertainty;
      const setup = createSetupTracker(t.signal);
      const turns = new Map();
      const emptyWriterEvidence = {
        fixtureDigest: UNOBSERVED,
        writerStarted: UNOBSERVED,
        outputPresent: UNOBSERVED,
        outputMatches: UNOBSERVED,
        resultStatus: UNOBSERVED,
      };
      const writerEvidence = { ...emptyWriterEvidence };

      function report(id, outcome, reason, includeEvidence = true) {
        if (!remaining.delete(id)) return;
        const { group, outcomeClass, writer } = OFFLINE_SCENARIOS[id];
        const observations = (includeEvidence ? [...turns] : []).map(
          ([variant, evidence]) => ({
            variant,
            ...evidence,
          }),
        );
        const latest = observations.at(-1);
        const policies = new Set(
          observations
            .map(({ isolationPolicy }) => isolationPolicy)
            .filter((policy) => policy !== UNOBSERVED),
        );
        t.diagnostic(
          JSON.stringify({
            gate: "offline-claude-native",
            scenario: id,
            group,
            outcomeClass,
            scope:
              writer || id === LEAK_CONTROL
                ? "diagnostic"
                : selection.full
                  ? "full"
                  : "selected",
            ...(selection.full || selection.groups[0] === id
              ? {}
              : { selection: selection.groups[0] }),
            kernel: boundedField(release(), /^[\w.+-]{1,128}$/u),
            architecture: arch(),
            cliVersion: latest?.cliVersion ?? cliVersion,
            candidate,
            isolationPolicy:
              policies.size > 1 ? "mixed" : ([...policies][0] ?? UNOBSERVED),
            policyReceipt: latest?.policyReceipt ?? { fingerprint: UNOBSERVED },
            ...(observations.length > 1 ? { turns: observations } : {}),
            ...(writer
              ? includeEvidence
                ? writerEvidence
                : emptyWriterEvidence
              : {}),
            outcome,
            ...(reason === undefined ? {} : { reason }),
          }),
        );
      }

      function reportUnrun(reason) {
        for (const id of remaining) report(id, "NOT_RUN", reason, false);
      }

      const hostSkip = await unavailableHost();
      if (hostSkip !== undefined) {
        reportUnrun(hostSkip);
        return t.skip(hostSkip);
      }

      function noteUncertainty(
        scenario,
        reason,
        interrupted = caseSignal?.aborted,
      ) {
        if (retirementUncertainty !== undefined) return;
        retirementUncertainty = reason;
        t.diagnostic(`${scenario}: retirement-unverified (${reason})`);
        if (activeRow !== undefined)
          report(
            activeRow,
            "FAIL",
            interrupted ? "turn-interrupted" : "retirement-unverified",
            false,
          );
        reportUnrun("prior-retirement-uncertain");
      }

      t.after(() =>
        runNativeScenario(prefix, async () => {
          const [storage, server] = await Promise.allSettled([
            (async () => {
              const setupUncertain = await setup.settle(2 * timeoutMs);
              const turnUncertain = await activeTurn?.retire();
              if (setupUncertain !== undefined)
                noteUncertainty(prefix, setupUncertain);
              if (turnUncertain !== undefined)
                noteUncertainty(prefix, turnUncertain);
              witness(
                prefix,
                "retirement-unverified",
                retirementUncertainty === undefined,
              );
              reportUnrun(
                preflightFailed
                  ? "offline-preflight-failed"
                  : "turn-interrupted",
              );
              await boundaries?.release();
              if (root !== undefined)
                await rm(root, { force: true, recursive: true });
            })(),
            observeWitness(prefix, "stub-close-failed", async () => {
              if (stub === undefined) return;
              const { server } = stub;
              await new Promise((resolve, reject) => {
                server.close((error) => {
                  if (!error || error.code === "ERR_SERVER_NOT_RUNNING")
                    resolve();
                  else reject(error);
                });
                server.closeAllConnections();
              });
            }),
          ]);
          if (storage.status === "rejected") {
            if (server.status === "rejected")
              t.diagnostic(server.reason.message);
            throw storage.reason;
          }
          if (server.status === "rejected") throw server.reason;
        }),
      );

      try {
        await setup.track(async () => {
          // The host fixture survives the test launcher's transient TMPDIR cleanup.
          root = await mkdtemp(
            join(await realpath("/tmp"), `agent-runner-${prefix}-`),
          );
          t.signal.throwIfAborted();
          boundaries = await bindClaudeBoundaries(t);
          if (boundaries.commit !== undefined)
            candidate = {
              commit: boundaries.commit,
              integrity: boundaries.integrity,
            };
        });
        t.signal.throwIfAborted();
        const resolved = resolveOfflineSelection(selection, boundaries.commit);
        witness(
          "candidate-binding",
          "candidate-interface-unsupported",
          resolved !== undefined,
        );
        selection = resolved;
        remaining = selectedRows(selection);
      } catch (error) {
        preflightFailed = !t.signal.aborted;
        const [id] = remaining;
        if (OFFLINE_SCENARIOS[id]?.writer && preflightFailed)
          report(id, "FAIL", "differential-earlier-failure");
        throw error;
      }

      const group = {
        boundaries,
        root,
        setup,
        selection,
        writerEvidence,
        checkActive() {
          caseSignal.throwIfAborted();
        },
        reportCleanup(message) {
          t.diagnostic(message);
        },
        async startStub(create) {
          await setup.track(() => {
            stub = create();
            stub.server.listen(0, "127.0.0.1");
            return once(stub.server, "listening", { signal: t.signal });
          });
          t.signal.throwIfAborted();
          return stub;
        },
        probe(variant, capabilities) {
          cliVersion = boundedField(capabilities.version, /^[\w.+-]{1,128}$/u);
          turns.set(variant, {
            cliVersion,
            isolationPolicy: UNOBSERVED,
            policyReceipt: {
              fingerprint: boundedField(
                capabilities.policyReceipt?.fingerprint,
                /^[0-9a-f]{64}$/u,
              ),
            },
          });
        },
        observePolicy(variant, settings) {
          turns.get(variant).isolationPolicy = offlineIsolationPolicy(
            variant,
            settings,
          );
        },
        turn(scenario, observeRecord) {
          caseSignal.throwIfAborted();
          activeTurn = createNativeTurn({
            scenario,
            signal: caseSignal,
            timeoutMs,
            observeRecord,
            onRetirementUncertain: (reason, interrupted) =>
              noteUncertainty(scenario, reason, interrupted),
          });
          return activeTurn;
        },
      };

      const hasSocket = remaining.has(SOCKET);
      let producerResult;
      let preparation;
      let preparationFailed = false;
      for (const id of remaining) {
        const reusesSocket = id === PRODUCER && hasSocket;
        if (!reusesSocket) turns.clear();
        await t.test(id, async (subtest) => {
          activeRow = id;
          caseSignal = AbortSignal.any([subtest.signal, t.signal]);
          try {
            if (reusesSocket && producerResult === undefined) {
              const reason = "socket-evidence-unavailable";
              report(id, "NOT_RUN", reason, false);
              return subtest.skip(reason);
            }

            let result = producerResult;
            if (!reusesSocket) {
              const scenario = id === PRODUCER ? SOCKET : id;
              result = await runNativeScenario(id, () =>
                setup.track(async () => {
                  if (id === LEAK_CONTROL) {
                    leakControl();
                    return;
                  }
                  preparation ??= prepare(group).catch((error) => {
                    preparationFailed = true;
                    preflightFailed = !caseSignal.aborted;
                    throw error;
                  });
                  const runScenario = await preparation;
                  return runScenario(
                    scenario,
                    offlineVariants(scenario, selection),
                  );
                }),
              );
              witness(id, "turn-interrupted", !caseSignal.aborted);
              if (id === SOCKET) producerResult = result.producer;
              if (id === PRODUCER) result = result.producer;
            }
            report(id, result?.outcome ?? "PASS", result?.reason);
            if (result?.outcome === "UNSUPPORTED")
              return subtest.skip(result.reason);
            witness(id, result?.reason, result?.outcome !== "FAIL");
          } catch (error) {
            const interrupted =
              caseSignal.aborted ||
              error.message.endsWith(": turn-interrupted");
            let reason = error.message;
            if (interrupted) reason = "turn-interrupted";
            else if (
              OFFLINE_SCENARIOS[id].writer &&
              writerEvidence.writerStarted !== true
            )
              reason = "differential-earlier-failure";
            report(id, "FAIL", reason);
            witness(id, "turn-interrupted", !interrupted);
            throw error;
          } finally {
            activeRow = undefined;
            caseSignal = undefined;
          }
        });
        if (
          preparationFailed ||
          retirementUncertainty !== undefined ||
          caseSignal !== undefined ||
          t.signal.aborted
        )
          break;
      }
    });
}

function selectedRows(selection) {
  return new Set(
    !selection.full && selection.scenarios[0] === SOCKET
      ? [SOCKET, PRODUCER]
      : selection.scenarios,
  );
}

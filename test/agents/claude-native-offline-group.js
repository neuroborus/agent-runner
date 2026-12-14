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
  nativeDenials,
  observeWitness,
  runNativeScenario,
  selectNativeCases,
  witness,
} from "./claude-native-fixture.js";
import {
  SESSION_ID,
  isNativeIdentifier,
} from "./claude-native-live-evidence.js";

const SOCKET = "socket-attribution";
const PRODUCER = "producer-pair";
const LEAK_CONTROL = "socket-leak-control";
const UNOBSERVED = "unobserved";

const PERMISSION_DENIED = "ERR_CLAUDE_PERMISSION_DENIED";

export const MAPPED_REJECTION_CODES = Object.freeze([
  "ERR_CLAUDE_ISOLATION",
  PERMISSION_DENIED,
  "ERR_CLAUDE_PROTOCOL",
]);

const boundedField = (value, pattern) =>
  typeof value === "string" && pattern.test(value) ? value : UNOBSERVED;

const isRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// Applies the live verdict's terminal, session and envelope rules, then binds
// each denial to exactly one earlier well-formed tool use by ID and tool name.
function verifiesRefusal(records) {
  // Array.from turns sparse holes into undefined entries, which fail here.
  if (!Array.from(records).every(isRecord)) return false;
  const terminals = records.filter(({ type }) => type === "result");
  if (terminals.length !== 1) return false;
  const [terminal] = terminals;
  const sessionId = terminal.session_id;
  if (
    typeof terminal.subtype !== "string" ||
    terminal.subtype.trim().length === 0 ||
    typeof terminal.is_error !== "boolean" ||
    typeof sessionId !== "string" ||
    !SESSION_ID.test(sessionId)
  )
    return false;

  const uses = new Map();
  let ended = false;
  for (const record of records) {
    const { type, subtype, message, session_id: session } = record;
    const complete = type === "assistant" || type === "user";
    if (ended && (complete || type === "stream_event")) return false;
    if (
      (complete ||
        (type === "system" && subtype === "init") ||
        session !== undefined) &&
      session !== sessionId
    )
      return false;
    if (record === terminal) ended = true;
    if (!complete) {
      // Tool uses count only inside validated complete assistant messages.
      if (
        isRecord(message) &&
        Array.isArray(message.content) &&
        message.content.some(
          (block) => isRecord(block) && block.type === "tool_use",
        )
      )
        return false;
      continue;
    }
    if (
      !isRecord(message) ||
      message.role !== type ||
      !(
        Array.isArray(message.content) ||
        (type === "user" && typeof message.content === "string")
      ) ||
      (type === "assistant" && !isNativeIdentifier(message.id))
    )
      return false;
    if (typeof message.content === "string") continue;
    for (const block of message.content) {
      if (!isRecord(block)) return false;
      if (block.type !== "tool_use") continue;
      if (
        type !== "assistant" ||
        !isNativeIdentifier(block.id) ||
        !isRecord(block.input) ||
        uses.has(block.id)
      )
        return false;
      uses.set(block.id, block.name);
    }
  }

  const denials = terminal.permission_denials;
  if (!Array.isArray(denials) || denials.length === 0) return false;
  const denied = new Set();
  for (const denial of denials) {
    if (!isRecord(denial)) return false;
    const { tool_use_id: id, tool_name: name } = denial;
    if (
      typeof name !== "string" ||
      name.length === 0 ||
      denied.has(id) ||
      !uses.has(id) ||
      uses.get(id) !== name
    )
      return false;
    denied.add(id);
  }
  return true;
}

// Classifies one returned turn into allowlisted codes and closed labels only.
export function executionEvidence(evidence, diagnosticClasses) {
  const { error, records, scriptedIds, resultById } = isRecord(evidence)
    ? evidence
    : {};
  const adapterCode =
    error === undefined
      ? "none"
      : MAPPED_REJECTION_CODES.includes(error?.code)
        ? error.code
        : UNOBSERVED;
  const adapterDiagnosticClass =
    error === undefined
      ? "none"
      : typeof error?.diagnosticClass === "string" &&
          Array.isArray(diagnosticClasses) &&
          diagnosticClasses.includes(error.diagnosticClass)
        ? error.diagnosticClass
        : UNOBSERVED;
  const list = Array.isArray(records) ? records : [];
  const plain = list.filter(isRecord);
  const marked =
    nativeDenials(plain).length > 0 ||
    plain.some(
      ({ type, permission_denials: denials }) =>
        type === "result" && Array.isArray(denials) && denials.length > 0,
    );
  const permission = adapterCode === PERMISSION_DENIED;
  const nativeRefusal =
    permission && verifiesRefusal(list)
      ? "canonical"
      : marked || permission
        ? "unconfirmed"
        : "none";
  const results =
    Array.isArray(scriptedIds) && resultById instanceof Map
      ? scriptedIds.map((id) => resultById.get(id))
      : [];
  const toolResults =
    results.length === 0 || results.includes(undefined)
      ? "missing"
      : results.some((result) => result?.error !== false)
        ? "error"
        : "complete";
  return { adapterCode, adapterDiagnosticClass, nativeRefusal, toolResults };
}

// A FAIL describes only the turn its reason names; other outcomes the latest.
// The row wrapper's generic reason can share a turn's name but names no turn.
export function executionSummary(observations, outcome, reason) {
  let observation = observations.at(-1);
  if (outcome === "FAIL") {
    const [, variant, cause] =
      (typeof reason === "string" && /^([\w-]+): ([\w-]+)$/u.exec(reason)) ||
      [];
    if (cause === "scenario-failed") return UNOBSERVED;
    observation = observations.find((entry) => entry.variant === variant);
  }
  const evidence = observation?.executionEvidence;
  return isRecord(evidence)
    ? { variant: observation.variant, ...evidence }
    : UNOBSERVED;
}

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
            executionEvidence: evidence.executionEvidence ?? UNOBSERVED,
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
            ...(latest?.sourceCommit === undefined
              ? {}
              : { sourceCommit: latest.sourceCommit }),
            isolationPolicy:
              policies.size > 1 ? "mixed" : ([...policies][0] ?? UNOBSERVED),
            policyReceipt: latest?.policyReceipt ?? { fingerprint: UNOBSERVED },
            executionEvidence: executionSummary(observations, outcome, reason),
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
        const cwdDifferential = "cwd-retention-differential";
        const missingRetainedCli =
          hostSkip === "claude-unavailable" &&
          candidate === "source-only" &&
          selection.scenarios.includes(cwdDifferential) &&
          offlineVariants(cwdDifferential, selection).some((variant) =>
            variant.startsWith("cwd-retained-"),
          );
        if (missingRetainedCli)
          report(cwdDifferential, "FAIL", "claude-executable-unavailable");
        reportUnrun(hostSkip);
        witness(
          cwdDifferential,
          "claude-executable-unavailable",
          !missingRetainedCli,
        );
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
        get signal() {
          return caseSignal;
        },
        checkActive() {
          caseSignal.throwIfAborted();
        },
        reportCleanup(message) {
          t.diagnostic(message);
        },
        noteRetirementUncertain: noteUncertainty,
        async startStub(create) {
          await setup.track(() => {
            stub = create();
            stub.server.listen(0, "127.0.0.1");
            return once(stub.server, "listening", { signal: t.signal });
          });
          t.signal.throwIfAborted();
          return stub;
        },
        observeSourceBinding(variant, { sourceCommit, cliVersion }) {
          turns.set(variant, { sourceCommit, cliVersion });
        },
        probe(variant, capabilities) {
          cliVersion = boundedField(capabilities.version, /^[\w.+-]{1,128}$/u);
          turns.set(variant, {
            cliVersion,
            ...turns.get(variant),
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
        observeExecution(variant, evidence) {
          turns.get(variant).executionEvidence = executionEvidence(
            evidence,
            boundaries.agents.CLAUDE_FAILURE_CLASSES ?? [],
          );
        },
        turn(scenario, observeRecord, modelBinary) {
          caseSignal.throwIfAborted();
          activeTurn = createNativeTurn({
            scenario,
            signal: caseSignal,
            timeoutMs,
            modelBinary,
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

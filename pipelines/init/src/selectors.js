import { isDeepStrictEqual as same } from "node:util";

import { assertInit, exact, hashText, isHash, isPath } from "./proposal.js";

// Exact full-line operator grammar; the last selector of each kind wins.
const GRAMMAR = Object.freeze({
  placement: /^placement: (integrated|external)$/gmu,
  configurationPath: /^configurationPath: (\/[^\r\n]+)$/gmu,
});
const KINDS = Object.freeze(Object.keys(GRAMMAR));
export const SELECTOR_CORRECTION_REASONS = Object.freeze([
  "unattributed",
  "explicit_conflict",
]);
const ZERO = Object.freeze(
  Object.fromEntries(
    KINDS.map((kind) => [kind, Object.freeze({ count: 0, valueHash: null })]),
  ),
);

const values = (content, kind) =>
  [...content.matchAll(GRAMMAR[kind])].map((match) => match[1]);

// Fixed-size evidence: a count and the shared value hash of unanimous lines.
export function summarizeSelectors(content) {
  return Object.fromEntries(
    KINDS.map((kind) => {
      const found = values(content, kind);
      return [
        kind,
        {
          count: found.length,
          valueHash:
            found.length > 0 && found.every((value) => value === found[0])
              ? hashText(found[0])
              : null,
        },
      ];
    }),
  );
}

function assertSummary(summary) {
  exact(summary, KINDS);
  for (const kind of KINDS) {
    const entry = summary[kind];
    exact(entry, ["count", "valueHash"]);
    assertInit(
      Number.isSafeInteger(entry.count) &&
        entry.count >= 0 &&
        (entry.valueHash === null
          ? true
          : entry.count > 0 && isHash(entry.valueHash)),
      "Init selector summary is invalid.",
    );
  }
}

export function assertSelectorBaseline(baseline) {
  const hasAnchor = Object.hasOwn(baseline ?? {}, "contextAnchor");
  exact(baseline, [
    "transcript",
    "outside",
    ...(hasAnchor ? ["contextAnchor"] : []),
  ]);
  assertSummary(baseline.transcript);
  if (baseline.outside !== null) assertSummary(baseline.outside);
  if (hasAnchor) {
    const anchor = baseline.contextAnchor;
    exact(anchor, ["length", "hash"]);
    assertInit(
      Number.isSafeInteger(anchor.length) &&
        anchor.length >= 0 &&
        anchor.length <= 1024 * 1024 &&
        isHash(anchor.hash),
      "Init selector context anchor is invalid.",
    );
  }
}

export function selectorBaseline({
  content,
  outsideRound = null,
  contextAnchor,
} = {}) {
  if (typeof content !== "string") return null;
  return {
    transcript: summarizeSelectors(content),
    outside:
      typeof outsideRound === "string"
        ? summarizeSelectors(outsideRound)
        : null,
    ...(contextAnchor === undefined ? {} : { contextAnchor }),
  };
}

// Attribute one kind to operator input in this window, or withhold it.
function attribute(kind, evidence, baseline, current) {
  const slotValues = (evidence.slots ?? [])
    .filter((slot) => slot !== null)
    .flatMap((slot) => values(slot, kind));
  let found = slotValues;
  let prior = ZERO[kind];
  if (found.length === 0) {
    if (
      values(evidence.unverified ?? "", kind).some((value) => value !== current)
    )
      return { withheld: true };
    const outside = evidence.outside !== null && baseline?.outside != null;
    const content = outside ? evidence.outside : evidence.content;
    if (content === null) return { retain: true };
    prior = (outside ? baseline.outside : baseline?.transcript)?.[kind] ?? null;
    const summary = summarizeSelectors(content)[kind];
    if (prior !== null && same(summary, prior)) return { retain: true };
    found = values(content, kind);
    if (found.length === 0 || found.at(-1) === current) return { retain: true };
    if (prior === null) return { withheld: true };
    if (prior.count !== 0) {
      const possible =
        prior.valueHash !== null && prior.valueHash !== summary.valueHash
          ? 0
          : prior.count;
      if (summary.valueHash === null || summary.count <= possible)
        return { withheld: true };
    }
  }
  if (found.length === 0 || found.at(-1) === current) return { retain: true };
  // Only a canonical absolute configuration path is a usable choice.
  if (kind === "configurationPath" && !isPath(found.at(-1)))
    return { withheld: true };
  return { value: found.at(-1) };
}

// Bound slots win; outside content and proactive or legacy windows are
// compared with their pre-window baseline. Explicit inputs stay authoritative,
// including against an attributed choice of the other kind that the saved
// inspection proves contradictory.
export function evaluateInitSelectors({
  baseline,
  evidence,
  current,
  explicit,
  candidates = [],
}) {
  if (
    evidence.content === null &&
    evidence.slots === null &&
    evidence.unverified === null
  )
    return { correction: "unattributed" };
  const known = baseline ?? (evidence.pristine ? { transcript: ZERO } : null);
  const selection = structuredClone(current);
  const attributed = new Set();
  let withheld = false;
  let conflict = false;
  for (const kind of KINDS) {
    const outcome = attribute(kind, evidence, known, current[kind]);
    if (outcome.withheld) withheld = true;
    if (outcome.value === undefined) continue;
    if (explicit[kind] !== null && explicit[kind] !== outcome.value)
      conflict = true;
    selection[kind] = outcome.value;
    attributed.add(kind);
  }
  const bound = candidates.find(
    ({ configurationPath }) =>
      configurationPath === selection.configurationPath,
  );
  if (
    bound !== undefined &&
    selection.placement !== null &&
    bound.placement !== selection.placement &&
    ((attributed.has("placement") && explicit.configurationPath !== null) ||
      (attributed.has("configurationPath") && explicit.placement !== null))
  )
    conflict = true;
  if (conflict) return { correction: "explicit_conflict" };
  if (withheld) return { correction: "unattributed" };
  return { selection };
}

const cwdVariants = [
  "cwd-adoption-lone",
  ...["linked", "sparse"].flatMap((control) => [
    `cwd-adoption-${control}`,
    `cwd-retained-${control}`,
  ]),
];

const row = (group, outcomeClass, variants = [], options = {}) =>
  Object.freeze({
    group,
    outcomeClass,
    variants: Object.freeze(variants),
    ...options,
  });

export const OFFLINE_SCENARIOS = Object.freeze({
  "prior-rule-refusal": row("permission", "denial", ["prior-subcommand-rule"]),
  "prior-classifier-content": row("permission", "denial", [
    "prior-script-classifier",
  ]),
  "prior-metadata-classifier": row("permission", "denial"),
  "metadata-rule-denial": row("permission", "denial", ["metadata-path-rule"]),
  "git-sandbox-denial": row("permission", "executed-isolation", [
    "metadata-sandbox-write",
  ]),
  "socket-attribution": row("permission", "executed-isolation", [
    "descriptor-isolation",
  ]),
  "producer-pair": row("permission", "producer-pair"),
  "socket-leak-control": row("permission", "diagnostic"),
  "cwd-retention-differential": row(
    "permission",
    "executed-isolation",
    cwdVariants,
  ),
  "declared-output-composition": row("permission", "executed-isolation", [
    "declared-directory-writer",
  ]),
  "declared-writer-differential": row("permission", "diagnostic", [], {
    writer: true,
  }),
  "declared-writer-current": row("permission", "diagnostic", [], {
    writer: true,
  }),
  "declared-writer-legacy": row("permission", "diagnostic", [], {
    writer: true,
  }),
  "lifecycle-background-differential": row("lifecycle", "executed-isolation", [
    "background-baseline",
    "foreground-exit",
  ]),
  "requested-background": row("lifecycle", "rejection-control"),
  "foreground-timeout": row("lifecycle", "timeout-control"),
});

const CWD_DIFFERENTIAL = "cwd-retention-differential";
const cwdPairs = Object.freeze(
  Object.fromEntries(
    ["linked", "sparse"].map((control) => [
      `cwd-differential-${control}`,
      Object.freeze([`cwd-adoption-${control}`, `cwd-retained-${control}`]),
    ]),
  ),
);

function offlineCatalog(group) {
  const entries = Object.entries(OFFLINE_SCENARIOS).filter(
    ([, scenario]) => scenario.group === group,
  );
  const pairs = entries.flatMap(([id, { variants, writer }]) => {
    const aliases = writer ? [id] : variants;
    return aliases.map((alias) => [alias, Object.freeze([id])]);
  });
  if (group === "permission")
    for (const alias of Object.keys(cwdPairs))
      pairs.push([alias, Object.freeze([CWD_DIFFERENTIAL])]);
  return Object.freeze({
    scenarios: Object.freeze(
      entries.filter(([, { writer }]) => !writer).map(([id]) => id),
    ),
    pairs: Object.freeze(Object.fromEntries(pairs)),
  });
}

// The pre-repair candidate, immediately before 27564c0f.
export const LEGACY_CANDIDATE_COMMIT =
  "ba90fedfb35cf142d924fe73ad86492420a6b4a8";
export const LEGACY_WRITER = "declared-writer-legacy";
const CURRENT_WRITER = "declared-writer-current";

export function resolveOfflineSelection(selection, commit) {
  const id = selection.scenarios[0];
  if (!OFFLINE_SCENARIOS[id]?.writer) return selection;
  const half =
    commit === LEGACY_CANDIDATE_COMMIT ? LEGACY_WRITER : CURRENT_WRITER;
  if (id !== "declared-writer-differential" && id !== half) return undefined;
  return {
    ...selection,
    groups: [...new Set([...selection.groups, half])],
    scenarios: [half],
  };
}

export function offlineVariants(id, selection) {
  const alias = selection.groups[0];
  if (id === CWD_DIFFERENTIAL && Object.hasOwn(cwdPairs, alias))
    return cwdPairs[alias];
  const { variants } = OFFLINE_SCENARIOS[id];
  return variants.includes(alias) ? [alias] : variants;
}

// Shared selection lets either enabled gate recognize a case owned by the other.
export const POLICY_CASES = offlineCatalog("permission");
export const LIFECYCLE_CASES = offlineCatalog("lifecycle");

export const LIVE_CASES = Object.freeze({
  scenarios: [
    "live-git-positive",
    "live-git-isolation",
    "live-retention-linked",
    "live-retention-sparse",
    "live-declared-output",
    "live-foreground-lifecycle",
  ],
  pairs: Object.freeze({
    "corrected-workspace-bash": Object.freeze(["live-git-positive"]),
  }),
});

export const NATIVE_CASES = [POLICY_CASES, LIFECYCLE_CASES, LIVE_CASES];

// Shared selection lets either enabled gate recognize a case owned by the other.
export const POLICY_CASES = Object.freeze({
  scenarios: [
    "prior-subcommand-rule",
    "prior-script-classifier",
    "prior-metadata-classifier",
    "corrected-workspace-bash",
    "descriptor-isolation",
    "metadata-path-rule",
    "metadata-sandbox-write",
    "cwd-adoption-lone",
    ...["linked", "sparse"].flatMap((control) => [
      `cwd-adoption-${control}`,
      `cwd-retained-${control}`,
    ]),
    "declared-directory-writer",
  ],
  pairs: Object.fromEntries(
    ["linked", "sparse"].map((control) => [
      `cwd-differential-${control}`,
      [`cwd-adoption-${control}`, `cwd-retained-${control}`],
    ]),
  ),
});

export const LIFECYCLE_CASES = Object.freeze({
  scenarios: [
    "background-baseline",
    "foreground-exit",
    "requested-background",
    "foreground-timeout",
  ],
  pairs: {},
});

export const LIVE_CASES = Object.freeze({
  scenarios: [
    "live-git-positive",
    "live-git-isolation",
    "live-retention-linked",
    "live-retention-sparse",
    "live-declared-output",
    "live-foreground-lifecycle",
  ],
  pairs: {},
});

export const NATIVE_CASES = [POLICY_CASES, LIFECYCLE_CASES, LIVE_CASES];

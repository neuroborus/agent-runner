---
name: test-authoring
description: Design, change, and review Agent Runner tests for necessary coverage, deterministic behavior, and fast execution. Use when adding tests, changing fixtures, removing redundant cases, or reviewing test cost during finalization.
---

# Test Authoring — Agent Runner

These are requirements for writing and reviewing tests:

- Decide necessity before considering a test's runtime or tier. Every test MUST
  exercise a concrete, distinct observable failure or contract. Delete an
  unjustified check outright, with any fixtures or helpers only it used. An
  obsolete test with no remaining contract needs only proof that it is obsolete.
  Do not add or keep tests for reassurance, coverage counts, copied wording, or
  implementation shape.
- Test inputs and assertions MUST be self-contained. Never use names, paths,
  identifiers, or contextual details from unrelated projects, including as
  deny-list entries or regression fixtures. Use minimal, neutral synthetic
  values that exercise only the owned contract.
- Keep fixtures sanitized and valid. Synthetic nested data must satisfy the
  real nested parser's required fields; an enclosing object does not supply
  them. Fix a malformed fixture instead of loosening production parsing;
  intentional rejection tests remain valid.
- Add regression tests for reproduced defects and known fragile boundaries;
  prove the failure and the fix. Elsewhere, add a test only for an important
  uncovered contract. A change alone does not justify another test.
- Use the smallest sufficient test with `node:test`. Test policy with pure
  functions or injected effects. Use real processes and durable storage only
  when their interaction is the behavior being proved. Do not duplicate that
  proof across layers or multiply equivalent scenarios.
- Tests MUST be deterministic. Synchronize with events, promises, or controlled
  clocks. Artificial sleeps, timing-based ordering, retry-until-green, and
  unnecessary polling are prohibited. Await teardown of every owned resource.
  Release manually owned resources with failure-safe cleanup before any
  boundary that verifies their release; never disable invariants or
  assertions to tolerate late cleanup.
- Preserve distinct safety, recovery, and failure-path guarantees. Before
  deleting a duplicate, name the retained test that covers the same failure; an
  obsolete test with no remaining contract needs no replacement. Never weaken
  assertions, skip failures, or lower concurrency to hide a race.
- After changing shared fixtures, helpers, or defaults, trace affected
  integration callers beyond the edited files and keep their distinct
  guarantees instead of blindly rewriting expectations.
- Separate unneeded tests from necessary but expensive ones. Delete unneeded
  tests at their source even when the time budget already passes; never keep
  them under the budget, move them to another tier, or make them green with
  skips. The cost rules below apply only to necessary tests.
- The complete ordinary `npm run check` gate has a 60-second development
  budget. After the necessity review, measure it and remove avoidable cost
  before handoff. Do not impose a flaky wall-clock assertion in a unit test to
  enforce this budget.
- Keep an expensive test, including one already in the slow tier, only when it
  is necessary and irreducible: no cheaper witness proves its guarantee. Give it
  explicit slow-tier ownership and invocation rules in `docs/TESTING.md`; move a
  test to the slow tier only under these same conditions. Ordinary finalization
  must not run it repeatedly. An unrun slow check is not a pass. Live provider
  tests remain opt-in.
- Pruning is an active duty: review suites periodically and every existing test
  you touch, cheap and expensive alike. Every expensive test MUST name the
  concrete unique failure or observable contract it protects.
- Delete low-value repetitions. Collapse equivalent tests, whether cheap or
  already slow, to one minimal proof, including equivalent mode, role, envelope,
  fixture and lexical combinations. Shrink fixture inputs to the smallest
  working witness, and rely on focused or injected boundary coverage that
  already protects the same guarantee. Keep distinct failures, unique coverage,
  independently necessary safety, negative, native and side-effect cases, and
  custody, restart and isolation guarantees.
- Do not merge test identifiers to game the count or report tier transfers as
  deletions. For a pruning request, report gross removals and the net case delta
  against the baseline across all tiers, separately from moves and additions. A
  requested reduction size never justifies deleting a distinct failure.
- While safe removal is available, prefer it over new broad repeat runs and
  over launcher, gate or other infrastructure changes.
- Run the affected coverage and every required gate; required gates stay
  mandatory. Repeat broad or expensive runs, including during finalization,
  only for a concrete unresolved risk. Report actual outcomes and elapsed times.
- A run that was actually interrupted, including one terminated at its
  deadline, stays interrupted even if its controller or tool exits zero.
  Report it so and verify that the owned process retired. A bounded run that
  completes within its limit is reported by its actual result.
- For changed structured role contracts, exercise semantic restrictions and
  bounded field-level rejection details together, without retaining raw replies.
- Exercise relevant native initialization or incidental-write effects at the
  read-only snapshot boundary; keep real provider smoke tests opt-in.
- For journal and wait changes, control the publication interleaving and retain
  distinct proofs for benign extension and changed-prefix rejection.
- For workspace-scope changes, cover supported Git and ordinary-directory
  consumers and exclusions before traversal. Preserve control/input protection
  and test expensive-preparation visibility or cancellation where that contract changes.

# Trusted Validation Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Timing and storage

Fast `test/trusted-timing.test.js` uses an injected monotonic clock and executor
to distinguish outcomes, pre-invocation blockage, preparation-only availability,
rejected admission and incomplete/unsafe attempts without sleeps or wall-clock
assertions. `test/trusted-storage.test.js` binds the interval to real resource
publication, controlled process retirement, cleanup and the final safety check;
uncertain cleanup cannot publish a receipt. The execution pipeline's
`trusted-timing.test.js` carries a real service-generated receipt through saved
state reload and terminal confirmation, rejecting changed tuple evidence without
rerunning the check. Existing unmeasured receipt and legacy fixtures remain
valid. These cases do not attest the orchestration, CLI/MCP workflow/control,
operator-stop, effect-recovery, legacy-compatibility or release-pack slow gates.
Use available Runner measurements for the advisory target and keep unavailable
historical/controller timing unknown; never rerun only for missing telemetry.

## Delegation recovery

Slow `pipelines/plan-execution/test/trusted-delegation-recovery.slow.test.js`
owns the twelve composed delegation lifecycles: independent `IMPLEMENT` and
`RESOLVE_FINDINGS`, and lazy `IMPLEMENT`, `CHECK_AND_FIX` and
`RESOLVE_FINDINGS`, each blocked or interrupted, plus partial blocked
resolution. This is workflow evidence from injected effects, not real trusted
execution. The cases verify exact command bytes in normal and recovery prompts
and `FINALIZE`-only injected calls. Partial repair bytes are checked at the
pause; after resume the cases check completion, the frozen snapshot and call
accounting. Run
`npm run test:slow -- pipelines/plan-execution/test/trusted-delegation-recovery.slow.test.js`
when changing delegated-command prompts or trusted delegation across blocked
or interrupted writable recovery.

Fast `convergence-and-finalization.test.js` keeps the four selected and
unselected repair paths, the focused omission correction and BLOCKED-to-PASS
path, exact failure provenance, and drift and unsafe routing. Fast
`recovery.test.js` keeps the ordinary safe partial repair before blocked
validation. Permission refusal, provider interruption and outcome ordering stay
with their existing fast owners.

## Scratch reporter and harness

Read the [current contract](harness.md#test-harness-and-storage).

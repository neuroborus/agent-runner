# Plan-Authoring Migrations

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

Plan authoring state version 2 adds the resolved mode, the fingerprint accepted
by lazy clean confirmation, and the one-time lazy source-fork marker. Its
version-1 migration selects `independent` and initializes the new checkpoint
fields without moving the workflow, replaying a role turn, rewriting a draft or
artifact, or reviving a terminal run.

Plan authoring state version 3 adds a pipeline-owned lazy-checkpoint correction
ledger and nullable pending marker scoped to `CHECK_AND_FIX` or
`CLEAN_CONFIRM` and the exact draft fingerprint. Each record retains only
attempt `1` and bounded Planner field-and-constraint diagnostics. Its ordered
version-2 migration initializes both fields empty without moving active or
terminal workflow positions, reviving terminal work, rewriting the draft,
replaying an accepted checkpoint, consuming revision or correction budgets, or
writing `plan.md`.

Plan authoring state version 10 admits the closed independent-review output
pauses `review_output_invalid` and `arbitration_output_invalid`. Its identity
version-9 migration preserves every draft, finding, counter, lineage, pause and
terminal disposition unchanged, including historical `FAILED` runs, and makes a
version-9 runtime refuse the new pause vocabulary as version skew.

Plan authoring state version 11 admits the attributed terminal Reviewer
permission failure, whose `FAILED` record adds `role: "reviewer"` and requires
settled custody, no active turn or observation, and the preserved unapproved
`REVIEW` draft. Its identity version-10 migration preserves every draft,
counter, pause and historical `FAILED` record unchanged, and makes a version-10
runtime refuse the attributed record as version skew.

Plan authoring state version 12 admits the closed Planner revision output pause
`revision_output_invalid` at `REVISE`. Its identity version-11 migration
preserves every draft, finding, counter, lineage, pause and terminal disposition
unchanged, including historical `FAILED` runs, and makes a version-11 runtime
refuse the new pause as version skew.

Plan authoring state version 13 admits the independent Reviewer transport pause.
Its version-12 identity migration retains the exact pipeline state, including
historical failures. Under lease the migration publishes the
[review transport compatibility fence](common-envelope.md#review-transport-barrier)
before any scoped process event can append.

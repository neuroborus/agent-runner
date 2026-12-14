# Plan-Authoring Independent Output Recovery

Read this topic before changing how plan authoring handles a completed
independent Reviewer, Arbiter or Planner `REVISE` result that fails semantic
normalization. The [specification](SPEC.md#workflow) owns the surrounding
workflow, budgets and the automatic correction of primary `CHECK_AND_FIX` and
`CLEAN_CONFIRM` output.

## Rejected independent output

A completed independent Reviewer or Arbiter result that fails normalization pauses
at once, without automatic correction, as `review_output_invalid` (`REVIEW`) or
`arbitration_output_invalid` (`REVISE`) with at most 32 finite diagnostics, changing
no draft, budget or allowance. Only a valid restored checkpoint is admitted; lost
pause or resume acknowledgements never become `FAILED`.

A Planner `REVISE` result that reaches semantic normalization and fails it
pauses the same way as `revision_output_invalid` (`REVISE`). Missing or
non-object structured replies, an invalid initial `DRAFT` result and historical
`FAILED` runs stay terminal.

## Diagnostics

Each diagnostic is a role-scoped field-and-constraint identity from a finite
catalog and names the first check that actually failed. Planner revision
diagnostics use role `planner`, phase and contract `revise`, and this catalog:

- `result`: `maximum-2-mebibytes`, `semantic-contract`
- `status`: `allowed-value`
- `plan`: `string-type`, `non-empty`, `maximum-100000-characters`,
  `empty-for-product-decision`
- the shared product-decision fields and items with their text and list
  constraints, plus `empty-for-status`

A size identity is recorded only when the serialized byte length was measured
and exceeded. A result that cannot be serialized or measured, and any missing,
malformed or uncatalogued identity, is recorded as `result`/`semantic-contract`;
the actual offending field then stays unknown. Diagnostics are de-duplicated and
capped before the pause is written, and rejected text is never retained.

## Pause and recovery

The rejected turn is already retired. The Planner revision pause keeps the
draft, fingerprint, findings or validation issues, approvals, recorded spend,
revision, correction and stagnation counters, and the Arbiter allowance. It is
admitted only in independent review with exact fields, catalogued diagnostics,
no active turn, pending edit, append, lazy correction or source-fork recovery,
a restored `REVISE` checkpoint with a blocker, and a revision budget that still
allows the turn to continue.

Recovery is never automatic. An explicit null resume re-validates the run and
reruns the same read-only `REVISE` checkpoint, which first re-checks the
revision limit, stagnation and arbitration. An accepted replacement charges one
revision round and invalidates review as usual; a repeated rejection pauses
again.

## Prompt bounds

Reviewer and Arbiter prompts state the enforced text and list bounds. Planner
`DRAFT` and `REVISE` prompts state only the bounds already enforced on Planner
drafts, in the validator's units: at most 2 MiB (2,097,152 bytes) of serialized
UTF-8 JSON; a `DRAFT` plan of at most 100,000 JavaScript string length units
(UTF-16 code units) with empty decision fields; and for a product decision an
empty plan, single-line decision text of at most 4,000 UTF-16 code units, 1-32
evidence items and at most 16 options. The guidance can reduce overruns but
cannot prevent them; validation stays authoritative.

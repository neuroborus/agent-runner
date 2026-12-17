---
name: delegation
description: Route repository implementation and Git conflict resolution, and supervise repair or skill tasks, task-scoped roles, isolated audits, and authorized delivery.
---

# Repository Delegation

Before supervising work, read [AGENTS.md](../../../AGENTS.md), the
[document map](../../../docs/README.md) and the
[operator guide](../../../docs/OPERATOR_GUIDE.md). Owning pipeline
specifications retain role permissions, frozen-input, review, recovery and
effect boundaries; this skill grants no additional access or operational authority.

## Authorship and operator work

- Route source, tests, fixtures, helpers, tracked documentation, prompts and
  instruction edits through Runner outside the conflict resolution described
  below. Use `plan-authoring` and `plan-execution` for planned implementation,
  or `polishing` for an existing change set.
- Use [subagent-quality-loop](../subagent-quality-loop/SKILL.md) for all
  documentation conflicts in a merge, rebase or other Git integration,
  including conflicts in `RHYTHM.md`.
  The same workflow is optional for code conflicts totaling at most 5,000
  conflicting code lines per integration. Use Runner for larger code conflicts.
- Already-assigned Runner agents perform only their authorized role. Operators
  own pipeline invocation and supervision; do not create nested role pairs or
  substitute provider subagents for actual Runner roles.
- Operators may prepare requirements, investigate read-only, run existing
  tools/checks within their assigned phase, supervise pipelines and perform
  already authorized operations, including commit and installation. These
  activities grant no implementation authority. Coordinators must not
  preauthor changes for rubber-stamp approval by Runner roles.
- Unavoidable authorized manual implementation edits require Runner polishing
  and independent review of the entire resulting change set. This requirement
  grants no manual-edit exception. Reuse existing user authorization for
  already authorized operations.
- Before selecting repair/skill or audit roles, read
  [role selection](references/role-selection.md). Keep Worker commands
  foreground and awaited; preserve the owning backend's foreground policy.
- Preserve user configuration, durable runs, unrelated changes, Git identity
  and remote boundaries. Never push, use hosting-service write APIs or add
  coauthor trailers. Do not edit resolved configuration during a run.

## Safe supervision

- Prioritize registered repairs. Inspect the global issue backlog at meaningful
  safe boundaries, such as before new work or after verified completion;
  never interrupt an owned effect merely to poll it.
- Deliberately register newly established unexpected Runner defects through
  supported issue tools, then queue repairs. Expected pauses, exhausted
  budgets, environment restrictions and invalid user input do not automatically
  establish engine defects; compare evidence with the owning contract.
- Respect issue-origin ownership. Backlog visibility grants no control over
  foreign workspaces, runs or configuration. Never weaken guards, alter frozen
  plans or unsafely interrupt effects to advance another task.
- Follow supported stop/resume/new-run actions and preserve stopped bindings.
  Start fresh when required. Never clean or rebind a source directory to hide
  unexpected bookkeeping, or edit durable run state.
- Spend research, repair and validation effort on the active project's current
  supported CLI/tool versions. Before scheduling version-sensitive work, verify
  the version the project will actually use against its current support
  requirements. Record that exact version where it matters. Old-version reports
  may stay as historical context. Do not schedule runs, comparisons or
  compatibility research only to chase historical versions. This rule grants no
  authority to update or change the user's tools, alter supported version
  contracts, remove compatibility coverage or edit frozen run state. Any future
  change of scope remains the user's decision.
- Continue delegated work until the entire requested plan is actually completed
  and verified, unless a concrete and substantial reason prevents progress.
  Recover and retry within existing authority and budgets, and continue
  independent unblocked work. Verify every requested deliverable and check
  before declaring completion; a finished subtask, a green check, an isolated
  installation or elapsed time alone does not complete the requested plan. When
  a necessary prerequisite, real limit, user stop, required authority or
  concrete technical blocker genuinely prevents progress, record what is
  unfinished and the exact blocker. This rule grants no authority and preserves
  existing authorization, workflow pauses, effect safety and task scope.

## Audit and artifact isolation

- Use isolated audit snapshots with exact source-commit provenance and no
  mutable Git-control sharing with the repair workspace. Keep audit task,
  durable state and snapshot storage disjoint. Every audit turn, including
  corrections and finding review, remains read-only.
- Keep operator receipts, progress and traces in separate operator storage
  outside source workspaces, frozen task trees and durable run stores. Never
  add operator files to a task tree after Runner freezes it.
- Agent mappings and helper artifacts stay within existing assigned writable
  workspace authority, or return as structured output for Runner to persist.
  Task ownership grants no write access. Never alter ignore rules to make a
  path writable or hide drift.

## Acceptance and delivery

Read [completion](references/completion.md) when authoring skills, approaching
finalization, delivering a repaired build or integrating reviewed changes.
Keep implementation, review, finalization, commit and operational acceptance
distinct; a successful agent response alone is not Runner completion.

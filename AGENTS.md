# AGENTS.md

## Project Goals

- Build a small local CLI that hosts explicit, independently owned agent pipelines.
- Resolve material ambiguity in a bounded clarification phase before work begins.
- Author reviewed commit-by-commit coding or explicit criterion-driven custom
  plans with the `plan-authoring` pipeline.
- Execute predefined coding plans one verified local commit at a time with the `plan-execution` pipeline.
- Polish, finalize, and apply the selected review gate to existing workspace
  changes without committing them with the `polishing` pipeline.
- Support Codex CLI and Claude Code as independent pipeline role backends.
- Keep `independent` execution the default and recommended mode for genuine
  semantic review despite its higher provider context and token use; expose
  `lazy` only as an explicit lower-consumption choice without independent
  review and never select it automatically.
- Stay autonomous during normal execution and pause only for explicit escalation conditions.
- Make workflow correctness, Git safety, and resumable state more important than convenience.
- Audit agreed Git or ordinary workspaces read-only and publish resumable reviewed reports with the `audit` pipeline.
- Keep the runtime a plain Node.js CLI rather than a general agent framework.
- Expose the same durable runner through a local asynchronous STDIO MCP boundary.

## Source Of Truth

Use `docs/README.md` as the document map and change gate. Read
`docs/CONVENTIONS.md` for the intended architecture and repository-wide code
conventions before changing tracked content. Read `docs/ARCHITECTURE.md` for the
detailed current runtime contract and follow its
[architecture map](docs/architecture/README.md) to affected owners before changing
boundaries or dependency direction, and update it when the implementation
changes. Read the affected pipeline specification and its conditional topic map
under `pipelines/*/docs/` before changing workflow behavior, prompts, review
resolution, or pipeline CLI contracts.
Use the [documentation-structure skill](.agents/skills/documentation-structure/SKILL.md)
before adding, moving or splitting maintained Markdown.
Use the [platform-boundaries skill](.agents/skills/platform-boundaries/SKILL.md)
when designing or reviewing OS-specific production behavior, including changes
to the native sandbox mechanics currently in `src/agents/claude/`.
Use the [implementation-consistency skill](.agents/skills/implementation-consistency/SKILL.md)
when implementing or reviewing analogous behavior across adapters, including
provider service directories.
Use the product-document rows in `docs/README.md` for current workflow meaning,
business rules, operator guarantees, and accepted nuances. `RHYTHM.md` records
meaningful implemented decisions and their rationale; it does not replace a
current owning document. `packages/commit-plan/README.md` owns the commit-plan
contract; `packages/custom-plan/README.md` owns the criterion-driven custom-plan
contract.

## Working Agreements

- Use the [delegation skill](.agents/skills/delegation/SKILL.md) for implementation,
  Git conflict resolution, and repair or skill-task supervision. It owns
  authorship, task-scoped role selection, audit isolation, and authorized delivery.
- Write source code, comments, logs, tests, and repository documentation in English.
- Keep tracked repository content self-contained. Never copy or encode names,
  paths, identifiers, domain details, or other context from unrelated projects,
  including in examples, fixtures, deny lists, or regression tests; use neutral
  synthetic values when a contract needs representative external data.
- Target Node.js `>=24 <25` with native ES modules and the standard library.
- Keep internal workspace dependencies explicit; do not add an external runtime dependency until the implementation demonstrates that it is necessary.
- Use `node:test` and the `test-authoring` skill for necessary, deterministic,
  fast coverage; keep real Codex and Claude smoke tests opt-in.
- Prefer small functional modules and split them only when they become meaningfully large.
- Keep backend-specific flags and output normalization inside `src/agents/`.
- Register each backend once in the frozen `src/agents/registry.js` descriptor
  list; derive configuration, runner, source-session, failure-classification,
  trusted-profile, execution-option, and MCP backend behavior from it without
  provider branches in pipelines.
- Keep provider failure records strict and redacted. A
  `commitExecutor: "not_started"` proof is valid only at the `commit` checkpoint
  with `none` or `possible` effect evidence, and public `effectStarted` state is
  derived only from that validated record rather than raw provider causes.
- Keep runner configuration behind `src/config/index.js`; keep strict parsing,
  confined file loading, trusted profiles, and resolution precedence private
  to that capability. Let pipeline descriptors own their roles, settings,
  defaults, and persisted-run validation.
- Let pipeline descriptors select workspace kind, role access and exclusive
  lease requirements before Git inspection. Directory lifecycles use confined
  filesystem bindings and share an enclosing worktree's canonical exclusion key;
  they never acquire staging or commit authority. Legacy runs retain Git semantics.
- Keep commit-plan parsing and structural and subject validation in
  `packages/commit-plan/`. The plan-authoring Planner proposes exact commit
  subjects, deterministic code validates them, and plan execution consumes
  their validated text unchanged.
- Keep criterion-driven custom-plan syntax and validation in `packages/custom-plan/`;
  declarations grant no permissions or Git authority. Declare consumer dependencies
  only when their imports land.
- Require each commit-plan heading to carry the exact subject-only Conventional Commit message: `type(scope)[!]: imperative summary`.
- Outside an Agent Runner workflow, create a Git commit only with an explicit
  user request or the standing authorization below. Finalization stages only
  the relevant change set and drafts its commit message.
- The user grants standing authorization for a separate local operator commit
  after successful Agent Runner finalization and review cover the entire
  unchanged staged change set, including a completed `polishing` handoff. Verify
  that binding and commit without asking again. This does not change pipeline
  permissions: `polishing` itself still leaves changes staged and uncommitted.
- The user has authorized global installation of verified builds after fixes
  in this repository. Perform it after the required checks and local commit
  without asking again; keep installation operator-owned and preserve user
  configuration and durable runs.
- Never push, mutate a remote ref, change `origin` or another remote's configuration, or write through a hosting-service API or CLI.
- Never add a `Co-authored-by` trailer or change Git author/committer identity on the user's behalf.
- Preserve unrelated user changes in a dirty worktree.
- Keep unfinished-work preservation in verified external state storage,
  independent of transient execution resources. Restore only authorized paths
  after journaled intent, verified bytes and unchanged Git/control ownership;
  cancellation never disposes of preserved work.
- Fix validation failures that belong to the current change before handoff, then rerun the affected checks.

## Mandatory Safety Boundaries

- Keep project content read-only throughout `plan-authoring` except for the resolved `clarifications.md` and `plan.md` artifact paths, even when the task directory is inside the target repository. Never create a commit.
- Treat pipeline-specific role permissions as part of the owning pipeline's specification, not as global defaults.

All pipelines additionally require:

- Own one descriptor-defined `mode` setting. All pipelines support
  `independent`, `lazy`, and `combined`.
  Missing and legacy missing modes resolve to `independent`. Persist the
  resolved value at creation and preserve it on resume.
- Validate configured role values deterministically, but in lazy mode resolve,
  probe, persist, source-session-check, invoke, and publicly project only the
  pipeline primary role. Preserve inactive Reviewer and Arbiter configuration for
  a future independent run without exposing provider-private values.
- Fork a deliberately supplied source session independently by primary and
  review checkpoints in independent and combined modes. In lazy mode fork it exactly once
  into the logical primary role for the entire run, then continue the child or
  reconstruct the same role without reforking the source.
- In coding pipelines, lazy mode alternates a writable primary-agent `CHECK_AND_FIX` turn with a
  separate read-only `CLEAN_CONFIRM`. Advance only for structured `CLEAN`, no
  read-only mutation, and the unchanged inspected fingerprint; route findings
  back to fixing and keep the loop bounded without invoking Reviewer or
  Arbiter.
- Start with a pipeline-owned `CLARIFY` state whose agent turns are read-only.
- Let the primary role return `READY`, structured material questions, or a
  pipeline-owned blocking outcome; do not ask questions that repository
  evidence can answer.
- Accept an empty clarification artifact and an authorized editor close without
  changes; neither requires user text nor consumes an agent question round.
- Freeze and hash `clarifications.md` before leaving `CLARIFY`.
- Prohibit questions after clarification closes unless progress is impossible without an unresolved material product decision.
- Represent that exceptional stop as `PRODUCT_DECISION_REQUIRED`, persist it, and enter `WAITING_FOR_USER` without inventing a requirement.
- Persist the suspended pipeline state and pending editor action before opening
  an editor or waiting for clarification input; consume that one-shot
  authorization when the editor closes or a resumed edit is accepted.
- Treat clarification edits outside a runner-authorized editor window as unexpected input changes.
- Create repository-local clarification artifacts only when `git check-ignore`
  confirms their resolved path is ignored; never alter target ignore rules
  automatically.

`plan-authoring` additionally requires:

- Resolve explicit `planKind` before workspace inspection; omitted and legacy
  kinds remain commit. Custom planning requires agreed user criteria, read-only
  sources and frozen input/output declarations; outputs grant no authoring
  writes or Git effects. Coding requirements apply to custom plans only when
  selected by the user; commit criteria supplement fixed coding/safety rules.

- In combined mode, converge the durable draft with Planner `CHECK_AND_FIX`
  and a distinct `CLEAN_CONFIRM`, then require the complete independent
  Reviewer gate before deterministic validation and runner-owned artifact writing.
- Reviewer revisions restart primary convergence and invalidate dependent
  approvals. Self-confirmation findings go directly to fixing; self-review and
  structural exhaustion pause without arbitration. Only independent finding
  resolution may invoke the fresh Arbiter. Count accepted corrections once.
- Keep every agent turn repository-read-only, including check/fix; agents return
  drafts as structured output and never write artifacts directly.

`plan-execution` additionally requires:

- Keep frozen plans unchanged. Effective revision authority must preserve exact
  completed provenance, original-step mapping, finding ownership and checks;
  require mode-specific plan approval before publishing acceptance. Reconcile
  pending commit effects first and never renew consumed allowances by refinement.
  Production refinement remains inactive until validation rebinding and safe
  replacement execution are implemented.

- In combined mode use independent roles and bootstrap, then converge Worker
  `CHECK_AND_FIX` and a distinct read-only `CLEAN_CONFIRM` before the complete
  independent candidate Reviewer gate. Both approve the same candidate; Reviewer
  terminal confirmation covers the finalized fingerprint and validation evidence.
- Route combined self-findings directly to fixing and restart primary convergence
  after content repairs. Only independent finding resolution can invoke Arbiter;
  unresolved bootstrap disagreements and primary exhaustion remain blocking.
  Preserve correction budgets, exact overrides, and consumed-effect recovery.

- In independent mode run Worker and Reviewer bootstrap independently and
  read-only. In lazy mode use the Worker alone to establish the complete
  validation inventory under the same deterministic rules.
- Keep plan-compatibility, Reviewer, and Arbiter turns read-only and verify that
  they did not mutate the repository.
- Allow only the Worker to create the planned local commit, and only in the one-shot `COMMIT` turn explicitly authorized by the runner after the gate passes.
- Reject all other agent history/ref changes and verify that remote configuration remains unchanged across every agent turn.
- Require the exact validated plan subject, reject bodies/footers, and reject `Co-authored-by` trailers.
- Converge independent candidate review or lazy check/fix plus candidate clean
  confirmation before `FINALIZE`, then tie finalization and one distinct
  read-only terminal confirmation to the same staging-independent content
  fingerprint. Invalidate candidate, finalization, and confirmation evidence
  after any content-changing repair; the terminal formatter is reviewed by the
  final confirmation over its resulting fingerprint.
- In independent mode resolve every Reviewer finding by fix, withdrawal,
  arbitration, or explicit recorded user override. Route lazy confirmation
  findings directly to fixing; they are never disputed or arbitrated.
- Do not leave `CLARIFY` when clarification input conflicts with the validated plan; require a revised plan and new execution run.
- If a product decision invalidates completed commits or the validated plan, require a revised plan and a new execution run; never rewrite completed commits automatically.
- Pause when retry budgets are exhausted or repository reconciliation is unsafe.
- Store state outside both the target repository and task directory, and write state atomically.
- Never make correctness depend on a native Codex or Claude session surviving interruption.
- Persist each run transition as a complete write-ahead event before atomically
  replacing state, and require one recoverable execution lease for mutating run
  or resume operations; keep status reads lock-free.
- Persist MCP idempotency intents before mutation and receipts before returning;
  detached continuations must survive client disconnect without gaining a
  second execution owner.
- Keep MCP on STDIO, reserve stdout for protocol traffic, never open an editor,
  and treat wait cancellation as cancellation of the wait only.

`polishing` additionally requires:

- In combined mode use independent roles and bootstrap, then Worker check/fix
  and separate read-only clean confirmation before independent candidate review.
  Both approve the same candidate. Independent Reviewer terminal confirmation
  covers finalization before runner-owned handoff. Self-findings return directly
  to fixing; content repairs restart convergence. Only independent finding
  resolution can invoke Arbiter; other bootstrap failures and primary exhaustion
  remain blocking. Preserve exact overrides and bounded correction accounting.

- In independent mode run Worker and Reviewer bootstrap independently and
  read-only. In lazy mode use the Worker alone to establish the complete
  staging-independent inventory under the same deterministic rules.
- Allow only Worker polishing, finalization, finding-resolution, and
  lazy or combined check/fix turns to change safe workspace content. No agent turn may change
  the index; the runner alone stages the finalized and reviewed polishing
  handoff.
- Keep bootstrap, validation-migration, and finalization required-check
  inventories staging-independent. Translate applicable tracked-content checks
  to `HEAD` or explicit trees; reserve staged and index-relative inspection for
  `HANDOFF`.
- Never request `local-commit`, create a commit, or change `HEAD`, refs, remotes,
  or Git identity.
- Converge independent candidate review, or lazy check/fix plus candidate clean
  confirmation, before `FINALIZE`. After finalization, require one distinct
  read-only Reviewer or Worker terminal confirmation over the resulting content
  and validation evidence before `HANDOFF`.
- Invalidate candidate, finalization, and terminal-confirmation evidence after
  content-changing repairs. Finalization may format the accepted candidate, but
  the terminal confirmation and handoff must bind the resulting fingerprint.
- Leave the finalized and reviewed workspace changes staged and uncommitted.

`audit` additionally requires:

- Keep every Auditor and finding Reviewer turn read-only, including corrections.
  Only Runner publishes task-owned `audit.md` using journaled intent, atomic
  replacement and verified readback. Repository-local artifacts must already
  be ignored and untracked; never edit ignore rules.
- Verify every new/material finding batch in every mode before further discovery.
  Pending candidates and hypotheses remain explicitly unverified. Confirm only
  current versions with exact accepted receipts; preserve rejected decisions.
- Preserve separate run-wide discovery and finding-recheck budgets capped at 20.
  Combined requires same-owner convergence followed by fresh clean-first owners;
  reconstruction never manufactures freshness or renews a budget.
- Complete only after the selected discovery gate, no pending verification,
  unchanged input/source/report bindings and verified complete publication.
  Independent clean discovery requires no redundant unchanged-response turn.
- Critical findings may accompany success. Findings grant no fixes, Git effects,
  retrieval or automatic Runner/hosting issue creation.

## Repository Map

| Path                                          | Ownership                                                             |
| --------------------------------------------- | --------------------------------------------------------------------- |
| `bin/agent-run.js`                            | Thin executable entry point                                           |
| `src/index.js`                                | Public root source boundary                                           |
| `src/runtime/index.js`                        | Public immutable startup, admission, and detached executable boundary |
| `src/runtime/`                                | Private manifests, pinned processes, and serialized runtime admission |
| `src/cli.js`                                  | Argument parsing and terminal-facing command dispatch                 |
| `src/editor.js`                               | Shared shell-free editor selection, launch, and exit outcomes         |
| `src/mcp/index.js`                            | Public STDIO MCP protocol capability boundary                         |
| `src/mcp/`                                    | Private schemas, projections, waits, and detached dispatch            |
| `src/issues/index.js`                         | Public deliberate issue-report capability boundary                    |
| `src/issues/`                                 | Private issue documents, global store, publication, and recovery      |
| `src/config/index.js`                         | Public runner-configuration capability boundary                       |
| `src/config/`                                 | Private parsing, confined loading, profiles, and resolution           |
| `src/config/release/index.js`                 | Shared immutable release identity and approval policy                 |
| `src/update/index.js`                         | Public operator release checks, apply and candidate lifecycle         |
| `src/update/`                                 | Private release lifecycle, candidate proof and owned smoke checks     |
| `src/clarifications/index.js`                 | Public clarification-service boundary                                 |
| `src/clarifications/`                         | Private authorization coordination and confined transcript files      |
| `src/pipeline-registry.js`                    | Explicit registry of built-in pipelines                               |
| `src/runner/index.js`                         | Public runner-orchestration capability boundary                       |
| `src/runner/`                                 | Private input, role/session, migration, and orchestration modules     |
| `src/state/index.js`                          | Public run-store capability boundary                                  |
| `src/state/location/index.js`                 | Standard-library state location mapping shared with bootstrap         |
| `src/state/runtime-selection/index.js`        | Standard-library runtime selection rules shared with bootstrap        |
| `src/state/`                                  | Private storage, journals, actions, leases, preservation, validation  |
| `src/state/runtime-admission.js`              | Owned runtime users and recoverable admission/activation state        |
| `src/git/index.js`                            | Public Git-safety capability boundary                                 |
| `src/git/`                                    | Private commands, content, measurement, preservation, and effects     |
| `src/workspace/index.js`                      | Public Git-independent directory inspection and snapshot boundary     |
| `src/workspace/`                              | Private confinement, control discovery, snapshots and drift guards    |
| `src/guidance/index.js`                       | Public operator-guidance capability boundary                          |
| `src/guidance/`                               | Private composition, confined documents, and durable local updates    |
| `src/trusted-validation/index.js`             | Public runner-trusted validation capability boundary                  |
| `src/trusted-validation/`                     | Private contracts, snapshots, sandbox policy, and command execution   |
| `src/platform/index.js`                       | Public native-platform boundary with explicit host selection          |
| `src/platform/process-facts/index.js`         | Standard-library process-facts facade shared with bootstrap           |
| `src/platform/runtime-package/index.js`       | Standard-library installed runtime package facade                     |
| `src/platform/runtime-location/index.js`      | Standard-library runtime and user locations shared with bootstrap     |
| `src/platform/linux/index.js`                 | Private Linux adapter index                                           |
| `src/platform/linux/process-facts/index.js`   | Standard-library Linux process facts behind the facade                |
| `src/platform/linux/`                         | Private Linux supervision, isolation, scratch and detached transport  |
| `src/platform/windows/index.js`               | Private Windows adapter index                                         |
| `src/platform/windows/process-facts/index.js` | Standard-library Windows process facts behind the facade              |
| `src/platform/windows/runtime-package/`       | Read-only Windows runtime package capture through held anchors        |
| `src/platform/windows/`                       | Private Windows locations, jobs, filesystem anchors and launch        |
| `src/platform/`                               | Private shared platform modules such as ownership diagnostics         |
| `src/agents/index.js`                         | Public agent-adapter directory boundary                               |
| `src/agents/registry.js`                      | Frozen source-controlled provider descriptor registry                 |
| `src/agents/claude/index.js`                  | Public Claude provider boundary                                       |
| `src/agents/claude/`                          | Private Claude protocol, directory policy, commit, and sandbox policy |
| `src/agents/codex/index.js`                   | Public Codex provider boundary                                        |
| `src/agents/codex/`                           | Private Codex adapter, transport, commit, and storage implementation  |
| `src/agents/`                                 | Shared agent contracts, registration, and provider implementations    |
| `packages/commit-plan/`                       | Shared deterministic commit-plan contract                             |
| `packages/custom-plan/`                       | Shared deterministic criterion-driven custom-plan contract            |
| `pipelines/plan-authoring/`                   | Plan-authoring workflow, prompts, tests, and specification            |
| `pipelines/plan-execution/`                   | Plan-execution workflow, prompts, tests, and specification            |
| `pipelines/polishing/`                        | Polishing workflow, prompts, tests, and specification                 |
| `pipelines/audit/`                            | Read-only audit discovery, verification, publication, tests/spec      |
| `pipelines/init/`                             | Reviewed init proposals and recoverable Runner-owned setup            |
| `test/agents/`                                | Provider boundaries and descriptor-registry behavior                  |
| `test/clarifications/`                        | Clarification-service behavior tests                                  |
| `test/config/`                                | Configuration parsing, loading, and resolution tests                  |
| `test/git/`                                   | Git-safety behavior tests                                             |
| `test/workspace/`                             | Directory confinement, controls, snapshots and drift behavior tests   |
| `test/guidance/`                              | Operator guidance, local-file safety, and update recovery tests       |
| `test/integration/`                           | Cross-capability workflow integration tests                           |
| `test/mcp/`                                   | MCP control-plane and issue-reporting behavior tests                  |
| `test/platform/`                              | Platform process facts, owned-process and filesystem anchor tests     |
| `test/state/`                                 | State persistence and safety behavior tests                           |
| `test/source-boundaries.test.js`              | Source indexes and workspace dependency-direction regression          |
| `test/`                                       | Root CLI, registry, adapter, and repository-boundary tests            |
| `docs/`                                       | Cross-cutting architecture documentation                              |
| `docs/product/`                               | Current product guarantees, workflow meaning, and accepted nuances    |
| `RHYTHM.md`                                   | Newest-first record of meaningful implemented repository decisions    |
| `.agents/skills/`                             | Shared repository workflow skills                                     |

`.claude/skills` is a symlink to `.agents/skills`. Edit the canonical skill
files under `.agents/skills`; never create a second Claude-specific copy.

## Required Checks

Run after source, test, or documentation changes:

```bash
npm run check
git diff --check HEAD
git diff --cached --check
```

Inside an Agent Runner pipeline, the established inventory ends with the
`HEAD`-relative content check. The runner-owned `COMMIT` or `HANDOFF` boundary
performs the staged check after it alone stages the accepted content.

The test suite imports every root and workspace source module, validates
canonical project skill frontmatter and content without requiring local
provider interface metadata, and checks the central product-document map.

`npm run check` is the ordinary fast gate. Follow `docs/TESTING.md` for affected
slow-tier checks; do not present the fast result as completion of unrun slow
coverage.

Use the `finalization` skill for the complete handoff gate.

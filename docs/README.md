# Documentation

This directory is the entry point for Agent Runner's engineering contracts.
Use the change gate below before editing tracked content; read the documents
owned by the affected boundary, and update them in the same change when their
contract changes.

## Document map

| Document                                                                              | Owns                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`AGENTS.md`](../AGENTS.md)                                                           | Mandatory project goals, working agreements, safety invariants, repository ownership, and required checks                                                                                                              |
| [`RHYTHM.md`](../RHYTHM.md)                                                           | Newest-first record of meaningful implemented repository decisions; read when a change creates or revises a durable decision                                                                                           |
| [User documentation](user/README.md)                                                  | Detailed installation, candidate assembly, configuration, CLI/MCP, pipeline usage and workflow diagrams, recovery, and development. Read the affected topic before changing user behavior.                             |
| [Architecture contracts](architecture/README.md)                                      | Cross-cutting runtime, providers, state, recovery and validation; read affected owners before changing boundaries.                                                                                                     |
| [Testing coverage](testing/README.md)                                                 | Affected suite owners, harness/storage, slow gates, finalization applicability and native acceptance; read before changing checks.                                                                                     |
| [`docs/DECISION_HISTORY_2026-11.md`](DECISION_HISTORY_2026-11.md)                     | Historical decision rationale for 2026-11; read when tracing those decisions.                                                                                                                                          |
| [`docs/DECISION_HISTORY_2026-10.md`](DECISION_HISTORY_2026-10.md)                     | Historical decision rationale for 2026-10; read when tracing those decisions.                                                                                                                                          |
| [`docs/DECISION_HISTORY_2026-09.md`](DECISION_HISTORY_2026-09.md)                     | Historical decision rationale for 2026-09; read when tracing those decisions.                                                                                                                                          |
| [`docs/DECISION_HISTORY_2026-08.md`](DECISION_HISTORY_2026-08.md)                     | Historical decision rationale for 2026-08; read when tracing those decisions.                                                                                                                                          |
| [`docs/CONVENTIONS.md`](CONVENTIONS.md)                                               | Intended architecture and repository-wide code, module, test, documentation, and formatting conventions                                                                                                                |
| [`docs/ARCHITECTURE.md`](ARCHITECTURE.md)                                             | Runtime design, dependencies, configuration, selected guidance paths, frozen finalization files, persistence, recovery, MCP, Git safety, directory inspection/lifecycles, measurement, preservation, and clarification |
| [`docs/TESTING.md`](TESTING.md)                                                       | Fast and slow test tiers, temporary test storage, suite ownership, and affected-check selection                                                                                                                        |
| [`docs/RELEASING.md`](RELEASING.md)                                                   | Fail-closed npm release approval, exact-artifact validation, OIDC publishing, public verification and retry policy                                                                                                     |
| [`docs/OPERATOR_GUIDE.md`](OPERATOR_GUIDE.md)                                         | Shared CLI/MCP supervision procedure; read before preparing, running, recovering, or recording project operating lessons                                                                                               |
| [`docs/product/PIPELINE_MODEL.md`](product/PIPELINE_MODEL.md)                         | Pipeline purposes, relationships, modes, and clarification boundaries; read before changing workflow meaning                                                                                                           |
| [`docs/product/VALIDATION_AND_REVIEW.md`](product/VALIDATION_AND_REVIEW.md)           | Initial implementation evidence, validation, pinned dependencies, review, fingerprints, and effect gates; read before changing how work becomes acceptable                                                             |
| [`docs/product/PROVIDER_MODEL.md`](product/PROVIDER_MODEL.md)                         | Provider capabilities, Codex/Claude directory enforcement, execution selection, sessions, and normalized failures; read before changing backend semantics                                                              |
| [`docs/product/OPERATOR_MODEL.md`](product/OPERATOR_MODEL.md)                         | Installation, release checks/candidates/activation, pinned startup/admission, user settings/infrastructure, CLI/MCP, state and observability; read before changing operator behavior                                   |
| [`docs/product/SAFETY_MODEL.md`](product/SAFETY_MODEL.md)                             | Repository permissions, Git ownership, redaction, and effect reconciliation; read before changing a safety boundary                                                                                                    |
| [`README.md`](../README.md)                                                           | Quickstart, mode comparison, and stable routes to the user documentation and operator guide                                                                                                                            |
| [`packages/commit-plan/README.md`](../packages/commit-plan/README.md)                 | Shared commit-plan syntax, parsing, validation, and Conventional Commit subject contract                                                                                                                               |
| [`packages/custom-plan/README.md`](../packages/custom-plan/README.md)                 | Criterion-driven custom-plan syntax, declarations, parsing, serialization and structural validation                                                                                                                    |
| [`pipelines/plan-authoring/docs/SPEC.md`](../pipelines/plan-authoring/docs/SPEC.md)   | Explicit commit/custom authoring, frozen criteria/declarations, roles, modes, artifacts and completion                                                                                                                 |
| [Plan-authoring output recovery](../pipelines/plan-authoring/docs/output-recovery.md) | Rejected independent Reviewer, Arbiter and Planner `REVISE` output: diagnostics, pauses, explicit retry and prompt bounds; read before changing that recovery                                                          |
| [`pipelines/plan-execution/docs/SPEC.md`](../pipelines/plan-execution/docs/SPEC.md)   | Explicit commit/custom execution, criterion-bound result checkpoints, modes, validation, review, effects, recovery, replacement execution and derived progress                                                         |
| [`pipelines/polishing/docs/SPEC.md`](../pipelines/polishing/docs/SPEC.md)             | Polishing roles, capability discovery, validation, review, handoff, recovery, and completion rules                                                                                                                     |
| [`pipelines/audit/docs/SPEC.md`](../pipelines/audit/docs/SPEC.md)                     | Read-only audit discovery, sessions, mode gates, finite budgets, finding verification and recoverable report publication                                                                                               |
| [`pipelines/init/docs/SPEC.md`](../pipelines/init/docs/SPEC.md)                       | Reviewed init setup, frozen placement bindings, mode gates, recovery, guidance-last publication and terminal confirmation                                                                                              |
| [`documentation-structure` skill](../.agents/skills/documentation-structure/SKILL.md) | Apply the normative documentation structure, semantic splits, physical limits and navigation rules before adding or reorganizing maintained Markdown.                                                                  |
| [`project-structure` skill](../.agents/skills/project-structure/SKILL.md)             | Operational ownership guidance for placing, moving, or splitting repository code                                                                                                                                       |
| [Implementation consistency](../.agents/skills/implementation-consistency/SKILL.md)   | Compare observable adapter contracts and test coverage. Read when implementing or reviewing analogous behavior or provider service directories.                                                                        |
| [`platform-boundaries` skill](../.agents/skills/platform-boundaries/SKILL.md)         | Design and review OS-specific production code and its public platform boundaries                                                                                                                                       |
| [`test-authoring` skill](../.agents/skills/test-authoring/SKILL.md)                   | Test necessity, deterministic design, execution cost, and fast/slow coverage policy                                                                                                                                    |
| [`finalization` skill](../.agents/skills/finalization/SKILL.md)                       | Post-change operator-surface review and validation; phase-owned staging and commit-message handoff gate                                                                                                                |
| [`contract-review` skill](../.agents/skills/contract-review/SKILL.md)                 | Review changed structured contracts across specification, schema, instructions, semantic validation, persistence, diagnostics, and supported recovery                                                                  |
| [`effect-review` skill](../.agents/skills/effect-review/SKILL.md)                     | Review changed operation effects and ownership through preparation, execution, observation, stop, recovery, and cleanup                                                                                                |
| [`subagent-quality-loop` skill](../.agents/skills/subagent-quality-loop/SKILL.md)     | Coordinate an executor/reviewer loop requested directly or authorized by a standing instruction, through one complete zero-finding review of the exact final result                                                    |
| [`instruction-authoring` skill](../.agents/skills/instruction-authoring/SKILL.md)     | Concise role prompts, agent-governing instructions, and skills: necessary rules, narrowest owner with composed reuse, discoverable routes, preserved meaning, and honest limits                                        |
| [`skill-authoring` skill](../.agents/skills/skill-authoring/SKILL.md)                 | Skill maintenance with bounded instruction files, preserved permissions, local validation, and independent author/reviewer iterations                                                                                  |
| [`delegation` skill](../.agents/skills/delegation/SKILL.md)                           | Runner implementation authorship, standing Git conflict-resolution routes, repair/skill-task roles, safe supervision, isolated audits and authorized delivery                                                          |
| [`windows-network` skill](../.agents/skills/windows-network/SKILL.md)                 | Operating an authorized remote Windows host over pinned noninteractive SSH/SFTP from the local ignored `.env`                                                                                                          |

## Change gate

Testing ownership: [TESTING.md](TESTING.md) defines the fast/slow commands and
selection rules; the [test-authoring skill](../.agents/skills/test-authoring/SKILL.md)
defines necessary, minimal, deterministic coverage. Follow the
[testing map](testing/README.md) for affected owners before changing tests or
finalization cost.

`AGENTS.md` and `docs/CONVENTIONS.md` apply to every tracked change. Then use
the narrowest matching row; more than one row may apply.

| Change                                                                                                    | Read before editing                                                                                 | Update when the contract changes                                                                                             |
| --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Product behavior, business rule, accepted nuance, or operator guarantee                                   | The owning product document and its implementation/specification owner                              | Owning product document; architecture or specification for exact technical contracts; `RHYTHM.md` for a new durable decision |
| Repository boundaries, dependency direction, capability layout, or public indexes                         | `docs/CONVENTIONS.md`, `docs/ARCHITECTURE.md`, `project-structure` skill                            | `docs/ARCHITECTURE.md`, repository maps, and `README.md` when visible to users                                               |
| Root runner, configuration, state, Git, clarification, trusted validation, provider adapters, or recovery | `docs/ARCHITECTURE.md` and the nearest tests                                                        | `docs/ARCHITECTURE.md`; `README.md` for visible configuration or behavior                                                    |
| Pipeline workflow, roles, prompts, schemas, settings, retry policy, pause actions, or completion          | Owning pipeline `SPEC.md` and `docs/ARCHITECTURE.md` for shared runtime interaction                 | Owning pipeline `SPEC.md`; architecture and README only when their contracts change                                          |
| Commit-plan syntax, serialization, validation, or planned subject rules                                   | `packages/commit-plan/README.md` and both consuming pipeline specifications                         | Shared package README and every affected consuming specification                                                             |
| Custom-plan syntax, criteria, declarations, serialization or validation                                   | `packages/custom-plan/README.md`                                                                    | Shared package README and affected consuming specifications when their imports land                                          |
| CLI or MCP command, schema, projection, activity, or wait behavior                                        | [CLI/MCP user topics](user/README.md), `docs/ARCHITECTURE.md`, and affected pipeline specifications | `README.md` and every changed owning contract                                                                                |
| Finalization discovery, validation inventory, review gate, staging, or commit handoff                     | `finalization` skill, owning pipeline specification, and `docs/ARCHITECTURE.md`                     | Skill, specification, and architecture wherever semantics changed                                                            |
| Changed structured role/public contracts or contract-failure investigation                                | `contract-review` skill and the owning specification/definitions                                    | Owning contract, diagnostic/recovery surfaces, and necessary compatibility coverage                                          |
| Changed effects, lifecycle ownership, or effect/ownership investigation                                   | `effect-review` skill and the owning lifecycle/permission contract                                  | Owning effect and observation/recovery contracts plus necessary controlled-effect coverage                                   |
| Role prompts, agent-governing instructions, or skill content                                              | `instruction-authoring` skill and the changed rule's actual consumers                               | Narrowest owning instruction, its composition sites, and its reading routes                                                  |
| Skill instructions, references, metadata, or required reading routes                                      | `skill-authoring` skill, the complete affected skill tree, and its callers                          | Canonical skill tree and affected reading routes; preserve destination metadata policy                                       |
| Implementation, Git conflict resolution, repair/skill supervision, roles, audit isolation, or delivery    | [`delegation` skill](../.agents/skills/delegation/SKILL.md) and `docs/OPERATOR_GUIDE.md`            | Delegation skill and discovery routes; preserve pipeline permissions and explicit task selections                            |
| Documentation placement, splitting, moves, line limits, links, or reading routes                          | `documentation-structure` skill, its convention and real consumers                                  | Owning topics and their entry paths, anchors and reading routes                                                              |
| Node version, dependencies, formatting, naming, imports, or test conventions                              | `docs/CONVENTIONS.md` and root package metadata                                                     | Conventions, package metadata, and README when setup changes                                                                 |
| User-facing installation, configuration, examples, or workflow                                            | [User map](user/README.md), the affected topic and owning implementation contract                   | Owning user topic and README routes in the same change                                                                       |

## Ownership and precedence

- Safety invariants in `AGENTS.md` cannot be weakened by another document.
- The closest owning specification defines behavior for its package or
  pipeline.
- `docs/CONVENTIONS.md` defines intended structure and engineering practice.
- `docs/ARCHITECTURE.md` describes the implemented cross-cutting runtime
  contract; update it rather than using stale placement as precedent.
- Product documents describe current guarantees, business meaning, and accepted
  nuances without replacing exact state-machine or schema contracts.
- `RHYTHM.md` records why meaningful implemented decisions were made; it is not
  a substitute for the current owning document.
- `README.md` owns the quickstart, mode comparison, and stable entry routes. The
  [user topics](user/README.md) explain supported user behavior and must agree
  with their owning technical contracts.
- Skills define agent procedures. They do not replace product or architecture
  specifications.

When documents disagree, do not silently choose one. Preserve mandatory safety,
resolve the owning contract, and align every affected tracked document in the
same change.

## Documentation rules

Place, split and route maintained Markdown under the
[documentation-structure convention](CONVENTIONS.md#documentation-structure).

- Keep one owner for each rule. Link to the owner instead of copying detailed
  behavior into several documents.
- Keep normative tracked documentation in English and free of machine-local
  paths, personal profiles, credentials, and session artifacts.
- Keep every tracked product Markdown file represented exactly once in the
  document map with a concise ownership and reading description.
- Describe implemented behavior in architecture, package, pipeline, and user
  documentation. Keep speculative work in ignored local artifacts.
- Add a newest-first `RHYTHM.md` entry when a change creates or revises a
  durable product, convention, safety, provider, workflow-ownership, or
  architectural decision. Mechanical moves and corrections need no entry.
- Update examples and commands when their accepted input or output changes.
- Run the `finalization` skill after documentation-only changes as well as code
  changes.

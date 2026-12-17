---
name: implementation-consistency
description: Implement and review analogous behavior across adapters, including provider service directories, by comparing observable contracts and applicable test coverage.
---

# Implementation Consistency

## Compare the observable contract

- Trace the same operation through each applicable adapter and its callers.
  Compare supported requests and results, who owns the decision and effects,
  which roles have authority, how denials and failures are surfaced, and what
  happens on completion, interruption, recovery, and cleanup. Use the owning
  contract to justify any difference a caller can observe.
- Use existing [public indexes](../../../docs/CONVENTIONS.md#directory-indexes)
  and [descriptor registration](../../../docs/CONVENTIONS.md#capability-and-provider-layout).
  Keep native mechanics and normalization with the owning adapter. Inspect
  callers for provider-specific branches or private imports. Use
  [project-structure](../project-structure/SKILL.md) for placement. Share an
  implementation only when multiple callers demonstrate the same contract.
  Follow [ownership before reuse](../../../docs/CONVENTIONS.md#ownership-before-reuse)
  to place shared code.
- Compare test evidence for applicable success, denial, failure, and lifecycle
  cases across adapters. Check that the cases prove the same observable
  guarantees. Where enforcement or native failure modes differ, inspect
  provider-specific coverage for those paths.
- Use [platform-boundaries](../platform-boundaries/SKILL.md) for native platform
  mechanics, [contract-review](../contract-review/SKILL.md) for structured
  contracts, and [effect-review](../effect-review/SKILL.md) for effects and
  lifecycle ownership. Follow the [provider architecture](../../../docs/architecture/providers/README.md)
  for current provider contracts.

## Apply the same service directory criteria

- Require the owning adapter to declare the service purpose, exact path or
  private root, authorized roles and accesses, identity and confinement checks,
  lifecycle from initialization through retirement, and cleanup owner.
  Bound each grant to that purpose under the owning workflow's authorization.
- Prefer existing Runner-managed scratch outside the source where practical,
  as in [Codex writable scratch](../../../docs/architecture/providers/codex-isolation.md#workspace-writes-and-private-storage).
  If a provider needs a native workspace-relative directory under the owning
  workflow, expose only that exact path through a private projection that
  preserves read-only host and source integrity, including during native
  initialization. [Claude staging at `.claude/.cc-writes`](../../../docs/architecture/providers/claude-storage.md#native-initialization)
  illustrates the need for that boundary. Its runtime repair is separate.
- Reject aliases and substituted directories under existing controls. Preserve
  protections for siblings, Git controls, protected inputs, and unrelated
  content. Review evidence for allowed use and denied access, including whether
  read-only source and control state stay intact from initialization through
  cleanup.

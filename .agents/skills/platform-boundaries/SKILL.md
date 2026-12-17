---
name: platform-boundaries
description: Design and review OS-specific production code and APIs that may expose native details to callers.
---

# Platform Boundaries

Read [Native Platform](../../../docs/architecture/runtime-ownership.md#native-platform)
for the current contracts and [the source-boundary test](../../../test/source-boundaries.test.js)
for the import and shared adapter surface checks.

## Place the behavior

- Put Linux production mechanics in `src/platform/linux/` and Windows
  production mechanics in `src/platform/windows/`. Keep shared `src/platform/`
  code to portable contracts, the existing explicit host selector, and narrow
  standard-library bootstrap facades. Keep platform dependencies within
  `src/platform/` and Node built-ins.
- Use `src/platform/index.js` or the appropriate public bootstrap facade, such
  as `src/platform/process-facts/index.js`. Keep portable orchestration, Git
  semantics and formats, and provider protocol and policy with their current
  owners. Native test fixtures can stay with their existing test owners.

## Trace the affected boundary

- Follow the behavior through callers, public APIs, adapters, and tests. Look
  for host-dependent paths, OS environment conventions, process launch and
  supervision, `/proc`, filesystem handles, and Unix or Windows permissions.
- Inspect API inputs, results, errors, and capability checks for caller
  assumptions about native flags, path syntax, error codes, or host support.
  Have the adapter interpret native inputs and normalize results, failures, and
  capability signals so callers can apply policy through the public contract.
- Move a leaked primitive touched by the change into its owning adapter. Route
  the caller through the public contract to avoid adding another host branch.
  Preserve compatibility, dependency direction, owned-handle guarantees, and
  existing fail-closed outcomes, including Windows product admission.
- Require native test evidence from each affected host when production behavior
  changes. Report any host that remains unverified.

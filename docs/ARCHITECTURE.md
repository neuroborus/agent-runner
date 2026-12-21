# Architecture

Agent Runner is an npm-workspaces monorepo with one root CLI/runtime, shared
commit-plan and custom-plan contracts, and independently owned pipeline workspaces.

Use the [architecture map](architecture/README.md) before changing a runtime boundary.
Read the affected topic and owning pipeline or package contract.

## Dependency Direction

Read [Dependency Direction](architecture/runtime-ownership.md#dependency-direction).

## Root Runner Ownership

Read [Root Runner Ownership](architecture/runtime-ownership.md#root-runner-ownership).

## Native Platform

Read [Native Platform](architecture/runtime-ownership.md#native-platform)
and [Windows sealed queries](architecture/windows-sealed-queries.md)
for the restricted Git observation boundary.

The standard-library `src/platform/runtime-location/index.js` facade supplies
Windows runtime, user settings, and issue store locations to their respective
owners. Bootstrap uses the same facade for its default runtime location.

See [native Codex resolution](architecture/windows-provider-launch.md#native-codex-resolution-and-issued-bindings)
and [bound provider launches](architecture/windows-provider-launch.md#bound-provider-launch-modes-and-dispositions)
for Windows provider executable and Job custody.

## Pipeline Ownership

Read [pipeline composition](architecture/pipelines/README.md) and
[descriptor ownership](architecture/pipelines/registry.md#pipeline-ownership).

### Historical validation policy stops

Read [Historical validation policy stops](architecture/pipelines/validation-history.md#historical-validation-policy-stops).

## Structured Result Headroom

Read [Structured Result Headroom](architecture/structured-results.md#structured-result-headroom).

## Local application packaging

Read [Local application packaging](architecture/releases/packaging.md#local-application-packaging).

## On-demand release compatibility

Read [On-demand release compatibility](architecture/releases/compatibility.md#on-demand-release-compatibility).

## Exact candidate preparation

Read [Exact candidate preparation](architecture/releases/preparation.md#exact-candidate-preparation).

## Candidate activation and restart

Read [Candidate activation and restart](architecture/releases/activation.md#candidate-activation-and-restart).

## Immutable application startup

Read [Immutable application startup](architecture/startup.md#immutable-application-startup).
Installed Windows CLI and STDIO MCP startup use
[held capture, sealed publication and stored bindings](architecture/windows-runtime-startup.md)
owned by the Windows platform.

### Serialized runtime admission

Read [Serialized runtime admission](architecture/startup.md#serialized-runtime-admission).
Private storage uses its [managed runtime projection](architecture/startup.md#managed-runtime-projection).

## Runner Configuration

Read [Runner Configuration](architecture/configuration.md#runner-configuration).

## Run Lifecycle

Read [Run Lifecycle](architecture/run-lifecycle.md#run-lifecycle).
Init owns [guidance action recovery](../pipelines/init/docs/SPEC.md#public-completion-and-recovery)
during leased resume.

## Operator Guidance

Read [Operator Guidance](architecture/operator-guidance.md#operator-guidance).

## MCP Control Plane

Read [MCP Control Plane](architecture/mcp/control-plane.md#mcp-control-plane).

### Bounded action-free continuation

Read [Bounded action-free continuation](architecture/mcp/continuation.md).

## External Run State

Read [External Run State](architecture/state/storage.md) and its
[private Windows storage contract](architecture/state/storage.md#private-windows-run-state).
Runtime actions on that root use [managed runtime actions](architecture/state/storage.md#managed-runtime-actions).

### Provider inactivity deadlines

Read [Provider inactivity deadlines](architecture/recovery/inactivity.md#provider-inactivity-deadlines).

### Durable availability episodes

Read [Durable availability episodes](architecture/recovery/availability.md#durable-availability-episodes).

### Explicit-model catalog recovery

Read [Explicit-model catalog recovery](architecture/recovery/journal.md#explicit-model-catalog-recovery).

### Durable authentication-required pauses

Read [Durable authentication-required pauses](architecture/recovery/authentication.md#durable-authentication-required-pauses).

### Reviewer transport recovery

Runner supervises and revalidates the retry. The state store certifies its
[journal binding](architecture/recovery/journal.md#reviewer-transport-recovery)
on live append and replay. Each participating pipeline owns checkpoint
eligibility and result acceptance.

### State-owned operator stop protocol

Read [State-owned operator stop protocol](architecture/recovery/operator-stops.md#state-owned-operator-stop-protocol).

### Bounded ownership-failure diagnostics

Read [Bounded ownership-failure diagnostics](architecture/recovery/ownership-diagnostics.md#bounded-ownership-failure-diagnostics).
Its envelope 27 compatibility statement is historical. The
[common envelope owner](architecture/migrations/common-envelope.md#claude-allocation-provenance)
records current compatibility metadata.

### Common envelope and pipeline migrations

Read [Common envelope and pipeline migrations](architecture/migrations/common-envelope.md).
The [execution compatibility fence](architecture/migrations/common-envelope.md#reviewer-control-refusal-barrier)
defines the tuple for Execution state 53 within common envelope 35.
The [Reviewer transport compatibility fence](architecture/migrations/common-envelope.md#review-transport-barrier)
protects journaled Reviewer transport recovery in the same envelope.

## Agent Context Recovery

Read [Agent Context Recovery](architecture/providers/sessions.md#agent-context-recovery).

### Preparation custody

Read [Preparation custody](architecture/validation/preparation.md#preparation-custody).

### Codex writable scratch custody

Read the [allocation and cleanup contract](architecture/providers/codex-isolation.md#workspace-writes-and-private-storage)
and the [journal contract](architecture/recovery/journal.md#codex-writable-scratch).

## Clarification Lifecycle

Read [Clarification Lifecycle](architecture/clarifications.md#clarification-lifecycle).

[Polishing stagnation arbitration](architecture/pipelines/polishing.md#stagnation-arbitration)
binds a read-only role attempt to its journaled result or retry proof before
settling a direction or publishing a product decision.

## Shared Plan Contracts

Read [Shared Plan Contracts](architecture/shared-plans.md#shared-plan-contracts).

## Global Safety Policy

Read [Global Safety Policy](architecture/safety.md#global-safety-policy).

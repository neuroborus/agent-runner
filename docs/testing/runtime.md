# Runtime, Release and Update Coverage

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

## Immutable runtime payloads

Fast `test/runtime-payload.test.js` owns complete manifest/dependency/resource
inspection, read-only modes, isolated storage, interrupted and concurrent
preparation, substitution and drift rejection, delayed imports and development
checkout behavior. Exclusive publication covers an empty destination arriving
after the last absence check, preserving its identity, permissions and contents.
Unpublished sealed trees and references outside their sibling namespace are
rejected. Coverage also rejects missing bootstrap modules and lost private
storage permissions on existing payloads. It uses neutral constructed packages and never touches a live
controller. `test/runtime-pinning.slow.test.js` owns actual pre-import startup,
delayed resource/dependency reads and the real detached launcher after outer
replacement, plus launch rejection after payload drift. That synthetic application
uses no providers, run store, native links, package installation or activation.
Its synthetic platform index re-exports the real Linux detached controller
transport, so the undispatched launch uses the actual spawn and handle cleanup.
The same file proves deferred-activation startup with model-free executables:
an in-process user defers a verified candidate, then a gated fresh CLI launch
selects the active payload and stays open across two STDIO MCP initializations
before admitting. Both MCP children are held after selection until both
selections complete, so admission never replaces a selection under a startup
read. All keep the active payload and the original pending operation
through staggered EOF retirement; the launch after the last retirement runs the
candidate, and admission promotes it under that operation. The active payload
predates the shared selection and process-facts modules and verifies against
its own manifest. A bounded launch through the older fixture's executable
also checks that its own bootstrap reports the expected payload identity and
serves CLI help with isolated state. Both fixtures carry the portable
runtime-package facade and host selector, and the runtime-location facade with
its Windows convention. The modern fixture also includes
the state publication contract, held capture validator and the facade's
exact transitive Windows sources.
A publication that replaces the projection during a startup
read is retried, and the startup still admits the active payload while the
operation stays bound. Controlled observations cover dead, reused, prior-boot
and unverifiable owners; malformed projections, including one operation ID
binding both payloads, fail before any peer probe. Through the reader's
boundaries, replacement after open, after the read and between the descriptor
and path checks retries; an in-place change, including one after a retried
replacement, a same-length edit with restored mtime before a rename or
original bytes restored after an observed change before a rename,
disappearance after a retry, a moved admission directory and exhausted
publication retries fail closed. Launches against real
verified active and pending payloads reject a malformed binding or mismatched
association before importing either application. Children are killed
at a deadline and settled before fixture removal. Runtime fixture teardown
verifies its freshly created root identity, restores write/search access only
to owned fixture directories through descriptors, and never follows links or
changes the enclosing temporary-storage permissions.
Read-only fixture files need no permission change for removal.

Fast injected startup cases verify that a damaged installed payload refuses
before observation, that pending publication blocks before payload
preparation, and that bounded replacement retries carry the held chain,
admission-directory identity and capture status. Initial absence and
disappearance after a verified replacement retain distinct outcomes. Injected
held-package startup covers publication input and base, stored-payload refusal,
and selected metadata and installation provenance. Native startup evidence
belongs to the separate
[operator qualification](../user/requirements.md#installed-windows-startup).

## Installed runtime package inspection

Fast `test/platform/windows-runtime-package.test.js` runs on every host. It
passes a synthetic drive-rooted root through the runtime entry and the Windows
adapter with an injected in-memory anchor session, so Windows path semantics,
the listing bound and the read rule that `limit` refuses before any bytes are
exercised on Linux. It covers the exact tree, the unopened legacy outer
configuration, a single manifest read and every
[refusal](../architecture/windows-runtime-package.md#refusals) with its reason,
path and retirement evidence, including opener, close, retirement and
cancellation precedence. It binds files through their open observation, with no
file stat and an abort inside a rebound open rethrown unchanged, and rechecks
reads in held order, attributing the first changed file.
`test/runtime-payload.test.js` proves that off Windows the entry equals the
candidate projection. Neither earns native Windows credit.

## Sealed Windows payload binding

Fast `test/platform/windows-runtime-preparation.test.js` injects a private-state
driver to cover manifest and inventory checks before creation, writer continuity,
flush retirement, manifest-first and deepest-first sealing, refusal propagation,
exact membership before and after sealing, and post-reopen custody records.
The driver holds a competing writer, adds a hard link or named stream before
sealing, and models replacement after seal-handle retirement.
Files of 1 to 65,536 bytes take the single `state-create-file` request, and
empty and larger files keep the exact chunked request sequence. The driver
injects an `exists` refusal, a lost flush and a changed continuity identity
inside the single request. It stores partial or same-size changed members,
and its seal refuses a size or digest mismatch before the DACL change.
Source-order assertions pin the typed seal wrapper and its checkpoints,
including confinement, refusal and cleanup order, and the independent custody
read. The Windows-only typed fixture covers seal refusals, DACL-write denial,
token failure, retirement, read counts, cleanup and seal-first initialization.
Native fixture credit requires a Windows run. The creation coverage pins the
live chain checks and the reply after checked cleanup. Fast
`test/platform/windows-filesystem.test.js` checks the request's exact control
frame and bounded body, local input rejection before any frame and strict
reply decoding over a body-aware fake transport.
Native acceptance owns actual NTFS DACL, sharing and durability behavior.

Fast `test/platform/windows-runtime-publication.test.js` uses an injected
private-state session with Windows paths on every host. It covers policy,
inventory and manifest refusals, exact sibling and reference binding,
observation, DACL and byte drift, baseline comparison, refusal redaction
and abort identity, detached callbacks, settlement ordering and path,
read-only inspection and first-failure retirement. The focused
[native acceptance](windows-sealed-payload-acceptance.md) owns real handle,
flush, ACL restoration and scoped reread evidence.

## Runtime admission

Fast `test/state/runtime-admission.test.js` owns serialized admission/activation,
deferred restart, positive owner recovery, namespace/identity uncertainty and
write-ahead interruption without replay. It injects process observations and
uses only owned state storage. Fast `test/runtime-admission.test.js` verifies
CLI/MCP lifetime and Runner create/run/resume gates, old pinned resources after
outer replacement, retirement, state separation and development-managed bypass.
Its in-process MCP fixture supplies controlled positive process observations;
production admission still requires native owner identity plus namespace proof
on Linux, or plus boot evidence on Windows.
Unavailable owner metadata must deny startup before state creation.
It also covers actual STDIO EOF retirement and caller-input mutation after
candidate verification, plus bounded CLI runtime diagnostics: exact recognized
codes, the unrecognized fallback, hostile message/cause/property redaction,
identical non-runtime rejections and original-failure precedence.
Existing runtime-pinning slow coverage retains actual detached-process proof;
the new admission tests require no providers, host census, signals or installs.
Recovery also covers a consumed activation after owner loss and colliding PIDs
in separate namespaces before the first runtime projection is published.
Controlled concurrent admissions prove that a pending activation wins the next
safe boundary and rejects an obsolete racing start. Recovery binds that pending
selection to its consumed action across owner loss and intervening retirement;
active and deferred receipts also recover after intervening admissions without
republishing their selectors. A superseded selection retains its replay barrier;
historical projections gain no inferred authority, and a newer explicit choice
supersedes an older pending request.

The same suite drives the managed projection protocol on Linux with an
in-memory projection and a stub managed action store, so no private-storage
driver is needed. Managed receipts stay owner-free while a production
checkpoint still refuses an unverifiable owner. The cases prove the pending
prior lookup, refusal of an oversized, over-capacity or disagreeing successor
before any reservation, retirement only under the just-completed receipt's pin,
a retained reservation when that fresh receipt fails its own validation,
fresh publication after an unpublished rollback, and origin recovery that
refuses a disagreeing successor before completion. Retirement phases keep a
pending failure as reconciliation-required with its cause, surface an entered
failure as unconfirmed, and let a cleanup failure after verified retirement
stand before a retry returns the receipt. The durable-completion check refuses
a receipt that differs from its plan, has the wrong shape, names another
runtime, switches an activation's status, lacks its admitted user or releases a
user the projection still holds. A malformed or foreign receipt requires
reconciliation there, including the managed store's own refusals of a
malformed settled record, another tool's settled record, a reserved record for
another key and a reservation for another key, while a storage failure or a
lease clock failure keeps its own refusal. A managed
pending activation intent requires reconciliation in the production
transaction.

The suite also drives the production store on the private-storage stub with
the managed action store and projection, injected owner facts and the real
Windows comparator. It proves Windows admission, same-ID replay and release;
deferral while a live Windows user remains and promotion after a proved exit or
a previous boot; removal of a dead claimant's claim, and of a claim with an
incompatible fresh identity only once its recheck reports exit; refusal of a
foreign claim for either owner form in the first scan, before any ticket; and
bakery blocking by an unverifiable lower-ticket peer, under a controlled clock,
but not by a higher-ticket one. An owner refusal keeps origin recovery of a
published projection and leaves an unconsumed planned intent planned, a
cross-owner retry is decided by the prior actor's classification, and
releasing another live owner's admission leaves the same action record for
either owner form. Even a proved Windows owner exit cannot transfer an
admission, whether the successor still needs origin recovery or its completed
receipt is already settled. Origin recovery preserves the reservation if the
completed receipt disagrees with the verified successor proof. Windows owner
facts refuse the POSIX store and a POSIX mutation boundary before any state or
claim exists.

The eight native Windows cases include two runtime action cases, five runtime
projection cases, and one runtime owner case. The action cases recover an
interrupted receipt and settle unconfirmed reservations. The projection cases
cover interrupted-publication recovery with pinned settlement and exact replay,
planned-intent recovery, reservation retirement after a receipt, refusal of
unproved projections, and refusal of a projection without its reservation.
The scoped `Windows private state settles an interrupted runtime projection`
witness calls `readRuntimeSelection` on both sides of locked reconciliation. It
requires an effect-free reconciliation refusal with the projection,
reservation and intent unchanged, then selection of the reconciled active
payload. Qualify this witness at the final full commit SHA.
The owner case covers unavailable-owner refusal before storage effects and
native admission and release with completed receipts on a fresh private root.
It also verifies that installed startup refuses a malformed manifest through
held Windows capture, with verified capture retirement and no state-host
requests.
The [state preflight and receipt](state.md#windows-private-state-preflight-fixture-and-receipt)
section owns their obligations.

## Release assembly

Fast `test/release-assembly.test.js` owns isolated lock-closure assembly, real
private workspaces, nested dependencies, executable modes, allowlist exclusions,
metadata/resource/link rejection and no-overwrite output behavior. An owned
child process proves the 0644 manifest mode under a restrictive umask. Synthetic tar
fixtures prove archive byte/mode identity, path confinement, extended-header
validation and link/extra-file rejection without npm or processes. `test/release-pack.slow.test.js` owns actual
offline npm packing and exact archive inspection of the current application,
complete immutable preparation, pinned standalone imports and operator-guide
completeness. It also proves the relocated Linux scratch helpers' pinned
digests and executable modes and the presence of their Go notices. Packing and
installation coverage verify the shipped user
references and their navigation. Packing performs no installation, provider
call, global link change or controller activation.

## Release publication

Fast `test/release-publication.test.js` owns approved stable-release selection,
commit/tag/main binding, complete validation ordering, exact artifact receipts,
version-integrity retries and partial-failure policy with injected effects.
It performs no npm, Git, registry, account, tag, hosting or publish effects.
Publication stays disabled in checked-in policy. Release automation ownership
and administrative approval requirements are in [RELEASING.md](../RELEASING.md).

## Release compatibility

Fast `test/update.test.js` owns on-demand official identity gating, version
ordering and explicit prereleases, no-update success, Node/configuration/state
compatibility, registry/permission failure redaction and body bounds. Registry
effects are injected; no request, installation or provider is used. Small confined
runtime fixtures separately prove read-only running/installed inspection and
linked-checkout preservation using the existing positively owned teardown.
Source package compatibility declarations are checked against their owning
configuration, state and pipeline contracts. Existing slow/package requirements
remain unchanged.

## Candidate lifecycle and update projections

Fast `test/update-candidate.test.js` owns exact candidate selection, archive
integrity/resources, installed-payload verification, interrupted/partial install
reconciliation, permission/smoke failures and substituted-storage preservation.
Focused durable-action cases retain actual leased receipts and ownership
across interrupted effects; other policy cases use lightweight action effects.
Neutral confined payloads prove previous-payload retention and owned smoke
teardown. npm/registry/smoke effects are injected, and a native-vector case
asserts the filesystem mounts, private PID namespace and network policy without
launching a process. A controlled clock proves retirement after command deadline
expiry; intent-write failures retain redacted results and clean positively owned
smoke allocations. Recovery coverage rejects token-owned uncertainty and ignores
unrelated reused sessions even after their new leader exits. This is not
native-platform acceptance.
Activation coverage holds a pinned MCP admission through deferred selection,
where fresh selection still admits the active payload and explicit candidate
admission defers. After release it verifies next-start selection, promotion
under the original pending operation, exact detached pinning, retained previous
payloads and consumed-effect recovery without a second publication. A saved run
remains byte-identical across activation; explicit later leased migration retains
its frozen configuration and consumed commit, while an unsupported forward
pipeline version preserves progress. These cases use the real state action/lease
boundary with injected native effects, without restarting a client or executing
the saved run. Existing Runner slow coverage retains full resume orchestration.
Lifecycle projection rejects malformed persisted versions without returning their
text or performing registry/native effects.
Durable apply coverage additionally proves exact-selection receipts, same-key
conflicts, concurrent-key installation sharing, recoverable blocked intents and
server-replacement recovery without native-effect replay. `test/mcp/update.test.js`
owns strict tool discovery and operator acknowledgement, unchanged protocol JSON,
wait-only cancellation, duplicate observation and CLI dispatch without pipelines.
It uses in-memory SDK transports and injected updater effects. Installed package
acceptance separately exercises the unapproved CLI/MCP update entry points without
registry requests or client registration; approval changes must revise that explicit
default-disabled expectation as part of their own reviewed acceptance.
Existing package-install acceptance retains real CLI/MCP protocol and offline
installation ownership; its separately assigned exact invocation remains
required alongside complete slow coverage.

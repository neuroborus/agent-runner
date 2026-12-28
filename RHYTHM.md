# RHYTHM.md

Chronological record of meaningful implemented repository decisions. New dated
sections are added immediately below this introduction. Entries describe the
resulting behavior, rationale, and important consequences; current contracts
remain in the owning documentation.

## 2026-12-28

- **Recognize literal inspection displays in Codex 0.180.0 on Linux.**
  A verified, hydrated display can contain operation-looking text as a literal
  fixed-string search operand. The adapter exempts that display from the
  remote-write match when it agrees with unique live PTY evidence for the turn.
  [Provider isolation and effects](docs/product/PROVIDER_MODEL.md#isolation-and-effects)

## 2026-12-27

- **Set the ordinary gate's advisory budget to 90 seconds.**
  The project owner adopted a 90-second (1 minute 30 seconds) allowance and
  deferred further work on gate performance. This replaces the approximate
  60-second budget for the complete ordinary `npm run check`, including
  formatting verification, the fast tier, and CLI help. Passing remains
  independent of timing, and unknown timing stays unknown. The necessity and
  deletion-first rules still apply, and the gate uses the existing tests,
  tiers, and launcher.
  [Testing](docs/TESTING.md#ordinary-gate)

- **Decide test necessity before cost or tier placement.**
  A passing time budget can still leave redundant tests in place, and moving a
  test to another tier keeps the redundant proof in the suite. Agents now decide
  whether a test is necessary before considering its runtime or placement.
  Unneeded tests are deleted rather than moved, and the slow tier is reserved
  for irreducible proofs with an owner.
  [Test authoring](.agents/skills/test-authoring/SKILL.md)

## 2026-12-21

- **Seal Windows payload entries in a typed operation.**
  In a controlled full-inventory diagnostic at `036fb4ac`, file sealing took
  93.315 seconds and directory sealing took 5.091 seconds. The two phases
  totaled 98.406 seconds and 1,287 `state-seal` requests, with an aggregate
  request duration of 91.288 seconds. That historical run motivated moving
  the seal into a typed PowerShell operation while preserving every check,
  refusal and cleanup in order. Promotion awaits native safety and matched
  timing evidence. The installed 180-second CLI and 120-second MCP requirements
  still need separate qualification.
  [Private payload preparation](docs/architecture/windows-runtime-startup.md#private-payload-preparation)

- **Cut fixed overhead from repeated Windows state security checks.**
  The recorded cold `prepareRuntime` took 562.402 seconds, with 69.446
  seconds of sealed binding and 119.233 seconds of settlement. Both cold
  publication and warm stored inspection repeat full held-chain checks per
  member and pass. The private-state host now resolves ACE policy constants
  once and reuses one lazily created SHA-256 instance for DACL digests. Every
  policy keeps its live checks and their positions. Per-entry token setup and
  the typed file-creation experiment were deliberately excluded and need
  separate evidence. Installed CLI and MCP timing remains owned by later
  acceptance.
  [Held entry policies](docs/architecture/windows-runtime-startup.md#held-entry-policies)

- **Refuse ordinary lease release behind its own lost claim.**
  After host loss, an ordinary action keeps its claim and ticket because their
  removal fails. Fresh-scope release then waited behind that live pair for up
  to 500 full claim scans. On native storage this plausibly exceeded the
  240-second witness limits. The ordinary store's boundary now records only a
  claim whose protected operation started and whose removal failed. Release
  refuses busy at once behind that unchanged pair and leaves it in place.
  Every other blocker and acquisition keeps the bounded wait, and dead-owner
  takeover and exact replay are unchanged.
  [Managed ordinary actions](docs/architecture/state/storage.md#managed-ordinary-actions)

- **Route Windows ordinary actions through managed private custody.**
  RunStore gives ordinary action reads, writes and custody their own scopes.
  An interrupted operator stop receipt keeps the journaled acceptance and
  the receipt-write failure, and exact replay settles it after verified owner
  exit without accepting another stop. Windows MCP, product, detached and
  workflow admission stay closed.
  [Managed ordinary actions](docs/architecture/state/storage.md#managed-ordinary-actions)

- **Retain the failed control comparison after Git candidate review.**
  The ordinary clarification precheck now preserves a bounded diagnostic
  while keeping the terminal refusal and turn retirement. The State 53
  upgrade preserves certified inventory-change recovery, including detached
  receipt repair after interruption.
  [Reviewer control refusal](pipelines/plan-execution/docs/persistence.md#state-53-reviewer-control-refusal)

- **Retry a settled Independent Polishing Reviewer transport loss.**
  Runner reserves a fresh read-only review of the unchanged candidate after
  proving retirement for the exact lost attempt. The Git-mode fingerprint
  catches executable-bit drift even when file bytes and the index agree.
  A completed reply that needs correction retires the transport reservation
  before the correction turn. Runner still stages only at handoff.
  [Polishing recovery](pipelines/polishing/docs/recovery.md#settled-reviewer-transport-loss)

- **Reduce native work in each Windows live chain check.**
  The retained installed launch stopped before reference publication, and a
  separate full-inventory diagnostic sampled 139.25 seconds of native host
  CPU during preparation after 55.820 seconds of source capture. The private
  state host calls the typed security and access stubs directly and reuses
  native query scratch storage. All five small-file checkpoints still make fresh
  observations, with the original durability and publication proofs. Batching
  needs separate timing evidence after this change. The exact installed cold
  CLI and warm STDIO MCP qualification still owns the launch timing result.
  [Private payload preparation](docs/architecture/windows-runtime-startup.md#private-payload-preparation)

- **Resolve Windows user locations through the startup-safe platform facade.**
  The Windows adapter interprets roaming settings and local issue roots using
  their existing validation rules. Configuration and issues retain their
  portable mappings and storage policy. Reusing the runtime location modules
  preserves the startup dependency closure and existing user data paths.
  [Native Platform](docs/architecture/runtime-ownership.md#native-platform)

- **Keep the model-free Windows Codex home outside system temp.**
  The native read-only witness completed its read and write-refusal
  assertions but failed zero stderr: Codex 0.179.0 `arg0` refuses helper
  aliases for a `CODEX_HOME` under the system temporary directory and warns.
  The case now allocates a unique home under an operator-supplied canonical
  root. It refuses a root at or within the account profile, the default Codex
  home and its redirect target, credential homes, the checkout and every
  visible temp location. An operator preflight covers the pre-override
  `TEMP`/`TMP` values. The home is removed by identity only after verified
  retirement, and the operator keeps the outer lab while it is retained. The
  warning is not filtered, and production, provider and host policy are
  unchanged. The operator must repeat the exact model-free native witness on
  this commit.
  [Native read-only adapter and STDIO](docs/testing/windows-codex-acceptance.md#native-read-only-adapter-and-stdio)

- **Create small Windows payload files in one host request.**
  Cumulative serialized native preparation work per file dominated the
  measured cold install. A file of 1 to 65,536 bytes now takes one
  `state-create-file` request with the same effect order, a live chain check
  before each effect, checked writer retirement and one reply after checked
  cleanup. Empty and larger files keep the individual sequence. Checks,
  seals, publication and timeouts are unchanged.
  [Private payload preparation](docs/architecture/windows-runtime-startup.md#private-payload-preparation)

- **Supply the verified Windows directory to Codex MXC commands.**
  The Windows read-only App Server passed its probes and `config/read`
  attestation, but the authorized read failed at `command/exec` before
  execution. MXC `policy_validation` reported the six-variable shell
  environment missing the required `SYSTEMROOT` with `inheritDefaultEnv`
  false. The Platform binding now owns that value, resolved from the kernel
  link rather than the caller's environment. Only the bound App Server's Job
  request preflight replaces every `SYSTEMROOT` case variant with it. The
  closed shell policy adds only that variable to `set` and `include_only`, and
  `config/read` must attest the exact result. Ambient inheritance stays off,
  and the Linux policy and Windows workflow admission are unchanged. Windows
  native tests skip off Windows, so the external operator must repeat the
  exact ordinary Windows model-free production fixture on this commit; a
  production Windows claim still requires its full gate.
  [Windows Read-Only MXC](docs/architecture/providers/codex-isolation.md#windows-read-only-mxc)

- **Qualify the installed Windows entry point through its generated shim.**
  The operator procedure uses the exact reviewed offline artifact. An external
  Job observes the live Node generations and binds them to admission, release
  and retirement. The MCP exchange proves a read-only status call can finish
  while a wait remains outstanding, with the idle run unchanged at EOF.
  Keep the resulting receipt separate from implementation review and the
  native sealed publication receipt.
  [Installed startup qualification](docs/user/development.md#qualify-installed-windows-startup)

- **Codex 0.179.0 directory profiles accept unset credential metadata.**
  The Windows read-only adapter rejected any `config/read` profile carrying
  `credentials`, including an unset `null` value, even when grants and the
  network setting matched. The profile-level null allowlist now treats
  `credentials: null` as omitted; non-null credentials, inheritance and unknown
  fields still reject before thread selection. Grants, launch arguments and the
  MXC, native tooling and transport checks are unchanged. Model-free fixtures
  establish only representation compatibility; the Codex 0.179.0 response
  shape and any historical failure attribution await native acceptance.
  [Directory permission profiles](docs/architecture/providers/codex-isolation.md#directory-permission-profiles)

- **Pin installed Windows CLI and STDIO MCP startup.**
  Bootstrap validates installed and selected bytes through held NTFS capture,
  compares the selected application before import, and preserves the outer
  installation path. The Windows adapter settles native publication beneath
  the validated base. Pinned launches reuse the managed admission and release
  journal. Operator qualification binds the generated shim and the installed
  CLI and MCP lifetimes to the exact reviewed offline artifact.
  [Immutable application startup](docs/architecture/startup.md)

- **Run Windows PR CI on the GitHub-hosted image.**
  Build 26100 on `windows-2025` runs the two native startup-abort and marker
  custody witnesses without dependencies or the unavailable runner group.
  The job verifies fresh local NTFS fixture storage independently of
  `RUNNER_TEMP`. The full build 26300 gate moves to a disposable operator
  host and retains its separate reviewed-SHA receipt. Hosted PR runs for
  `dev` and `main`, manual dispatch, and full native acceptance each await
  their own receipt. Expanding the adapter allowlist requires exact-build
  evidence including boot sequence across a controlled restart.
  [Windows adapter workflow](docs/testing/ci.md#windows-adapter-workflow)

- **Publish sealed Windows runtime payloads under held custody.**
  Only initial reference absence authorizes a fresh preparation. A native
  no-replace rename checks the flushed temporary and the seal-time tree.
  Concurrent publishers verify the winner, then flush the held ancestry,
  runtime root, reference and payload directory before returning the physical
  path after host retirement. An unconfirmed flush returns no location and
  leaves a surviving reference available for verified settlement on retry.
  [Windows Runtime Startup](docs/architecture/windows-runtime-startup.md#durable-publication)

- **Bind Windows Codex read-only turns to a native image and explicit MXC.**
  The adapter uses held native executable discovery and the inspected workspace
  identity across capability probes, discovery, App Server and reconstruction.
  It requires effective MXC and the exact read-only profile before selecting a
  thread. Checked retirement protects acceptance and retry, while unproved
  custody stays with the Platform. Windows workflow admission remains closed.
  [Windows Read-Only MXC](docs/architecture/providers/codex-isolation.md#windows-read-only-mxc)

- **Use held Windows observations for runtime selection.**
  Startup carries directory custody across verified replacements and refuses
  pending publication before payload selection. Serialized admission retains
  recovery authority and pins the verified completed receipt through
  reservation retirement.
  [Immutable application startup](docs/architecture/startup.md)

- **Seal Windows runtime payload preparations under held custody.**
  The adapter validates the manifest and inventory before creation and holds
  read continuity from each flushed writer through sealing. The host checks
  identity, links, streams and bytes before changing the DACL, then flushes
  and proves the observation again on a read-only custody reopen. Directory
  entries retain descendant bindings through the policy transition. Exact
  membership and the custody records provide the baseline for later
  settlement. Preparation publishes no reference and leaves refusals inert.
  [Windows Runtime Startup](docs/architecture/windows-runtime-startup.md#private-payload-preparation)

- **Bound Claude reads behind an injected workspace capability.**
  The private stdio tool admits only normalized paths under the caller's
  grant. It redacts refusals and bounds frames, active requests, and
  response writes. Workspace owns the confined read. The tool has no
  production route, and Windows Claude and workflow admission stay closed.
  [Claude bounded read service](docs/architecture/providers/claude-read-tool.md)

- **Bind Windows startup projection reads to private state custody.**
  Check for reserved publication before opening the projection and after
  reading it. Keep directory custody through bounded leaf contention. A
  replacement needs matching predecessor retirement receipts and a stable
  successor binding before a new observation can begin. Host retirement
  gates every successful result. Serialized admission retains reconciliation.

- **Bind sealed Windows payloads to their private references.**
  The adapter holds the reference and exact sibling tree, checks each sealed
  member's DACL and observation, and rereads only the bound files between two
  reference checks. Callers receive detached bytes so they cannot alter the
  capture that settlement verifies. Settlement flushes the bound reference and
  its parent before rechecking and returning the held path. Stored inspection
  stays read-only and requires verified retirement.
  [Windows Runtime Startup](docs/architecture/windows-runtime-startup.md)

- **Observe held Windows private state read-only.**
  Private state file anchors hold their names. Read anchors deny delete
  sharing, and pins and writers also exclude other writers, so none of them can
  observe a file that is being replaced. A private-state session now opens a
  dedicated read-only observation anchor beneath the held state root, with
  read, write and delete sharing. The anchor keeps the raw opening observation
  and grants only observation and release. The host rejects it from writes and
  as a publication witness. Ordinary reads recheck the name binding, the
  opening observation and the private chain policy around every chunk, so a
  rebound name refuses as `changed`. Retired reads check only the held
  predecessor and its directory chain. Each receipt carries the complete fresh
  observation and a separate delete-pending flag. The client refuses an
  oversized opening observation before any read and reads the exact verified
  size plus an EOF probe. It accepts retired bytes only when the receipts
  before and after the reread agree. Existing storage surfaces, state
  operations and persisted bindings are unchanged.
  [Windows runtime startup](docs/architecture/windows-runtime-startup.md#held-read-only-state-observation)

- **Prepare Windows private state parents below an existing base.**
  The default Windows state root lies several names below its resolved
  `XDG_STATE_HOME` or home directory, but RunStore held only the root's
  immediate parent and one root identity. RunStore now passes the root and
  its base. The adapter holds and verifies every ancestor through the base,
  never creating or flushing above it. It creates missing parents
  exclusively with the private DACL and makes each one durable before use.
  It binds the whole chain through bounded identity slices and verifies every
  retained slot before any later effect. A per-store gate orders binding,
  preparation and lazy setup confirmation. Loss or substitution after binding
  refuses before any create or flush, and persisted binding values are
  unchanged.
  [Private Windows run state](docs/architecture/state/storage.md#private-windows-run-state)

- **Gate Windows adapter CI on a qualified build 26300 runner.**
  Pull requests to `dev` and `main` and manual dispatch use a reusable
  default-branch workflow to test the caller's SHA. Only the approved caller
  and route can select the disposable Windows runner group. The evidence step
  binds the Session 0 account, native build, and canonical NTFS lab paths.
  Five complete native test files run serially and require named witnesses
  and exactly the five expected skips. The operator qualifies dispatch first
  and then PR merge-ref admission with separate hosted receipts.
  [Windows adapter workflow](docs/testing/ci.md#windows-adapter-workflow)

- **Split Windows projection recovery and runtime owner witnesses.**
  On the qualified Windows host, the projection case took about 187 seconds
  before the owner and startup checks were added. The combined case reached
  the 240-second deadline without a separate assertion failure in the live
  output. Projection recovery retains native ordering, receipt-pinned
  retirement and exact replay. The real-owner case uses a fresh private root
  without a run lease and checks admission, release and the descriptor-binding
  startup refusal. Both cases retain the 240-second limit and have separate
  exact-title acceptance invocations.
  [Windows private state preflight, fixture and receipt](docs/testing/state.md#windows-private-state-preflight-fixture-and-receipt)

## 2026-12-20

- **Admit runtime owners on Windows private storage.**
  Windows admission, activation and release now run on managed private
  storage. Their namespaced mutation claims and projection users record the
  Windows owner with `namespace: null` and format-1 boot evidence, and every
  claim scan and actor check uses the shared owner classification. A foreign
  claim refuses at once. Only dead or replaced claims are removed, and an
  incompatible fresh identity is removed only after its recheck proves exit.
  Live and unverifiable claims keep their bakery order. The POSIX fallback
  and a POSIX mutation boundary refuse the Windows owner before any storage
  effect. Origin, prior-actor and live-user refusals come before the action is
  entered, so unconsumed planned intents stay planned; the linked contract
  owns the full refusal order. Older readers refuse the
  Windows owner form in claims, checkpoints and projection users. Installed
  Windows startup stays closed at the payload descriptor binding, so product,
  provider and detached admission remain closed.
  [Immutable application startup](docs/architecture/startup.md#managed-runtime-projection)

- **Add the Linux adapter pull request workflow.**
  Pull requests to `dev` and `main`, and manual dispatch, now run a
  read-only `Linux adapter` workflow. Its `check` job runs the ordinary check
  plus a base-relative whitespace check. Its `platform` job installs
  bubblewrap, stops early with `NOT_RUN` when the existing direct-seccomp
  fixture cannot create namespaces, and runs a new named-witness gate over the
  four model-free Linux slow suites. The gate counts only real named cases.
  Node's file-level results, which also appear for a file that ran nothing,
  never count as passes. Skips need an explicit allowance, and required
  witnesses must each pass exactly once, so a namespace skip cannot turn the
  job green. The workflow changes no host policy and calls no provider. Its
  results grant no release-gate, complete slow-tier or native-acceptance
  credit.
  [Pull-request CI](docs/testing/ci.md)

- **Bound Git preflight registration apart from its command.**
  Claude's owned Git metadata query passed its 10-second timeout to the Linux
  control launcher's spawn, so slow durable registration could use up the whole
  command bound before Git started. The exact query now runs in a dedicated
  `claude-git-metadata` ownership mode with ordinary launcher authority. Its
  command timer starts only at authorized release, while launcher selection,
  launch and registration share a separate 10-second absolute preparation
  deadline, following the Codex discovery precedent. Every admission step and
  the Runner's release check reject an expired deadline or an already observed
  supervisor exit. Expiry stops the launcher even while registration is pending
  and clears custody only after verified retirement. An exit the launcher did
  not request is reported as separate `launcherExit` evidence, never as the Git
  outcome. Registration refusals keep their own evidence; publishing expiry
  next to them needs a versioned ownership-diagnostic change and remains a
  tracked limitation.
  [Provider Requests](docs/architecture/providers/requests.md#model-free-deadlines-and-discovery-bounds)

- **Keep runtime admission on private NTFS storage.**
  The runtime projection moves onto reserved publication through an
  owner-free, state-private protocol, while production keeps its
  namespace-bound transaction, so Windows admission, activation and release
  still fail at owner resolution. Each published projection is bound to its
  exact completed receipt: origin recovery completes or settles that receipt
  before any supersession, retirement runs under its pin, and a captured
  projection is used only while that receipt proves it. Failures are
  classified once by retirement phase. The surviving proof identifies the
  projection rather than the receipt, so two coherent receipt edits remain
  protected only by the private root's access control. Linux keeps its
  projection, fallback and schema.
  [Immutable application startup](docs/architecture/startup.md#managed-runtime-projection)

- **Reserve managed runtime action record publications.**
  Runtime actions on the private NTFS root move to a managed store under
  `runtime-admission/actions/`, publishing each record through an exact
  `.record-publication` reservation on the single supplied driver. Caller
  bindings follow a closed schema, and reconciliation checks the recorded
  binding and the matched record before any effect, so no caller can settle
  another's reservation. Effects are classified at entry into `changeName`:
  preparations are discarded only after proof of no effect, an uncertain or
  acknowledged rename keeps the recorded successor temporary for
  reconciliation under the held lock, and rollback is witnessed only by a
  durable predecessor or the expected absence. Retirement is single use and
  classified by phase without ever recreating a reservation. Linux layouts,
  schemas and the shared action routes are unchanged; Windows admission stays
  closed.
  [External State Storage](docs/architecture/state/storage.md#managed-runtime-actions)

- **Preserve private storage failures through cleanup.**
  On the private NTFS root a lost host rejects every later close, so cleanup
  used to replace the failure that first observed the loss. Scope, claim and
  ticket cleanup, the Windows driver's anchor closes, preparation, held-record
  and stable-read closes, and the discard after a failed file or lease
  publication now keep the original error and cause; cleanup still runs, and
  fails on its own after a successful operation.
  Stable and held reads and file preparation use their supplied driver for
  every open, read, name binding and discard. Linux precedence is unchanged.
  [External State Storage](docs/architecture/state/storage.md#private-windows-run-state)

- **Cut per-object native cost in Windows package verification.**
  Transport batching alone left installed package verification above the 90 s
  budget, because each held file still paid for formatted observations and
  reflection native calls in every guard. The read guard, held sweeps,
  verification records and read recheck now compare the native fields the wire
  observation encodes, formatting JSON only for replies and the `expected`
  digest. Hot final-path, stream, read and probe-close primitives call the
  kernel32 stubs directly, and the first three reuse host buffers allocated
  after admission. Guard order, refusals, attribution and retirement are
  unchanged.
  [Windows Platform](docs/architecture/windows-platform.md#windows-filesystem-anchors)

- **Amortize host frames in installed package inspection.**
  Native qualification exceeded the unchanged 90 s budget on synchronous host
  round trips. Files now bind through the held open observation, which the
  read guard rechecks before any byte. Plain-host verification continuations
  run budgeted batches of the same units, and terminal read rechecks run in
  held-order batches that stop at the first mismatch. Every unit, refusal,
  attribution, deadline and retirement proof is kept; query and state hosts
  are unchanged.
  [Windows Runtime Package Inspection](docs/architecture/windows-runtime-package.md)

- **Verify installed runtime packages through Windows anchors.**
  A read-only entry binds the exact on-disk tree declared by the manifest
  through held NTFS anchors, keeps them held through session verification and
  a terminal recheck, and settles host retirement before reporting. Every
  refusal names a reason and a trusted path. Manifest, metadata and closure
  checks stay shared with Linux inspection, whose behavior is unchanged.
  Admission, publication, activation and dispatch stay closed pending native
  qualification.
  [Windows Runtime Package Inspection](docs/architecture/windows-runtime-package.md)

## 2026-12-19

- **Windows run state uses verified private NTFS custody.**
  RunStore reserves a lease target before publication and preserves uncertain
  claims across publisher exit. Buffered registration and leased replay
  establish write-ahead durability before replacing the snapshot.
  [External State Storage](docs/architecture/state/storage.md#private-windows-run-state)

- **Admit access-time advances during sealed stock DLL readback.**
  Windows can advance LastAccessTime during the protected same-handle digest
  and EOF reread. ChangeTime must stay fixed, and exact final equality to the
  accepted post-EOF pair confines the allowance to that read and catches
  later drift.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Admit paired access timestamps on sealed stock Git imports.**
  Each selected DLL keeps its own creation and held-reader binding, with
  checked write denials under both the standard account and suspended LPAC
  token. After verified Job retirement, the terminal verifier accepts an
  unchanged pair or a strict advance in both access and change time. The
  pair stays stable through exact digest readback and final observation,
  with the original record and other comparisons preserved.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Windows buffers ordinary commands in suspended owned Jobs.**
  Absolute executable and working directory paths bind before quoting. The
  adapter preserves byte limits and cancellation while using the existing
  registration gate and independent retirement proof. A failed drain cannot
  delay custody clear after verified retirement, and an uncertain settlement
  keeps the owner. Workflow admission and provider isolation remain closed.
  [Windows Platform Adapter](docs/architecture/windows-platform.md#windows-owned-process-lifecycle)

- **Seal the manifest-selected stock Git DLL from exclusive creation.**
  Arm NTFS route and link watches before creating the DLL with its final
  owner and protected DACL. After checked writer closure, pin the same
  object with a read/execute handle through Job retirement and fenced
  readback. The strict timestamp comparison remains in force pending
  native continuity evidence.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Stock Git queries bind the installation directory's exact list grant.**
  The suspended LPAC probe accepts listing access only on the held protected
  stock directory, with path and identity readback and checked closure. The
  receipt binds that result and the eight separate denials to the same Job
  generation. This accommodates the stock directory ACL while keeping
  projected execution and the existing file and package boundaries.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Claude skips workspace registration for read-only ordinary-directory turns.**
  The launch keeps the private native cwd and absolute file-tool paths, and its
  changed receipt requires a fresh run. The in-memory Claude Code 2.1.353
  experiment passed both retained cases with registration omitted. Containment
  awaits both selectors on the same clean reviewed commit, with legacy adoption
  checked separately. Real-profile smoke remains deferred.
  [Claude native initialization](docs/architecture/providers/claude-storage.md#native-initialization)

- **Windows sealed queries accept protected stock Git imports with hard links.**
  Stock Git installations can link required sibling DLLs. Only the
  machine-registered executable and its recursively selected imports use
  the held multiple-link policy after owner and DACL checks on each source
  and its canonical ancestry. Exact identity, positive and stable link
  counts, held-byte digest rechecks, and checked retirement still apply.
  Integer flag tests preserve the inherit-only ACE filter on PowerShell 5.1.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

## 2026-12-18

- **Restricted Windows query payloads launch detached from the console.**
  The LPAC primary and AppContainer control use explicit stream handles.
  The Session 0 single-flag replay kept each restricted Job at one member.
  Ordinary Jobs retain their existing console mode, and an unknown member
  still prevents restricted Job retirement.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Windows sealed queries exclusively create the logon-derived station.**
  The LPAC Job host retains the verified private station. The decoy probe
  duplicates only the rights needed for readback and a separate control
  desktop into the exact control host generation. Control Job retirement and
  duplicate settlement precede LPAC release. A collision refuses before
  payload creation and preserves the existing station.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Windows sealed queries bind collection to the original package custody.**
  The filesystem host observes the exact Packages child while an
  attribute-only duplicate preserves the original no-delete-sharing state.
  Journal v2 binds that host before duplication and requires native exit
  evidence before profile retirement or released recovery.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

## 2026-12-17

- **Git conflict resolution has a dedicated review route.** Runner authors
  implementation. The subagent quality loop handles every documentation
  conflict, including `RHYTHM.md`, and can handle code conflicts totaling
  at most 5,000 conflicting code lines. This gives the exact resolution an
  independent review and preserves the implementation gate.
  [Delegation](.agents/skills/delegation/SKILL.md#authorship-and-operator-work)

- **Windows sealed queries require a terminal notification on each native
  watch.** The held Packages tree, its parent and its NTFS volume supply
  continuous name and identity evidence while the query reuses its custody
  inventory. Identity-checked witnesses establish terminal coverage before
  the host retires the watches. The profile's durable binding also covers
  the sibling witness path, so recovery requires its verified absence.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **The Windows custody host can retire one bound released diagnostic.**
  Recovery requires the exact protected prefix, conclusive native generation
  evidence and original registry and NTFS bindings. A flushed deletion intent
  and a replayable completion preserve custody across disconnects. Registration
  follows operator acknowledgement and closure of the separate recovery
  exchange. [Windows sealed queries](docs/architecture/windows-sealed-queries.md#released-profile-recovery)

- **Windows sealed queries separate ancestry pins from package-directory
  guards.** Independently held no-delete NTFS ancestry handles keep the
  path bound without arming read-cache oplocks on unrelated ancestor
  contents. The adapter batches held-parent inventory work and drains
  each package-directory guard after retained-input verification.
  A raced break refuses the query while verified retirement still permits
  cleanup. An abandoned slice discards late results and query closure waits
  for bounded exit observation after forced retirement. Unproved cleanup
  retains custody. [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Windows sealed queries bind profile custody to one verified isolate.**
  A fresh registered LPAC and private Low desktop supply the stock loader's
  startup requirements. The per-user journal retains an interrupted
  registration or unproved launch and prevents reuse until exact settlement.
  Native acceptance is tied to the reviewed SHA and Windows product admission
  remains closed.
  [Windows sealed queries](docs/architecture/windows-sealed-queries.md)

- **Adapter consistency is assessed at the observable contract.** Reviewers
  can verify equivalent guarantees and test coverage while each adapter keeps
  its native mechanics. Common service-directory criteria give reviewers a way
  to compare permission boundaries across different storage layouts.
  [Implementation consistency](.agents/skills/implementation-consistency/SKILL.md)

## 2026-12-16

- **Windows Git confines pack-only HEAD decoding.** The adapter seals held
  object storage and verified stock Git images for one restricted child.
  Git corroborates the result with the SHA-1 selected from held HEAD and
  refs, and rechecks live bindings after verified retirement. Native
  acceptance remains operator-owned and Windows product admission stays closed.
  [Git inspection](docs/architecture/git-inspection.md#windows-repository-routing)

- **Windows Git tolerates incidental timestamps on routing ancestors.**
  Held directory identity and required names bind traversal while exact
  misses and control listings retain full stability checks. Name replay
  precedes retained-byte verification so late Git metadata writes still
  reject the observation. [Git inspection](docs/architecture/git-inspection.md#windows-repository-routing)
- **Windows Git binds worktree routing and loose HEAD through held NTFS handles.**
  Child-free observation rechecks routing and absence, including a branch
  appearing during observation, and verifies exact retained bytes independently
  of the routing fingerprint. The Git service closes every command-dependent
  path while native observation and subsequent query confinement earn separate
  acceptance. [Git inspection](docs/architecture/git-inspection.md#windows-repository-routing)
- **Windows Workspace verifies snapshots through held NTFS handles.**
  Workspace retains selection and control policy, binds saved identities and
  rebinds authorized output leaves per capture. Declared-input capture proves
  two-way state disjointness by held-parent names, volume and FileId before
  reads. Digest-only reads keep anchors through bounded rereads and verified
  retirement. Only a file-specific refusal carries a capture guard.
  Issue `18b2a757-688a-4dc3-b45a-522decf2667e` awaits the operator's separate
  native ACCEPT at the verified snapshot commit SHA. Product, provider and
  detached admission stay closed pending Git, durable state, runtime,
  trusted-operation, live Codex and Claude, and CI acceptance.
  [Workspace inspection](docs/architecture/workspace-inspection.md#windows-held-handle-observation)
- **MCP acknowledges a ready resume through verified journal progress.**
  The first response and an exact-key retry bind readiness to the original
  dispatch and admitted revision. If the run advances during inspection, the
  receipt requires proof that the original bytes survived in a valid extension.
  The journal flushes the certified prefix under the readiness publication's
  sync policy before MCP completes the receipt. Failed proof leaves the intent
  incomplete, and receipt recovery starts no replacement owner.
  [MCP admission and readiness](docs/architecture/mcp/continuation.md#admission-and-readiness)

- **Windows anchors verify recorded reads through their held handles.**
  Verification checks content and then rechecks each live record's metadata
  before the terminal identity and name sweeps. Each record's reread is
  bounded by its original byte count plus one EOF probe byte. The client
  tracks records and releases in reply order so it can validate every
  continuation. The private filesystem milestone awaits native acceptance at
  the resulting commit SHA. Workspace and Git integration are next, with
  product admission still closed. Full Runner acceptance separately requires
  installed CLI and MCP coverage with both providers and native CI.
  [Windows filesystem anchors](docs/architecture/windows-platform.md#windows-filesystem-anchors)

- **Windows file anchors read within a caller-supplied byte limit.** Each
  cursor reads through the original held handle at explicit offsets and
  hashes the returned bytes. The initial and terminal guards bind the name
  to the held identity, require the unnamed data stream and enforce the
  requested link policy. The client verifies the byte count, terminal
  observation and digest before returning the bytes. Read verification and
  Workspace or Git integration remain deferred. Native acceptance is pending
  for the resulting commit SHA.
  [Windows filesystem anchors](docs/architecture/windows-platform.md#windows-filesystem-anchors)

- **Windows directory anchors list through separate held handles.** Each
  listing has its own enumeration position, bounded pages and a terminal
  observation matched to the one taken before enumeration. It preserves
  exact UTF-16 names and reports FileIds without opening children. Callers
  use the existing opens to admit and bind a listed entry, and can relist
  and compare when their inventory needs additional stability evidence.
  The prior native ACCEPT receipts remain bound to `79c0c5e`, `d32433a` and
  `24d2ed8` with 62/58/4, 8/7/1 and 20/19/1 tests/passes/skips respectively.
  The new native receipt is pending for the resulting commit SHA.
  [Windows filesystem anchors](docs/architecture/windows-platform.md#windows-filesystem-anchors)

- **Windows paths can anchor to held NTFS handle identities.** A private
  client over the filesystem host walks a drive-rooted path one component at a
  time with parent-relative `NtCreateFile` opens. It holds every handle in the
  chain without delete sharing and refuses reparse points, volume changes,
  final-path aliases and names outside one shared component grammar. Requests
  are bounded locally and replies are decoded losslessly before they settle.
  `verify()` re-queries each held object, then reopens each recorded name to
  prove that it still binds to the same object. Holding excludes deleting or
  renaming a held component and ordinary replacement of its name, but not
  POSIX-semantics rename replacement or new hard links. A new hard link still
  fails verification through the link count. Model-free fake-host and native
  cases cover the primitive. Product admission is still closed, and native
  acceptance is pending until the operator records the receipt for the
  resulting commit SHA.
  [Windows filesystem anchors](docs/architecture/windows-platform.md#windows-filesystem-anchors)
- **Settled independent Reviewer transport loss preserves the draft for retry.**
  Plan authoring can pause on the exact Codex loss after its supervised child is
  retired and the frozen draft and workspace are verified. Explicit resume
  reserves one fresh read-only review and keeps that binding through lost
  acknowledgements. Version 13 fences older readers before private journal
  metadata. Earlier failed runs remain terminal and the upstream cause is
  undetermined.
  [Authoring specification](pipelines/plan-authoring/docs/SPEC.md) ·
  [Journal recovery](docs/architecture/recovery/journal.md#independent-authoring-reviewer-transport-recovery)

- **Windows x64 carries the detached controller transport.** The Windows
  adapter now matches the Linux IPC contract with a plain detached spawn that
  stays outside every payload Job Object. It drops inherited bindings in any
  letter case, because a Windows child reads its environment
  case-insensitively, and it refuses the admission channel off Windows x64.
  The receiving end now meets the same owned-launch assertion as the sender
  before listening or any state effect. Production Windows dispatch therefore
  still refuses at both ends, and only a test-only, model-free native fixture
  proves peer loss before and after admission, live-owner exclusion, Job
  retirement and receipt repair. Native acceptance is pending for the operator
  on the exact reviewed commit.
  [Windows detached controller transport](docs/architecture/windows-platform.md#windows-detached-controller-transport) ·
  [MCP dispatch ownership](docs/architecture/mcp/dispatch.md#ownership-and-stop-reconciliation)

- **Claude retains read-only remounts of proved tmpfs mounts.** A private
  authenticated Claude Code 2.1.348 capture showed two remounts immediately
  before the device and namespace section. Controlled bubblewrap evidence
  showed that both preserved hidden host entries, denied writes and left the
  host unchanged. The restricted-host launcher now accepts that suffix only
  for distinct, canonical anonymous tmpfs targets proved effective by its
  ordered placement checks. It forwards those remounts in order and binds the
  revised grammar as `claude-command-boundary-v15`. The operator still owns
  same-profile authenticated literal `true` acceptance of the repaired launcher.
  [Claude isolation](docs/architecture/providers/claude-isolation.md#linux-policy-selection)

- **Platform adapters own the detached controller transport.** The spawn,
  private IPC framing and process-handle cleanup moved behind the selected
  adapter, so a Windows transport can replace the Linux one without touching
  MCP orchestration. Runtime pinning, the compatibility and stop-checkpoint
  bindings, dispatch validation, admission ordering and durable owner
  registration stay shared. Linux behavior is unchanged. Windows keeps
  launches without a dispatch and still refuses dispatched continuation.
  [Detached controller transport](docs/architecture/runtime-ownership.md#detached-controller-transport) ·
  [MCP dispatch ownership](docs/architecture/mcp/dispatch.md#ownership-and-stop-reconciliation)

- **The Windows owned-process adapter exposes piped standard streams.** The
  launcher keeps payload I/O on host-created, fixed-direction named pipes
  with an explicit handle list, separate from the control channel. Custody
  requires three live, confirmed connections, and the adapter checks payload
  transport synchronously before release. Transport EOF and caller delivery
  are separate, so retirement, the durable clear, registry removal and
  recovery proceed independently of reader progress. The product admission
  gate remains in place. Native acceptance is pending for the operator on
  the exact reviewed commit.
  [Windows owned-process lifecycle](docs/architecture/windows-platform.md#windows-owned-process-lifecycle) ·
  [Operator native acceptance](docs/testing/native-acceptance.md#windows-owned-process-acceptance)

- **Claude accepts a missing tmpfs nested in a still-effective accepted
  tmpfs.** The authenticated `mount_tmpfs_in_tmpfs` receipt proved only lexical
  or canonical ancestry: an earlier accepted Claude tmpfs strictly enclosed one
  spelling of the missing target. A controlled bubblewrap run with the parent
  tmpfs first and the missing descendant second exited 0 without host mutation.
  The restricted-host launcher now discards such a target instead of forwarding
  it, as it already discards Claude mounts inside the private trees. The child
  mask is omitted because the enclosing tmpfs already supplies the same empty,
  writable tree, and the forwarded vector equals one the grammar already
  accepts. An ordered placement record proves the cover: each placement's
  effective backing comes from its latest containing placement, so an anonymous
  tmpfs no longer proves namespace-only content once a later host bind covers
  the path. Descendants of file masks, descriptor binds, `/dev` and `/proc` stay
  unproved. The target needs identical spellings under its latest container,
  that tmpfs, and must overlap no Runner destination. Every placement must land
  at its spelling, and no placement after the cover may overlap the target in
  either recorded spelling. Aliases, intervening or later binds and unlanded
  masks refuse conservatively with the existing labels. The contract moves to
  `claude-command-boundary-v14`, so adoption requires a fresh run. Success on
  the same CLI and profile stays unproved: from the reviewed local commit and
  before any installation, the operator still owns the exact same-profile
  authenticated literal `true` acceptance.
  [Claude isolation](docs/architecture/providers/claude-isolation.md#linux-policy-selection)

- **The private Windows Job Object launcher separates payload and control I/O.**
  Three named pipes enforce the direction of each payload stream in the kernel.
  Keeping payload I/O off the host's control channel lets retirement depend on
  host close, complete control output and a valid receipt. An explicit handle
  list limits inheritance to the three payload handles. The public adapter
  still admits only ignored streams. Native acceptance remains pending for the
  operator on the exact committed revision.
  [Windows Job Object launcher](docs/architecture/windows-platform.md#windows-job-object-launcher) ·
  [Operator native acceptance](docs/testing/native-acceptance.md#windows-owned-process-acceptance)

- **Claude missing tmpfs refusals name the observed mount relation.** The
  operator's repeated literal `true` receipt still reported a missing tmpfs
  target, which alone cannot choose between a small functional fix and an
  exact upstream blocker. The same refusal now names whether an earlier
  accepted tmpfs encloses the target or, otherwise, the protected, private or
  outside scope of its lexical and canonical spellings, derived in memory from
  values the launcher already holds. Every sandbox decision, forwarded argument
  and the durable stop are unchanged. The fixed labels enter the existing
  journaled activity message without path data or new fields and keep its
  worst-case length, and `mount_tmpfs_missing` remains accepted for historical
  receipts.
  [Claude isolation](docs/architecture/providers/claude-isolation.md#linux-policy-selection)

- **Claude tmpfs refusals name the host target kind.** The tmpfs type refusal
  now reports whether the host target is missing or an existing non-directory,
  taken from the single existing path-kind lookup, so a live operator run can
  aim the later fix. Every sandbox decision is unchanged, the line still
  reports no path or other value, and the old `mount_tmpfs_type` stage remains
  accepted for historical receipts.
  [Claude isolation](docs/architecture/providers/claude-isolation.md#linux-policy-selection)

- **Windows registers and retires owned jobs with generation-bound evidence.**
  The adapter gates release on durable registration of the suspended target.
  It keeps verified retirement receipts for unconfirmed clears and can
  reconcile only the exact host, PID, boot and creation generation. The Windows
  product admission and detached-dispatch gates stay in place pending safe
  native streams, workspace confinement and provider isolation.
  [Windows owned-process lifecycle](docs/architecture/windows-platform.md#windows-owned-process-lifecycle) ·
  [Operator native acceptance](docs/testing/native-acceptance.md#windows-owned-process-acceptance)

- **Claude produces the true-command receipt from its Bash result.** The
  operator surface needs a producer. Claude now reports what it returned for
  the correlated, unique foreground Bash `true` use, conclusive only after the
  adapter validates a normally exited, lineage-checked terminal; conflicts,
  background lifetime and malformed framing stay inconclusive. It retains no
  result text and records no Bash repair. A recognized marker names only a
  reported predicate, which remains unconfirmed.
  [Provider observations](docs/architecture/providers/observations.md#claude-true-command-receipt)

- **Terminal observation activity can summarize a true-command receipt.** The
  refusal-stage markers need a correlated operator surface. A receipt-aware
  adapter can now pass a transient, closed receipt sidecar, which the Runner
  binds first-record-wins to the accepted native record. The terminal batch
  activity, which is already journaled and published live, then gains a bounded
  `true command` suffix. Native records, the envelope, status and wait
  projections are unchanged. The live line is the certified journaled activity
  published at most once after the lease's exclusive write section ends. After
  a later write failure, live publication requires an existing recovery path
  that returns the certified revision and timestamp.
  [State observations](docs/architecture/state/observations.md#true-command-summary)

## 2026-12-15

- **Windows reads exact process identity from allowlisted boot evidence.** A
  bounded inbox PowerShell reader, sharing the launcher's binding, frame parser
  and kernel32 prelude, returns the same-handle creation FILETIME and the
  `KUSER_SHARED_DATA` boot sequence as a format-1 `bootId`. The scope is
  Windows x64, OS major version 10 and OS build 26300, as confirmed on the
  operator host. Native acceptance of the reviewed reader remains pending and
  covers process identity within one boot. The previous-boot rule relies on
  WDK sequence semantics.
  Unavailable evidence proves nothing, and errors carry closed reasons, never
  host output. Because a real identity would otherwise open them, previous-boot
  reconciliation now requires same-host, allowlisted format-1 evidence on both
  sides that differs, and detached MCP dispatch refuses before spawning on a host
  without owned launch and admits only a `live` dispatcher. Namespace evidence
  stays unavailable, so namespaced admission remains fail-closed.
  [Windows process identity](docs/architecture/windows-platform.md#windows-process-identity) ·
  [MCP dispatch](docs/architecture/mcp/dispatch.md#ownership-and-stop-reconciliation)

- **Claude command refusals name their fixed stage.** A real Claude Worker turn
  saw both `true` and a Git status command exit 125 without output, and many
  launcher and shell-guard predicates return that status. Each refusal now
  writes one redacted best-effort line naming its stage from a frozen shared
  vocabulary, so a later observation can narrow the predicate. Exits, child
  status pass-through, successful output and every sandbox and authorization
  check are unchanged; a marker grants nothing and its absence proves nothing.
  [Claude isolation](docs/architecture/providers/claude-isolation.md#linux-policy-selection)

- **Windows gains a private Job Object launcher primitive.** Node can create a
  process only from a pathname, so instead of staging a helper the launcher
  runs a fixed in-memory kernel32 host on inbox Windows PowerShell. It binds
  the host to the kernel-resolved Windows directory. The host creates nothing
  until the parent confirms that it received the host's `ready` frame. It
  creates the target suspended inside a kill-on-close job without breakaway or
  inherited handles, and it
  proves retirement only from retained handles and job accounting. The
  JavaScript seam validates every frame against its command history and never
  infers cleanup from PID absence. Production starts, owner registration and
  recovery stay unchanged, and native acceptance is operator-owned on Windows.
  [Windows Job Object launcher](docs/architecture/windows-platform.md#windows-job-object-launcher)

- **Both platform facades use one explicit host selector.** Windows selects its
  own adapter, and every other host keeps the Linux adapter and its launch
  guards. The early bootstrap loads only standard-library process facts. On
  Windows, only `ESRCH` establishes process absence, and identity remains
  unverifiable. Owned launches are unavailable, and recovery reconciles only
  absent or previous-boot owners. The distinct start refusal code lets later
  callers recognize the refusal without parsing its message.
  [Native Platform](docs/architecture/runtime-ownership.md#native-platform)

- **Ordinary starts require native owned launch.** Building on the host selector
  and Windows adapter, Runner and MCP await a mandatory start gate and return
  fixed guidance about the refused request. Completed receipts still replay,
  and durable readiness still repairs a missing receipt. Windows support
  remains development-only, with Job Objects, persistence and reparse support
  outside this milestone.
  [Runner lifecycle](docs/architecture/run-lifecycle.md) ·
  [MCP dispatch](docs/architecture/mcp/dispatch.md#durable-actions-and-start-recovery) ·
  [Ownership diagnostics](docs/architecture/recovery/ownership-diagnostics.md#bounded-ownership-failure-diagnostics)

## 2026-12-14

- **Terminal review can stop on a frozen check it cannot accept.** A terminal
  Reviewer that finds one frozen check must be removed or replaced, which
  existing amendment rules cannot authorize, previously had only evidence
  rejections that looped on an unusable inventory. The plan-execution terminal
  Reviewer schema now carries at most one typed request naming the linked
  content finding, exact check ID and command, and disposition. An invalid
  request uses the existing read-only correction. A valid one is certified from
  the completed attempt's private Runner binding while the Reviewer turn is
  active, then published as `inventory_change_requested` after clearing only
  that response's provider recovery. Runner changes no inventory, evidence or
  allowance and grants no retry, override or commit; the certificate and the
  published blocker outrank configuration and workspace recovery and survive
  operator wrapping. Operators cancel, reconcile safe work and start fresh
  discovery. Execution state 52 adds the certificate with a shape-only migration
  and the `4:35` runtime fence.
  [Frozen-check change requests](pipelines/plan-execution/docs/finalization.md#frozen-check-change-requests) ·
  [State 52](pipelines/plan-execution/docs/persistence.md#state-52-inventory-change-certificate)

## 2026-12-13

- **Polishing finalization correction stays read-only.** The read-only
  correction request also contained the writable finalization, operational
  guidance and semantic-recovery instructions asking for the full procedure,
  formatting and generation; this contradiction is established from source, and
  historical provider behavior remains unverified. Polishing now assembles three phases:
  initial writable finalization, writable semantic-evidence replacement and a
  read-only structured-output correction. The correction receives the frozen
  guidance, established tuple, executor assignments and accepted findings as
  reference, uses current direct evidence before rerunning only permitted
  checks, and returns truthful `BLOCKED` with reserved placeholders when
  read-only access cannot complete the evidence. Resume selects ordinary
  finalization or the pending replacement from durable state. Schema, budgets,
  bindings and writable finalization text and order are unchanged.
  [Finalization correction](pipelines/polishing/docs/finalization.md#finalize)
- **Finalization correction uses read-only instructions.** Structured-output
  correction reconstructs the frozen inventory and guidance as references,
  includes accepted evidence findings when present, and asks for direct
  per-check evidence within read-only authority, including observed order when
  permitted checks have explicit sequencing requirements. Writable finalization
  and semantic recovery still use the full procedure. A corrected product decision
  reaches its existing handler with active Runner-trusted checks. A corrected
  authority or prerequisite block pauses before trusted execution and resumes
  with writable authority. That retry cannot repair an unusable frozen check
  definition. A typed stop for that case remains separate work. The reported
  historical commands and tool outcomes remain unestablished. If the frozen
  inventory is unusable, the operator can cancel, verify execution ownership
  has ended, and preserve useful work through polishing and separate commit
  authority before starting a new run from a clean base with a remaining plan
  and corrected discovery.
  [Finalization correction](pipelines/plan-execution/docs/finalization.md#structured-output-correction) ·
  [Operator recovery](docs/OPERATOR_GUIDE.md#5-recover-a-pause-without-taking-over-the-work)
- **Stagnation rationale rejections name the exact text rule.** The stagnation
  pause labeled every invalid rationale with one generic text constraint, so a
  multiline or control-character rationale stayed indistinguishable from a
  blank or oversized one across the automatic correction and the null retry.
  Every stagnation prompt and the status guidance now state the exact rule: one
  nonblank plain-text line of at most 4,000 Unicode code points, without tabs,
  newlines, other control characters or line or paragraph separators. The
  shared text normalizer names its failed branch, so the pause activity labels
  `nonblank-string`, `up-to-4000-code-points` or
  `single-line-without-control-characters`. Only the in-process correction
  prompt repeats the latest validated label. The schema is unchanged because
  tightening it would move normalizer-owned rejections into provider-side
  handling and change their dispositions. The historical raw result of the
  reported pause remains unestablished. State, envelope version, budgets,
  retry eligibility and provider-content exposure are unchanged.
  [Finding resolution](pipelines/plan-execution/docs/findings.md)
- **A rejected replacement discovery pauses for an explicit retry.** Replacement
  discovery reuses the role's spent bootstrap correction allowance, so a
  returned catalog that failed the inherited-requirement preservation check was
  rethrown and the run was left without an actionable disposition. Runner now
  pauses at `effective_plan_output_invalid` only when the local normalizer
  proves that rejection in the same attempt; the explicit `null` resume retries
  the same read-only discovery. The correction budget, accepted revision,
  candidate, receipts and state format are unchanged, and every other failure
  keeps its route. The historical payload and rejected field of the reported
  dead end remain unestablished.
  [Replacement execution](pipelines/plan-execution/docs/replacement-execution.md)
- **Stagnation-output pauses publish the latest rejection.** When the bounded
  stagnation-Arbiter correction is rejected again, the Runner pause activity
  now names the latest attempt's fixed field and constraint label from the
  normalizer, and status points operators to that activity and the permitted
  direction fields. The first correction-ledger marker previously was the only
  detail, so a later, different rejection could not be diagnosed. The historical
  cause and raw result of the reported pause remain unestablished; older pauses
  may lack the precise reason. No state, envelope version, migration, retry
  eligibility, budget or provider-content exposure changed.
  [Finding resolution](pipelines/plan-execution/docs/findings.md)
- **Delegated work continues until the requested plan is verified complete.**
  The delegation skill's safe supervision now requires operators to recover and
  retry within existing authority and budgets, continue independent unblocked
  work and verify every requested deliverable and check before declaring
  completion. A finished subtask, a green check, an isolated installation or
  elapsed time alone does not count as completion, because such partial signals
  could otherwise end supervision before the whole plan is done. When a
  concrete blocker genuinely prevents progress, the operator records the
  unfinished work and the exact blocker. The rule grants no authority and
  leaves authorization, workflow pauses, effect safety, task scope, roles and
  modes unchanged.
  [Delegation skill](.agents/skills/delegation/SKILL.md)

## 2026-12-12

- **Ordinary resume can settle verified volatile Claude storage absence.** A
  read-only attempt's journaled tmpfs provenance and exact process retirement
  can establish eligibility across a reboot. Bounded control-route and mount
  rechecks confirm that the absent root is disjoint from protected paths before
  Runner clears custody. Present roots follow existing cleanup, and a pending
  stop retains its cleanup ownership.
- **Initial bootstrap failures name their Runner-proven boundary.** Terminal
  output failures in initial bounded bootstrap carry a discovery,
  catalog-correction or applicability contract into public status through the
  existing diagnostic record, including catalog-correction exhaustion after the
  shared role attempt. Unlabelled, provider and legacy failures stay generic,
  correction ledgers keep `bootstrap`, and nothing is inferred from the
  top-level code.
- **Test pruning is an active duty.** The test-authoring skill now requires
  periodic pruning and pruning of every touched test, prioritizing slow suites
  and heavy fast tests. Each expensive test names the unique failure or
  contract it protects. Equivalent combinations collapse to representative
  cases, fixtures shrink to the smallest witness, and safe removal comes before
  new broad repeat runs or launcher and gate changes. The roughly 1414.8 s slow
  custom lifecycle over a 10,050-file tree was removed because cheaper owners
  hold each of its guarantees. The durable combined authoring-to-execution case
  keeps the real flow, compact baseline, interruption and receipts. The
  authoring workflow and custom-results tests keep the baseline shape and output
  fingerprints. The injected custom-workspace boundary now asserts the compact
  shape, count and digest above the array limit. The fast legacy capacity stop
  is unchanged. The Runner refusal of input drift after an accepted output keeps
  a minimal durable slow witness on the normal small fixture, because no
  retained case reached that checkpoint and a durable fast fixture would cost
  about 50 s instead of under 1 s.
- **Claude cwd retention is intended policy, not proven containment.** On
  2026-12-12, in both selected source-only Claude Code 2.1.345 retained-CWD
  turns, `pwd`, absolute `Read` and `pwd` completed without native refusal.
  The adapter then rejected source snapshot and control drift after workspace
  `.claude/.cc-writes` appeared in the first tool interval. Launch policy and
  the fail-closed snapshot, retirement and cleanup checks are unchanged. The
  retained fixtures serve each scripted step only after the prior results
  arrive in order. Their source preflight binds a clean exact commit and a
  verified `--version`, records both in the receipt, and fails when Claude is
  missing. The writer and effective storage selector remain unresolved.
  The source preflight now binds Claude Code 2.1.346.
  Containment requires current operator passes for both
  [retained-CWD source regressions](docs/testing/native-acceptance.md#retained-cwd-source-regressions),
  and a production repair requires a writer witness.
- **Cold Codex scratch refusals stay visible.** Cold recovery cannot restore
  live scratch custody, so it raises the dedicated `codex-cold-scratch-custody`
  site. When the retained scratch makes infrastructure release fail at
  `state-process-active`, the Runner rethrows that original custody refusal
  instead of the release guard. Both release layers still check ownership.
  CLI resume and correlated MCP recovery output explain the scratch hold only
  for that stage, code and site; legacy sidecars keep the generic text. The
  allocation, checkpoint and leases stay retained, and the diagnostic grants
  no cleanup or replay authority. The detached protocol version changes so
  mixed runtimes cannot exchange the new site.
- **Bootstrap catalog corrections preserve order and accepted applicability.**
  Fresh IDs can be inserted where the frozen procedure requires them. The
  replacement binds prior step assignments to new unit IDs after infrastructure
  fingerprinting, so neither a stale receipt nor a reassigned check can satisfy
  the replacement. Existing unfinished requests replay with their original
  bytes and allowances.
- **Read-only formatting checks run in ordered groups.** Legacy Prettier
  checks use up to four groups with at least one matchable path each. The
  formatter replays bounded byte chunks in group order, interleaving stdout
  before stderr for each group when both descriptors share a destination.
  Separate destinations drain independently. A completed round containing
  both status 1 and status 2 reruns the full list to recover serial diagnostics.
  Grouped captures preserve the default cache, use non-TTY output without
  progress redraw, and retain Prettier's color environment and per-group
  summaries. Small inventories, the experimental CLI, unsuitable worker-pool
  settings, and failed scratch preparation use inherited stdio and a serial
  check. Writes keep their original serial route. Historical observation
  `67a40ea` checked 716 paths on Node 24.14.0 in four groups of 179. In ABBA
  order all samples passed, with serial times of 11.86 and 10.91 seconds and
  grouped times of 4.53 and 4.32 seconds. These read-only prefix measurements
  set neither an admission threshold nor a complete-gate expectation.

## 2026-12-11

- **Claude cleanup refuses contradictory mount evidence before deletion.**
  After owned processes retire, cleanup checks mount evidence against the
  pinned storage root. Contradictions or changed evidence retain the bytes,
  custody record, and lease protection. A retry repeats every check. A mounted
  exclusion is proved only when its descriptor names the effective mount row.
  A disjoint row alone leaves the exclusion unavailable. Stable `proved` and
  `unavailable` results both use the existing identity-checked removal. The
  `/tmp` route remains the default. Archived runs and actual cross-boot
  evidence for the preferred route remain open.
- **Claude makes the shared root entry durable before journaling allocation.**
  The adapter pins the canonical temporary parent and the owned per-user
  root. It syncs the parent even when another allocator created the root, then
  rechecks both identities before journaling intent. A failed sync or identity
  check leaves the journal untouched and preserves the shared root. Recovery
  of a published allocation still uses its exact recorded path.
- **Runner supervision focuses on current supported tool versions.** Research,
  repair and validation effort now targets the active project's current
  supported CLI/tool versions, spending effort and compute where it matters
  instead of repeating work only for historical versions. The operator verifies
  the version the project actually uses and records exact versions where they
  matter. Historical reports remain context only. The rule grants no authority
  to update tools, change supported version contracts, drop compatibility
  coverage or edit frozen state. Role and mode defaults are unchanged.
  [Delegation skill](.agents/skills/delegation/SKILL.md)
- **Invalid commit-size assessment results pause at their exact reservation.**
  Classified provider structured-output failures and malformed or semantically
  invalid assessment objects previously ended after turn release with neither a
  decision nor a pause, so an action-free resume reinvoked the same reservation
  into the same dead end. They now reuse the retryable
  `effective_plan_output_invalid` pause with fixed field/constraint evidence.
  The pending reservation, attempt count, findings, counters and Git state stay
  unchanged, and rejected payloads are never persisted. Binding and ledger
  errors and role-owned stops keep their existing paths. The historical payload
  and failure cause remain unestablished. A spent proposal allowance was a
  second dead end: a changed-scope reassessment recorded a `SPLIT` whose
  proposal construction then failed, also on resume. Exhausted proposal
  authority limits refinement rather than judging the candidate, so the runner
  now reserves no new assessment, records a pending decision as its truthful
  receipt without a proposal, and continues the step unsplit through its
  ordinary gates. Progress withholds an unpublished split's reason and subjects.
  With allowance available, a split must also fit the 100,000-character
  effective plan after splicing. A pending overflow pauses at its exact
  reservation before decision publication. A saved overflow retains its receipt
  and continues unsplit with its reason withheld in progress.
- **The ordinary fast primary batch schedules journal checkpoints eighth.**
  The seven-priority candidate regressed the complete `npm run check` gate
  by about 2.38 seconds versus the original CLI at `dbab3a1`. The later
  order-balanced comparisons measured only the primary batch with the existing
  `scripts/test-batch.js` helper. Both argument orders passed with the same 157
  file arguments, 4,436 reporter test markers per run, and concurrency 12.
  The eighth priority saved about 6.74 and 13.52 seconds versus the seven-file
  prefix in the two eligible comparisons. The additional heavily contended
  reversal was excluded.
  The operator owns the post-commit comparison of the complete gate. Four
  order-balanced complete `npm run check` runs on Node 24.14.0 compared the
  exact isolated candidate against `dbab3a1`; the two pairs saved 11.02 and
  6.49 seconds, a median of 8.76 seconds, measured only on that candidate and
  not on this integrated lineage. Issue `380030ed` remains open while the
  approximately 60-second budget is unproven.
- **The ordered primary batch initially prioritized seven long-running files.**
  The order uses each file's lower observed duration across two supported Node
  versions on one host. Four exploratory passes ran the same 156 primary files
  at concurrency 12, reversing alphabetical and priority order in the second
  pair. The median wall-time saving for the primary batch was 13.44 seconds.
  CPU time was 1206.51 versus 1202.03 seconds in the first pair and 1205.30
  versus 1230.65 seconds in the second, in alphabetical then priority order.
  The [harness routing rules](docs/testing/harness.md#fast-primary-batch-routing)
  limit the experiment to environments with fixture parity.
- **Claude loopback isolation and provider admission have separate gates.**
  Scripted offline turns establish denials and executed isolation. The live
  gate establishes provider admission for Git inspection and exact fast-path
  and script effects, alongside its own isolation and foreground observations.
  The operator binds both gates to the exact inactive candidate on each host.
  The silent legacy writer exit leaves historical attribution unresolved.
  [Claude native evidence map](docs/testing/native-acceptance.md#claude-native-evidence-map)
- **Ordinary fast test files run up to 12 at a time.** The launcher now caps
  the ordinary fast batch at `min(12, availableParallelism())` concurrent file
  workers, revising the cap of 8. The slow tier and the separate two-file
  containment batch keep their caps of `min(4, availableParallelism())`. Hosts
  with 8 or fewer available CPUs keep the same cap. The cap limits file
  workers only and reserves no CPUs, so nested Git and Node processes can still
  compete. Sequential batches keep containment inspection from overlapping
  ordinary workers. Exploratory serial runs on a 16-CPU runtime-tmpfs host
  showed a test component about 8 seconds faster; these are not accepted
  `npm run check` measurements. Discovery, partition, storage, reporting and
  failure statuses are unchanged.
- **Status shows pending agent environment cleanup.** Runner already
  journaled `environment/cleanup-pending` after verified retirement for every
  descriptor-registered adapter resource, but status projected it only as
  Codex storage custody, so a pending Claude cleanup was invisible. The
  journal-derived fact now applies to every registered provider resource
  identity while that resource stays unchanged, so a clear or fresh allocation
  ends it without inferred ownership. For non-Codex resources, CLI status
  prints one fixed pending-cleanup line only while that marker applies. MCP
  status and wait always include `environmentCleanup`: `{ "status": "pending" }`
  while the marker applies and `null` otherwise, including for a held resource
  without the marker. Codex custody and reconciliation eligibility are
  unchanged. The diagnostic grants no recovery authority, explains no
  historical failure and settles no earlier run.

## 2026-12-10

- **Provider adapter reuse is scoped to one Runner operation.** A long-lived
  MCP server previously reused production adapter sets, and their memoized
  native probes, for every run with the same client attribution. After a native
  provider upgrade, a fresh start could freeze a receipt from the old version
  that its detached child then rejected with `ERR_PROVIDER_POLICY_CHANGED`
  before acknowledgement. Adapter sets now belong to one run lease: creation
  registers its probing set for the same foreground operation, and lease
  release evicts it, including when the handle is retained. Frozen receipts
  stay immutable; a stale run and a launch-time version change still reject
  before provider work. Injected adapters, attribution validation and
  operation-local probe deduplication are unchanged.
- **Frozen provider-policy exits no longer promise a plain retry.** A detached
  continuation that exited before acknowledgement with a correlated
  `ERR_PROVIDER_POLICY_CHANGED` cause told MCP operators to retry the same
  idempotency key. That cause can also come from a workspace-readiness
  refusal, and receipts record no provider version, so a plain retry repairs
  neither case. Only that retry clause is now qualified: retry after the
  recorded provider and workspace readiness is restored, or inspect, cancel
  at the inspected revision and start a fresh-key replacement. Stop, skew and
  other-cause wording, error fields, incomplete intents and CLI resume are
  unchanged; nothing refreshes, bypasses or cancels automatically.

## 2026-12-04

- **Terminal precommit failures retain bounded ownership evidence.** Execution
  state 51 uses runtime tuple `3:34` so older readers stop before replay.
  CLI and MCP status show the validated diagnostic when trusted requirements
  inspection reaches the existing terminal failure. The evidence grants no
  recovery or commit authority. Earlier failures keep their original evidence,
  and legacy confirmation proof stays bound to its published migration.

## 2026-12-03

- **Codex retains scratch when cleanup authority is unavailable.** Managed
  writable attempts acknowledge the synced allocation before launch. Optional
  helper preparation follows verified App Server retirement. A clean refusal
  can leave the intact tree with a distinct journal witness. Uncertain effects
  retain custody. The envelope 34 reader barrier protects settlement and the
  pending writable-loss proof during replay and detached recovery. Live custody
  keeps both original leases and its certified journal prefix. A retained
  possible-write failure cannot authorize a retry. Standalone Linux discovery
  supervises the fixed MCP query even without system bubblewrap.

- **Scoped execution finding evidence requires envelope 34 and state 50.**
  The execution-specific runtime tuple `2:34` fences generation-1 readers
  before stop or resume writes, including the cumulative 34/49 reader. The
  leased upgrade preserves 33/49 history and 34/49 checkpoint authority.
  Fresh overrides bind the exact finding payload and reviewed fingerprint.
  Step-scoped history preserves displaced grants through candidate and terminal
  reconvergence and keeps local correction and dispute decisions bound to the
  exact finding.
  The working and replacement ledgers stay bounded while the journal retains
  retired decisions and their spent accounting.
  Polishing stays at state 28 with `1:34`.

- **Replacement repair pauses require compatibility fences at load.** Envelope
  33 stops older readers before stop admission can write. Execution state 49
  validates the repair checkpoint on append and replay, including operator
  retention. The released 31/47 history remains readable, and the leased
  migration preserves its paused checkpoint and spent allowances.

- **Execution retires unowned reconsideration when consuming a product answer.**
  Answer consumption records the new transcript hash and enters read-only
  compatibility atomically. An assessed lineage without an accepted
  replacement cannot carry an active reconsideration request into
  `IMPLEMENT`. Exact replacement-owned requests survive compatibility pauses
  in the versioned ledger and return at candidate convergence. Compatible
  answers freeze before further work, with spent allowances intact.

- **Replacement plan repair preserves its suspended checkpoint.** An exhausted
  proposal allowance persists the actual content checkpoint and binds the latest
  rejected proposal. A positive additional-round grant within the original
  step's safe proposal limit resumes the same read-only repair with its findings,
  assessment and spent allowances intact. Ordinary fix-limit pauses retain
  their applicable fingerprint-bound overrides.

- **Polishing completes proved empty results without staging.** Terminal
  acceptance uses literal HEAD and the original index bytes. A positive
  stageability witness guards native add. Version 28 preserves prior staging
  across recovery, and a serialized journal append preserves the distinct
  staged and no-change dispositions.

- **Restoration checkpoints persist logarithmic record volume.** Every restore
  checkpoint used to republish the whole operation, so a restoration of N files
  wrote, read back and retained Θ(N²) record bytes. The intent is now written
  once. Compact heads link it and at most ⌈log₂N⌉ immutable settled batches, and
  completion publishes a compact receipt whose result is checked by the pure
  `assertGitSnapshot` validator. Recovery reads each dependency once by hash and
  validates the links, batch shape and entry folding. Read-bound metadata pins
  are rechecked around saved-blob reads, before record writes, immediately
  before and after each publication and after checkpoint and `restored`
  boundaries. A change detected before publication keeps the prior head; a
  failure after journaling stops the live call, and recovery resumes from the
  new head. Legacy v1 records still recover, and the state envelope, journal
  and reference schema are unchanged.

- **Audit report hypotheses and ledger findings use distinct IDs.** Recovery
  settles recorded report custody, or retires an unowned intent after proving
  the last verified baseline. Read-only discovery can correct historical
  overlaps within its original budget. A closed combined discovery gate retains
  its report and requires a fresh audit in a separate task directory. Envelope
  31 protects this checkpoint from older readers.

- **Rejected Planner revisions pause instead of failing.** A retired Planner
  `REVISE` result that failed semantic normalization ended the run as
  `FAILED`/`internal_failure` with no evidence or next action, although its
  draft and findings survived. It now pauses as `revision_output_invalid` at
  `REVISE` with a finite field-and-constraint diagnostic, keeping the draft,
  findings, budgets and Arbiter allowance; only an explicit null resume retries
  the same read-only checkpoint. Diagnostics name only observed failures, and
  an unmeasurable result falls back to `result`/`semantic-contract`. Shared
  attribution now follows the checks' own order. Planner draft prompts state
  their enforced bounds in UTF-8 bytes and UTF-16 code units. The identity
  state version 12 admits the pause, historical `FAILED` runs stay terminal,
  and the published compatibility metadata moves with it. The field rejected
  in the recorded incident remains unknown.

## 2026-12-02

- **Durable writable native loss ends plan execution without redispatch.**
  Codex reports bounded transport or settlement diagnoses and records only
  ordered target exit evidence. Plan execution binds an ambiguous terminal
  loss to the exact writable attempt and reconciles retained edits before one
  guarded `FAILED` settlement. Lost acknowledgements use the certified
  journal. Operator pauses can retain the underlying failure and restore it
  without another turn. If neither proof write survives owner loss, ordinary
  interruption policy applies. Envelope 30 protects the proof across runtime
  versions. The three historical causes remain unknown.

- **Audit snapshot races retain a bounded diagnosis.** Workspace guards identify
  the failed check and declaration scopes without exposing checked paths. Audit
  treats adapter capture failures and baseline blockers as distinct outcomes and
  accepts no discarded response. A validated journal event settles the turn and
  reservation together where applicable, keeping accepted findings and published
  report bindings. Operator stops retain baseline blockers through later drift,
  and resume refuses before changing their checkpoint. Common envelope 29 and
  audit version 11 protect this disposition across runtime versions.

- **Reviewer permission denials keep the unapproved draft.** A read-only
  Reviewer's typed `permission_bash_unclassified` denial stays terminal
  `FAILED`/`internal_failure`: neither the class nor a matched native reason
  proves a checkpoint retry safe, so it grants no retry, resume or disposition.
  The record now attributes the failure to the Reviewer, and one
  leased-validated event retires the exact Reviewer turn with its own active
  observation only after custody settles, keeping the draft, counters and any
  recovery record; a failed precondition appends nothing. Plan-authoring
  `FAILED` resumes provider-free, and untyped permission lookalikes take the
  terminal unclassified fallback. State version 11 admits the record and the
  published compatibility metadata moves with it. The denied operation remains
  unknown and enforced; historical records are unchanged.

- **Rejected independent authoring review output pauses instead of failing.** A
  completed Reviewer or Arbiter result that fails semantic normalization used to
  end the run as `FAILED`. It now pauses at once as `review_output_invalid` at
  `REVIEW` or `arbitration_output_invalid` at `REVISE`, keeping the draft,
  findings, budgets and unspent Arbiter allowance; there is no automatic
  correction, and each explicit null resume retries the same read-only role.
  Diagnostics are role-scoped field-and-constraint identities from a finite
  catalog, and the role prompts state the enforced bounds. The incidents'
  predicates remain unknown. The identity state version 10 admits the new
  pauses, historical `FAILED` runs stay terminal, and the published
  compatibility metadata moves with it.

- **Startup keeps the active payload while deferred activation waits.**
  Pre-import selection chose a bound pending payload from its operation ID
  alone, while admission still required the active payload for live users, so
  fresh launches failed with `ERR_RUNTIME_RESTART_REQUIRED`. Bootstrap now
  applies admission's rule: it validates the complete projection before any peer
  probe, keeps active while a verified user remains, and selects pending only
  after every association has retired or is proved dead or replaced. State
  admission and bootstrap share the standard-library-only
  `src/state/runtime-selection/index.js` and `src/platform/process-facts/index.js`.
  They are not mandatory manifest entries, so older compatible payloads still
  verify. Admission alone resolves races and promotes under the original
  pending operation.

## 2026-11-25

- **Oversized Claude inline settings are diagnosed before launch.** Protected
  roots, Git metadata, discovered controls and credential denials all enter one
  `--settings` argument, and monitored launches also pass the whole vector to the
  owned supervisor as one string. Large directory declarations could fail with an
  unclassified argument error after storage allocation, or with an undiagnosed
  `E2BIG`. Settings-caused overflow now stops with the terminal
  `operation_settings_capacity` class: a lower bound before storage allocation,
  then an exact check on the launched vector, using the auxv per-string capacity
  for owned launches and a `{}` settings control for attribution. Protections are
  never trimmed and admitted arguments are unchanged. At COMMIT the rejection keeps
  the existing executor-not-started proof, and its pause publication is protected
  like model-selection constraints, so readiness is never replayed.

- **Custom execution diagnoses workspace snapshot races durably.** A failed
  capture keeps the original `ERR_WORKSPACE_SNAPSHOT_RACE` with closed guard and
  checkpoint labels, distinct from verified drift. A cold boundary race saves a
  blocking `workspace_changed` pause without settling pending intent or
  dispatching a role. Under retained preparation, process or resource custody,
  Runner saves the blocker against the saved checkpoint and any pending stop.
  It migrates the checkpoint only after verified custody retirement. Journal
  replay accepts such a blocker only when nothing else changes. Plan Execution
  state 47 permits the labels through an identity migration; older pauses gain
  no inferred cause.

- **Proven invalid execution stagnation output pauses instead of failing.** When
  the stagnation normalizer rejects an exact-shape Arbiter result on both the
  automatic call and its one correction, the run pauses
  `arbitration_output_invalid` at `RESOLVE_FINDINGS` with the spent correction,
  candidate and budgets intact; the null resume retries that correction. The
  marker names the validator only, so the incident's predicate remains unknown.
  Other output failures keep their dispositions, historical FAILED runs stay
  terminal, and state and compatibility versions are unchanged.

- **Plan Execution bootstrap reads survive transient Git lock churn.** The
  pre-turn read of the frozen transcript in Git `BOOTSTRAP` reuses the bound
  controls-only reacquisition through explicit internal routing. Runner-labeled
  precheck failures are terminal before both input-drift routes and persist an
  exclusive `clarificationCheck` label with static guidance; unlabeled
  transcript errors keep their drift routes. The demonstrated failure class is
  fixed; the historical changed directory and its writer remain unknown.

## 2026-11-24

- **Init adopts only operator-authored clarification selectors.** Question
  presentations carry unique instances bound to their append intent, receipt and
  answer slots. Fixed-size selector baselines bind each window, so question text,
  earlier rounds and older Context cannot change placement or configuration.
  Unattributable choices and explicit-input conflicts pause for correction
  with fresh slots. A submitted response binds its close hash and retains
  its request and authorization if transcript drift stops the run. Oversized
  presentations pause for authorized shortening without charging a round. Init
  state version 4 keeps legacy rounds unbound. Recovery of an unbound legacy
  receipt requires the same journaled `run_respond` action.

- **One-step execution plans derive singleton check applicability.** On an
  exact validated one-step commit plan, `[1]` is the only valid applicability
  for every legitimately catalogued check, yet providers could still omit an
  assignment and fail final assembly. A run on `296b563` failed that way on
  `requiredChecks[7].steps`; the provider's value is unknown. Each role now
  affirms its own catalog for step 1 without assignment fields, and the runner
  derives canonical coverage. Catalog correction, out-of-scope diagnostics and
  the shared correction allowance stay bounded. New work persists the contract,
  while saved legacy work and its pending corrections replay unchanged without
  a state-version bump. Multi-step, custom and effective-revision plans keep
  assignment batches.

- **Polishing freezes survive transient Git lock churn.** The Git READY freeze
  and refreeze precheck may reacquire controls once, bound to the first pass's
  normalized route evidence, when the only change in a controls-only listing is
  directory timestamps. Overlap found before the retry and any route, pointer,
  alias or listing substitution still fail closed with a fixed
  `clarificationCheck` stop label. The demonstrated failure class is fixed; the
  historical changed directory and its writer remain unknown.

- **Workspace path compaction uses a component trie.** Sorted resolved paths
  keep the same literal ancestor coverage without scanning every pair.
  `outputBaseline` keeps the lexical guard for caller-supplied output roots.

- **A rejected first polishing report can be restated once, read-only.** A
  supported semantic rejection of the first normally settled `POLISH`
  `COMPLETED` report pauses with one explicit offer. Resume durably consumes the
  offer before deferred probes. The fresh read-only Worker is limited to one
  native turn, and its start records `startedAfter` atomically. Valid completion
  evidence advances only the bound candidate to ordinary review. Recovery
  preserves safety stops and otherwise ends the attempt with its retained
  diagnostic. Lost acknowledgements grant no second turn. Polishing state moves
  to v27 with stable v26 digests and live and replay certification. The state
  store owns a replay-certified configuration-refusal marker, and consumed
  restatement safety stops retain precedence during operator settlement.

- **Codex 0.171.0 directory profiles accept unset transparent TCP metadata.**
  The adapter treats `transparent_tcp: null` in `config/read` as unset. Omission
  remains compatible, and non-null values, including `false`, cause rejection.
  Enforced permissions and launch arguments are unchanged. This addresses the
  reproduced `config/read` profile mismatch. The historical audit's exact
  failing predicate remains unknown.

- **Bootstrap reconciliation disagreements are single-line plain text.**
  Reconciliation guidance now shares the polishing plain-text rule, and its
  `disagreement` field adds the portable plain-text-or-empty `pattern` to its
  existing `maxLength`, closing the multiline schema gap. The authoritative
  normalizer and the existing single correction for a returned result that
  fails deterministic validation are unchanged.

- **Initial polishing reports share portable patterns and diagnose rejections.**
  The POLISH schema gains only anchored negated-class `pattern` keywords, which
  both Codex and Claude structured outputs document, and its guidance states
  every per-outcome rule. Length keywords are not shared, a provider `\s` need
  not match JavaScript `trim()`, and Codex rejects conditional keywords, so
  length, trim and status rules stay with the authoritative normalizer. A
  rejected returned report still fails terminally without retry, now with one
  bounded `worker/polishing` field and constraint as CLI/MCP evidence.

## 2026-11-23

- **Polishing journals stagnation arbitration before retirement.** Read-only
  Arbiter attempts keep their charge and candidate binding through recovery.
  An invalid reply receives one correction, and lost results pause without
  redispatch. Verified product-decision appends consume the retained intent
  when Runner publishes the editor authorization. The provider-facing rationale
  schema now carries the same single-line plain-text subset as the normalizer,
  which stays strict because the schema cannot reject whitespace-only text.

- **Validation discovery is independent of staging.** Formatter, Markdown
  structure and product-map discovery now use validated paths from the exactly
  resolved, literal `HEAD` tree and an anchored, ignore-pruned worktree walk
  rather than index entries, so staging cannot change validation evidence.
- **Exercised Codex model misses pause at the frozen checkpoint.** The Runner
  requires a journaled role completion and a complete catalog miss with no
  invocation effect. It preserves writable reservations and existing
  read-only restatement attempts across resume. COMMIT can renew only after
  durable pre-executor proof and verification of the unchanged candidate and
  Git controls. Source forks, older catalog pauses and invalid model selections
  grant no replay.
- **Validation-migration arbitration survives catalog retries.** Plan execution
  saves validation-migration disagreements before arbitration so a model
  catalog retry can reconstruct the Arbiter's request and preserve its consumed
  correction allowance without repeating Worker reconciliation.
- **Clean-confirmation retries keep inspected infrastructure.** Both coding
  pipelines retain the inspected validation infrastructure on candidate
  clean-confirmation catalog retries so ignored-file drift cannot advance an
  unchanged Git candidate.
- **COMMIT catalog proof binds the failed attempt.** The proof binds to the
  latest failed Worker attempt of the consumed COMMIT turn and the normalized
  rejection the Runner recorded on that attempt, so a generic failure, a later
  independent claim or an earlier completion receipt cannot renew authorization.
- **Writable `FINALIZE` retries keep frozen inputs.** Both coding pipelines keep
  the frozen input hashes, candidate, inventory, correction scope and fix
  accounting from the first pause through dispatch. A writable retry also
  requires the exact no-effect rejection recorded on the failed attempt.
- **`CHECK_AND_FIX` retries keep spent rounds.** Catalog retries preserve frozen
  inputs, candidate scope and spent fix rounds starting at the first pause.
- **Read-only gate pauses require attempt proof.** Candidate review, clean
  confirmation and terminal confirmation catalog pauses in both coding pipelines
  retire only the same gate phase's failed attempt with its recorded no-effect
  rejection and keep the frozen inputs and reservation, so a prior completion
  receipt cannot open a retry.
- **Read-only restatement retries require attempt proof.** A catalog retry for a
  consumed read-only restatement requires the exact failed attempt's no-effect
  rejection. Both coding pipelines preserve the reconciled candidate, frozen
  inputs and spent allowances from pause publication through dispatch.
- **Recovery stays bound to the recorded invocation.** Both coding pipelines
  record the inspected infrastructure on initial and correction candidate-review
  catalog pauses and verify it before dispatch and through settlement.
  Atomic backoff retires only the recorded read-only restatement
  when its consumed reservation, provider checkpoint, and reconciled candidate
  still match. Turn start binds the restatement to the journal predecessor.
  Operator pauses keep a matching earlier watchdog expiry for explicit resume.

## 2026-11-21

- **The root decision history is exempt from the topical line limit.** The
  documentation-structure convention and its fast check now exempt only the
  exact repository-relative root `RHYTHM.md` from the 1,000-line limit. One
  continuous newest-first record keeps new decisions and their recent context
  in the place every change already routes to, instead of forcing further
  line-count splits that scatter rationale across archives without making it
  easier to read. Same-name documents elsewhere keep the ordinary limits, the
  root history keeps every discovery, link, anchor and reachability check, and
  the existing monthly archives and their routes are unchanged.

## 2026-11-20

- **Documentation has semantic owners and bounded entry gates.** Maintained
  Markdown follows the documentation-structure convention: concise README
  routes, coherent topic owners and enforced physical-line, rendered-anchor,
  link and reachability checks. Real readers and packaged resources follow the
  new ownership, and current runtime semantics remain authoritative.

- **New Runner roles use Sol 6.2 and a Fable 5.2/high Auditor.** The tracked
  example and task-scoped role selection now pair a Claude `claude-fable-5-2`
  Auditor at `high` effort with a distinct independent Codex `gpt-6.2-sol`
  Reviewer in `independent` audit mode. Codex `gpt-6.2-sol` is now the
  Reviewer and Arbiter, at `xhigh` in the example, and the usage-limit-only
  fallback primary. The full native ID avoids the floating `fable` alias, and
  `high` is a native Claude effort tier. Explicit task selections, other
  efforts and modes are unchanged, and existing runs keep their frozen role
  bindings.

- **Audit report publication requires custody proof and rendering
  compatibility.** The shared report publisher now treats temporary ownership
  as mandatory: it allocates exclusively only without a temporary or record,
  rewrites or renames only its exact journaled allocation, accepts desired
  destination bytes off the expected baseline only at the recorded `prepared`
  identity with no temporary, and never removes a temporary. Readback verifies
  destination identity and continued temporary absence. Custody failures and
  proven temporary races pause audits as `audit_report_temporary_conflict`,
  distinct from destination changes, unsafe paths, drift and unrelated I/O.
  An unchanged report projection whose rendering differs from the published
  hash pauses as `audit_report_rendering_changed` before any new intent or role
  turn. Both pauses keep the suspended checkpoint durably, expose no
  continuation and direct operators to preserve `audit.md` and any remaining
  `.audit.md.tmp`. Equal-hash publication stays an inert verified receipt; Init
  keeps its destination-identity check.

- **Capability blockers publish bounded comparison evidence.** The
  required-check capability `environment_blocked` pause in both coding
  pipelines now shows, in CLI and MCP status, wait and activity, up to 16
  comparison blockers per pause with each inventory index, its unambiguous
  active-inventory check ID or `unknown`, its closed reason, bounded mismatch
  fields and omitted counts when a diagnostic exists, plus any saved ownership
  facts that pass platform revalidation. Public text is rebuilt from validated
  fields, so saved prose, commands, URLs and arguments never cross. Mismatch
  details stay unknown for legacy pauses, returned preparation blockers and
  caught availability failures, while any revalidated ownership facts stay
  visible. The diagnostic describes a normalized comparison so operators can
  assess a reported need without accepting it or inferring its historical cause.
  Unknown mismatch details never clear a blocker. Recovery is unchanged:
  reconcile ownership, repair availability and resume the frozen request, or
  preserve unfinished work through supported recovery before a new run with
  changed selection or declarations. It grants no credit, private-report
  retrieval or authority override.

## 2026-11-19

- **Polishing unfinished repairs keep explicit ownership.** Independent/combined
  read-only recovery may establish current repair need without inventing a past
  disposition. Explicit resume or the narrowly eligible existing budget grant
  journals one new repair against verified bindings. Original blockers, historical
  uncertainty, consumed attempts and pending once-only charges survive; migration
  grants no writes. Lazy resolution and runner-owned handoff retain their gates.
  Runner cold-continuation regressions and related marker repairs remain pending.

- **Unfinished execution repairs require explicit continuation.** Read-only
  retired-turn recovery can report UNFINISHED without inventing dispositions.
  A distinct pause authorizes one new repair only through explicit resume or
  the narrowly eligible existing fix-budget grant. Checkpoint lineage, consumed
  attempts, pending once-only charges and original blockers survive interruption;
  migration grants no writes, and candidate/terminal gates retain their owners.
  Polishing continuation and the separate marker repairs remain pending scope.

- **Custom output admission requires enforceable roots.** Execution reconciles
  pending effects before checking every output against descriptor-owned backend
  policy. Canonical trailing `/` retains directory intent after normalization;
  absent slashless paths never silently become directories. Codex and Claude
  reject missing exact-file roots before new preparation or writable work,
  retaining their existing file and mount limits. Owned directory publication,
  startup and writable receipts, accepted results and budgets remain unchanged.
  Infeasible frozen selections require an authorized fresh run, without wider
  parent permissions or a new output-kind schema.

- **Clarification ownership freezes selected infrastructure.** Execution and
  polishing use configuration-resolved infrastructure and artifact paths for
  every transcript operation, including cold append and editor recovery. Their
  explicit state migrations retain exact legacy locations, pending permissions,
  receipts and consumed allowances, including preflight pauses. External
  transcripts reuse infrastructure exclusion and confined Runner effects, gain
  no target Git exemption or provider output authority, and retain any enclosing
  repository's ignored/untracked requirement. Task-owned pipelines stay unchanged.

- **Checkpoint publication retains reconciled progress.** Plan execution folds
  remaining check/fix correction cleanup and the accepted BLOCKED report into
  its environment pause after the role attempt reconciles content and charges
  the repair. A matching pending size assessment continues its durable
  checkpoint without republishing the reservation or consuming another attempt.
  Strict empty-transition rejection, existing state shapes, accepted effects
  and review gates remain unchanged. Historical initial causes remain UNKNOWN.

## 2026-11-18

- **Ownership refusals retain bounded future-discrimination evidence.** Platform
  raising sites now attach a closed versioned envelope with pre-cleanup parent
  flags, actual inspection consumption and distinct relayed supervisor branches.
  Existing budget checks supply samples without new inspection operations or
  relaxed retirement. Both adapters, Runner attempts, correlated recovery
  sidecars and CLI/MCP share the validator; state owns strict legacy reads and
  leased envelope-27 migration. Diagnostics preserve original-error precedence,
  frozen progress and consumed effects and grant no acceptance or recovery
  authority. Historical cause and Source-contract violation remain UNKNOWN;
  deployment proves no historical fix or reproduction. Exact Source/Installed
  real-supervisor acceptance remains separately operator-owned after commit.

- **Execution append recovery binds retained finalized infrastructure.** A
  terminal product decision can retain finalization evidence while suspending to
  implementation. Append inspection now measures that inventory together with
  established infrastructure, including ignored additions absent from ordinary
  snapshots, before replay and editor authority. It reuses the existing composed
  fingerprint owner and strict state shape; drift retains intent and accounting
  instead of rebinding recovery to newly observed bytes.

- **Sibling append readback drift retains a durable rejection.** Audit,
  plan authoring and execution now persist their existing input-change blocker
  when the real service returns bytes that disagree with the journaled result.
  A generic workflow error previously retained replayable intent. Rejection
  now retains that proof and unsettled work without granting replay or editor
  authority, including after reconstruction, matching-byte restoration and
  verification-only stops. Existing strict state shapes and failure owners stay
  unchanged.

## 2026-11-17

- **Terminal review credits Runner's serial trusted-check order.** Plan
  execution and polishing already execute one finalization's selected trusted
  checks one at a time in inventory order after Worker returns, each attempt
  retiring before the next, and persist no partial record when a pass stops.
  The procedure-order instructions still said that array order proves no
  execution sequence, without exception. Terminal roles therefore rejected the
  order of Runner entries as unproven, and identical successful reruns consumed
  the bounded evidence-rejection allowance until the run paused. The owning
  instructions and documents now state that serial guarantee: within one
  persisted record, entries with Runner-owned `executor` `runner` establish
  their relative order after that `FINALIZE` turn's agent-owned work.
  Agent-owned and legacy entries establish no Runner order. Terminal roles may
  not reject evidence solely for missing telemetry or for that established
  order. Insufficient proof of a mandatory sequence is never approved and keeps
  the bounded evidence-rejection stop. A proven, uncorrectable violation keeps
  the `VALIDATION_POLICY_BLOCKED` route. No witness, field, schema, outcome,
  state version or setting is added, and no allowance is refunded.
  Already-stopped runs need no migration. After operator-owned activation, a
  run paused as `finalization_evidence_rejected` may continue through the
  existing explicit null retry or unchanged independent-mode overrides. The
  retry grants exactly one attempt that reruns complete finalization without
  reusing the rejected evidence. Terminal runs stay closed, policy pauses
  accept no retry or override, and other pauses keep their own recovery.
  Processes pinned to an older payload keep the old prompts until restarted.

- **Candidate corrections bind live validation infrastructure.** In polishing
  and plan execution, candidate-review and candidate clean-confirmation
  corrections now bind the Runner's live inspection of the established
  validation inventory. Candidate review already recorded that live value, but
  persisted state also required it to equal the established fingerprint. An
  authorized infrastructure edit therefore turned the first invalid candidate
  Reviewer result into an internal failure, and an accepted terminal
  validation change broke the final transition while the consumed correction
  was retained. Lazy and combined clean-confirmation corrections bound the
  stale established value, so polishing discarded a valid unchanged
  correction and plan execution missed infrastructure drift around the
  correction. The persisted equality is removed and one pre-turn live
  inspection drives the clean-confirmation scope and both of its drift checks.
  An accepted validation change keeps consumed markers valid; drift still
  invalidates through the existing routes. Persisted shapes, versions,
  allowances and authority are unchanged, and no allowance is refunded.

- **Claude's sandbox descriptors stay outside commands.** Claude Code 2.1.326
  passes bubblewrap `--sync-fd` and `--info-fd` sockets: it awaits the end of
  one and reads the first `child-pid` record from the other, keeping its
  write-denied placeholders until the sandbox has ended. The shared projection
  rejected both as unsupported arguments, so every sandboxed command from that
  version failed under both isolation policies. Forwarding them unchanged would
  leave the end socket open in the fallback's PID-1 command, and a
  descriptor's own metadata cannot prove its peer. The projection accepts each
  option once,
  only for an inherited unnamed, connected Unix stream socket distinct from
  standard I/O and the other role. Socket shape alone cannot show ownership, so
  both roles must arrive together as the launcher's only inherited sockets
  beyond standard I/O, with no runtime control channel. The kernel socket table
  read through `ss` must show the nearest ancestor holding either peer holding
  both, carrying the invocation's private shell proof, and matching the pinned
  configured executable, or both the shebang interpreter executable and script
  in its first argument. A foreign executable naming the script or a script
  path passed as eval data cannot authenticate the process. An
  interpreter or inherited environment alone cannot authenticate an enclosing
  supervisor's control peers through a relay. Claude's distinct producer slots also bind the end and
  info roles. Both launchers keep the
  end descriptor until bubblewrap has exited and pass only the info descriptor,
  after the seccomp filter and bind descriptors, for bubblewrap to write and
  close before the command starts. Command authority is unchanged and receipts
  already bind the CLI version, so policy identities, persisted state and
  versions are unchanged; adopting another CLI version still requires a fresh
  run. Real native acceptance on the current CLI remains operator-owned.

- **Declared-directory writes need no workspace grant.** Claude prepares a
  declared directory read-only, and the authenticated launchers take write
  authority only from validated declared outputs at the exact read-only
  reservation. The projection still applied the Git workspace-write proof to
  directories, so a correct directory program was rejected unless it also
  carried a redundant whole-workspace bind; a fast fixture always added that
  bind and hid the defect. The grant-plus-reservation proof now applies only to
  Git workspaces. Directory writes and native commands require the reservation,
  and a whole-workspace bind still grants nothing. This corrects a modeled
  Source rejection only; attributing any native failure to it needs the
  operator's real-CLI old/new differential. The authorized meaning, policy
  identity, directory receipts, persisted state and versions are unchanged, so
  paused runs resume only under existing compatibility rules.

- **Both custom pipelines persist bounded directory baselines.** Custom
  authoring and execution previously saved every captured entry, so ordinary
  large workspaces failed preflight on the generic state array limit. Authoring
  now saves the read-only compact baseline; execution saves an
  output-partitioned projection whose per-root partition evidence is used only
  for exact output preparation, while output allowances, receipts and
  fingerprints stay with complete transient snapshots. Capture and generic
  limits are unchanged. Legacy runs keep their full representation and exact
  comparisons behind an explicit capacity stop instead of an internal failure.

- **Identity baselines use the commit executors' isolated environment.** The
  Git capability now owns the environment-isolation rule shared by snapshot
  identity queries and both provider local-commit executors. The baseline,
  preflight, authorization and post-commit verification must describe the
  identity the effect actually uses, so ambient author, committer, `EMAIL` and
  configuration-source overrides no longer satisfy availability or enter
  fingerprints. Other Git queries keep their environment. Hosts without such
  overrides keep byte-identical fingerprints; legacy evidence captured under
  them fails closed through the existing guards without migration, rebinding,
  allowance renewal or history rewriting.

- **Polishing gates new-file whitespace before Runner handoff.** Finalization
  proves staging-independent whitespace hygiene for tracked changes and new
  files, including unborn indexed content, through a read-only Git inspection
  bound to unchanged controls, content and index. Detecting the defect before
  any index effect keeps content repair in the ordinary finding loop with
  renewed convergence in every mode. The handoff repeats the check before
  staging; a pre-add or late staged rejection is terminal because `HANDOFF`
  recovery is inspection-only and must never reset, restage or replay effects.
  Legacy failure histories and durable versions remain unchanged.

## 2026-11-16

- **Staging compares compatible content representations.** Handoff and consumed
  commit verification share a stat-independent proof, retaining exact equality
  and allowing only isolated SHA-1 explicit native text conversion for unequal
  regular files. Complete structure and hidden-path checks precede acceptance.
  External scratch separation is proved before allocation, including common Git
  controls, and discovery/configuration isolation prevents helper execution.
  Automatic/ambiguous text, filters/LFS, ident and encoding remain unsupported
  for unequal bytes. Verification-only recovery, consumed authority and durable
  formats stay unchanged; historical foreign failures are not auto-recovered.

- **Codex refuses unsupported existing-file output grants.** The named-profile
  route rejects regular-file and dotfile write roots before preparation or native
  work, retaining exact directory and read-only declarations without parent grants
  or backend substitution. A small optional descriptor readiness hook covers
  eventual active writers, including initially read-only custom Workers; current
  shapes are rechecked outside cached approval. Frozen receipts, recovery,
  accepted results and consumed authority remain unchanged. The reported native
  0.167.2 setup failure establishes no blanket version range. Deterministic
  regressions and a separate explicitly enabled source/private-candidate native
  acceptance script keep mocked policy proof distinct from operator acceptance.

- **Runner handoff never executes workspace hooks.** Polishing handoff staging
  and direct Git inspection use a fixed invocation-only hook override. Ignored
  hook bytes are outside accepted content, so they cannot safely gain Runner
  execution authority. Shared Git defaults, configuration, provider isolation
  and authorized commit-hook behavior remain unchanged. Intent-before-effect
  ordering, exact content/control/index proof, verification-only completed
  recovery and fail-closed partial effects retain their existing contracts and
  durable formats. Harmless fixture receipts and a forwarding Git recorder
  cover isolation and recovery without probing hooks in real projects.

- **Staged failure retains its consumed commit authority.** Git verification
  recognizes unchanged HEAD with exact authorized full staging as a missing
  commit, distinguishing it from an untouched index through bounded effect
  evidence. Complete content/mode and semantic-index proof keeps incomplete or
  hidden effects rejected. Execution preserves staged work and original bindings
  in `commit_failed`; resume verifies without readiness, restaging or commit
  replay. Staging contradicting pre-executor refusal proof cannot retire the
  authorization. Existing successful-commit checks, nested-Git protections and
  durable versions remain unchanged; historical rejected pauses gain no
  automatic recovery claim.

- **Historical validation truth has a satisfiable disposition.** Both coding
  pipelines preserve proven noncompliance while allowing authorized containment
  to close its ongoing blocker without cosmetic edits, early acceptance credit
  or later-only checks behind a candidate gate. Explicit irrecoverability instead
  produces a narrowly evidenced `VALIDATION_POLICY_BLOCKED` Worker stop, durably
  paused before gate acceptance or trusted execution, with no waiver by retry or
  override. Accepted work summaries and finding reports remain bounded
  durable context through containment, content repairs, continued requests and
  reconstruction; clearing a blocker cannot erase its disclosure. Finalization
  summaries and normalized issue/check facts are retained before trusted execution
  replaces placeholders or blocks, including accepted blocked Worker reports.
  Later repairs invalidate check credit without losing historical truth; reported
  statuses grant no execution authority.
  Accepted FIX/DISPUTE reasons and evidence also survive unchanged containment,
  reconciled repairs and read-only
  restatement; otherwise a disclosure made only while resolving a finding would
  disappear. Accepted blocked implementation/polishing, check/fix and resolution
  reasons and evidence publish with their pause and survive retry and read-only
  restatement as history without keeping the former blocker active. Additive
  migrations preserve old records and consumed allowances without inventing
  historical reports.
  Terminal validation evidence is retained independently of findings and gate
  credit, including evidence rejection, content repair and clean confirmation.
  Common request composition keeps these facts available through continuation,
  reconstruction and validation migration without relying on a resolved summary.
  Reviewer reconsideration decisions and finding/stagnation Arbiter rationales
  likewise publish as bounded common context, so containment, dispute-history
  compaction and plan-step resets cannot erase adjudication-only disclosures.
  Product-decision pauses retain separate Arbiter rationales too; authorized
  answers and bootstrap re-entry cannot erase rationale-only disclosures or turn
  them into active ambiguity. Their active ledgers keep their existing independent
  ownership and budgets. Execution retains terminal plan-revision stagnation
  rationales too, without changing its new-plan/new-run requirement.
  Bootstrap and validation-migration arbitration retain their separate rationales
  with resolved acceptance, authorized product-decision pauses and execution's
  terminal plan-revision pauses. Otherwise a disclosure made only while
  establishing context or replacing provisional inventories would disappear.
  Closed checkpoint directions and nullable pre-step attribution preserve
  existing arbitration authority without granting gate credit.
  A lost history-publication acknowledgement propagates without stale replacement
  transitions; journal recovery preserves the accepted report and checkpoint
  without replaying work or renewing consumed allowances.
  The prior instruction composition established a semantic conflict between
  mandatory reporting and actionable finding closure; an occurrence report with
  unknown command/transcript establishes neither deterministic deadlock nor
  model compliance. Model-free fixtures prove request delivery, strict result
  handling and recovery, not a universal provider behavior. No old run is repaired
  or resumed automatically.

- **Git observation rejects nested repositories without executing them.** A
  changed directory no longer triggers host-side Git under content-selected
  configuration. Status/diff suppress nested worktree inspection while literal
  HEAD/index checks independently reject gitlinks, even when unchanged, deleted
  or allowed. Descriptor-anchored metadata checks reject embedded controls and
  bare layouts and detect substitution without interpreting nested configuration.
  This deliberately narrows Git-content compatibility instead of hiding content
  changes or trusting an earlier absence scan. Ordinary content, confined
  replacements and staging-independent hashes remain supported; filesystem
  control discovery and read-only directory workflows retain their Git-independent
  contract. Durable shapes and supported fingerprints need no migration;
  historical provenance and consumed effects grant no new acceptance or replay.

## 2026-11-15

- **Finalization inventory order preserves execution ownership.** Bootstrap
  discovers known supplemental validators early; Worker amendments retain exact
  checks while preserving project-defined first, final and relative order.
  Both terminal roles assess the complete inventory against actual selected
  guidance and mandatory references, since passing checks alone cannot establish
  procedural compliance. The canonical validation reference places supplemental
  checks before the final HEAD-relative check in inventory and ordered evidence,
  without changing the frozen entry. This is not a global physical timeline:
  Worker returns reserved `NOT_RUN` entries and Runner later replaces them in
  place under unchanged-content/infrastructure guards. No later Worker phase is
  needed. Separately explicit physical sequencing remains binding and blocks
  when incompatible with existing ownership and checkpoints. Current-inventory
  reordering never rewrites original discovery or future assignments.
  Existing bounded evidence recovery can correct ordering without content edits.
  Stronger prompt delivery neither guarantees compliance nor repairs old runs;
  deterministic inventories, bindings, budgets and permissions remain unchanged.

- **Runner owns implementation authorship by default.** The discoverable
  [delegation skill](.agents/skills/delegation/SKILL.md) separates implementation
  from operator requirements, read-only investigation, supervision and already
  authorized operations. Unavoidable authorized manual edits require Runner
  polishing and independent whole-change review. Task-scoped combined roles,
  the authorized Sol-primary fallback and user-controlled Fable/Sol audit
  selection preserve explicit task choices and independent defaults. Repair
  triage, isolated audits, separate operator receipts and immediate authorized
  readiness notifications preserve existing permission boundaries. Integration
  follows current target contracts, including foreground execution and the
  phase-owned finalization evidence and mandatory-reference rules, rather than
  replacing newer instructions with a reviewed candidate's older tree.

- **Finalization roles receive the evidence domain and mandatory reading route.**
  Both coding pipelines deliver the frozen guidance decision with validation
  tuples and explain Runner-owned persisted fields and the existing selected-file
  composition. A raw all-path digest difference alone cannot reject correctly
  bound evidence; independent semantic review and actual drift rejection remain
  mandatory. Bootstrap and finalization require the selected entry's mandatory
  repository references under existing read authority, including command and
  gate owners in ordinary validation infrastructure. No hashing, schemas,
  permissions or recovery allowances change.

## 2026-11-14

- **Claude tool work stays in the foreground.** Launches force
  `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1` in both the isolated environment and
  inline settings, defeating conflicting caller and ordinary user/project
  values without editing settings. This keeps required effects ahead of the
  result while retaining native managed-policy precedence and strict stream
  rejection. Unfinished or timed-out checks cannot pass finalization. Fresh
  `claude-isolation-v6` and `claude-command-boundary-v13` identities bind the
  complete policy, including private startup cwd and forced cwd retention;
  older receipts and budgets remain unchanged, so adoption requires a fresh run.
  A separate installed-CLI differential gates a background effect on an owned
  FIFO until the first result, then requires the late effect and rejected
  traffic; repaired turns complete effects first. It retains the newer
  source-shaped cwd proof, verifies retirement before cleanup, and leaves
  enabled native acceptance with the supervising operator after handoff and
  commit. Neither fixture attributes historical failures.

- **Claude post-result diagnostics identify the record family.** The generic
  rejection hid whether assistant, user, or stream-event traffic followed the
  result. The parser now reports a closed class for each family without reading
  rejected payloads or exposing native records. Session guards, first-violation
  precedence, terminal behavior and commit-executor proof remain unchanged. The
  old generic class stays registered so saved diagnoses and recovery remain valid.

- **Claude retains its private native cwd between sandboxed commands.** A
  read-only audit acquired an empty mode-0700 `.claude/.cc-writes` in its
  source; the original creating process remains unknown. The qualified
  installed-CLI differential reproduced staging after `pwd`, source `Read`,
  and another `pwd` in both linked-skills and sparse controls, while a lone
  command left the source unchanged. Claude adopts the projected Bash cwd
  inside its declared workspace root, then prepares later commands there.
  The earlier hypothesis that `--add-dir` alone creates staging was falsified;
  removing the declared workspace is not the repair. Launches now force the
  documented `CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR=1` in both process and
  settings environments, keeping staging in private native storage while
  preserving source Read, Bash workspace execution and existing isolation.
  No source placeholder, ignore exception, baseline rebinding or cleanup
  hides drift. Fresh `claude-isolation-v5` and `claude-command-boundary-v12`
  receipts bind the complete policy; incompatible historical receipts remain
  rejected without renewal. Final integrated-source native acceptance remains
  a separate operator gate before installation.

- **Capability reports carry structured provenance.** Producer instructions
  already assigned reports to the ordinary Worker `FINALIZE` or the selected
  trusted executor, but a report could not say which executor it described. A
  restriction seen only through a read-only turn's access, such as an
  unwritable location outside the workspace, therefore had nowhere to go except
  a need row that reconciliation must keep and admission then enforced against
  the writable executor. Plan-execution and polishing reports now carry a
  closed `basis`; only `assigned-executor` rows and legacy basis-less saved rows
  become requirements, while `read-only-turn` rows stay saved and reviewable.
  Forcing empty reports, parsing prose, discarding observations, editing frozen
  reports or relaxing admission were rejected because each either hides real
  evidence or trusts unstructured text. Because a provider cannot repeat an
  inherited basis-less row byte for byte, plan execution replaces its exact
  `assigned-executor` copy with the saved bytes before the unchanged
  deep-equality preservation checks, so resumed revision and catalog work keeps
  legacy evidence without renewing correction allowances. Polishing state
  version 21 and plan-execution state version 40 are identity migrations that
  keep saved reports, unfinished catalogs and their admission unchanged.

- **Persisted audit baselines are bounded projections.** After deferred
  capture and both provider-policy records, an audit's first CLARIFY transition
  persisted the complete directory snapshot as its baseline. Snapshots include
  every protected control entry, so a Git checkout whose object store held more
  than 10,000 files exceeded the state collection limit; every normal, MCP or
  CLI continuation then failed at `checkpoint-continuation` and left the run
  idle at CLARIFY. New baselines keep scope, fingerprints and the frozen source
  selection but replace per-entry evidence with a count and an ordered-entry
  digest that drift guards recompute over the same filtered entries. State
  limits stay unchanged and protected control paths stay in every guard,
  because relaxing either would trade the defect for unbounded state or blind
  drift checks. Audit state version 9 makes older runtimes refuse compact
  baselines as skew; legacy full baselines keep their exact comparison.

- **Claude private storage leaves room for bridge sockets.** New Claude
  allocations used the runner's ambient temporary directory, beneath which the
  provider `TMPDIR` adds 66 bytes for a four-digit UID. Below the nested
  private test root that `TMPDIR` alone is 106 bytes, while Claude's shortest
  bridge socket path needs 119 bytes against 108 bytes of Linux socket-path
  capacity including the terminator, so corrected turns failed although
  readiness probes, which never run the bridge, passed. Following Codex's fixed
  storage parent, new allocations now live beneath canonical `/tmp`, and turn
  launchers admit empty-directory masks only beneath the allocation's private
  temporary directory. Recorded roots, including earlier ambient ones, still
  recover and clean up; no legacy run is revived. The defect predates the Linux
  platform extraction, which did not touch this path.

- **Linux process mechanisms move behind a root platform boundary.** Process
  facts and the owned-process supervisor lived in the agents capability
  although state, Runner, MCP, trusted validation and update consumed them
  directly. Planned on 2026-11-13, the current modules now move unchanged into
  `src/platform/`, whose static index selects the only implementation, Linux,
  and is the lowest root capability. Every consumer imports that index, so one
  active-process registry remains and the agents index no longer re-exports
  the primitives. Other hosts keep the existing per-capability fail-closed
  results; no other operating system is claimed. Durable records, error codes,
  budgets and recovery are unchanged, and provider native sandboxes, update
  candidate isolation and the standard-library bootstrap keep their owners.

- **Polishing restates invalid finding-resolution reports read-only.** A
  rejected finding-resolution reason terminally failed a polishing run after
  its writable work was already done. The rejected value and its historical
  cause remain unknown. The demonstrated defects were an undiscoverable reason
  rule, a rejection without a field diagnostic, and no safe way to recover the
  report. The reason rule and positional diagnostics landed first. State
  version 20 now reserves each original independent or combined resolution
  turn in a strict checkpoint. Its reconciled effects, approval invalidation
  and single fix charge publish before the report is settled. An invalid, lost
  or interrupted report gets one fresh, durably consumed read-only restatement
  that may not edit, validate or invent dispositions. Exhaustion and blocked
  restatements stop with an explicit null retry for exactly one further
  read-only attempt. Writable work is never replayed and no allowance is
  renewed. Lazy mode, legacy checkpoints and historical `FAILED` and `DONE`
  runs keep their existing contracts, and every convergence, review,
  finalization and handoff gate is unchanged.

## 2026-11-13

- **Validation ownership separates development work from reserved checks.**
  Both coding prompt modules bound reserved validation under a catalogue of
  historical workarounds that included repeating a subset, while also allowing
  authorized development inspection and focused tests, and review and
  adjudication had no way to tell overlapping source work from actual reserved
  execution or from evidence too thin to decide. One principle now classifies
  work by its actual purpose, scope and evidence against explicit task
  authority, never by its label. Executing a reserved check, its full
  equivalent or an explicitly reserved subset is reserved work; permitted
  source inspection and focused tests stay development evidence even when they
  overlap, never complete the reserved check and never replace it. Reviews
  report only shown early execution or a claimed coverage substitution, never
  confirm a violation from overlap or undecidable evidence, and adjudication
  decides each finding by its allegation. The change is semantic only:
  schemas, state, settings, permissions, validators, budgets and exception
  settings are unchanged, and the full `FINALIZE` gates still run under their
  owners. No code defect was demonstrated, and the historical whitespace claim
  that prompted the review remains unknown.

- **Source-boundary checks discover workspaces from the root manifest.** The
  boundary tests treated every directory under `packages/` and `pipelines/` as
  a workspace, so an undeclared hidden operational directory without `src/`
  failed the checks while npm ignored it. The helper now matches the root
  `package.json` `workspaces` patterns with native `fs.glob`, returning sorted
  repository-relative directories. Wildcards skip hidden entries as npm does,
  and an explicitly declared hidden workspace is still discovered and checked.
  The source, index and dependency-direction assertions are unchanged, and
  no name filter, ignore rule or dependency was added.

- **Polishing keeps the latest accepted check/fix summary.** Accepted
  `CHECK_AND_FIX` results were validated but their summaries were discarded,
  so clean confirmation, review and reconstructed requests kept receiving the
  original polishing summary even after a corrected report. Both accepted
  changed and unchanged transitions now store the result summary in the
  existing `polishSummary` field after status and mutation validation. Invalid,
  blocked and product-decision results leave it unchanged, and a summary-only
  correction is neither a content change nor approval. State shape, budgets,
  fingerprints and gates are unchanged.

## 2026-11-12

- **Candidate-review rejections name their violated field and constraint.**
  Candidate review and lazy or combined `CLEAN_CONFIRM` rejected accepted
  statuses with findings, `FINDINGS` without findings, inactive decision
  fields and several finding and product-decision violations without an
  identity, so correction prompts and repeated-invalid pauses showed only
  `result`/`semantic-contract`. In both coding pipelines, each first violation
  now carries a source-defined identity built from fixed schema field names
  and `findings[i]` positions through the existing output-error helpers and
  correction ledgers. Terminal review shares the finding normalization, so its
  finding violations carry the same identities instead of a generic
  fallback. Two constraint names are new: `empty-when-clean` and
  `review-finding-id`. Validity, check order, budgets, guards, prompts, schemas
  and state versions are unchanged, and old generic records stay readable. The
  cause of the historically rejected results remains unknown.

- **Explicit check ownership binds validation work in every coding turn.**
  Pre-finalization writable turns were told only to leave the inventory and
  selected Runner-trusted commands alone. No rule bound operator-reserved
  validation work given another label, such as development checks, a
  temporary copy, a repeated subset or a predecessor comparison. Terminal
  confirmation already rejected claims that post-completion acceptance ran,
  but candidate review, self-review and adjudication had no work-based
  ownership guidance. One owned rule per coding pipeline now reaches
  implementation or polishing, check-and-fix, finding resolution, candidate,
  self and terminal review, dispute reconsideration and arbitration through
  their existing composition, continuation and correction routes. Writable
  turns neither run nor claim such work, while authorized development tests
  stay allowed; reviews report early-execution claims even when final
  acceptance is left pending, and relabeling cannot withdraw that finding. The
  fix is semantic only: schemas, state, settings, permissions, validators and
  budgets are unchanged. Whether the reported execution actually happened
  remains unknown, and no deterministic defect was proved.

- **Agent instructions follow a concise ownership convention.** A new
  `instruction-authoring` skill governs role prompts, agent-governing
  instructions and skills: each rule must change a concrete decision or
  contract, a general obligation is stated once at its narrowest owner and
  composed into every actual consumer route, conditional detail stays
  progressive but discoverable, and meaning is compared before and after so no
  real constraint is dropped to save lines. Prompt prose is described as
  semantic guidance, not enforcement. The documentation map, change gate and
  `skill-authoring` route to it. `test-authoring` also adopted general rules
  from an external test-authoring guide: valid sanitized nested fixtures,
  cleanup before release-checking boundaries, integration-caller tracing,
  honest interrupted-run reporting and mandatory gates without repeated
  expensive runs. Its Node 24 `node:test` policy, whole fast-gate budget,
  slow-tier and opt-in smoke rules were kept; nothing project-specific was
  imported.

- **Coding pipelines separate pipeline checks from operator acceptance.** A
  polishing task explicitly assigned three ordinary pipeline commands and,
  separately, seventeen checks to the supervising operator after `DONE`. One
  bootstrap role promoted all seventeen into its required checks. Polishing
  and plan-execution prompts asked for every required check and the complete
  finalization procedure but never said whose check it was or when it ran.
  Accepted role inventories merge additively, and reconciliation and
  arbitration resolve summaries only, so a promoted check cannot be removed
  safely afterwards. Bootstrap, correction, validation migration, catalog
  correction, reconciliation, arbitration, finalization and terminal
  confirmation now tell each role to determine the owner and checkpoint first.
  Pipeline-owned checks include selected Runner-trusted commands; explicitly
  post-completion operator acceptance stays pending external work in the
  summaries and is never run, attested or claimed by `DONE`. The repair is a
  prompt contract only. Merging, trusted-command completeness, schemas, state,
  budgets, review gates and Git authority are unchanged, because the runner
  cannot and should not parse ownership from task prose. Detection stays
  semantic: a valid command that the roles misclassify can still be accepted,
  executed and pass unless a role reports the violation. The original run
  paused before its summary was resolved or an inventory accepted, so whether
  its resolver would have completed is unknown. No deterministic engine
  defect was proven, and the original task was not rerun. Fake-agent
  regressions prove instruction delivery and the unchanged runner guarantees,
  not real-model compliance.

## 2026-11-11

- **Reviewed handoffs have standing local commit and installation approval.**
  After successful Runner finalization and review cover the entire unchanged
  staged change set, the supervising operator may create the local commit
  without another confirmation, including after `polishing`. The user has also
  authorized global installation of verified fixes after their checks and local
  commit. These are separate operator actions; pipeline permissions, the
  uncommitted polishing handoff, user configuration, durable runs and the remote
  write prohibition remain unchanged. `AGENTS.md` owns this standing authorization.

- **Claude authorizes workspace Bash through the proved sandbox.** Git
  workspace-write turns disabled sandbox auto-allow under shell classification.
  Claude 2.1.322 still admitted native read-only inspection and the filesystem
  commands of its accept-edits fast path, but other ordinary work such as
  script-driven content changes needed a classifier verdict. Pre-ask
  refusals emit best-effort permission events, while headless ask-path
  refusals surface only in the final denial batch. Blanket Git-subcommand
  rules matched each subcommand by prefix before sandbox auto-allow and
  rejected inspection such as the current branch or remotes without a closed
  reason code. They were never the authority boundary: the proved sandbox
  already denies Git metadata, outside writes, network, sockets and
  credentials. Separately, the root-relative `Edit(/.git)` rules
  resolved against the native startup directory, so file tools had no
  workspace Git-metadata denial. Workspace-write now shares the autonomous
  Bash envelope, file-tool denials name each resolved absolute protected
  directory, and a protected path with rule, glob or control characters fails
  before launch. Declared-directory turns keep their Git-subcommand denials. The
  native and fallback access proofs now require compound Git inspection to
  succeed and index, branch, tag, remote, configuration, identity-bearing commit
  and push mutations to fail under every access. A model-free installed-CLI
  suite reproduces both defects through the real adapter and launcher. This
  native-platform acceptance runs only when explicitly enabled on the host,
  because the Runner-trusted outer isolation cannot supply its nested sandbox.
  The ordinary slow gate skips it, so a separate enabled host run is required
  before installation for Claude permission, access-proof or policy-identity
  changes in addition to the complete slow gate; an ordinary slow pass never
  establishes native acceptance. The policy identity changes for every access,
  so receipts pinned under the prior policy fail closed without migration.
  Denial classification is unchanged, and no historical refusal is attributed
  to either defect.

- **Claude retains matched native permission refusal reasons.** Claude 2.1.322
  emits a best-effort `system/permission_denied` event whose closed
  `decision_reason_code` names a reason a host can act on, but the stream
  ignored it, so a denied operation's matched reason was lost. The stream now
  keeps only the tool name and a recognized code per `tool_use_id`, never free
  text, and answers lookups only after the stream ends with no protocol
  violation, identity uncertainty, or session or lineage mismatch. A batch
  becomes the terminal `permission_reason_<code>` class only when every denial
  has a valid unique id and every non-safe Bash denial has the same matched
  code; otherwise the operation classes stand. The class replaces unclassified
  Bash and outranks the required-check label, never an unexposed or malformed
  entry, and adds no retry, approval or backend change. It claims no operation,
  legitimacy, policy fault or historical command; the reported historical
  refusal stays unattributed, and older records are not read as reasonless.

- **Claude labels denials of exact required-check commands.** A denied project
  check, such as a documentation check, could only be reported as
  `permission_bash_unclassified` because the adapter never received the
  Runner-persisted inventory that identifies it. Polishing and plan-execution
  role requests now carry the established inventory commands in a bounded,
  diagnostic-only `requiredCheckCommands` field of at most 512 entries, the
  aggregate validation capacity, so two disjoint maximum role inventories are not
  truncated. The field reaches no prompt, native argument, setting or record.
  A non-safe Bash denial exactly equal to one of those commands becomes the
  terminal `permission_bash_required_check`; whitespace, quoting, wrapper and
  compound variants stay unclassified. Unexposed, unclassified Bash and malformed
  entries keep precedence, and a safe entry beside it never makes it
  recoverable. The class names only the inventory match and claims no
  harmlessness, authorization, policy fault, executed effect or historical
  command. Older `permission_bash_unclassified` records keep their meaning.

- **Claude safe Bash inspections match only exact single commands.** A
  model-free reproduction through `adapter.run` showed that the safe-inspection
  allowlist joined tokens with a general whitespace class, so a newline compound
  such as `git status` followed by `--short` on a second line was reported as a
  recoverable `permission_capability`. Every form now requires exactly one space
  between tokens, so tab, newline, repeated or trailing whitespace and compounds
  are terminal `permission_bash_unclassified`. The allowlist also lacked the
  `HEAD`-relative `git diff --check HEAD` content check that in-pipeline
  validation inventories use; that one form is added without other revisions,
  paths or output options. Aggregation, precedence, recovery and native
  permissions are unchanged. Existing `permission_capability` and
  `permission_bash_unclassified` records keep their original meaning and
  disposition, and this mismatch does not identify the command behind any
  historical refusal, which stays unknown.

## 2026-11-10

- **A settled operator pause can be canceled.** A model-free reproduction
  showed that after a pause was reconciled and its lease released, a fresh
  immediate cancellation at the exact current revision failed with
  `ERR_STOP_PENDING`, because stop acceptance rejected every request over an
  effective `operator_paused` checkpoint before distinguishing its kind. That
  guard now rejects only repeated pauses. The accepted cancellation journals the
  settled checkpoint while the run keeps its preserved pause, and the
  plan-authoring, plan-execution, polishing and init validators accept exactly
  that pending cancellation over a quiescent `WAITING_FOR_USER` checkpoint.
  Runner reconciliation restores the underlying checkpoint before simulated
  continuation, so settlement wraps its blocker, input authorization and
  active-turn marker once as `operator_canceled`. Stale revisions, including the
  old pause's inspected revision, terminal permanence, deferred-timing
  eligibility, original receipt replay, normal pause resume and its strict
  provider-policy probes are unchanged; cancellation runs no provider probe or
  turn.

- **Claude restricted-host shells keep their private temporary bookkeeping.**
  A model-free real-bubblewrap reproduction confirmed that Claude's shell
  exports a literal TMPDIR and writes its cwd receipt beneath the turn's private
  temporary directory: the native launcher completed that round trip, while the
  restricted-host launcher discarded Claude's self-bind behind its private
  tmpfs mounts, so the command exited 23 and left no receipt. The launcher now
  retains only an existing same-path bind strictly inside that canonical
  owner-only directory, in every access mode, when it is a canonical
  non-symlink directory owned by the current user that overlaps neither the
  workspace nor Git, and binds it through a pinned descriptor so later path
  substitution cannot redirect the mount; substituted, non-directory or
  otherwise unsafe targets fail closed and missing ones are still discarded. The revision becomes
  `claude-command-boundary-v11`, so older runner-boundary receipts cannot
  authorize it, while `claude-isolation-v4` is unchanged. Native policy, the
  tool-home projection and every other launcher rule are unchanged. Any
  relation to earlier permission denials or historical commands remains
  unknown.

- **Claude permission denials state only facts proven at the guard.** Every
  exposed Bash denial outside the narrow safe-inspection allowlist was labeled
  `permission_forbidden_operation`, although the guard proved only that it was
  ineligible for capability recovery, and an unexposed tool shared that label.
  The adapter now scans every structured denial and reports, independent of
  entry order, `permission_tool_unexposed`, `permission_bash_unclassified`,
  `permission_unclassified` or `permission_capability`, which remains the only
  recoverable class. The refusal and recovery policy, failure records, native
  permissions and commit gates are unchanged. Legacy forbidden-operation records
  stay registered, terminal and unreinterpreted. The historical tool, operation,
  refusal cause and legitimacy remain unknown.

- **Read-only contamination stops keep their changed snapshot domains.** The
  Git guard already reported finite changed domains, but polishing and plan
  execution stored only the code, so their pauses could not say what changed.
  The Git capability now owns the only label list and a total normalizer; both
  pipelines persist the normalized labels as an optional pause field when their
  safety facade classifies the cause, and the registry injects the normalizer
  into pause projections so status, wait and CLI show one bounded line or
  `unavailable`. Custom, directory, legacy and unknown causes stay unavailable
  without Git inspection. Snapshot comparisons, guards, pause reasons, clearing,
  recovery and state versions are unchanged. The historical changed domain and
  root cause remain unknown, and no guard or model mutation is claimed.

- **Claude protocol failures name the violated predicate.** Several Claude
  stream and adapter guards raised `ERR_CLAUDE_PROTOCOL` without a class, the
  stream merged distinct conditions into one flag, and the root boundary's
  generic message hid existing classes from direct CLI callers. Each guard now
  attaches a terminal `protocol_*` class from one private Claude table for the
  first predicate it proved violated, and the boundary message is composed only
  of fixed text, the validated code and the registered class. Unattributable
  origins stay unclassified. Parsing, acceptance, retry, cleanup, effect proof
  and persisted schemas are unchanged. The predicate and root cause of the
  historical generic finalization failure remain unknown.

## 2026-11-09

- **CLI runtime admission failures keep their stable code.** The public CLI
  catch collapsed every runtime-prefixed admission, activation-deferral,
  ownership, payload and reconciliation failure into one generic line, and a
  non-string error code replaced the original failure with a TypeError. A
  closed private map now echoes each recognized code with fixed conditional
  guidance; the generic admission code and unrecognized codes stay
  unattributed, and messages, causes and properties are never projected.
  Admission, activation, ownership, leases, persistence, exit status and
  original-failure precedence are unchanged. The code and root cause of the
  historical generic failures remain unknown.

- **Capability reports describe the assigned executor, not the discovery turn.**
  Coding bootstrap and validation-migration guidance previously offered
  `sourceProjection` for any command writing beside its source without naming
  who runs it, so a read-only discovery or Reviewer turn could mistake its own
  restrictions for a command need. Needs and blockers now describe the ordinary
  Worker `FINALIZE` turn under its existing workspace-write access or the
  Runner-trusted executor of a selected command. Ordinary safe Worker output
  needs no report; projection remains separate frozen trusted authority, and
  genuine command-specific blockers still require evidence. Admission, schemas,
  persistence, saved reports, counters and frozen authority are unchanged. This
  repairs no external run and does not prove how any historical model
  interpreted its input.

- **Codex readiness discloses its enforced Git inspection allowlist.** The
  local-commit readiness prompt said only not to mutate Git state, while the
  adapter refuses every Git subcommand outside a stricter read-only allowlist,
  including read-only `config` and `branch` forms. The prompt now derives that
  vocabulary from the enforced set and names the `git var` identity queries,
  and the git-operation refusal carries a fixed actionable message. The
  allowlist, lexical classification, schema, diagnostic classes and retry
  authority are unchanged. The historical rejected command and its native
  cause remain unknown.

## 2026-11-08

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-08).

## 2026-11-07

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-07).

## 2026-11-06

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-06).

## 2026-11-05

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-05).

## 2026-11-04

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-04).

## 2026-11-03

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-03).

## 2026-11-02

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-02).

## 2026-11-01

See [the decision entry](docs/DECISION_HISTORY_2026-11.md#2026-11-01).

## 2026-10-31

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-31).

## 2026-10-30

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-30).

## 2026-10-29

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-29).

## 2026-10-28

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-28).

## 2026-10-27

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-27).

## 2026-10-26

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-26).

## 2026-10-25

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-25).

## 2026-10-24

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-24).

## 2026-10-23

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-23).

## 2026-10-22

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-22).

## 2026-10-21

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-21).

## 2026-10-20

See [the decision entry](docs/DECISION_HISTORY_2026-10.md#2026-10-20).

## 2026-09-30

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-30).

## 2026-09-29

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-29).

## 2026-09-28

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-28).

## 2026-09-27

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-27).

## 2026-09-26

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-26).

## 2026-09-25

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-25).

## 2026-09-24

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-24).

## 2026-09-20

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-20).

## 2026-09-17

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-17).

## 2026-09-16

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-16).

## 2026-09-15

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-15).

## 2026-09-14

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-14).

## 2026-09-13

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-13).

## 2026-09-12

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-12).

## 2026-09-05

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-05).

## 2026-09-04

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-04).

## 2026-09-03

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-03).

## 2026-09-02

See [the decision entry](docs/DECISION_HISTORY_2026-09.md#2026-09-02).

## 2026-08-27

See [the decision entry](docs/DECISION_HISTORY_2026-08.md#2026-08-27).

## 2026-08-18

See [the decision entry](docs/DECISION_HISTORY_2026-08.md#2026-08-18).

# Windows sealed queries

The [Git inspection contract](git-inspection.md#windows-repository-routing)
owns routing, literal-name policy, configuration precedence, parsing,
query selection, and proof. The adapter supplies drive parsing, native
joins, parents, containment and identity checks. Git still walks each
literal component with the held-directory operations before applying a dot
segment.

The adapter holds the canonical temp ancestry and checks that it is outside
the worktree, Git controls, and any supplied task directory by native path
and held identity. It creates an exclusive scratch directory with a
protected, owner-account DACL before copying any bytes. A private projection
session creates the root, subdirectories, and files relative to held parents
using NTFS exclusive creation and explicitly sets the account owner on each.
Each manifest identity comes from the same handle returned by creation. Bytes
are written on the original file handle in bounded chunks. A read handle
must match that identity before use. Ordinary filesystem inspection cannot
request these writes. Queries receive paths only for manifest entries.
The adapter binds the operator-verified x64 Git for Windows installation
using its 64-bit local-machine registration. An explicit executable must
identify that installation's `cmd/git.exe` redirector or its native
`ucrt64/bin/git.exe` image. The adapter holds the protected `ucrt64/bin`
directory and checks its ancestry against the same exclusions before
reading any image. It verifies ownership and checks the DACL of each held
stock image and its canonical ancestors for untrusted modification rights,
then repeats those checks through retirement. It preserves the UCRT64 relative
layout in the projection. The adapter reads the x64 PE import tables and
recursively selects required sibling images. The registered executable and
those imports can have multiple NTFS links after each held source and its
ancestors pass the protection proof. Held-handle reads require exact identity
and a positive, stable link count. The adapter verifies the projected digests
and rechecks the original held bytes after Job retirement. Live repository
inputs, projected copies, and diagnostic probe images each require one link.
System DLLs use the inbox loader and existing permissions.
The adapter refuses dependencies it cannot establish and leaves installation
and system ACLs intact.

The verified stock import manifest selects the seals for `libiconv-2.dll`,
`libintl-8.dll`, `libpcre2-8-0.dll`, and `libz-1.dll`. The projection
uses literal lowercase basenames and keeps installation spelling in source
bindings. Each seal's private launch entry binds exactly one projected image,
its parent identity and literal path, volume, file ID, creation time, and
single link. Missing, extra, duplicate, or mismatched bindings refuse launch.

The filesystem host creates each image relative to the held parent with zero
sharing and verifies `FILE_CREATED`. The final owner and protected DACL are
part of creation. The account receives read, execute, and `DELETE` for checked
cleanup. OWNER RIGHTS and the LPAC SID receive read and execute. OWNER RIGHTS
suppresses implicit owner `WRITE_DAC`. The filesystem host checks writer closure
and reopens the original object with `FILE_SHARE_READ`, proving its literal
name and default stream. Under the ordinary account each image must deny
separate data, attribute, EA, and security writes. The Job host verifies the
exact owner and DACL without rewriting it, rebinds the image under the
suspended LPAC token, and verifies the same write denials. It closes the
probes with checked results before custody. An unproved probe closure retains
scratch. The exclusive writers are never mapped or passed to the Job.

Before any selected image is created, the filesystem host arms extended NTFS
notifications for names and attributes on the held route and a names-only
watch on the volume. The root must pass the held trusted-owner and restricted
DACL proof. Nonrecursive watches in scratch cover the direct route children,
and a recursive watch covers the upper route. The volume watch requires one
original create for each image, bound to its file ID, literal name and parent.
Further names for any selected file ID and restored changes to watched route
entries refuse the query. Timestamp filters stay outside these watches.
Each nonrecursive watch requires a direct delete-on-close witness. The
recursive and volume watches require the DLL-parent witness with its exact
relative name and both IDs. Same-handle rearm, ordered record validation,
checked cancellation and drain, and verified witness absence follow the
Package watch mechanics.

After the custody reads, the original read record stays immutable. Immediately
before release, each held reader must still match ChangeTime and every other
shared field in that record. The filesystem host returns the frozen and
current shared observations for comparison before the adapter sends release.
The host retains its LastAccessTime and ChangeTime pair sampled at that point.
Only the post-Job `verify-next` sweep for a successfully resumed and verified
retired sole-member Job can use the timestamp exception. Each image's prehash
pair must match the pre-release pair or advance strictly in both timestamps.
After the same-handle digest and EOF reread, LastAccessTime may stay equal or
advance from prehash and ChangeTime must stay equal. The final pair must match
the accepted post-EOF pair exactly. The host and the separate JS proof decoder
both enforce this sequence. All other fields, the exact length and EOF, and
the complete digest match the frozen record. The held reader must still bind
the literal name, original identity, single link, default stream, owner and DACL.

The original readers and route watches survive readback and checked fencing.
The adapter withholds output until inputs, terminal bindings, fences, and
checked closure are verified. Installed stock images, projected `git.exe`
and unsealed images, repository inputs, Packages, user paths, and live
configuration keep their existing comparisons. The focused native case
exercises the original libiconv reader, exact packed Git output, the restored
route reparse refusal, and disposable content and DACL controls.

For each sealed query the Windows adapter creates a unique, per-user
AppContainer profile. An exclusive, protected NTFS custody file under
verified LocalAppData journals registration, creation authorization, the
suspended process generation and Job membership, retirement, and deletion.
The adapter flushes intent before each effect. Recovery rederives the SID and
settles interrupted registration with a prior-absence and no-launch record
after verifying that both registry trees and the package root are absent.
New histories use version 2 from registration intent. After registration the
third row either binds the filesystem host generation or records deletion
intent with a null binding. A never-bound profile can be deleted through the
original registry, NTFS and registration-time descendant handles after the
identity and witness checks. A reconnect can settle that deletion intent only
after verifying total absence. An intact pre-release profile without the
original handles retains custody.
The host journals prior absence, requires a successful registration with the
derived SID, and binds `Mappings\<package-SID>` and `Storage\<profile-name>`
under the same account. Each root has exactly one ordinary, empty `Children`
key. The mapping holds exactly `Moniker` and `DisplayName`, both matching the
profile name. The storage root has no values. The host retains all four keys,
verifies their native paths, and requires their last-write times to fall
within the registration window. It compares held and reopened bindings
through retirement. Links, replacements, additional descendants and SID-keyed
storage block custody. The mapping child uses the `profile-mapping` refusal
phase. The suspended token proves query and set access to the held name-keyed
storage with a noncreating open under impersonation. The shared registry
parent and foreign descendants remain subject to denial checks.

The host binds the named package root and the measured initial NTFS directory
inventory within the inclusive registration FILETIME window. The root contains
only `AC`, which contains `INetCache`, `INetCookies`, `INetHistory`, and `Temp`.
All are ordinary directories held by identity. The host opens the path
returned by the native API and checks its NTFS volume and file ID against the
held direct `AC` child. The suspended token's private filesystem probe uses
that child. It reports native open and handle-query failures with their
unsigned status and uses a separate phase for structural binding mismatches.
The shared file scan covers `LocalAppData\Packages` and every foreign
descendant. Before collection the custody host verifies the filesystem host's
PID, boot ID and creation FILETIME on the target process handle, flushes that
generation's binding and duplicates the original package handle into it.
The duplicate is non-inheritable and grants only attribute reads. It keeps
the original no-delete-sharing protection in force until filesystem host
exit, even if the custody exchange closes.
The adapter checks that the acknowledgement names the same generation. The
filesystem host checks the duplicate against the registered package and uses
a private parent-relative open with directory
observation rights and delete sharing for that one child. The opened path,
volume, file ID, directory kind, creation time and link count must match
before guards or listing. The scan excludes that child. The host opens foreign
files relative to held parents using read-attributes, read-control and synchronize
access, without file-data access or delete sharing. Those handles identify
the files even when applications have busy data handles. They supply no
proof that a rename or delete open would be denied.

Each inventory pass budgets at most 4,096 foreign entries and 640 KiB of
UTF-8 JSON for the relative names, including escapes and array framing.
The adapter charges entries from each page before retaining them or opening
descendants. The anchor host binds up to 16 children of one held parent in a
request. The complete ordered request is checked before the first open.
The host validates each opened kind and ID against the listing and the
parent's volume. The client validates the count, order, exact spellings,
observations and distinct anchor IDs before publishing any result. Traversal
preserves the original depth-first digest order independently of acquisition
order.

Listing requests carry at most eight parent-relative 4 KiB native pages.
Each continuation binds its cursor to the original parent. The held-handle
sweeps issue up to 16 package rechecks per slice. The 256 KiB anchor frame
bound applies in both directions. The separate 512 live-input and registry
limits still apply. The adapter serializes the complete sealed Job request
once, refusing before spawn if the line including its LF exceeds 2 MiB.
It sends the same bytes it counted.

A batch dispatch takes the remaining phase time subject to the 10-second
request cap and the 1.5-second native work slice. The host checks a monotonic
clock before each open, enumeration page and held-handle recheck. Package
opens complete without waiting for an oplock break. Directory enumeration
uses one asynchronous operation per cursor and waits only up to the
remaining slice time. The package client sends a cancellation byte on the
existing pipe before any later request. The host checks it between native
calls, during enumeration waits, and before publishing a successful slice.
The cursor owns a pending enumeration's buffer until observed completion
or checked cancellation and drain, including after a wait fault. While a
synchronous call is in the kernel, the host cannot observe the byte.
The client discards late results and gives the
exchange up to two seconds to settle. If it does not, the client requests
termination of that exact child and gives exit observation up to five more
seconds. The query close remains pending through that bounded wait. If exit
remains unproved, the client closes its pipe ends and releases its child
process reference. Cleanup requires checked session closure even if forced
termination proves exit.
Missing proof retains the affected custody. This bounds the caller's
retirement handling while a driver can still delay cancellation or exit.

A refused listing slice closes every cursor in the group before replying,
including when a later parent refuses after earlier parents produced pages.
Failed cursors leave the live listing set and stay in host custody for
checked teardown. Another verification may open a fresh cursor. The
adapter keeps the primary refusal, late native diagnostics and checked
retirement evidence distinct through projection teardown. A final close
with a native retirement failure returns its stage and status and cannot
authorize cleanup.

A held Packages handle supplies its system NT device path. The Job host
checks a SHA-256 digest over the root and ordered relative names, with
each raw UTF-16 string framed by its little-endian byte length. A reserved
NUL escape carries unpaired UTF-16 code units through JSON losslessly.
The host reopens the root through `\\?\GLOBALROOT` before and after the
token checks and matches the literal path, volume, file ID and ordinary
directory kind. Under the suspended
token's impersonation it proves that route by opening the bound private
`AC` directory on the same volume. The access probes use the verified
`\Device\…` root and exact relative names for Packages, and the bound
`\??\` drive route for shared files and live inputs. The x64 native open
layout carries the raw UTF-16 spelling with checked unsigned byte lengths,
including the 32,755-code-unit Package path limit.

Each `NtOpenFile` requests one tested right with full sharing,
`FILE_OPEN_REPARSE_POINT` and `FILE_COMPLETE_IF_OPLOCKED`. Separately
requesting each right exposes grants that the broader Win32 request could
mask. Handle-free `STATUS_ACCESS_DENIED` satisfies a required denial.
Only optional live-config probes also accept handle-free known absence.
Every returned handle requires checked closure before classification.
`STATUS_SUCCESS` and `STATUS_OPLOCK_BREAK_IN_PROGRESS` with a valid handle
prove a grant and cause a policy mismatch after closure, without file I/O.
Other statuses and inconsistent results cause bounded native refusals at
the owning stage. If closure is unproved, Runner refuses and retains query
custody pending verified retirement. Registry storage has separate checks.

Production stock Git queries have one directory exception. The 64-bit machine
registration and held protected-image ancestry identify the ordinary NTFS
`ucrt64/bin` directory. The adapter rejects overlap and aliases with stricter
routes and keeps the directory and its ancestors bound with unchanged owner
and DACL through retirement. Optional live configuration routes retain held
canonical components and replay exact name observations, including the first
absent component, before launch, before release and after retirement.
Under the suspended LPAC token, only an exact
`FILE_LIST_DIRECTORY` (`0x1`) grant is acceptable there. The Job host verifies
the granted handle's canonical path, volume and file ID before checking its
closure, even when readback fails. It requires separate handle-free denials
for masks `0x2`, `0x4`, `0x10`, `0x40`, `0x100`, `DELETE`, `WRITE_DAC` and
`WRITE_OWNER`. If identity readback and closure both fail, the launch refusal
preserves the readback failure and reports a separate close status. After
checked closure, unproved Job retirement still retains the stock proof status
alongside the retirement reason and supplies no retirement receipt.

The custody frame and query receipt bind the exact rights results to the
directory identity and suspended Job generation. They distinguish a verified,
closed list grant from an all-denied result. The adapter checks the frame
and rechecks the held directory before release. Missing or ambiguous binding,
failed proof or unproved closure prevents resume. The exception applies only
to the directory itself and leaves image files, live inputs, projected
content, Packages and shared paths under their existing checks. Node probes
and AppContainer controls carry neither stock field. The executable and its
selected imports still run from the private projection with system libraries
and the stock installation remains untouched.

Normal list-directory handles with no delete sharing pin the NTFS ancestry,
the exact Packages directory, and the bound private package root. The guard
reopens the held Packages directory and its held parent on separate
asynchronous handles and verifies their IDs, creation times, kinds and
literal final paths. Before authoritative collection, it establishes a
recursive NTFS `ReadDirectoryChangesExW` subscription on Packages and a
nonrecursive subscription on its parent. The parent subscription covers
the Packages entry itself, including reparse metadata changes on that
entry. These subscriptions replace the directory read-cache oplocks.
The oplocks could lose certification on activity unrelated to rebinding.

Each path subscription uses a 16 KiB buffer and watches file names, directory
names, attributes and security. Size and timestamp activity alone stays
outside the mask. Extended records carry the file and parent IDs. The
parent subscription can disregard a sibling record only when both the
name and ID are disjoint from Packages and the ID is outside the bound
inventory. The recursive Packages subscription can
disregard only demonstrably confined descendants of the exact bound
private root. It checks the ID against foreign bindings, including ones
collected after the notification, so an owned path to a foreign hard link
does not qualify. A foreign file with multiple links is refused at binding
because the path watches cannot certify changes through a link outside the
watched tree. The held sweep still checks the single-link count.

An additional recursive file-name subscription covers the exact held NTFS
volume root of Packages. Hard links share the file's volume and ID. The
host checks the native volume-root route before collecting the inventory.
During collection, the host keeps a bounded set of up to 16,384 distinct
unmatched notification IDs. Binding refuses an ID in that set, including
when the link count returned to one before binding. Collection completion
drains the live watches before discarding unmatched IDs and ends further
binding. Notifications on bound IDs still refuse through final proof on
the same subscriptions, including for names outside both Packages watches.
The host examines the extended records by ID and neither decodes nor
reports outside names. The volume stream uses a 64 KiB buffer and drains
between requests and while the host waits on its single input read.
Changes to the owned root itself, malformed or ambiguous records, foreign
changes, lost notifications, and exhaustion of the collection history
all refuse the query.

Each rearm uses the same open file object and the NTFS notification buffer
that spans successive requests on that object. The host checks all three watches
and the native root route around the suspended probe. Collection, the
prelaunch and custody rechecks, and the post-query recheck still enumerate
and match the exact inventory. The ordinary AppContainer control proves
only the protected decoy. Its post-control checks still verify the decoy
bytes, the held package and projection handles, and the retained inputs.
The release boundary reuses the custody listing through those held bindings
and continuous native evidence instead of listing the entire foreign tree
again.

After the final input proof, the host creates two empty terminal witnesses:
one beside Packages on the held parent and one inside the bound private
package. Guard admission accepts only the owned anchor verified against the
custody duplicate. Guard-only probes can exercise watch failures without
witness authority. Witnesses are transient adapter-owned files. Exclusive,
parent-relative creation binds the file ID and literal name at the create
handle. Each witness has a private ACL and delete-on-close disposition.
The parent witness also covers the volume subscription.
Each watch must return one exact witness creation with the held parent and
file IDs. A contradictory record elsewhere in the batch refuses coverage.
The host checks complete notification batches in order and rearms
on the same file object until that record arrives. A harmless completion can
leave earlier records or overflow buffered behind it. A completion with zero
bytes, malformed evidence, native overflow, or a missing witness at the
deadline refuses coverage.

The same finite terminal budget reserves time to cancel and settle any
requests left pending after a refusal. `ERROR_NOT_FOUND` from cancellation
still requires the actual overlapped result. `ERROR_OPERATION_ABORTED`
proves retirement of that I/O only. The host retains buffers and custody
while settlement remains unproved. It checks watch closure and confirms
the absence of each witness after closing its original create handle.
The durable profile name and LocalAppData binding reserve the sibling name
before creation. Registration checks prior absence. Normal retirement and
released recovery prove absence of that exact name relative to the held
LocalAppData directory before settling custody. They never delete a
leftover or replacement sibling. The private witness must succeed before the
sibling can be created. Once the filesystem binding is durable, retirement
requires native proof under the journal lock that the bound generation has
exited or is absent. This applies to explicit finish, EOF and error cleanup,
including a lost binding acknowledgement or proved Job noncreation.
The [native controls](../testing/native-acceptance.md#windows-filesystem-anchor-acceptance)
cover a foreign rename-and-restore, transient hard links outside both
Packages watches before and after binding, a restored in-place reparse
change on the held Packages root, and overflow buffered after a successful
drain. A focused injected control covers cancellation winning after rearm
with overflow still buffered. Verified retirement permits authorized cleanup
after a coverage refusal.

Collection allows 90 seconds. Prelaunch and post-query verification have
separate 120-second windows. Suspended verification and release share one
absolute 120-second deadline that caps filesystem and journal exchanges.
The client rechecks that deadline before publishing input after release
acknowledgement and when observing transport completion.
Expiry or cancellation starts Job retirement while outstanding exchanges
settle. The 30-second payload ceiling within that deadline starts when the
client sends release and includes the acknowledgement wait. Retirement
retains its own bounded waits and can reconcile a late
custody frame followed by a validated stop receipt. A prelaunch refusal
skips the post-query sweep. Journal admission waits at most 300 seconds on
sharing conflicts, with 15 more seconds in the parent for startup and
admission exchange. This wait is separate from the time the owner holds the
journal and from registration, record and retirement deadlines. While
waiting for the lock, the host observes parent EOF before retrying and
retires without authorizing registration.

On Windows 11 build 26300 NTFS the predecessor collected 1,147 of 3,086
children by the last sample before its 30-second collection timeout. The
deadline-only trace collected all entries in 57.17 seconds, including about
33 seconds of metadata binds. It then refused at `package-guards/package-break`
and verified profile retirement. The break was on one ancestor, with zero
breaks across 1,190 guarded package directories. The scoped diagnostic kept
the normal ancestry handles, armed oplocks from Packages downward, and used
extended deadlines. It collected in 57.81 seconds, reached suspended custody
after another 50.41 seconds and spent 64.03 seconds in custody verification
before reaching the release boundary. A separate native control verified that a
retained directory pin prevents its parent's rename until retirement.
These observations motivate batching, guard scope and bounded Windows
verification windows. The scoped diagnostic already held the profile for
over 172 seconds before release, beyond the predecessor's 60-second
contender wait even before accounting for cleanup. The revised wait allows
a concurrent query to outlast a measured owner without authorizing any
change to journal ownership. These traces provide no reviewed-SHA acceptance.

The next intact positive at the recovered baseline lost package-guard
certification at `query-package-guard-complete` with native status 0 and
verified profile retirement. That result did not establish a covered
identity change.
The operator's external traces measured collection at 46.74 seconds in
one attempt and about 48 seconds in the second. The first custody check
took about 67 to 68 seconds. The second trace reached post-query
verification 120.059 seconds after suspended custody and preserved verified
profile retirement. The primary error was a `TimeoutError` with numeric
code 23. The preflight diagnostic prints the original error name and code
with the available native stage, status and cleanup fields.

For the measured 3,086-entry profile, the control-bearing path now
performs four inventory walks including collection. The baseline
performed five. This removes one complete set of 3,086 foreign-entry
observations and its directory-page transfers in the suspended interval.
The Node preflight asserts four complete listings with matching entry and
directory counts. On either exit it reports elapsed time by phase, completed
listing pages and entries, decoded payload byte lengths sent by the host,
and bytes returned by native reads during the held digest rechecks. Work
observed before a refusal stays in the phase that dispatched it. The receipt
compares collection, prelaunch, suspended custody, pre-release, and
post-query results with the baseline raw phase trace. Compare listing
counts and transferred and reread bytes separately. Where the baseline
trace has only elapsed time, only compare elapsed time.
The correction retains all existing phase budgets, including
the single suspended release deadline and the 30-second running ceiling.
Elapsed time on the reviewed build requires the operator's native trace.

The earlier 54 native negative controls remain diagnostic evidence. The
operator's reviewed-SHA receipt records stock Git image transfer, collection,
inventory and held-handle sweeps, digest reads, admission journal wait and hold
times, Job setup, the full per-right denial loop, cancellation and cleanup.
The Node preflight allows fifteen minutes for the positive query. It checks
exact projected bytes, both OS denials, suspended control retirement, primary
exit before stop, one total and zero active processes in each Job, and
profile and fixture cleanup. A separate controls case allows fifteen minutes
for literal package names, interrupted launch handshakes, shared-child ACL
refusal, directory custody, replacement preservation, and failed-launch
cleanup. The dedicated stock Git query cases allow twelve minutes each
for journal contention, transfer, inventory, Job and verification windows,
and cleanup.
The phase bounds remain active independently of those case timers.
The [focused Session 0 procedure](../testing/windows-git-acceptance.md#focused-session-0-job-qualification)
owns the positive preflight, ordinary Job smoke, and exact-right controls in that logon.
The [Windows Git acceptance procedure](../testing/windows-git-acceptance.md#confined-head-queries)
requires the interactive preflight followed by thirteen passing cases with
zero skips.

The native folder result is checked after allocation ownership is established.
If admission refuses or the client closes its input before the host attempts
to journal launch authorization, the host rechecks ownership, journals
deletion, retires held objects children first, verifies absence and clears the
journal. After launch authorization, verified primary noncreation with no
control authorization also permits profile retirement if projection closure
fails. Once the host journals that proof, it can also retire the profile on
input closure if the client times out before requesting deletion. A
projection whose closure failed is retained. Any created payload still
requires verified Job retirement and projection closure.
A suspended-phase journal timeout refuses the operation immediately.
The client gives the pending acknowledgement up to five more seconds to
settle on the same channel. An exact late acknowledgement allows the client
to submit verified retirement. Missing or invalid acknowledgement triggers
bounded shutdown without a further journal write.
The client requires a settlement receipt and clean host closure, including
when the receipt arrives during bounded shutdown after an exchange timeout.
It drains buffered and late frames through the same reader and rejects
duplicate settlement frames. With Job and projection closure proved, the
receipt permits identity-checked scratch cleanup. The client keeps the
exchange timeout, late native refusal and failed settlement distinct in the
bounded evidence. If the Job host reaches its closure deadline first, the
final custody close adds the bounded native refusal and any settlement failure
to the Job error. It preserves Job cleanup uncertainty even when the profile
retirement is verified.
Registry failures report the specific mapping or storage proof phase and
the unsigned native status when available. Package evidence can carry an
allowlisted `reason` alongside `profile-package`:

- `folder-collection` and `folder-binding` identify failures while locating
  candidate roots and reading their bindings, respectively.
- `final-folder-collection` and `final-folder-binding` identify those
  failures while reopening candidate roots for the final registration recheck.
- `root-count` covers an absent named root or an unexpected number of roots.
  `root-volume` covers the comparison with the held LocalAppData volume.
- `root-creation-window` identifies the package root creation FILETIME check.
  Diagnosis requires the host-read value and both bounds from the same attempt.
- `retained-root-binding` identifies the initial retained root open and binding
  comparison. `final-root-binding` identifies the subsequent comparison of the
  reopened and held root bindings against the initial binding before the host
  writes the `registered` row.
- `witness-probe` identifies an exception during the witness absence probe.
  Explicit native refusals from that probe report `profile-witness` with the
  native status.

Native root open failures keep `storage-open` and the unsigned status, with
`folder-collection`, `final-folder-collection`, or `retained-root-binding` as
applicable. The client projects only reasons allowed for the reported stage.
Exception text, paths, timestamps and stacks stay private. A reason supplies
diagnostic context only.
A registering row with no launch, evidence or persisted window establishes
no deletion authority, and later shape checks cannot establish the historical
registration window.

Launch and retirement recheck the original registry and NTFS bindings.
Unproved custody or later descendants retain the profile and projection
and block a new query. Host exit alone supplies no settlement.
The [private recovery exchange](#released-profile-recovery) can establish new
profile retirement proof for one bound diagnostic.
Under the per-account custody lock, the LPAC Job host calls
`CreateWindowStationW(NULL, CWF_CREATE_ONLY, …)` with the query's existing
account and package security descriptor. It verifies the logon-derived name,
nonvisibility, owner, protected exact DACL and Low label on its retained
handle. A collision refuses at `query-station-create` with the native status
before payload creation. The adapter leaves an existing station and its
desktops untouched. Only disposable Job hosts temporarily associate with the
fresh station. Each verifies restoration of its original association and
builds the startup path from the verified live station and desktop.

Packed-HEAD queries use only the LPAC Job. The decoy probe alone creates
an ordinary AppContainer in a separate Job, on the same station by
[authenticated handle duplication](windows-platform.md#windows-job-object-launcher)
with a distinct private desktop. The LPAC host pins the original through
both Jobs. The adapter and custody journal require the never-resumed
control's Job and duplicate closure evidence and exact recipient exit
before release, alongside the decoy, input and deadline checks. On loss,
the journal keeps transfer retirement separate from payload noncreation
and Job retirement. It retains custody when required proof is missing.

The restricted LPAC primary and AppContainer control use explicit stream
handles and launch with `DETACHED_PROCESS`. Ordinary Jobs use
`CREATE_NO_WINDOW`. Both restricted launches still join their Jobs atomically
with a one-process quota and prove suspended custody on their private desktops.
Retirement requires one retained member, one total process, and zero active
processes in each restricted Job. Any unknown member prevents retirement proof.

In the standard-account Session 0 observation for `c441a224`,
`CREATE_NO_WINDOW` produced two total processes in the primary Job with only
the primary retained. The completion queue recorded a second arrival and exit
after primary resume. The primary exited with code zero, the control was never
resumed, and final accounting showed zero active and zero limit-caused
terminations. Runner refused retirement and retained the profile journal.
The disposable account was verified retired afterward.
Replaying with only the restricted launch flag changed to `DETACHED_PROCESS`
gave one member and zero active processes in each Job, the expected LPAC read
and denials, control retirement before resume, and verified profile retirement
and cleanup.
The replay reached the separate shared-child ACL assertion (`e8a0ede2`).
The exact-right control installs a raw `FILE_READ_DATA` ACE for the actual
query package SID on the identity-checked fixture child. It reads back that
ACE and confines traversal grants to fixture-owned directories. A checked
`query-shared-child` mismatch proves the right under the same suspended LPAC
token and requires verified Job retirement before any resume attempt.
Interactive `CreateProcessW` error 5 also reproduced with the detached flag
(`9dc684d4`).

The Job host gives the package SID read access to projected data and read and execute
to directories and images, with restricted owner rights. It changes ACLs
only through identity-checked handles to newly owned resources.
The suspended primary inherits exactly three payload pipe handles and must
have the expected package SID, one enabled `registryRead` capability, and
LPAC opt-out. The synthetic grant comparison is used only when Windows does
not support the LPAC token information class. Effective access checks bind
the package's private file and registry storage and refuse unsafe grants
to relevant shared paths and live Git configuration.
The one-process Job caps committed memory at 384 MiB. The environment
preserves projected Git settings and uses only explicitly bound startup
values, with case-insensitive collisions refused.

The adapter verifies the sealed digests at custody before releasing the
child. Empty input finishes without a write before release. Nonempty input
is sent after release. Both require clean stdin completion within the query
deadline, together with bounded output and primary exit. A pipe error or
premature close before completion refuses the query even if output arrived.
The adapter awaits verified Job retirement on failure or cancellation and
retains the projection when retirement is unproved. A launcher refusal that
proves no payload started permits cleanup, including a closed handshake
before parent confirmation. A native release or wait failure with verified
retirement remains the query failure and permits the same cleanup.
After closure the adapter verifies the projection again and rechecks the
caller's held inputs. Once the filesystem session closes, it opens each
manifest entry for deletion without following reparse points or sharing
deletion. It checks the full NTFS identity, literal final path,
kind and link count on that handle, then sets disposition on the same
handle. It verifies the scratch directory is gone before returning evidence.
The query PowerShell host suppresses Progress records at the source, and
any remaining stderr fails the host operation.

After verified retirement, a pipe failure yields to the validated unsigned
nonzero status of a released sole primary that exited before stop
(`ERR_WINDOWS_QUERY_NATIVE_EXIT`). A pipe failure without that proof reports
`ERR_WINDOWS_QUERY_TRANSPORT`. Both carry bounded custody fields and redact
raw pipe messages, paths and payload bytes. Cancellation, deadline,
output-limit and unproven-retirement failures keep their dispositions.
The deadline and output limits remain active during retirement after a pipe
failure.
Completed transport with a verified nonzero exit yields the same bounded
native refusal before teardown. Git reports this at `git-exit` and wraps the
refusal as `ERR_GIT_UNAVAILABLE`.
Input verification or scratch cleanup failures still refuse the query and add
fixed diagnostics to a selected pipe or native exit failure or a primary Job
setup failure, including a failed launch with proof that no payload started.

The strict native preflight's fatal denial was `NtOpenDirectoryObject`
on `\KnownDlls` with mask `0x3`, followed by `0xC0000022`. The stock object's
ACL grants query and traverse to All Restricted Application Packages. IFEO
registry denials were recoverable. The profileless attempt stopped at
`CreateProcessW` with Win32 2 and no payload custody.
This query path supplies no Windows workflow admission or repository write
authority.

## Released profile recovery

The private operator exchange opens the existing protected journal
exclusively. It requires the original account, profile name and SID, and
SHA-256 of the exact header and six LF-terminated v2 rows, or the exact
historical header and five LF-terminated v1 rows. The operator binds
these fields to a read-only capture and the reviewed diagnostic before
requesting recovery. Both readers verify prior absence, registration, the
filesystem generation binding for v2, primary host authorization, control host
authorization and release in that order. Every subsequent v2 custody row
carries the same generation. Torn, changed and mixed-version records refuse
recovery.
The release row must bind the rederived package SID, `registryRead`, the LPAC
opt-out proof and the sole suspended primary. The reviewed producer records
release after verified retirement of the never-resumed control Job and before
asking the primary Job host to resume. Its anonymous, non-inheritable Job
has an active-process limit of one, no breakaway and kill-on-close.

The host requires the same supported native boot. Before deletion it proves
retirement of both Job host generations, the recorded primary and, in v2,
the filesystem host generation.
`ERROR_INVALID_PARAMETER` from `OpenProcess` proves absence for a validated,
nonzero PID. A query-and-synchronize handle proves replacement by creation
FILETIME or proves exit of the matching generation with a zero-time wait.
Live, denied, unsupported and inconclusive observations refuse recovery.
CIM remains diagnostic only. The host never signals a recorded PID.

The host reacquires the exact package root and descendants on held NTFS
handles and compares their original paths, volumes, file IDs, creation times,
kinds and link counts. The mapping, name-keyed storage and both `Children`
keys must have the recorded native paths, registration-window last-write
times, counts and mapping values. Registry timestamps support continuity only
for this bound diagnostic. From the last successful release-time recheck of
the original held objects through the recovery recheck, including any
execution after primary resume, the controlled payload must have left the
keys and their timestamps intact. Windows, the original account and privileged
operators must have left the hive, keys and timestamps intact throughout
that interval. A hive restore, key replacement, timestamp replay or unavailable
provenance retains custody.

Under the same lock, the host revalidates the prefix and held evidence,
flushes a deletion intent that binds the prefix and process observations,
including the filesystem exit proof in v2, and
deletes children first through the verified handles. An intact replay
requires fresh native proof and another durable flush of the validated intent
before deletion. Total verified absence after a valid flushed intent permits
settlement without deletion. A torn journal or partial, drifted or uncertain
resource set refuses further effects. After confirming absence, the host
flushes a separate completion bound to the exact intent row and original
release prefix. Reconnect verifies the recorded binding and absence, flushes
the completion again, and republishes the same checkpoint. Complete cached
bytes alone supply no durability proof. An exact acknowledgement permits
truncation to the journal header. EOF or an invalid acknowledgement retains
the completion for replay.

The recovery exchange closes before ordinary registration can begin on a
new connection. Its checkpoint establishes profile retirement for the bound
diagnostic. Normal Job and profile receipts keep their own proof paths.
Removal of historical projection files still requires independent proof
of projection custody and ownership.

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
layout in the projection. It reads the x64 PE import tables, copies required sibling images
by held handles, verifies the copied digests, and rechecks the original images
after retirement. The registered native Git executable can have multiple
NTFS links. Its held source verifies the link count as well as identity and
bytes. The projected copy, sibling DLLs, and probe Node image each require
one link. System DLLs use the inbox loader and existing permissions.
The adapter refuses dependencies it cannot establish and leaves installation
and system ACLs intact.

For each sealed query the Windows adapter creates a unique, per-user
AppContainer profile. An exclusive, protected NTFS custody file under
verified LocalAppData journals registration, creation authorization, the
suspended process generation and Job membership, retirement, and deletion.
The adapter flushes intent before each effect. Recovery rederives the SID and
settles interrupted registration with a prior-absence and no-launch record
after verifying that both registry trees and the package root are absent.
Interrupted deletion also requires verified absence for recovery. Live
retirement uses held registry, NTFS and registration-time descendant bindings.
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
inventory within the registration window. The root contains only `AC`,
which contains `INetCache`, `INetCookies`, `INetHistory`, and `Temp`.
All are ordinary directories held by identity. The host opens the path
returned by the native API and checks its NTFS volume and file ID against the
held direct `AC` child. The suspended token's private filesystem probe uses
that child. It reports native open and handle-query failures with their
unsigned status and uses a separate phase for structural binding mismatches.
The shared file scan covers `LocalAppData\Packages` and foreign package
descendants. It skips only the bound package root.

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
the unsigned native status when available. Raw diagnostics stay private.
Launch and retirement recheck the original registry and NTFS bindings.
Unproved custody or later descendants retain the profile and projection
and block a new query. Host exit alone supplies no settlement.
The Job host uses a new private noninteractive station and desktop with
verified Low integrity, account owner, and exact account and package ACLs.
It gives the package SID read access to projected data and read and execute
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

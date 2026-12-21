# Windows Sealed Payload Acceptance

Read the affected sections before running this procedure. Use the
[testing map](README.md) for related coverage and acceptance procedures.

The supervising operator owns native acceptance of the
[sealed payload contract](../architecture/windows-runtime-startup.md) after
the run completes. The preparation and publication receipts bind their
respective reviewed SHAs and exact native cases. Portable development and
skipped results earn no native acceptance credit.

## Preflight

- A clean Windows checkout at the full applicable reviewed SHA, with empty
  `git status --porcelain --untracked-files=all` output.
- Node 24 running on `win32` `x64`, OS build 26300.
- An ordinary unelevated standard account. The fixtures require no
  `SeRestorePrivilege`.
- `TEMP` and `TMP` pointing to an owned NTFS lab directory.

## Preparation receipt

From the reviewed preparation checkout root in PowerShell:

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows (sealed payload bindings hold a nested|sealed payload rechecks refuse|payload preparations seal through)' test/platform/windows-sealed-payload.test.js
```

Require exactly three tests and three passes, exit status zero, zero skips and
zero cancellations.
Record the full SHA, Node version, OS build, account and NTFS evidence, test
output and duration, and the fixture retirement and cleanup outcomes.

The first case binds and settles the nested sealed tree, then proves that
stored inspection issues no mutation or flush, preserves the observations
and returns the captured bytes. The second case exercises a multi-chunk
scoped reread, exact release attribution, a changed and restored DACL, and
byte drift with stable observations.

The third case exercises the real write, continuity open, writer close, flush
and seal sequence. Its manifest and small file take the single
`state-create-file` request, and its 200 KiB file takes the chunked
individual path. An outside hard-link alias causes the first seal request to
refuse `links`. The fixture verifies the private DACL of every member of that
tree on identity-bound handles before and after the refusal. After the refused
session has verified retirement, the fixture opens the alias no-follow
with `DELETE`, compares its recorded volume and file ID, and removes it
through that handle's disposition. It verifies the original manifest has one
link. If an assertion fails after link creation, teardown attempts the same
recovery after verifying host retirement and fixture-root identity. The
refused preparation stays private and inert. In a fresh session a
second preparation holds sealed custody, refuses a writer, checks the deepest
file through its sealed ancestors, and binds and settles the explicitly
written reference against the preparation records.

## Publication receipt

Run the publication witnesses from the reviewed publication checkout in
PowerShell:

```powershell
node --test --test-reporter=spec --test-name-pattern='^Windows (publishes the sealed tree|publication refuses a mismatched temporary|concurrent payload publishers)' test/platform/windows-sealed-payload.test.js
```

Require exit status zero and a non-skipped, non-cancelled pass of each named
witness and its subtests. Record the full reviewed SHA, Node version, OS build,
account and NTFS evidence, test output and duration. Record fixture cleanup
and original operator state evidence separately from implementation review.
The interrupted sync witness verifies a real rename, unconfirmed durability
without a path, and ordered settlement of the existing reference. The refusal
witness checks a mismatched temporary and restored seal drift on both sides
of rename. The concurrent witness holds the winner first at the native
rename and then at the settlement writer. It observes sharing exhaustion,
converges on the same verified tree after release, and refuses a different
winner without rewriting the existing reference.

## Cleanup

All cases require verified host retirement and identity-bound cleanup.
After the fixture root is reverified, the cleanup hook reopens each recorded
sealed target no-follow, checks its volume, file ID and creation time, and
restores the private DACL on that handle, deepest first. The fixture is
removed only after these checks and restoration succeed. Retain the fixture
whenever retirement, ownership or restoration cannot be proved. An unrun
suite remains `NOT_RUN`.

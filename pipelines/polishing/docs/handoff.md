# Polishing Handoff

Read the affected sections before changing this contract. Use the [topic map](README.md)
for related owners and required reading routes.

### Handoff And Completion Gate

Completion requires:

```text
candidate review == APPROVED or candidate clean confirmation == CLEAN
finalization == PASS
open findings == 0
current content fingerprint == finalized fingerprint
current content fingerprint == reviewed fingerprint
terminal confirmation validation change == UNCHANGED or ACCEPTED
independent: unresolved disputes == 0 and pending arbitration == false
lazy: candidate and terminal clean-confirmation fingerprints are recorded
HEAD and repository control fingerprints == recorded baseline
```

After the same gate in all three modes, Runner selects one completion.
A proved literal match to HEAD publishes `DONE` with disposition `no_change`
and no staging. An independently proved stageable difference permits a
durable `HANDOFF`, which may settle as `DONE` with disposition `staged`.
Before the first handoff, unavailable proof for both dispositions is terminal
`completion_proof_unavailable`. Preflight still pauses an initially clean run
with `no_changes`. An unchanged finding resolution reconverges through the
candidate gate and a distinct terminal confirmation.

#### Empty result

Git compares raw bytes, kinds, modes, and absence for literal HEAD, index,
and non-ignored untracked paths, including index-hidden paths and paths
restored after a staged removal. Frozen artifact exclusions still apply.
An unborn baseline needs an immediate branch target proved absent. Unresolved
refs, missing objects, unsupported listing, and unsafe path bindings cannot
prove emptiness. Raw observations bracket the existing read-only guard.
The proof rehashes its exact selection from confined live entries without
another worktree diff.

Runner requires the original effective index byte digest or verified absence
from preflight, with no possible earlier staging. Semantic equality cannot
substitute for the byte proof. Split or ambiguous index storage cannot prove
no-write completion. Any pre-existing cached differences remain outside the run’s acceptance and
confer no operator commit eligibility. With a verified absent index, Git may
report tracked paths as cached deletions.

The final observation rechecks frozen inputs, guidance, configuration,
validation infrastructure, membership, and Git controls, including applicable
ignore sources. Runner revalidates the retained filesystem and Git bindings
inside the serialized transition immediately before the write-ahead append.
A proved mismatch follows its owning drift disposition. An unsupported
initial binding leaves completion proof unavailable. If publication
interrupts before append, resume repeats the read-only confirmation from
`CONFIRM`. After append, replay preserves the one completed result.

#### Stageable result and saved effects

A positive witness binds the accepted selection, a live addition, deletion,
mode change or check-in byte difference, and its Git controls, attributes and
configuration. Raw inequality that converts back to HEAD cannot prove
stageability. A witness requires supported attribute sources and may skip
paths where strict line-ending policy can reject check-in. A changed hidden
path prevents staging even when a sibling provides a stageable difference.
After content hygiene and the durable stop check, Runner rechecks the frozen
input and validation scope, the Git witness, and the handoff inspection's
attribute bindings for all paths. An immediate stop observed during these
reads prevents native `git add -A` at dispatch. A started add settles by
verification.
A split index can reach this path after a confined candidate difference is
confirmed; there is no added index read to look for one on an empty result.

Prior staging remains possible after entering `HANDOFF`, including across
pauses, rediscovery, and renewed acceptance. Runner first inspects a saved
effect. Verified complete staging on a changed semantic index settles without
a new witness or add. Its recovery guard reuses the saved-effect inspector’s
own path listings, including on split storage. It streams retained worktree
digests and binds empty directories and effective ignore sources before
listing untracked content. It retains effective external attribute files or
their absence through staged hygiene. Complete staging on an unchanged index needs a fresh
positive witness and settles without adding again. An untouched index remains
pending during stop inspection. A resumed untouched effect needs a fresh
positive witness and current trusted capabilities and check requirements
after required legacy revalidation. Raw-empty or unproved work with a possible
prior effect ends in `handoff_effect_uncertain`
(`ERR_POLISHING_HANDOFF_EFFECT_UNCERTAIN`). Incomplete changed indexes remain
contaminated.

A paused legacy handoff retains its acceptance evidence until saved-effect
inspection. An untouched legacy handoff returns to validation rediscovery.
Before a fresh add, changes to frozen guidance or validation infrastructure
follow their existing pause or finalization-invalidation rules and retain
the prior-staging marker.

Handoff-owned staging and direct Git inspection calls disable hooks with the
fixed invocation prefix `-c core.hooksPath=/dev/null`. The runner never executes
workspace hooks during handoff or rewrites hook configuration. Shared Git
defaults, observational snapshot/content helpers and optional-lock controls
remain unchanged; ignored hook bytes are not added to accepted fingerprints.
This policy grants no agent index authority and does not alter authorized
commit hooks in plan execution. Completed recovery remains inspection-only.

Before returning the post-effect snapshot, the Git boundary reverifies content
and every Git control, requires a nonempty staged diff whose staged content is
the complete tracked and non-ignored untracked change set, requires no unstaged
or non-ignored untracked remnants, and runs staged-diff whitespace hygiene. The
pipeline updates its baseline and enters `DONE` only after those postconditions
pass. It never invokes `local-commit` access or creates a commit.

A whitespace rejection at `HANDOFF` is terminal. Pre-effect
`ERR_POLISHING_HANDOFF_UNSTAGED_WHITESPACE` leaves the index untouched.
`ERR_POLISHING_HANDOFF_WHITESPACE` carries a stable, complete staged
inspection and its semantic index comparison. A verified late rejection
retains staging. Saved effects use the same changed-index and positive-witness
rules before crediting staged hygiene. On an unchanged index, raw-empty or
unproved content takes the uncertainty disposition instead.

CLI and MCP explain what the inspection verified. An unchanged index with
verified staged content is described without attributing it to a Runner
write. Terminal dispositions never reset, unstage, restage, or reopen role work.
The operator can repair whitespace and start a new run. Legacy internal
whitespace failures remain valid.

Completeness uses the Git capability's shared compatible-domain proof: reproduce
accepted confined worktree content, reject hidden flags across the staged/worktree
changed-path union, then accept exact stored bytes or matching complete paths,
kinds, modes and deletion states with helper-free check-in proof for unequal
regular files. Unchanged hidden paths outside that union are not a blanket
handoff rejection. Index stat metadata and unstaged-clean status are insufficient.
Unequal bytes support only SHA-1 and native explicit `text`, `text eol=lf` or
`text eol=crlf`; automatic/ambiguous text, filters (including LFS), ident and
encoding remain excluded. The [Git hashing boundary](../../../docs/ARCHITECTURE.md)
requires external scratch separation from worktree and all Git controls before
allocation, isolated discovery/configuration, verified bindings and awaited
owned cleanup. Neither conversion nor recovery grants another staging effect.

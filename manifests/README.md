# Block manifest and tier-verdict record

This directory holds this block's `klt signoff` input and its committed
output, so the gap to the klayout-tools T1 checklist is read from a tool
rather than from prose.

## Files

- **`sky130-crypto-rot.json`** — the block manifest: `block`,
  `kind: digital`, and an `evidence` map. It cites items 1, 9 and 10 and a
  `not_applicable` outcome for item 6.
- **`inventories/item-1.json`** — the item-1 attestation inventory (the RTL
  sources of the committed crypto_rot_top synthesis request and the committed
  gate-level netlist derived from them, with its freshness check);
  **`inventories/item-1.envelope.json`** is the tool-produced envelope the
  manifest cites. Never hand-edit it.
- **`inventories/item-9.json`** — the item-9 attestation inventory (the benches
  behind the recorded results, their pins, and the cold-start command
  `scripts/cold-start-benches.sh`); **`inventories/item-9.envelope.json`** is the
  tool-produced envelope the manifest cites. Never hand-edit it.
- **`inventories/item-10.json`** — the item-10 attestation inventory
  (hygiene files and the commands CI runs); **`inventories/item-10.envelope.json`**
  is the tool-produced envelope the manifest cites. Never hand-edit it.
- **`spec-rows.json`** and **`item6-na-statement.json`** — the item-6
  `not_applicable` evidence: the ratified spec row list (one entry per table
  row of `spec/target-spec.md` §1-§7, 39 rows) and a hand-written statement
  giving each row's class and why it is deterministic or corner-bounded. The
  spec stays the source of truth; if a row changes (via a decision record),
  update both files. The manifest binds each by `content_hash`; after editing
  either, refresh the hash (`sha256sum`, prefixed `sha256:`) in
  `evidence."6".not_applicable` and regenerate the record. This says the spec
  has no statistical row; it is not an entropy or side-channel claim.
- The T1-T4 checklist the grader parses is the one bundled with the pinned
  klayout-tools release alone — no copy of it lives in this repo. It is
  [`docs/design-evidence-tiers.md` at tag `v0.10.18`](https://github.com/2AMLogic/klayout-tools/blob/v0.10.18/docs/design-evidence-tiers.md)
  upstream; the checklist changes only through a pin bump, which regenerates
  the record in the same PR.
- **`sky130-crypto-rot.signoff.json`** — the **verdict of record**:
  committed output of the command below. Never hand-edit it.

## Pinned tool

`klayout-tools==0.10.18` (the pin since 2027-01-01: 0.10.1 or later is
what a single-unit `klt place-and-route --backend batch` needs, 0.10.16 or
later what its `heavylong` fleet profile needs, and the
`--attest 2 --input` mint path arrived in 0.9.0, `--skip-local-only` in
0.9.2 and the attestation subcommand itself in 0.8.0). CI, the committed
record and the `KLT_VERSION` flow pin in `scripts/setup-env.sh` all use the
same release.

## Regenerate

```console
uvx --from "klayout-tools==0.10.18" klt signoff \
    --manifest manifests/sky130-crypto-rot.json \
    --format json > manifests/sky130-crypto-rot.signoff.json
```

The command exits `3` when at least one T1 item is `unmet` (a valid, clean
run) and `0` when every item is `met`. Any change that affects the verdict
— new evidence, a manifest edit, a version-pin bump — regenerates and
commits the record in the same PR.

## Attest item 1

```console
uvx --from "klayout-tools==0.10.18" klt signoff --attest 1 \
    --inventory manifests/inventories/item-1.json \
    -o manifests/inventories/item-1.envelope.json
```

The inventory lists the eight RTL sources of the committed crypto_rot_top
synthesis request (plus the request itself) and one derived artifact: the
committed gate-level netlist
`verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v`, whose
declared freshness check is `verification/rtl/crypto_rot_top/netlist/check-fresh.sh`
(issue #88). The check re-runs the committed `klt synthesize` request in a
scratch directory and byte-compares against the committed netlist — about 80
seconds of PDK-backed synthesis — so it is marked `local_only`: this re-attest
runs it, the CI envelope gate below does not (it carries the committed
outcome), and `.github/workflows/ci.yml` runs it as its own
`netlist-freshness` job on every PR touching `rtl/` or `verification/`.
Re-attest when an RTL source, the request or the committed netlist changes
(the freshness job fails first), then put the envelope's
`provenance.input.content_hash` in the manifest and regenerate the record.

## Attest item 9

```console
uvx --from "klayout-tools==0.10.18" klt signoff --attest 9 \
    --inventory manifests/inventories/item-9.json \
    -o manifests/inventories/item-9.envelope.json
```

The inventory hashes `scripts/cold-start-benches.sh` and allows 3600 seconds
for the full run. The script runs (setup, model KATs, the SHA-256 (with
million-`a`), AES, DRBG, HMAC, key-ladder, crypto-rot-top and TRNG-interface RTL
benches with their negative controls, and the P-7/P-8/P-9 formal run). The
SHA-256 million-`a` bench overlaps the other cores. Its negative controls run
after the main shell has collected the positive result. On an attestation
timeout the pinned klt stops the script's whole process group
(klayout-tools#11165, in the pin since 0.10.18): dispatch stops, the benches
that were running are stopped with it, and the checkout lock they held is
released. The script's header lists the records outside its coverage:

- `keyladder-formal` — the formal key-ladder bench budgets 1500 seconds for
  each bounded P-1 run. Run it separately.
- `smoke-synthesis-sim` — retired; its bench (`flow/smoke/`) is no longer in
  the tree.
- `independent-rerun` — re-runs of the flows above, not a bench of its own.

The TRNG-interface bench fetches the sibling's RTL at its pinned commit with
`gh api`, so the attesting environment needs a GitHub credential (`gh auth
login`, or `GH_TOKEN`); without one the cold-start command fails rather than
silently skipping that bench.

Re-attest when a listed bench changes, then put the envelope's
`provenance.input.content_hash` in the manifest and regenerate the record.
The `cold_start` command is marked `local_only`, so this re-attest runs it but
the CI envelope gate below does not (see "Freshness is CI-enforced").

### Toolchain-free refresh (`--skip-local-only`)

The full attestation above needs the bench toolchain and a GitHub credential.
When only hashes drifted — an attested file changed (a `checks` entry), or the
inventory was edited (its `provenance.input.content_hash`) — and no listed
bench itself changed, refresh without the benches: run the command above with
`--skip-local-only`. The flag arrived in 0.9.2 (the 0.8.0 pin
predated it, so a host whose provisioned `klt` is older must
mint through a newer build — e.g. `uvx --from "klayout-tools==0.10.18"` — and
confirm the option shows in `klt signoff --help` first). The flag does not
run the `local_only` (`cold_start`) bench: it carries that bench's committed
outcome from the existing envelope forward unchanged and recomputes every
other check, so the route is valid only when the change cannot affect the
bench — a changed bench needs the full cold-start run above — and it cannot
make a stale bench outcome look fresh. The refreshed envelope records no skip
marker: the `cold_start` entry in `attestation.checks` is carried
byte-for-byte from the existing one, so the route's only traces are that
unchanged entry and `provenance.klt_version` naming the minting build. If the
inventory changed, also put its new `provenance.input.content_hash` in the
manifest and regenerate the record, as above.

Minting with a build other than the pin is an expected, documented divergence:
the refreshed envelope's `provenance.klt_version` then names that build
(item 9's envelope on `main` once provenanced 0.9.3.dev21+g008b4d7f7b01 from
this route, against the 0.8.0 pin of the time). What makes it safe is
verifying the result under the pin — mandatory, in the same PR as the
refreshed envelope:

```console
uvx --from "klayout-tools==0.10.18" klt signoff --attest 9 \
    --inventory manifests/inventories/item-9.json \
    --check manifests/inventories/item-9.envelope.json
```

Exit `0` means the refreshed envelope still reproduces and still passes under
the tool CI grades with; anything else means stop and re-run the full
attestation above. The `KLT_VERSION` pin now sits on a release carrying
`--skip-local-only`, so mint and check both run under the pin and the two
routes are one.

## Attest item 10

```console
klt signoff --attest 10 --inventory manifests/inventories/item-10.json \
    -o manifests/inventories/item-10.envelope.json
```

The inventory's audit commands call `npm run test` and `npm run check:reuse`,
which need `pytest` on the `python3` they resolve. Since klt 0.10 the
attestation strips the venv `klt` itself runs from off `PATH` for a declared
command (klayout-tools#4192), so a venv that has both is not enough on its
own: the commands see the next `python3` on `PATH`. Run the pinned `klt` from
one venv with a `pytest`-carrying venv ahead of it on `PATH` (bare `uvx` has
no `pytest` either). The envelope records the hashes of README.md, LICENSE and
both workflows, so re-attest after editing any of them, then put the
envelope's `provenance.input.content_hash` in the manifest and regenerate the
record. All three commands are marked `local_only`, so this re-attest runs
them but the CI envelope gate below does not (see "Freshness is CI-enforced").

## Freshness is CI-enforced

`.github/workflows/signoff.yml` runs two checks on every push to `main` and
every pull request.

**The verdict of record.** It re-runs the grader, accepts exit codes 0 and 3,
and fails when the fresh output differs byte-for-byte from the committed
record.

**The attestation envelopes.** The grade above binds item 1 by the hash of
its whole attestation input — inventory, listed RTL sources and the derived
netlist together — but items 9 and 10 by the hash of each inventory file
alone, so on its own it cannot see an item-9 or item-10 attested file being
edited: a PR that changes `README.md` or a listed bench without re-attesting
leaves the record byte-identical, and the stale `content_hash` entries in the
envelope go unnoticed. The step before it therefore re-checks all three
envelopes with the tool's own drift mode:

```console
klt signoff --attest 9 --inventory manifests/inventories/item-9.json \
    --check manifests/inventories/item-9.envelope.json
```

and the same for items 1 and 10. That mode re-attests and writes nothing: exit `0`
only if the committed envelope still reproduces *and* still passes, `3`
otherwise, naming each field that changed. The job fails on anything but `0`
and prints the re-attest command. So the "re-attest after editing a listed
file" rule above is now mechanical rather than advisory — including for a
routine docs PR that touches the root `README.md`, which item 10 hashes.

**What the gate does not re-run.** Item 9's `cold_start`, item 10's three
audit commands and item 1's netlist freshness check are marked
`local_only: true` in their inventories. `--attest` runs them;
`--attest --check` skips them, lists them under `skipped_checks`,
and carries their committed outcome into the verdict — so the gate needs no
bench toolchain or PDK and costs under a second per item, and a committed
*failing* command still fails the gate. Those commands are not left
unchecked: `npm run lint`, `npm run test` and `npm run check:reuse` are what
`.github/workflows/ci.yml` runs on the same events, the cold start is what a
re-attest runs, and item 1's freshness check is ci.yml's `netlist-freshness`
job. Because the flag is recorded in the envelope, adding or removing it
changes both the inventory hash and the envelope.

Order of work when a PR edits `signoff.yml` itself: item 10 hashes that file,
so finish the workflow edit first and re-attest item 10 afterwards. Rebase and
re-run both `--check` commands before review — a merge to `main` that touches a
listed file in between will fail the gate.

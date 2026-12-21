# Roadmap

`sky130-crypto-rot` takes a small cryptographic root of trust (AES-128, SHA-256/HMAC, a key ladder
and a CTR_DRBG seeded from `sky130-trng`) from a ratified spec toward DRC/LVS-clean sky130 GDS with
an open flow, and its hard part is proving key isolation on the netlist rather than only in RTL.
The deliverable it is driving toward now is T1 on the klayout-tools design-evidence checklist
(tracker [#3](https://github.com/2AMLogic/sky130-crypto-rot/issues/3)): 3 of 11 items are met, 1 is
not applicable, and every unmet item waits on one thing, the routed `crypto_rot_top` layout
([#47](https://github.com/2AMLogic/sky130-crypto-rot/issues/47)).

Status as of 2026-12-21, `main` @ `8f595ec`.

`WORK_PLAN.md` is the machine-generated view of label state and `WORK_LOG.md` the merge history;
this file is the plan and its reasons. The verdict of record is
[`manifests/sky130-crypto-rot.signoff.json`](../manifests/sky130-crypto-rot.signoff.json), the
results of record are the append-only files under
[`verification/records/`](../verification/records/), and the tracker is #3.

## Where it stands

The top level is integrated, synthesized and placed through clock-tree synthesis. Nothing is
routed, so on the README's maturity ladder no rung from "layout DRC/LVS-clean" up is claimed.

- **Spec ratified for v1**: `spec/target-spec.md`, `spec/trng-interface.md`,
  `spec/key-isolation-properties.md`, decision records 0001-0011 (0009 is the register map).
- **Top-level RTL**: `rtl/crypto_rot_top.v` integrates the six blocks (`rtl/README.md`) behind the
  register bus and passes 7/7 tests through it: AES and HMAC known-answer vectors, fault and
  zeroize checks (`verification/records/crypto-rot-top-sim/`, #87 closed).
- **Top-level netlist**: committed, 114694 instances, guarded by a CI freshness check; P-12 and P-2
  are re-proven structurally on it, with a clear-term structural check for P-10 and a cone check
  for P-14 (`verification/records/crypto-rot-top-netlist-formal/`, #88 closed).
- **Key isolation, per property** (bounds and abstractions are in the records):
  - P-5, P-6: proven on RTL and on the `keyladder` netlist (`verification/records/keyladder-formal/`).
  - P-7, P-8, P-9: proven on RTL and on the synthesized netlist at module level, AES abstracted
    (`verification/records/drbg-trng-formal/`, #177 closed).
  - P-1: bounded only at the key-ladder boundary (RTL depth 24, netlist depth 10); at the bus it
    is not re-proven on the full netlist. P-3 is not claimed as a separate proof. A P-10 proof does
    not exist on RTL or netlist. P-13 (netlist-to-RTL equivalence) is not started.
- **Gate-level simulation**: the AES and SHA-256 vectors pass on the `klt synthesize` netlists
  (`aes-core-sim-synth`, `sha256-core-sim-synth` records, #179 closed).
- **TRNG interface**: `drbg_top` passes against the sibling's RTL at the `reuse.lock.json` pin
  with no parameter overrides (`verification/records/trng-if-sim/`, #180 closed).
- **First timing measurement**, pre-layout, `ss_100C_1v60`, 20 ns clock
  (`verification/records/core-pre-layout-sta/`, #178 closed): `aes_core` worst setup slack
  +7.287 ns; `sha256_core` -1.567 ns (6 violating endpoints, fmax 46.4 MHz). It is a measurement,
  not a spec verdict; every timing row in the spec is still "target, unmeasured".
- **Place-and-route flow**: committed (`layout/place-and-route.json`,
  `flow/pnr/crypto_rot_top/`), with a through-CTS record: 134465 placed instances, core
  1.8092 mm^2 at 41.43 % utilization, power delivery `complete`
  (`verification/records/crypto-rot-top-pnr/`, #295 closed). The spec's area row is a
  placeholder of 0.50 mm^2 (fallback 0.75 mm^2); the record reports against it and edits nothing.
- **T1 checklist** (`klt signoff`, klayout-tools 0.9.2): **3 of 11 met, 1 not applicable**
  (`manifests/sky130-crypto-rot.signoff.json`, `t1_met_count`).

| Item | Status | Issue |
|---|---|---|
| 1 Design sources | met (`manifests/inventories/item-1.envelope.json`) | #46 (closed) |
| 2 Layout | unmet | #47 |
| 3 DRC clean | unmet | #48 |
| 4 LVS clean | unmet | #49 |
| 5 Corner verification | unmet | #50 (functional half: #296) |
| 6 Monte Carlo | not applicable (`manifests/item6-na-statement.json`) | - |
| 7 Post-layout verification | unmet | #82 |
| 8 Characterization report | unmet | #83 |
| 9 Testbenches shipped | met (`scripts/cold-start-benches.sh`, attested) | - |
| 10 Repo hygiene | met (attested; CI re-hashes all three envelopes: items 1, 9, 10) | - |
| 11 Power delivery | unmet | #53 |

The grades have not moved since item 1 went `met` on 2026-11-17. Most work merged since then has
been on the evidence machinery (shared readers, one flow driver, the klayout-tools re-pin to
0.9.2), not on a checklist item.

## Now

1. **Route `crypto_rot_top`** (#47 (open), the one `loom:very-important` issue). Done when the
   routed GDS is committed with the flow that produced it, an item-2 attestation pins it, and
   `klt signoff` grades item 2 `met`. The flow is committed and proven through CTS; the detailed
   route is the missing step and is held (see Blocked and waiting).
2. **Land the functional half of item 5** (#296 (open), PR #298 (open)). Done when the
   `klt functional-verification` report for the top-level suite is committed with a CI freshness
   check and a test-to-spec-row table, without claiming item 5 `met`. The PR's remaining defect is
   a stale item-9 envelope, which needs a full cold-start re-attestation.

## Next

All of these run on the routed layout, in this order of dependency:

- **DRC** (#48 (open)), **LVS** (#49 (open)) and **power delivery** (#53 (open)) on the routed GDS.
- **Corner STA** (#50 (open)): `klt sta` on the post-route netlist with SPEF at every corner the
  spec lists, at 50 MHz. If a corner does not close, the closing frequency is reported against the
  25 MHz fallback row and the spec is left unedited.
- **Post-layout verification** (#82 (open)) and the **characterization report** (#83 (open)), after
  #47 (open) and #50 (open).

## Later

- **Area budget.** The 0.50 mm^2 row is a placeholder "to be re-set from the first SYNTH report".
  The first placed result is 1.8092 mm^2 core. Re-setting the row is a spec change with a decision
  record; no issue exists for it (see Open direction questions).
- **Bus-level and remaining properties.** P-1 at the bus, P-4, P-10 and P-11 as recorded proofs
  have no issue. The top-level port and register names they are stated over now exist.
- **P-13, sequential equivalence of netlist to RTL.** Does `klt equiv` scale to the full design
  with its key schedule? If not, the properties are re-run on each netlist rather than carried
  (spec, P-13). After routing this includes the post-route netlist.
- **Unbounded P-1.** Can the two-trace product close by induction without hand-written
  strengthening, or at a depth that covers one 478-cycle derivation on the mapped netlist? If not,
  P-1 stays at the depth reached (spec, Open questions 1 and 3).
- **`gated`-persists-then-`RESEED_REQUIRED`.** The spec names the transition but no persistence
  threshold, so none is implemented; the threshold needs a decision record before it can be built
  or tested (`trng-if-sim` record, "Not covered").
- **Timing closed across corners, then a shuttle seat and measured silicon**: the last ladder
  rungs, all after T1 evidence exists.

## Blocked and waiting

- **#47 (layout)** waits on a fleet capability, not on this repository's code. The detailed route
  of 134465 instances is estimated at 4.5 to 6 hours wall, which does not fit a sweep step, and the
  committed flow refuses a full route unless it can dispatch a single unit to batch
  (`flow/pnr/crypto_rot_top/README.md`). Per the park note on #47 the named blocker is
  2AMLogic/2am#9238, and the route also needs this repository's klayout-tools pin raised from
  0.9.2 to 0.10.0, for which no issue is filed (#3, progress check of 2026-12-07). The flow also
  has a manual `--local-full-route` opt-in.
- **#48, #49, #53, #50 (STA half), #82, #83** wait on #47.
- **PR #298** (for #296) is held: its item-9 envelope needs a full cold-start re-attestation that
  the PR thread says the fleet could not run.

## Not planned

Per the ratified spec and the README: public-key arithmetic (the sibling `sky130-modexp`'s), a TRNG,
health tests or conditioner (the sibling `sky130-trng`'s), non-volatile root-key storage, scan or
debug access, side-channel countermeasures in v1 (decision record 0008), and any certification,
validation or full-entropy claim. AES-256, AXI4-Lite and the 100 MHz clock are stretch rows that do
not drive architecture before the target closes.

## Open direction questions

1. The first placed result is 1.8092 mm^2 core at 41.43 % utilization against a placeholder budget of 0.50 mm^2 (fallback 0.75 mm^2). Should the area row be re-set to the measured figure by a decision record before the route, or should the design be reduced toward the budget first?
2. `sha256_core` misses the 50 MHz target before layout (worst setup slack -1.567 ns at `ss_100C_1v60`, fmax 46.4 MHz). Should timing work on that core start now, or wait for the post-route STA in #50 and take the 25 MHz fallback row if it does not close?
3. #47 is held on 2AMLogic/2am#9238. Should the route wait for it, or be run once by hand with `--local-full-route` (about 6 hours), and should the klayout-tools pin bump to 0.10.0 be filed and landed ahead of it?
4. P-1 at the bus, P-4, P-10 and P-11 have no issue and no recorded proof. Should they be filed now that the top level exists, or after the T1 layout chain?
5. While every unmet T1 item waits on #47, what should new proposals target: the property work in question 4, more consolidation of the evidence machinery, or nothing until the route lands?

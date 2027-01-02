# Roadmap

`sky130-crypto-rot` takes a small cryptographic root of trust (AES-128, SHA-256/HMAC, a key ladder
and a CTR_DRBG seeded from `sky130-trng`) from a ratified spec toward DRC/LVS-clean sky130 GDS with
an open flow, and its hard part is proving key isolation on the netlist rather than only in RTL.
The deliverable it is driving toward now is T1 on the klayout-tools design-evidence checklist
(tracker [#3](https://github.com/2AMLogic/sky130-crypto-rot/issues/3)): 3 of 11 items are met, 1 is
not applicable, and every unmet item depends on the routed `crypto_rot_top` layout
([#47](https://github.com/2AMLogic/sky130-crypto-rot/issues/47)).

Pre-layout evidence as of 2027-01-02, `main` @ `fc9524b`.

`WORK_PLAN.md` is the machine-generated view of label state and `WORK_LOG.md` the merge history;
this file is the plan and its reasons. The verdict of record is
[`manifests/sky130-crypto-rot.signoff.json`](../manifests/sky130-crypto-rot.signoff.json), the
results of record are the append-only files under
[`verification/records/`](../verification/records/), and the tracker is #3.

## Where it stands

The top level is integrated and synthesized. The November 21 run placed the pre-upgrade netlist
through clock-tree synthesis (CTS). The routed GDS and the README's "layout DRC/LVS-clean"
milestone are still ahead.

- **Spec ratified for v1**: `spec/target-spec.md`, `spec/trng-interface.md`,
  `spec/key-isolation-properties.md`, decision records 0001-0011 (0009 is the register map).
- **Top-level RTL.** `rtl/crypto_rot_top.v` integrates the six blocks behind the register bus
  (#87 closed). All 14 top-level tests passed, including AES and HMAC known-answer vectors,
  fault handling and zeroization. [Functional-verification report](../verification/rtl/crypto_rot_top/functional-verification-report.json).
- **T1 item 5.** PR #298 merged the functional-verification report for #296 (closed).
  CI checks the report's freshness. The run record maps the tests to spec rows and lists
  coverage gaps. Corner STA on the routed design remains open under #50.
  [Run record and coverage table](../verification/records/crypto-rot-top-sim/records/20261230-062429-89b3a08.md).
- **Top-level netlist.** With the same RTL, klayout-tools 0.10.9 produced `51ec42d28a68`
  with 89,973 instances. The 0.10.18 re-pin (#47) produced the committed netlist
  `60a1083eaef9` with 90,117 instances. The freshness check for #515 reproduced it byte for byte.
  The [structural checks](../verification/records/crypto-rot-top-netlist-formal/records/20270102-001640-dc6a1de.md)
  passed for P-12, P-2, the P-10 clear term and the P-14 cone. The top-level checks below
  use that netlist. The key-ladder slot proofs, DRBG/TRNG proofs and core timing runs
  synthesize their own netlists with the same tool pin.
- **Key isolation, per property** (bounds and abstractions are in the records):
  - **Root withdrawal** (decision record 0015). In START, MSG and WAIT, sampling
    `root_key_valid` low during a root derivation cleared scratch and context, preserved
    all four slots and returned `E_ROOT_INVALID` on that edge. The checks passed on RTL
    and on the ladder in the committed top-level netlist. The control failed in all three
    states on both models. [Withdrawal record](../verification/records/root-withdrawal-formal/records/20270102-034358-fc9524b.md).
  - P-5 and P-6. Induction proved the slot mask and lock properties on RTL and on the
    separately mapped `keyladder` with HMAC abstracted. The P-2 cone check passed on both.
    [Key-ladder proofs and controls](../verification/records/keyladder-formal/records/20270102-051450-fc9524b.md).
  - P-7, P-8 and P-9. ABC PDR proved these properties on RTL and on the separately
    mapped modules with AES abstracted. All reachability and negative controls met their
    expectations. [DRBG and TRNG interface record](../verification/records/drbg-trng-formal/records/20270102-034858-fc9524b.md).
  - P-1 (#488, open): at the bus, proven on RTL by k-induction with abstract engines, with `dat_o`
    excepted on reads of, and on idle cycles addressing, the three result windows. The narrower
    reads-only exception #488 asks for does not hold (the read mux follows `adr_i` when idle).
    Each tied engine signal is checked on its RTL module except the `trng_if` handshake
    ([record](../verification/records/bus-isolation-formal/records/20261230-044500-5765b85.md)).
    At the key-ladder boundary, the two-copy checks with real HMAC and SHA-256 reached depth
    24 on RTL and 10 on the mapped module. The bus-level netlist proof remains open.
    P-3 is not claimed as a separate proof.
  - P-10 (#443). Unbounded RTL proofs connect reset, software `ZEROIZE`, TRNG alarm and bus-fault
    escalation to `zr`. On `60a1083eaef9`, ABC BMC3 checked both clear bounds through 12 frames.
    ABC PDR proved both bounds without a depth limit. From `zr`, 5,423 bits clear within one
    edge and 1,920 within two. The same-cycle control failed as expected in frame 4.
    [P-10 proof and coverage record](../verification/records/zeroize-formal/records/20270102-043808-fc9524b.md).
  - P-13 (netlist-to-RTL equivalence) remains open. Of the [eight comparisons on `60a1083eaef9`](../verification/records/netlist-equiv/records/20270102-041254-fc9524b.md),
    only `trng_if` proved equivalent. Its one-gate control was inconclusive.
    `sha256_core`, `hmac_sha256`, `keyladder` and `drbg_top` timed out. Induction left
    cells unproven in `aes_core` and `ctr_drbg`, and their bounded searches found no
    counterexample. The tool refused the bus-logic cut at `u_aes`.
  - P-11: proven on RTL with abstract engines. The RTL changes and decision record 0013 close the
    three findings from #449. Statements 3 and 4 retain RESET and alarm-priority exceptions
    (`verification/records/bus-fault-formal/`, #444).
  - P-4 (#445) has a qualified RTL proof. Varying the three engine output ports leaves top-level
    and key-ladder state equal and affects selected bus reads only within the result windows.
    The valid gates, zeroize response, software-visible `BLK_VALID` and completed DRBG block
    are checked with abstract datapaths. START binding is proven with back-to-back START writes
    allowed, no exception (#462).
    See `verification/records/engine-release-formal/` for the internal-carrier and netlist limits.
- **Gate-level simulation**: the AES and SHA-256 vectors pass on the `klt synthesize` netlists
  (`aes-core-sim-synth`, `sha256-core-sim-synth` records, #179 closed).
- **TRNG interface**: `drbg_top` passes against the sibling's RTL at the `reuse.lock.json` pin
  with no parameter overrides (`verification/records/trng-if-sim/`, #180 closed).
- **Core timing.** With a 20 ns clock at `ss_100C_1v60`, worst setup slack was +6.980 ns
  for `aes_core` and +1.450 ns for `sha256_core`. Neither core had a setup violation.
  [Single-corner pre-layout record](../verification/records/core-pre-layout-sta/records/20270102-033734-fc9524b.md).
- **Whole-block timing.** At 20 ns, the [six-corner pre-layout run](../verification/records/crypto-rot-top-pre-layout-sta/records/20270102-034816-fc9524b.md)
  on `60a1083eaef9` had zero setup and hold violations. The smallest margins were +1.491 ns
  for setup at `ss_n40C_1v60` and +0.187 ns for hold at `ff_n40C_1v95`. At `ss_100C_1v60`,
  11 pins exceeded the slew limit and one exceeded the capacitance limit. At `ss_n40C_1v60`
  the counts were 307 and 32. The other four corners had no such violations.
  Wires were ideal and there were no I/O delays, leaving 42 output ports and 15 flop inputs
  unconstrained at every corner. The [separate root-valid timing limits](../verification/records/crypto-rot-top-pre-layout-sta/records/20261230-064139-47cc02e.md)
  apply only to `2e0103b1d07c`. Routed timing and the spec verdict remain open under #50.
- **Place-and-route flow.** The November 21 run of the committed flow (`layout/place-and-route.json`,
  `flow/pnr/crypto_rot_top/`) used netlist `e16717679e42`. At CTS it recorded 134465 placed
  instances, a 1.8092 mm^2 core at 41.43 % utilization, and power delivery `complete` for that
  stage. The spec's placeholder area budget is 0.50 mm^2 (fallback 0.75 mm^2).
  [Through-CTS record for #295](../verification/records/crypto-rot-top-pnr/records/20261121-095455-1fbbfc0.md).
- **T1 checklist** (`klt signoff`, klayout-tools 0.10.18): **3 of 11 met, 1 not applicable**
  (`manifests/sky130-crypto-rot.signoff.json`, `t1_met_count`).

| Item | Status | Issue |
|---|---|---|
| 1 Design sources | met (`manifests/inventories/item-1.envelope.json`) | #46 (closed) |
| 2 Layout | unmet | #47 |
| 3 DRC clean | unmet | #48 |
| 4 LVS clean | unmet | #49 |
| 5 Corner verification | unmet | #50 (corner STA pending) |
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

**Route `crypto_rot_top`** (#47 (open), the one `loom:very-important` issue). Done when the
routed GDS is committed with the flow that produced it, an item-2 attestation pins it, and
`klt signoff` grades item 2 `met`. The repository client is klayout-tools 0.10.18, and the route
runs as one fleet job on the `heavylong` profile (32 vCPU, 8 h limit); the earlier attempt hit
the 2 h limit of the default profile. Job `klt-par-b95e4d45e0dc` was launched on 2027-01-01 and
had not finished when this was written. Whether 8 h is enough is unmeasured. What remains is
to collect that job, commit the routed artifacts with the route record, and attest item 2.

## Next

Once #47 (open) supplies the routed GDS, netlist, DEF and SPEF, three checks can start in parallel.

- **DRC** (#48 (open)) and **LVS** (#49 (open)) check the routed layout.
- **Corner STA** (#50 (open)) runs `klt sta` on the routed timing inputs at every spec corner at 50 MHz.
  If a corner misses the target, report its closing frequency against the 25 MHz fallback row.

The remaining items depend on results from those checks.

- **Power delivery** (#53 (open)) combines the routed ERC and place-and-route evidence with
  `power_connectivity.status: match` from LVS (#49 (open)) to complete item 11.
- **Post-layout verification** (#82 (open)) and the **characterization report** (#83 (open)), after
  #47 (open) and #50 (open).

## Later

- **Area budget.** The 0.50 mm^2 row is a placeholder "to be re-set from the first SYNTH report".
  The November 21 CTS run measured 1.8092 mm^2 core. Re-setting the row is a spec change with a decision
  record; no issue exists for it (see Open direction questions).
- **Bus-level and remaining properties.** P-11 has a recorded RTL proof with abstract engines
  and named exceptions (`verification/records/bus-fault-formal/`, #444). P-4 has a qualified RTL
  proof (#445). Its netlist proof remains open; the back-to-back START case (#462) is closed.
  The P-1 bus proof also allows `dat_o` to differ on idle cycles that select a result window
  in the read mux. The reads-only requirement in #488 remains open.
- **P-13, sequential equivalence of netlist to RTL.** Seven pre-layout comparisons remain
  inconclusive and the routed netlist still needs a comparison. Until P-13 closes, P-1 through
  P-12 need separate checks on each netlist, including after routing (decision records 0014 and 0016).
- **P-1 on the netlist.** With the idle-cycle exception, the two-trace proof closes by induction
  on RTL with abstract engines. Can the mapped netlist proof close by induction or reach a depth
  that covers one 478-cycle derivation (spec, Open questions 1 and 3)?
- **`gated`-persists-then-`RESEED_REQUIRED`.** The spec names the transition but no persistence
  threshold, so none is implemented; the threshold needs a decision record before it can be built
  or tested (`trng-if-sim` record, "Not covered").
- **Timing closed across corners, then a shuttle seat and measured silicon**: the last ladder
  rungs, all after T1 evidence exists.

## Blocked and waiting

- **#47 (layout)** waits on its fleet route job, not on a tool or a pin: 2AMLogic/2am#9238 and
  2AMLogic/klayout-tools#11988 are closed and the client is pinned to 0.10.18. The job can
  outlast the session that launched it, so a later session reads its state
  (`./flow/pnr/crypto_rot_top/run.sh --status`) and collects it (`--record --attach`) rather
  than launching another. The flow also offers a manual `--local-full-route`.
  [Flow instructions](../flow/pnr/crypto_rot_top/README.md).
- **#48, #49 and the STA half of #50** can start together after #47. Completing **#53** also
  requires #49's power-connectivity result. **#82 and #83** require both #47 and #50.

## Not planned

Per the ratified spec and the README: public-key arithmetic (the sibling `sky130-modexp`'s), a TRNG,
health tests or conditioner (the sibling `sky130-trng`'s), non-volatile root-key storage, scan or
debug access, side-channel countermeasures in v1 (decision record 0008), and any certification,
validation or full-entropy claim. AES-256, AXI4-Lite and the 100 MHz clock are stretch rows that do
not drive architecture before the target closes.

## Open direction questions

1. The November 21 CTS run on the pre-upgrade netlist measured 1.8092 mm^2 core at 41.43 % utilization against a placeholder budget of 0.50 mm^2 (fallback 0.75 mm^2). Should the area row be re-set to the measured figure by a decision record before the route, or should the design be reduced toward the budget first?
2. With the 0.10.0 runner deployed, should the client upgrade and re-attestation land ahead of #47 or as part of it? If the fleet route must wait for that work, should #47 use the manual local route?
3. The reads-only P-1 bus requirement remains open on RTL (#488). Should the netlist proof be
   filed now, or after the T1 layout chain?
4. While every unmet T1 item waits on #47, what should new proposals target: the property work in question 3, more consolidation of the evidence machinery, or nothing until the route lands?

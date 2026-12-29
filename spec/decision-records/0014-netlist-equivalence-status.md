# 0014 - P-13 status after the first per-module equivalence runs: nothing proven, P-13 stays open

Status: Accepted. Date: 2026-12-29. Issue #487. Updates the text of P-13 in
`key-isolation-properties.md`; the property and its mark (**O**) are unchanged.

## Context

P-13 asks for the synthesized and placed netlists to be sequentially
equivalent to the RTL. Its text said `klt equiv` with the sequential engine
was available and that its scaling to this design was unknown. It has now
been run, one module at a time, on the committed pre-layout netlist
(`verification/formal/netlist_equiv/`, records in
`verification/records/netlist-equiv/`).

## Decision

P-13 stays **O**. No module is proven. The row now says what was tried and
why it ended without a verdict:

- `sha256_core`, `aes_core`, `keyladder` (with `hmac_sha256` and
  `sha256_core`): **inconclusive**. The netlist holds registers that the
  register correspondence cannot pair with any RTL register, and the proof
  either timed out or left output cells unproven.
- the bus-facing logic of `crypto_rot_top`: **inconclusive**. `klt` refuses
  the four-instance cut because a submodule output reaches a procedural
  `if`/`case` in the parent. Cutting the instances by editing the sources
  would get around a soundness check of the tool, so it was not done.
- not attempted on their own: `hmac_sha256`, `ctr_drbg`, `drbg_top`,
  `trng_if`; and the routed netlist.

The rule already in the row stands: until a netlist is proven equivalent,
results are not carried from RTL to gates; P-1..P-12 claims on a netlist
rest on runs against that netlist.

No negative control was run: a control is evidence only beside an
`equivalent` verdict, and there is none.

## Not decided here

Synthesizing with `synthesis.memory_nordff`, which `klt` names as preventing
one cause of the unpaired registers, would change the committed netlist and
every record bound to it. It is a separate change.

Nothing here claims certification, validation or side-channel resistance.

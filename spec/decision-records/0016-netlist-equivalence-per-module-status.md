# 0016 - P-13 status after runs on all eight scopes: one module equivalent, P-13 stays open

Status: Accepted. Date: 2026-12-31. Issue #510. Updates the text of P-13 in
`key-isolation-properties.md`; the property and its mark (**O**) are unchanged.

## Context

0014 recorded that `hmac_sha256`, `ctr_drbg`, `drbg_top` and `trng_if` had no
comparison on their own. All four have now been run on the pre-layout netlist
`51ec42d28a68` (record `verification/records/netlist-equiv/records/20261231-083529-8f8b4c9.md`).

## Decision

P-13 stays **O**.

- `trng_if`: **equivalent**; its one-gate negative control is not reported
  equivalent.
- `hmac_sha256`, `ctr_drbg`, `drbg_top`: **inconclusive**.
- `sha256_core`, `aes_core`, `keyladder` and the bus-facing logic remain
  inconclusive as measured on the earlier netlist `089296e5`; they were not
  re-run.
- the routed netlist has no comparison.

The carryover rule of 0014 stands: the netlist is not proven equivalent, so
no P-1..P-12 result is carried from RTL to gates, including results that
concern `trng_if`.

Nothing here claims certification, validation or side-channel resistance.

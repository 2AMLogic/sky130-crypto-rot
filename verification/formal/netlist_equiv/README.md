# netlist_equiv: P-13, RTL against the committed netlist

`klt equiv`, engine `yosys-sequential`, RTL as gold and
`verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v` (pre-layout,
hierarchical) as gate. The [latest record](../../records/netlist-equiv/records/20270102-041254-fc9524b.md)
covers all eight scopes on netlist `60a1083eaef9`. Select the pinned client
explicitly because the driver defaults to klt 0.10.15. These examples use
native Yosys on `PATH` for the comparison.

```sh
export PDK_ROOT="${PDK_ROOT:-$HOME/.ciel}" KLT="$PWD/.venv/bin/klt"
.venv/bin/python verification/formal/netlist_equiv/prove.py trng_if --induction-depth 2 --timeout-s 1800
.venv/bin/python verification/formal/netlist_equiv/prove.py trng_if --control --induction-depth 2 --timeout-s 1800
```

| Proof | Gold | Gate | What it covers or assumes | Outcome on `60a1083eaef9` |
| --- | --- | --- | --- | --- |
| `sha256_core` | `rtl/sha256/sha256_core.v` | module `sha256_core` | the module | inconclusive (stage 1 timeout) |
| `aes_core` | `rtl/aes/aes_core.v` | module `aes_core` | the module | inconclusive (128 cells unproven) |
| `keyladder` | `keyladder.v`, `hmac_sha256.v`, `sha256_core.v` | module `keyladder` with its submodules | includes `hmac_sha256` and `sha256_core` as instantiated | inconclusive (stage 1 timeout) |
| `bus_logic` | `rtl/crypto_rot_top.v` | module `crypto_rot_top` | requested `opaque_cut` for `u_aes`, `u_hmac`, `u_kdf` and `u_drbg`, assuming identical modules on both sides | inconclusive (cut refused at `u_aes`) |
| `hmac_sha256` | `hmac_sha256.v`, `sha256_core.v` | module `hmac_sha256` with `sha256_core` | nothing cut | inconclusive (stage 1 timeout) |
| `ctr_drbg` | `rtl/drbg/ctr_drbg.v` | specialized `ctr_drbg` | the module with external AES signals at its ports | inconclusive (395 cells unproven) |
| `trng_if` | `rtl/trng_if/trng_if.v` | specialized `trng_if` | the module | equivalent (control inconclusive) |
| `drbg_top` | `drbg_top.v`, `ctr_drbg.v`, `trng_if.v`, `aes_core.v` | specialized `drbg_top` with its submodules | nothing cut | inconclusive (stage 1 timeout) |

For `bus_logic` the gate file is the `crypto_rot_top` module alone, with the
`drbg_top` instance's synthesis-generated module name respelled as
`drbg_top` with the RTL's parameters; the four stubs are generated from the
netlist's port declarations. Both derived files are written beside the request
and their sha256 is in the result.
The parameters are read from the RTL's `u_drbg` instance, and the driver
stops unless yosys gives `drbg_top` with those parameters the same module name
as the netlist's instance.

Synthesis names the three modules under `u_drbg` after their parameters. For
`ctr_drbg`, `trng_if` and `drbg_top` the gate file is the committed netlist with
those three module names respelled as the RTL's (`netlist_plain.v`, sha256 in
the result). The driver stops unless yosys, elaborating `drbg_top` with the
`u_drbg` instance's parameters, gives the same three names as the netlist's, and
unless each gold module that `klt` elaborates with its defaults has the same
parameter values, as yosys elaborates them, as its instance under `u_drbg`.

`sha256_core`, `keyladder`, `bus_logic`, `hmac_sha256`, `trng_if` and
`drbg_top` start the bounded search from `rst_n`. `ctr_drbg` has no reset and
starts it from `zeroize`, which its owner asserts after power-up.

The `.fsm` files are the encoding `synth -encfile` chooses for the two
registers it re-encodes, `sha256_core.state` and `ctr_drbg.op_q` (binary to
one-hot), with each signal spelled as the flattened design of that proof names
it: `state` under `sha256_core`, `core.state` under `hmac_sha256`,
`prf.core.state` under `keyladder`, `op_q` under `ctr_drbg`, `u_drbg.op_q` under
`drbg_top`. `trng_if` and `aes_core` have none. They were taken from
`synth -top crypto_rot_top -run begin:fine -encfile <file>` on the sources of
the netlist's synthesis request.

`--control` changes one gate of the judged module (the first NAND2 that drives
a flip-flop D pin becomes a NOR2; in a module with none, as `trng_if`, the first
such NOR2 becomes a NAND2) and runs the same proof. It is only evidence
for a module whose unchanged proof reports `equivalent`.

Runs of the same proof are serialized by a lock on the request directory. The
result's input hashes are the ones `klt` reports; a run without a report
records the inputs captured before launch (`input_hash_source`). A cut `klt`
refuses as unsupported is `inconclusive`; any other run without a report is
`error` and exits 1. `verification/test_netlist_equiv_prove.py` covers these.

The record gives the per-scope diagnostics and reproduction commands. P-13
remains open. The routed netlist comparison is outstanding. Nothing here
is a security or side-channel claim.

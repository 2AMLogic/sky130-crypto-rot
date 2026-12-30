# 0015 - Root-key port timing and withdrawal during a derivation

Status: Accepted. Date: 2026-12-29. Issue #478. Implements 0007, which stays
in force; nothing in it is superseded.

## Context

0007 says the root key is read only while `root_key_valid` is high and that
valid low zeroizes the held copy. It gives no port timing, and the key ladder
checked valid only when it accepted the command: the key was sampled one
clock later, and a later drop left the derivation running.

## Port timing

`root_key[255:0]` and `root_key_valid` are synchronous to `clk`. The block has
no synchronizer on either pin: the integrator meets setup and hold on both at
every rising edge. A `root_key_valid` pulse that no rising edge samples is not
seen.

All 256 bits of `root_key` must be stable whenever `root_key_valid` is high;
change the key only while valid is low.

For a root `DERIVE` (`KDF_CTRL` with `DERIVE` and `PARENT_ROOT`):

| Rising edge | What happens | `root_key_valid` |
|---|---|---|
| N, acceptance (the `KDF_CTRL` write takes effect) | command checked | low refuses the command and changes no slot; the code is `E_ROOT_INVALID` if the command reaches that check (below) |
| N+1, capture | `root_key` is loaded into the KDF HMAC (`u_kdf.prf.k0`); the only edge that samples the key | low aborts; the key is not loaded |
| N+2 .. W | HMAC runs; W writes the destination slot | low aborts |
| after W | HMAC scratch cleared, `done_pulse` | ignored |

At N the ladder reports one code, and two refusals are checked before the root
key: `E_BUSY`, then `E_LOCKED_DST`. So a root `DERIVE` into a locked slot
reports `E_LOCKED_DST` whether `root_key_valid` is high or low. The valid check
comes before `E_MASK_CHANGE`.

The integrator does not need to know W: hold valid high until
`KDF_STATUS.BUSY` reads 0, or read `ERR` afterwards to learn that the
derivation was aborted.

`STATUS[9]` is the pin itself, combinationally, at the time of the read. It is
not a record of whether an earlier derivation saw the key as valid.

## Withdrawal

There is no separate hold register. The held copy of 0007 is the KDF HMAC's
`k0`, plus the state derived from it (`inner` and the SHA-256 core's `w`, `hh`
and `a`..`h`).

On the first rising edge in N+1 .. W that samples `root_key_valid` low:

- `k0`, `inner` and the core registers are zero after that edge (bound: that
  one edge). At N+1 the key is never loaded.
- No slot is written. A destination slot that was empty stays empty; one that
  was already valid keeps its previous value, mask and depth. (0007's "zeroized
  with the slots" is the `zeroize` behaviour and is unchanged; withdrawing
  valid is not a zeroize of the slots.)
- The ladder returns to idle: `KDF_STATUS` shows `BUSY` 0, `ERR` 1, `DONE` 0,
  `ERR_CODE` 7 (`E_ROOT_INVALID`). This reads so from the first cycle that
  shows `BUSY` 0. The ladder's error pulse sets the `ERROR` interrupt pending
  bit one edge later, as for any ladder refusal. With no other error event,
  that is when the bit sets.
- A `KDF_CTRL` write on the sampled withdrawal edge still finds the ladder
  busy, so the bus refuses it like any busy write (0009): `err_o` 1, `ack_o` 0
  and `FAULT_CLS` class 3 (`0x04`), with the usual escalation rules. The command
  never reaches the ladder, whose only report is `E_ROOT_INVALID`. The bus
  refusal is an error event of its own and sets the same `ERROR` pending bit on
  the withdrawal edge itself, one edge before the ladder's pulse. At the standalone
  ladder interface, a command asserted directly on that edge is also refused. Its
  usual `E_BUSY` code is suppressed because the single error port reports
  the interrupted derivation's `E_ROOT_INVALID`.
- `DONE`, `ERR` and `ERR_CODE` belong to the latest accepted `KDF_CTRL` write. A
  write on the first idle cycle is accepted and does not inherit this error.
- Raising valid again does not resume it. Issue a new `DERIVE`.

Valid low does not affect written slots, derivations with a slot parent,
software key loads or any other engine. `zeroize` keeps priority: when both
apply on one edge everything is cleared and no error is reported.

## Consequences

`root_key_valid` now reaches the KDF HMAC clear, the SHA-256 core scrub/reset
and the ladder sequencer through combinational logic. The pre-layout delay
from this pin to those registers has yet to be measured against the 20 ns
(50 MHz) target. A glitch that is sampled low costs the derivation in flight.

## Evidence

`verification/rtl/keyladder/test_keyladder.py` (`root_withdrawal`) reads the
held registers directly; the `KL_NEG_ROOT_HOLD` negative control must fail it.
`verification/rtl/crypto_rot_top/test_crypto_rot_top.py`
(`test_root_key_valid`) checks the bus-visible outcome. The formal check in
`verification/formal/root_withdrawal/prove.py` starts in each active root
derivation state and checks the withdrawal edge on RTL and on the ladder in the
committed top-level netlist. It checks the cleared registers, preserved slot
state and ladder response, with `KL_NEG_ROOT_HOLD` as the clearing control.

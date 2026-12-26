# 0013 - Bus fault gates and the escalation window: AES_DIN while AES is busy, the edges of an operation, and the HMAC_CTRL CLEAR exemption

Status: Accepted. Date: 2026-12-25. Issue #449. Clarifies 0009 and
target-spec.md section 5.

## Context

The P-11 formal flow (record 20261225-083049-293319d, issue #444) compares
the bus front end of `rtl/crypto_rot_top.v` against the 0009 table and
section 5, and found three places where the RTL and the text differ. None of
them opens a read path: `AES_DIN` is write-only and every finding is in what
is refused or when the block zeroizes.

- **F1.** 0009 gives `AES_DIN` (0x12-0x15) the gate `AES`. The RTL's class-3
  term gated `AES_CTRL` but not `AES_DIN`, so a write to `AES_DIN` while
  `aes_core` was busy was acknowledged, changed the input register, set no
  `FAULT_CLS` bit and counted toward no escalation, during a key load
  included.
- **F2.** Section 5 escalates on "a second violation within one operation".
  0009 leaves "operation" to section 5, and the block used the definition in
  its header (from #87): an engine busy, a key-load sequence open, or an
  HMAC message word being serialized. The block forgot a refused violation
  only on a clock edge with no operation on, so in the first cycle after an
  operation ended the earlier violation still counted: a violation there
  escalated. It also counted two cycles as inside the operation that the
  definition does not: the cycle of an accepted command write, and the cycle
  after a key load in which `load_seq_q` is still high but the ladder has left
  its load state. Either could carry the count into a later violation. Each
  is an extra zeroize, never a missed one.
- **F3.** 0009 exempts "`HMAC_CTRL` with only the `CLEAR` bit set" from the
  HMAC busy gate, because the abort must work while busy. The RTL exempted
  `CLEAR` with `START` clear whatever `SLOT` held. Read literally, the text
  also asks for `SLOT` = 0 and for the reserved bits to be clear.

## Decision

1. **`AES_DIN` is gated as the 0009 table says.** A write to any of
   0x12-0x15 while the `aes_core` `busy` output is high is violation class 3:
   `err_o` without `ack_o`, the input register unchanged, `FAULT_CLS` bit 2
   set, and the write counts toward the escalation like every other class-3
   write. The same write while AES is idle is accepted. The text is not
   changed; the RTL now implements it.

2. **An operation has exact edges.** An operation is the span in which an
   engine is busy (`aes_core`, `hmac_sha256`, `keyladder` or `drbg_top`), a
   key-load sequence is open (the ladder is in its load state), or an HMAC
   message word is being serialized. It opens when one of these is first true
   and closes when the last of them is false. In section 5's terms:

   | Cycle | Inside an operation? | What a violation refused earlier in an operation counts for |
   |---|---|---|
   | An engine is busy, a key-load sequence is open, or a message word is being serialized | yes | a second violation in the same operation zeroizes |
   | A key-load sequence is open | yes | any violation zeroizes, first or not |
   | The cycle of an accepted command write, when no engine is busy and no load is open | no | nothing: the earlier violation is not carried into the next operation |
   | After a key load, while `load_seq_q` is still high and the ladder has left its load state | no | nothing |
   | The first cycle after an operation | no | nothing, whatever was refused inside the operation |
   | The cycle after an accepted command write, before the engine reports busy | no | nothing: a violation here is not carried into the operation that follows |

   The "no" rows hold only when nothing else keeps an operation open: every
   engine idle, no key-load sequence open and no word being serialized. An
   operation is the union of these, so a command write or the end of a key
   load while, say, `aes_core` is still busy is inside it.

   Every violation is refused and recorded whatever cycle it is in; the
   table is only about the escalation count. The last two rows are the edges.
   The trailing edge holds for every master. The leading edge takes
   back-to-back accesses to reach, because the 0005 handshake drops `stb_i`
   for one cycle after each transfer; a master that does reach it still needs
   a second violation inside the operation to zeroize.

   A second violation inside one operation, and any violation while a
   key-load sequence is open, still zeroizes every slot. That part of
   section 5 is unchanged.

3. **The CLEAR exemption is `CLEAR` set and `START` clear.** While HMAC is
   busy, a write to `HMAC_CTRL` is exempt from the class-3 gate exactly when
   bit 1 `CLEAR` is set and bit 0 `START` is clear. `SLOT` ([5:4]) and the
   reserved bits are not examined: without `START` the slot field selects
   nothing and reserved bits ignore writes (0009), so the write is the abort,
   and the abort must work while busy. Any `HMAC_CTRL` write with `START` set
   while HMAC is busy is class 3, whether or not `CLEAR` is set. 0009's
   "with only the `CLEAR` bit set" is read this way; the literal reading is
   rejected.

## Why

- **F1.** The table is ratified and explicit, and the block's own class-3
  terms for `KDF_CTRL`, `KDF_CTX`, `KEY_LOAD` and `DRBG_CTRL` already follow
  it. The running block sampled its input at `start`, so the old behaviour
  was not a data hazard, but a host write that lands and is not recorded as
  a violation is a host-visible difference from the map.
- **F2.** Section 5 defines the escalation by the operation. An extra
  zeroize is a spurious `FAULT_ZEROIZED`: two violations that fall on either
  side of the end of an operation are not "within one operation", and a
  master that restarts an engine as it goes idle, or writes a command in the
  cycle it does, is held to a second offence the text does not define. The
  change moves the RTL to the text; the in-operation and key-load rules are
  untouched, and the P-11 proofs keep both as their subjects.
- **F3.** The purpose of the exemption is that the abort works while busy.
  One register holds the slot select and the command bits, so a driver that
  writes the slot with every `HMAC_CTRL` word would have its abort refused,
  and the refusal would count toward a zeroize, over a field that has no
  effect on an abort. The exemption keeps the RTL's behaviour since #87 and
  makes the text say it.

## Alternatives rejected

- **F2: keep the RTL and state the wider window here.** The issue allows
  it. Rejected: the RTL change is two terms, and with it the formal
  statement "a single violation outside a key load does not zeroize" is
  proven for every master, not under a qualification that two cycles carry
  no access after an operation.
- **F3: the literal reading, with the RTL changed to refuse `CLEAR` with
  `SLOT` not zero.** Rejected for the reason above.
- **F1: drop the `AES` gate from the `AES_DIN` row.** Rejected: the input
  register is the block's window and 0009 gates every engine window on its
  engine.

## Consequences

- In the P-11 flow the class-3 definition comes from the 0009 table as
  before, with no carve-out for `AES_DIN`; the finding tasks are replaced by
  negative controls that restore each old behaviour and must fail; and the
  record's statement 5 carries no qualification.
- The top-level bench refuses an `AES_DIN` write while AES is busy, through
  the block's result, and covers the abort while busy.
- `rtl/crypto_rot_top.v` changes its class-3 and escalation terms. An accepted
  HMAC abort also resets the serializer and its word controls so a partial
  word cannot keep the operation window open after the abort. No register
  is added or removed. The violation flag counts only while an operation is on.
- A host that relied on writing `AES_DIN` during an AES block now gets
  `err_o` and `FAULT_CLS` bit 2, as 0009 says.
- No security, certification or side-channel claim is made.

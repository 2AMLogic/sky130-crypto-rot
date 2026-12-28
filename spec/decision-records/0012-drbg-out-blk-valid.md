# 0012 - DRBG_OUT and DRBG_STATUS.BLK_VALID: sticky valid that gates the window

Status: Accepted. Date: 2026-12-25. Issue #447. Clarifies 0009.

## Context

0009 says `DRBG_OUT` is zero while `BLK_VALID` is low. The top level did not
do that: `BLK_VALID` was the core's one-cycle `blk_valid` pulse, which a
polling host would miss, and `DRBG_OUT` showed the core's block register with
no gate. The previous block stayed readable across instantiate, reseed and a
refused generate, and a new block appeared while `BUSY` was still set.

## Decision

`BLK_VALID` is high exactly when the last accepted `DRBG_CTRL` write was a
generate (`CMD` = 3), that command has set `DONE`, and `ERR` is 0. No zeroize
may have happened since. `DRBG_OUT` reads that generate's block while
`BLK_VALID` is high and zero otherwise.

| When | `BLK_VALID` | `DRBG_OUT` |
|---|---|---|
| Before the first generate (after reset or instantiate) | 0 | zero |
| After a generate completes with `ERR` = 0 | 1, sticky | the block; reads do not consume it |
| While a following generate runs (`BUSY`) | 0 | zero |
| After a following instantiate or reseed, running or done | 0 | zero |
| After a refused generate (any nonzero `ERR`) | 0 | zero |
| After a `DRBG_CTRL` write with `CMD` = 0 | 0 | zero |
| After zeroize (any section 5 cause) | 0 | zero |

The flag clears on the same events as `DONE`. A `DRBG_CTRL` write refused on
the bus (class 3, engine busy) is not accepted and changes nothing by itself;
if it escalates, the zeroize row applies. A TRNG `gated` event is not a
zeroize and leaves the window as it is.

## Why

- A host that skips the `ERR` check after a refused generate reads zero, not
  the previous output a second time as if it were new.
- A block is readable only once the whole command, including the SP 800-90A
  Update that follows the output, has completed.
- The host reads one sticky bit; it does not have to sample a pulse.

## Alternative rejected

**"Last completed block since zeroize"**, with no RTL change. It leaves old
output readable after a command that produced none, leaves `BLK_VALID` as a
pulse with no use to a host, and weakens the 0009 statement.

## Consequences

- A host must read `DRBG_OUT` before its next `DRBG_CTRL` write.
- `drbg_top`'s `blk_valid` is not used by the top level. The core's block
  register is unchanged: it is still cleared only by zeroize, and is not
  bus-readable while `BLK_VALID` is low.
- One flop is added at the top level. It holds no key material.
- No security claim is made.

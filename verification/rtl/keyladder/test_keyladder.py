"""cocotb bench for rtl/keyladder/keyladder.v.

Scores the key ladder against verification/model/kdf.py (the layout of
decision record 0003: counter 00000001, label ROT-SLOT, 0x00, 35-byte context,
[L]=00000100) and checks the root-of-trust behaviours the issue lists:

  derivation   root -> slot and root -> slot -> slot for every use_mask bit
               individually and all four together, several (index, context)
               cases; masks without HMAC/AES bits are checked through a child
               derivation (the slot value has no direct engine path).
  permission   every (slot, engine, mask bit): release iff the bit is set,
               and the key output is zero otherwise.
  lock         every refusal leaves all slot state bit-identical (the bench
               peeks at the slot flops s0..s3, v, m, l, d; simulation only).
  load         write-only software load, same lock/mask rules; slot_valid is
               clear while a load is pending or abandoned, set by word 8.
  zeroize      all slots zero, refusals re-armed, a derivation in flight
               leaves no partial key.

Only the AES key port's upper half (slot[255:128]) is observable for masks that
carry only AES bits; that half is compared. CAVP KDFCTR_gen.rsp vectors are not
used here: they carry arbitrary fixed input data, not the 0003 layout.
"""

import random
import sys
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, FallingEdge, RisingEdge

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from verification.model import kdf_ctr_hmac_sha256  # noqa: E402

E_LOCKED_DST, E_PARENT_INVALID, E_NO_KDF_PARENT, E_MASK_CHANGE = 1, 2, 3, 4
E_DEPTH, E_BUSY, E_ROOT_INVALID, E_SELF, E_LOCK_INVALID = 5, 6, 7, 8, 9
ROOT = None
MAX_DERIVE = 3000

fails = []


def check(cond, msg):
    if not cond and len(fails) < 20:
        fails.append(msg)
    return cond


def model_derive(ki, slot, parent_id, mask, ctx):
    context = bytes([parent_id, slot, mask]) + ctx
    assert len(context) == 35
    return kdf_ctr_hmac_sha256(
        ki, counter_bits=32, out_bits=256, before=b"",
        after=b"ROT-SLOT" + b"\x00" + context + (256).to_bytes(4, "big"))


class Bench:
    def __init__(self, dut):
        self.d = dut
        self.rng = random.Random(1)
        self.root = self.rng.randbytes(32)
        self.derived = 0

    async def reset(self):
        d = self.d
        d.rst_n.value = 0
        for s in ("zeroize", "root_key_valid", "cmd_derive", "cmd_lock", "ld_begin", "cmd_slot",
                  "cmd_parent_root", "cmd_parent", "cmd_mask", "cmd_ctx", "ld_valid", "ld_data",
                  "hmac_req", "hmac_slot", "aes_req", "aes_dec", "aes_slot"):
            getattr(d, s).value = 0
        d.root_key.value = int.from_bytes(self.root, "big")
        await ClockCycles(d.clk, 3)
        await FallingEdge(d.clk)
        d.rst_n.value = 1
        d.root_key_valid.value = 1
        await RisingEdge(d.clk)
        await FallingEdge(d.clk)

    async def zeroize(self):
        d = self.d
        await FallingEdge(d.clk)
        d.zeroize.value = 1
        await FallingEdge(d.clk)
        d.zeroize.value = 0

    def snap(self):
        d = self.d
        out = []
        for n in range(4):
            for r in ("s", "v", "m", "l", "d"):
                out.append(int(getattr(d, f"{r}{n}").value))
        return tuple(out)

    async def pulse(self, **sig):
        """One-cycle command; returns (err_code or 0) seen the cycle after."""
        d = self.d
        await FallingEdge(d.clk)
        for k, v in sig.items():
            getattr(d, k).value = v
        await RisingEdge(d.clk)
        await FallingEdge(d.clk)
        for k in sig:
            if k.startswith(("cmd_derive", "cmd_lock", "ld_begin")):
                getattr(d, k).value = 0
        err = int(d.err_code.value) if int(d.err_pulse.value) else 0
        return err

    async def wait_done(self, limit=MAX_DERIVE):
        d = self.d
        for _ in range(limit):
            if int(d.done_pulse.value):
                return True
            await RisingEdge(d.clk)
            await FallingEdge(d.clk)
        return False

    async def derive(self, slot, mask, ctx, parent=ROOT, wait=True):
        d = self.d
        d.cmd_ctx.value = int.from_bytes(ctx, "big")
        sig = dict(cmd_derive=1, cmd_slot=slot, cmd_mask=mask,
                   cmd_parent_root=int(parent is ROOT), cmd_parent=parent or 0)
        err = await self.pulse(**sig)
        if err or not wait:
            return err
        ok = await self.wait_done()
        check(ok, f"derive slot {slot} never completed")
        self.derived += 1
        return 0

    async def lock(self, slot):
        return await self.pulse(cmd_lock=1, cmd_slot=slot)

    async def load(self, slot, mask, key, words=8, begin_only=False):
        d = self.d
        err = await self.pulse(ld_begin=1, cmd_slot=slot, cmd_mask=mask)
        if err or begin_only:
            return err
        for i in range(words):
            await FallingEdge(d.clk)
            d.ld_valid.value = 1
            d.ld_data.value = int.from_bytes(key[4 * i:4 * i + 4], "big")
            await RisingEdge(d.clk)
        await FallingEdge(d.clk)
        d.ld_valid.value = 0
        await RisingEdge(d.clk)
        await FallingEdge(d.clk)
        return 0

    async def load_word(self, key, i):
        """Present word i for one clock; returns after it has been accepted."""
        d = self.d
        await FallingEdge(d.clk)
        d.ld_valid.value = 1
        d.ld_data.value = int.from_bytes(key[4 * i:4 * i + 4], "big")
        await RisingEdge(d.clk)
        await FallingEdge(d.clk)
        d.ld_valid.value = 0

    def valid_bit(self, slot):
        return int(self.d.slot_valid.value) >> slot & 1

    async def release(self, engine, slot):
        """engine: 'hmac' | 'enc' | 'dec'. Returns (key int, deny bit)."""
        d = self.d
        await FallingEdge(d.clk)
        if engine == "hmac":
            d.hmac_req.value = 1
            d.hmac_slot.value = slot
        else:
            d.aes_req.value = 1
            d.aes_dec.value = int(engine == "dec")
            d.aes_slot.value = slot
        await RisingEdge(d.clk)
        await FallingEdge(d.clk)
        key = int(d.hmac_key.value if engine == "hmac" else d.aes_key.value)
        deny = int(d.rel_deny.value)
        d.hmac_req.value = 0
        d.aes_req.value = 0
        return key, deny


def ctx_for(rng):
    return rng.randbytes(32)


def prf_secrets(dut):
    """Every register of the KDF HMAC that holds root key or state derived from it."""
    c = dut.prf.core
    regs = [("k0", dut.prf.k0), ("inner", dut.prf.inner), ("core.w", c.w), ("core.hh", c.hh)]
    regs += [(f"core.{r}", getattr(c, r)) for r in "abcdefgh"]
    return {name: int(sig.value) for name, sig in regs}


async def step(dut):
    await RisingEdge(dut.clk)
    await FallingEdge(dut.clk)


async def start_root_derive(b, slot, mask, ctx):
    """Returns at the falling edge after the acceptance edge N."""
    check(await b.derive(slot, mask, ctx, wait=False) == 0, "withdrawal: root derive refused")


async def root_withdrawal(b):
    """root_key_valid dropped during a root derivation (decision record 0014)."""
    dut = b.d
    rng = b.rng
    await b.zeroize()
    dut.root_key_valid.value = 1
    check(int.from_bytes(b.root, "big") != 0, "withdrawal: root key is zero")

    # reference run: the offsets (edges after acceptance) at which the ladder,
    # HMAC or core state changes, plus the neighbours of each
    ctx = ctx_for(rng)
    await start_root_derive(b, 1, 0b0100, ctx)
    trace = []
    while int(dut.state.value) in (1, 2, 3) and len(trace) < MAX_DERIVE:
        trace.append((int(dut.state.value), int(dut.prf.state.value), int(dut.prf.core.state.value)))
        await step(dut)
    check(await b.wait_done(), "withdrawal: reference derivation never completed")
    # trace[k] is the state before edge N+1+k; dropping valid there is sampled
    # by that edge. k = 0 is the capture edge, the last k is the slot write.
    cuts = {0, 1, len(trace) - 1}
    for k in range(1, len(trace)):
        if trace[k] != trace[k - 1]:
            cuts |= {k - 1, k, min(k + 1, len(trace) - 1)}
    check({t[1] for t in trace} >= {0, 4, 5, 6, 7, 8, 9}, "withdrawal: an HMAC phase was not traced")

    for prior in (False, True):     # destination slot empty, then already valid
        points = sorted(cuts) if not prior else [0, 1, len(trace) // 2, len(trace) - 1]
        for k in points:
            where = f"drop before edge N+{k + 1}, {'valid' if prior else 'empty'} destination"
            await b.zeroize()
            dut.root_key_valid.value = 1
            await b.derive(0, 0b1100, ctx_for(rng))
            if prior:
                await b.derive(1, 0b0100, ctx_for(rng))
            snap = b.snap()
            await start_root_derive(b, 1, 0b0100, ctx)
            for _ in range(k):
                await step(dut)
            if k == 0:
                check(not any(prf_secrets(dut).values()), f"{where}: HMAC not clean before capture")
            else:
                # k0 and inner are zeroed once the MAC is done; core.hh then holds it
                check(any(prf_secrets(dut).values()), f"{where}: nothing held (vacuous)")
            dut.root_key_valid.value = 0
            await step(dut)             # the first edge that samples valid low
            left = [n for n, v in prf_secrets(dut).items() if v]
            check(not left, f"{where}: still holds {left}")
            check(int(dut.busy.value) == 0, f"{where}: busy after withdrawal")
            check(int(dut.err_pulse.value) == 1 and int(dut.err_code.value) == E_ROOT_INVALID,
                  f"{where}: E_ROOT_INVALID not reported")
            check(int(dut.done_pulse.value) == 0, f"{where}: done_pulse on an aborted derivation")
            check(int(dut.ctx_q.value) == 0, f"{where}: ctx kept")
            check(b.snap() == snap, f"{where}: slot state changed")
            # raising valid again does not resume it
            dut.root_key_valid.value = 1
            for _ in range(8 if k else len(trace) + 8):
                await step(dut)
                check(int(dut.busy.value) == 0 and int(dut.done_pulse.value) == 0,
                      f"{where}: derivation resumed")
                check(not any(prf_secrets(dut).values()), f"{where}: HMAC reloaded")
            check(b.snap() == snap, f"{where}: slot state changed after valid returned")
            c2 = ctx_for(rng)
            check(await b.derive(1, 0b0100, c2) == 0, f"{where}: next derive refused")
            got, _ = await b.release("hmac", 1)
            check(got.to_bytes(32, "big") == model_derive(b.root, 1, 0xFF, 4, c2),
                  f"{where}: next derive value")

    # a command refused on the abort edge: the abort is what is reported
    await b.zeroize()
    await start_root_derive(b, 1, 0b0100, ctx)
    await step(dut)
    err = await b.pulse(cmd_lock=1, cmd_slot=0, root_key_valid=0)
    check(err == E_ROOT_INVALID, f"abort with a command in the same cycle: err {err}")
    dut.root_key_valid.value = 1

    # withdrawal one edge after the slot write: the slot stands and completes
    await b.zeroize()
    await start_root_derive(b, 1, 0b0100, ctx)
    for _ in range(len(trace)):
        await step(dut)
    dut.root_key_valid.value = 0
    await step(dut)
    check(int(dut.done_pulse.value) == 1 and int(dut.err_pulse.value) == 0,
          "drop after the slot write: not completed")
    check(not any(prf_secrets(dut).values()), "drop after the slot write: HMAC not cleared")
    got, _ = await b.release("hmac", 1)
    want = model_derive(b.root, 1, 0xFF, 4, ctx)
    check(got.to_bytes(32, "big") == want, "drop after the slot write: slot value")

    # valid low leaves written slots, slot-parent derivations and loads alone
    dut.root_key_valid.value = 1
    await b.zeroize()
    cp, cc = ctx_for(rng), ctx_for(rng)
    await b.derive(0, 0b1100, cp)            # also leaves par_root set
    parent = model_derive(b.root, 0, 0xFF, 0b1100, cp)
    snap = b.snap()
    dut.root_key_valid.value = 0
    await ClockCycles(dut.clk, 4)
    await FallingEdge(dut.clk)
    check(b.snap() == snap, "withdrawal altered a written slot")
    key = rng.randbytes(32)
    check(await b.load(2, 0b0100, key) == 0, "load with root invalid refused")
    got, _ = await b.release("hmac", 2)
    check(got.to_bytes(32, "big") == key, "load with root invalid: value")
    dut.root_key_valid.value = 1
    check(await b.derive(1, 0b0100, cc, parent=0, wait=False) == 0, "slot-parent derive refused")
    dut.root_key_valid.value = 0
    check(await b.wait_done(), "slot-parent derivation disturbed by root_key_valid low")
    got, _ = await b.release("hmac", 1)
    check(got.to_bytes(32, "big") == model_derive(parent, 1, 0, 4, cc), "slot-parent value")
    dut.root_key_valid.value = 1


@cocotb.test()
async def test_keyladder(dut):
    cocotb.start_soon(Clock(dut.clk, 20, unit="ns").start())
    b = Bench(dut)
    rng = b.rng
    await b.reset()
    ZERO = b"\x00" * 32
    ENG_BIT = {"enc": 0, "dec": 1, "hmac": 2}

    # ---- derivation: root -> slot, every mask bit individually and together ----
    for mask in (1, 2, 4, 8, 15):
        for slot in range(4):
            ctx = ZERO if (mask + slot) % 3 == 0 else ctx_for(rng)
            await b.zeroize()
            err = await b.derive(slot, mask, ctx)
            check(err == 0, f"derive refused mask {mask} slot {slot}: {err}")
            want = model_derive(b.root, slot, 0xFF, mask, ctx)
            if mask & 4:
                got, _ = await b.release("hmac", slot)
                check(got.to_bytes(32, "big") == want, f"root->slot{slot} mask {mask}: hmac_key mismatch")
            elif mask & 3:
                eng = "enc" if mask & 1 else "dec"
                got, _ = await b.release(eng, slot)
                check(got == int.from_bytes(want[:16], "big"), f"root->slot{slot} mask {mask}: aes_key mismatch")
            else:
                # KDF-parent only: check through a child derived from it
                cctx = ctx_for(rng)
                err = await b.derive((slot + 1) % 4, 4, cctx, parent=slot)
                check(err == 0, f"child of slot {slot} refused: {err}")
                got, _ = await b.release("hmac", (slot + 1) % 4)
                check(got.to_bytes(32, "big") == model_derive(want, (slot + 1) % 4, slot, 4, cctx),
                      f"slot{slot}->child mismatch")
    # different masks give different keys for the same slot and context
    ctx = ctx_for(rng)
    await b.zeroize()
    await b.derive(0, 0b0100, ctx)
    k1, _ = await b.release("hmac", 0)
    await b.zeroize()
    await b.derive(0, 0b1100, ctx)
    k2, _ = await b.release("hmac", 0)
    check(k1 != k2 and k1 != 0, "mask is not part of the context")

    # ---- chain root -> slot -> slot and depth ----
    for slot_a, slot_b in ((0, 1), (3, 2), (1, 3)):
        await b.zeroize()
        ca, cb = ctx_for(rng), ctx_for(rng)
        await b.derive(slot_a, 0b1100, ca)
        await b.derive(slot_b, 0b0100, cb, parent=slot_a)
        ka = model_derive(b.root, slot_a, 0xFF, 0b1100, ca)
        kb = model_derive(ka, slot_b, slot_a, 0b0100, cb)
        got, _ = await b.release("hmac", slot_b)
        check(got.to_bytes(32, "big") == kb, f"chain {slot_a}->{slot_b} mismatch")
    await b.zeroize()
    await b.derive(0, 0b1100, ZERO)
    await b.derive(1, 0b1100, ZERO, parent=0)
    snap = b.snap()
    check(await b.derive(2, 0b0100, ZERO, parent=1) == E_DEPTH, "depth 3 not refused")
    check(b.snap() == snap, "depth refusal changed state")
    # back-to-back derivations, rederive with same mask and new context
    await b.zeroize()
    for i in range(4):
        await b.derive(i, 0b0100, bytes([i]) * 32)
    for i in range(4):
        got, _ = await b.release("hmac", i)
        check(got.to_bytes(32, "big") == model_derive(b.root, i, 0xFF, 4, bytes([i]) * 32),
              f"back-to-back slot {i}")
    c2 = ctx_for(rng)
    check(await b.derive(2, 0b0100, c2) == 0, "rederive same mask refused")
    got, _ = await b.release("hmac", 2)
    check(got.to_bytes(32, "big") == model_derive(b.root, 2, 0xFF, 4, c2), "rederive value")

    # ---- permission bench ----
    for mask in range(16):
        await b.zeroize()
        for slot in range(4):
            await b.derive(slot, mask, bytes([slot, mask]) * 16)
        for slot in range(4):
            want = model_derive(b.root, slot, 0xFF, mask, bytes([slot, mask]) * 16)
            for eng, bit in ENG_BIT.items():
                got, deny = await b.release(eng, slot)
                allowed = bool(mask >> bit & 1)
                exp = int.from_bytes(want if eng == "hmac" else want[:16], "big") if allowed else 0
                check(got == exp, f"permission slot {slot} {eng} mask {mask:04b}: key {'wrong' if allowed else 'leaked'}")
                check(deny == (0 if allowed else 1), f"permission slot {slot} {eng} mask {mask:04b}: deny={deny}")

    # ---- lock and refusal bench ----
    await b.zeroize()
    await b.derive(0, 0b1100, ctx_for(rng))
    await b.derive(1, 0b1000, ctx_for(rng))             # KDF-parent only, depth 1
    await b.derive(2, 0b0100, ctx_for(rng))             # no KDF-parent
    await b.derive(3, 0b1100, ctx_for(rng), parent=0)   # depth 2
    check(await b.lock(1) == 0, "lock refused")
    snap = b.snap()
    cases = [
        ("derive into locked slot", lambda: b.derive(1, 0b1000, ZERO), E_LOCKED_DST),
        ("derive from locked parent", lambda: b.derive(2, 0b0100, ZERO, parent=1), E_PARENT_INVALID),
        ("parent without KDF-parent", lambda: b.derive(0, 0b1100, ZERO, parent=2), E_NO_KDF_PARENT),
        ("mask change after derivation", lambda: b.derive(2, 0b0101, ZERO), E_MASK_CHANGE),
        ("parent chain deeper than 2", lambda: b.derive(2, 0b0100, ZERO, parent=3), E_DEPTH),
        ("load into locked slot", lambda: b.load(1, 0b1000, ZERO, begin_only=True), E_LOCKED_DST),
        ("load mask change", lambda: b.load(2, 0b0001, ZERO, begin_only=True), E_MASK_CHANGE),
    ]
    for name, fn, want in cases:
        err = await fn()
        check(err == want, f"{name}: err {err}, expected {want}")
        check(b.snap() == snap, f"{name}: state changed")
    await b.zeroize()
    await b.derive(0, 0b1100, ZERO)
    await b.derive(1, 0b1100, ZERO, parent=0)
    snap = b.snap()
    for name, fn, want in (
        ("derive from never-derived parent", lambda: b.derive(2, 0b0100, ZERO, parent=3), E_PARENT_INVALID),
        ("derive slot from itself", lambda: b.derive(0, 0b1100, ZERO, parent=0), E_SELF),
        ("lock of never-derived slot", lambda: b.lock(3), E_LOCK_INVALID),
    ):
        err = await fn()
        check(err == want, f"{name}: err {err}, expected {want}")
        check(b.snap() == snap, f"{name}: state changed")
    dut.root_key_valid.value = 0
    err = await b.derive(2, 0b0100, ZERO)
    check(err == E_ROOT_INVALID, f"root invalid: {err}")
    check(b.snap() == snap, "root invalid changed state")
    dut.root_key_valid.value = 1
    # busy: a second command while a derivation runs
    await b.derive(2, 0b0100, ZERO, wait=False)
    for _ in range(5):
        await RisingEdge(dut.clk)
    await FallingEdge(dut.clk)
    check(int(dut.busy.value) == 1, "busy low during derivation")
    err = await b.derive(3, 0b0100, ZERO)
    check(err == E_BUSY, f"busy refusal: {err}")
    check(await b.wait_done(), "in-flight derivation did not finish")
    check(int(dut.v3.value) == 0, "refused derive-while-busy wrote slot 3")
    # a locked slot cannot be rewritten or have its mask changed until zeroize
    await b.lock(0)
    await b.derive(0, 0b1100, ctx_for(rng))
    await b.derive(0, 0b0001, ctx_for(rng))
    check(await b.derive(0, 0b1100, ZERO) == E_LOCKED_DST, "locked slot rewritten")
    await b.zeroize()
    check(await b.derive(0, 0b0001, ZERO) == 0, "refusal not re-armed after zeroize")

    # ---- software load ----
    await b.zeroize()
    key = rng.randbytes(32)
    check(await b.load(1, 0b1100, key, words=3) == 0, "load refused")
    got, _ = await b.release("hmac", 1)
    check(got == 0, "partial load visible")
    await b.zeroize()
    check(await b.load(1, 0b1100, key) == 0, "load refused")
    await ClockCycles(dut.clk, 2)
    got, _ = await b.release("hmac", 1)
    check(got.to_bytes(32, "big") == key, "loaded key mismatch")
    check(await b.derive(2, 0b0100, ZERO, parent=1) == 0, "derive from loaded parent refused")
    got, _ = await b.release("hmac", 2)
    check(got.to_bytes(32, "big") == model_derive(key, 2, 1, 4, ZERO), "child of loaded key")
    check(await b.load(1, 0b0100, key, begin_only=True) == E_MASK_CHANGE, "load mask change allowed")
    await b.lock(1)
    check(await b.load(1, 0b1100, key, begin_only=True) == E_LOCKED_DST, "load into locked slot")

    # ---- slot_valid during a software load ----
    for slot in range(4):
        for start in (0, 1):    # empty slot; same-mask reload of a valid, unlocked slot
            where = f"slot {slot} {'reload' if start else 'empty'} load"

            async def begin(phase):
                await b.zeroize()
                if start:
                    check(await b.load(slot, 0b1100, rng.randbytes(32)) == 0, f"{where}: setup refused")
                check(b.valid_bit(slot) == start, f"{where}: starting slot_valid is not {start} ({phase})")
                check(await b.load(slot, 0b1100, key, begin_only=True) == 0, f"{where}: begin refused ({phase})")
                check(b.valid_bit(slot) == 0, f"{where}: slot_valid set after begin ({phase})")

            # completed load: clear through word 7, set by word 8
            await begin("completed")
            for i in range(8):
                await b.load_word(key, i)
                check(b.valid_bit(slot) == int(i == 7),
                      f"{where}: slot_valid {b.valid_bit(slot)} after word {i + 1}")
            # abandoned load: stays clear while idle, and after zeroize
            words = (2 * slot + start) % 7 + 1    # across the cases, every cut from 1 to 7
            await begin("abandoned")
            for i in range(words):
                await b.load_word(key, i)
            for _ in range(8):
                await FallingEdge(dut.clk)
                check(b.valid_bit(slot) == 0, f"{where}: slot_valid set while abandoned after word {words}")
            await b.zeroize()
            check(b.valid_bit(slot) == 0, f"{where}: slot_valid set after zeroize of abandoned load")

    # ---- zeroize bench ----
    await b.zeroize()
    for s in range(4):
        await b.derive(s, 0b1111, bytes([s]) * 32)
    await b.lock(2)
    await b.zeroize()
    snap = b.snap()
    check(all(x == 0 for x in snap), "zeroize left slot state nonzero")
    for s in range(4):
        for eng in ENG_BIT:
            got, deny = await b.release(eng, s)
            check(got == 0, f"slot {s} {eng} nonzero after zeroize")
    check(await b.derive(2, 0b1111, ZERO) == 0, "locked slot not re-armed")
    # zeroize mid-derivation at several points: no partial key survives
    for cut in (3, 40, 160, 400):
        await b.zeroize()
        await b.derive(1, 0b1100, ZERO, wait=False)
        await ClockCycles(dut.clk, cut)
        await b.zeroize()
        await ClockCycles(dut.clk, 700)
        check(all(x == 0 for x in b.snap()), f"zeroize at {cut} left state")
        check(int(dut.busy.value) == 0, f"busy after zeroize at {cut}")
        check(await b.derive(1, 0b1100, ZERO) == 0, f"derive after abort at {cut}")
        got, _ = await b.release("hmac", 1)
        check(got.to_bytes(32, "big") == model_derive(b.root, 1, 0xFF, 0b1100, ZERO),
              f"derive after abort at {cut}: value")

    await root_withdrawal(b)

    dut._log.info(f"SUMMARY derivations={b.derived} failures={len(fails)}")
    for f in fails:
        dut._log.error(f"first failing check: {f}")
    assert not fails, "first failing check: " + fails[0]

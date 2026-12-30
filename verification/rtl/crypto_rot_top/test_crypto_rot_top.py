"""cocotb bench for rtl/crypto_rot_top.v: everything through the register bus.

The bus is the only access the host has, and the bench uses nothing else
(no hierarchical DUT pokes; the sibling pins are driven by the port-protocol
stub in verification/rtl/trng_if/trngmodel.py, as the drbg_top bench does).
One cocotb module with shared bus helpers; the negative controls
(TOP_NEG_ZEROIZE, TOP_NEG_FAULT, KL_NEG_ZEROIZE, TOP_NEG_IRQ_STICKY) must
make it fail.

    test_status_regs   reset state of STATUS/ZCAUSE/IRQ_*, W1C and RW
                       behaviour, and the class 1/2/4 fault responses
                       (undefined address, write to STATUS, read of a
                       write-only register, high address bits).
    test_irq_sticky    directed: an event landing on the same cycle as a bus
                       write is still captured (IRQ_PEND.ALARM and the
                       ZCAUSE alarm cause survive a same-cycle IRQ_MASK
                       write; alarm_ev is placed deterministically from the
                       trng_alarm port).
    test_kats          end-to-end published-vector KATs through the bus:
                       FIPS 197 vectors with the vector key loaded into a
                       slot (encrypt and decrypt), RFC 4231 cases 1-3 via
                       KEY_LOAD (case 4's 131-byte key is not bus-reachable
                       in v1, by 0009), derived-slot AES/HMAC cross-checked
                       against verification/model/*, KDF refusals surfacing,
                       DENY paths, and the class 3 busy-write gates
                       (AES_CTRL / DRBG_CTRL / KDF_CTRL while busy).
    test_aes_din_gate AES_DIN while AES is busy is class 3: refused, the
                       input register unchanged, counted toward escalation
                       (0009 table, 0013; #449).
    test_hmac_abort    HMAC_CTRL CLEAR while HMAC is busy is the abort and
                       is accepted, whatever SLOT holds; START is not exempt
                       (0009, 0013; #449).
    test_escalation_window a violation refused inside an operation stops
                       counting the cycle the operation ends (0013; #449).
    test_aes_done    AES_STATUS.DONE against 0009: zero from START until
                       that operation completes (#446).
    test_aes_consecutive_start
                       a second AES_CTRL START on the cycle right after
                       the first is refused (class 3) and the start in
                       flight keeps its own slot and direction (#454), in
                       all four allow/deny orders of the pair (#462).
    test_hmac_consecutive_start
                       the same for HMAC_CTRL in all four orders, plus
                       CLEAR alone on the cycle after a START still
                       aborts (#454).
    test_drbg          instantiate/generate/reseed from the stub's words
                       against verification/model/ctr_drbg.py, the GEN_BITS
                       >128 refusal (ERR=3 without starting), generate before
                       instantiate, DRBG_OUT reads do not consume, and
                       software ZEROIZE -> re-instantiate.
    test_zeroize       the target-spec.md section 5 zeroize events: software
                       ZEROIZE, TRNG alarm (in to ALARM_ZEROIZED and out the
                       other side), TRNG gated (RESEED_REQUIRED, keys kept),
                       and zeroize during an in-flight AES operation.
    test_escalation    the section 5 bus-violation escalation: a second
                       violation within one operation zeroizes all slots
                       (FAULT_ZEROIZED, ZCAUSE bit 2), any violation during
                       key load escalates immediately, a busy-gated KDF_CTRL
                       write is a violation, and software ZEROIZE recovers.
    test_key_readback  with root key, four slot keys (derived and loaded), a
                       seeded DRBG and live engine outputs, a sweep of all
                       128 word addresses returns no 32-bit word of any key,
                       the root key, the seed or the DRBG state; err reads
                       return zero.

A correct KAT is a correctness claim only; this bench makes no key-isolation,
side-channel, timing or certification claim (the formal proofs are #46's
second child).
"""

import random
import sys
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, RisingEdge

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "verification/rtl/trng_if"))

from trngmodel import TrngStub, bit  # noqa: E402
from verification.model import aes as model_aes  # noqa: E402
from verification.model import vectorlib  # noqa: E402
from verification.model.ctr_drbg import CtrDrbg  # noqa: E402
from verification.model.hmac_sha256 import hmac_sha256 as model_hmac  # noqa: E402
from verification.model.kdf import kdf_ctr_hmac_sha256  # noqa: E402

STATUS, CTRL, IRQ_MASK, IRQ_PEND, FAULT_CLS, ZCAUSE = range(0x00, 0x06)
AES_CTRL, AES_STATUS, AES_DIN, AES_DOUT = 0x10, 0x11, 0x12, 0x16
HMAC_CTRL, HMAC_STATUS, HMAC_MSG_CTL, HMAC_MSG_DATA, HMAC_MAC = 0x20, 0x21, 0x22, 0x23, 0x28
KDF_CTRL, KDF_STATUS, KDF_CTX, KEY_LOAD = 0x40, 0x41, 0x44, 0x4C
DRBG_CTRL, DRBG_STATUS, DRBG_OUT = 0x60, 0x61, 0x62

ST_RESET, ST_UNSEEDED, ST_READY, ST_RESEED_REQ, ST_ALARM_Z, ST_FAULT_Z = range(6)

WORDS = {
    STATUS, IRQ_MASK, IRQ_PEND, FAULT_CLS, ZCAUSE, AES_STATUS, HMAC_STATUS,
    KDF_STATUS, DRBG_STATUS,
} | set(range(AES_DOUT, AES_DOUT + 4)) | set(range(HMAC_MAC, HMAC_MAC + 8)) \
  | set(range(DRBG_OUT, DRBG_OUT + 4))
WRITE_ONLY = {CTRL, AES_CTRL, AES_DIN, AES_DIN + 1, AES_DIN + 2, AES_DIN + 3,
              HMAC_CTRL, HMAC_MSG_CTL, HMAC_MSG_DATA, KDF_CTRL,
              KEY_LOAD, DRBG_CTRL} | set(range(KDF_CTX, KDF_CTX + 8))
UNDEFINED = {a for a in range(0x80) if a not in WORDS and a not in WRITE_ONLY}

FIPS_PT = bytes.fromhex("3243f6a8885a308d313198a2e0370734")   # FIPS 197 App. B


def words(b):
    """Bytes -> list of big-endian 32-bit words (0009: word 0 is the MSW)."""
    return [int.from_bytes(b[4 * i:4 * i + 4], "big") for i in range(len(b) // 4)]


def from_words(ws):
    return b"".join(w.to_bytes(4, "big") for w in ws)


class Bus:
    """Single-cycle Wishbone master; one transfer takes two clk cycles."""

    def __init__(self, dut):
        self.d = dut
        self.proto_viol = []

    async def xfer(self, we, addr, wdata=0):
        d = self.d
        await FallingEdge(d.clk)
        d.cyc_i.value = 1
        d.stb_i.value = 1
        d.we_i.value = int(we)
        d.adr_i.value = addr
        d.dat_i.value = wdata
        await RisingEdge(d.clk)
        ack, err, rdata = bit(d.ack_o), bit(d.err_o), bit(d.dat_o)
        if ack + err != 1:
            self.proto_viol.append(f"xfer 0x{addr:02X}: ack={ack} err={err}")
        if err and rdata != 0:
            self.proto_viol.append(f"err response 0x{addr:02X} with dat={rdata:#x}")
        await FallingEdge(d.clk)
        d.cyc_i.value = 0
        d.stb_i.value = 0
        d.we_i.value = 0
        return rdata, err

    async def write(self, addr, data):
        _, err = await self.xfer(1, addr, data)
        return err

    async def read(self, addr):
        return await self.xfer(0, addr)

    async def write_then_read(self, waddr, data, raddr):
        """A write and a read on consecutive cycles, no idle cycle between.
        Returns (write err, read data)."""
        d = self.d
        await FallingEdge(d.clk)
        d.cyc_i.value = 1
        d.stb_i.value = 1
        d.we_i.value = 1
        d.adr_i.value = waddr
        d.dat_i.value = data
        await RisingEdge(d.clk)
        werr = bit(d.err_o)
        await FallingEdge(d.clk)
        d.we_i.value = 0
        d.adr_i.value = raddr
        await RisingEdge(d.clk)
        rdata = bit(d.dat_o)
        await FallingEdge(d.clk)
        d.cyc_i.value = 0
        d.stb_i.value = 0
        return werr, rdata

    async def writes2(self, addr1, data1, addr2, data2):
        """Two writes on consecutive cycles: cyc_i/stb_i stay high across the
        pair and only adr_i/dat_i change between them. 0005 does not require
        a master to drop stb_i the cycle after a transfer, so the second write
        lands on the decision cycle of a START issued by the first. Returns
        [err of the first write, err of the second]."""
        d = self.d
        errs = []
        await FallingEdge(d.clk)
        for addr, wdata in ((addr1, data1), (addr2, data2)):
            d.cyc_i.value = 1
            d.stb_i.value = 1
            d.we_i.value = 1
            d.adr_i.value = addr
            d.dat_i.value = wdata
            await RisingEdge(d.clk)
            ack, err, rdata = bit(d.ack_o), bit(d.err_o), bit(d.dat_o)
            if ack + err != 1:
                self.proto_viol.append(f"writes2 0x{addr:02X}: ack={ack} err={err}")
            if err and rdata != 0:
                self.proto_viol.append(f"err response 0x{addr:02X} with dat={rdata:#x}")
            errs.append(err)
            await FallingEdge(d.clk)
        d.cyc_i.value = 0
        d.stb_i.value = 0
        d.we_i.value = 0
        return errs


class Top:
    """Shared helpers: reset, stub, status polling, engine operations."""

    def __init__(self, dut):
        self.d = dut
        self.bus = Bus(dut)
        self.fails = []
        self.rng = random.Random(2026)
        self.root = bytes.fromhex(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        self.stub = TrngStub(dut, ratio=40)
        self.drbg_model = CtrDrbg(use_df=True, key_bits=128, reseed_interval=65536)
        self.slot = {}                      # slot -> (kind, value bytes)

    def check(self, cond, msg):
        if not cond and len(self.fails) < 20:
            self.fails.append(msg)
        return cond

    async def cycles(self, n):
        for _ in range(n):
            await FallingEdge(self.d.clk)

    async def reset(self):
        d = self.d
        d.rst_n.value = 0
        d.cyc_i.value = 0
        d.stb_i.value = 0
        d.we_i.value = 0
        d.adr_i.value = 0
        d.dat_i.value = 0
        d.root_key.value = int.from_bytes(self.root, "big")
        d.root_key_valid.value = 0
        cocotb.start_soon(Clock(d.clk, 20, unit="ns").start())
        cocotb.start_soon(self.monitor())
        self.stub.start()
        await self.cycles(6)
        await FallingEdge(d.clk)
        d.rst_n.value = 1
        d.root_key_valid.value = 1
        for _ in range(20):
            await self.cycles(1)
            st, _ = await self.bus.read(STATUS)
            if st & 0x7 == ST_UNSEEDED:
                return
        self.check(False, "reset never reached UNSEEDED")

    async def monitor(self):
        """Independent bus-protocol checker (0005 shape)."""
        d = self.d
        while True:
            await RisingEdge(d.clk)
            stb, cyc = bit(d.stb_i), bit(d.cyc_i)
            ack, err = bit(d.ack_o), bit(d.err_o)
            if not (stb and cyc) and (ack or err):
                self.bus.proto_viol.append("response while cyc/stb low")
            if ack and err:
                self.bus.proto_viol.append("ack_o and err_o both high")

    def drain_proto(self):
        viol = self.bus.proto_viol
        self.bus.proto_viol = []
        return viol

    async def wait_ready(self):
        """Sibling start-up: STATUS mirrors must show ungated and started."""
        for _ in range(200_000):
            st, _ = await self.bus.read(STATUS)
            if (st >> 8) & 1 and not (st >> 6) & 1:
                return
            await self.cycles(1)
        self.check(False, "sibling never became ready")

    async def wait_state(self, want, limit=200_000):
        for _ in range(limit):
            st, _ = await self.bus.read(STATUS)
            if st & 0x7 == want:
                return st
            await self.cycles(1)
        self.check(False, f"STATE never reached {want}")
        return None

    async def poll(self, addr, bits, limit):
        for _ in range(limit):
            v, _ = await self.bus.read(addr)
            if v & bits:
                return v
            await self.cycles(1)
        self.check(False, f"poll 0x{addr:02X} bits {bits:#x} timed out")
        return None

    async def poll_clear(self, addr, bits, limit):
        for _ in range(limit):
            v, _ = await self.bus.read(addr)
            if not v & bits:
                return v
            await self.cycles(1)
        self.check(False, f"poll-clear 0x{addr:02X} bits {bits:#x} timed out")
        return None

    async def kdf_derive(self, slot, mask, ctx, parent=None):
        """Derive slot (parent = None for the root). Returns (err, status)."""
        for i, w in enumerate(words(ctx)):
            if await self.bus.write(KDF_CTX + i, w):
                return "ctx write faulted", None
        ctrl = (mask & 0xF) << 16
        if parent is None:
            ctrl |= 1 << 8
        else:
            ctrl |= (parent & 3) << 12
        ctrl |= (slot & 3) << 4 | 1
        if await self.bus.write(KDF_CTRL, ctrl):
            return "KDF_CTRL faulted", None
        st = await self.poll(KDF_STATUS, (1 << 1) | (1 << 2), 20_000)
        if st is None:
            return "KDF never finished", None
        if st & (1 << 2):
            return f"KDF err code {st >> 4 & 0xF}", st
        key = kdf_ctr_hmac_sha256(
            self.root, counter_bits=32, out_bits=256, before=b"",
            after=b"ROT-SLOT" + b"\x00"
            + bytes([0xFF if parent is None else parent, slot, mask]) + ctx
            + (256).to_bytes(4, "big"))
        self.slot[slot] = ("derive", key)
        return None, st

    async def kdf_load(self, slot, mask, key32):
        if await self.bus.write(KDF_CTRL, (mask & 0xF) << 16 | (slot & 3) << 4 | 1 << 2):
            return "LOAD_BEGIN faulted"
        for w in words(key32):
            if await self.bus.write(KEY_LOAD, w):
                return "KEY_LOAD faulted"
        st = await self.poll(KDF_STATUS, (1 << 1) | (1 << 2), 20_000)
        if st is None:
            return "load never finished"
        if st & (1 << 2):
            return f"load err code {st >> 4 & 0xF}"
        self.slot[slot] = ("load", key32)
        return None

    async def kdf_lock(self, slot):
        return await self.bus.write(KDF_CTRL, (slot & 3) << 4 | 2)

    async def aes_run(self, slot, decrypt, block16):
        for i, w in enumerate(words(block16)):
            if await self.bus.write(AES_DIN + i, w):
                return None, "DIN faulted"
        if await self.bus.write(AES_CTRL, (slot & 3) << 4 | decrypt << 1 | 1):
            return None, "start faulted"
        st = await self.poll(AES_STATUS, (1 << 1) | (1 << 2), 5_000)
        if st is None:
            return None, "AES never finished"
        if st & (1 << 2):
            return None, "denied"
        await self.poll_clear(AES_STATUS, 1, 100)
        deny, _ = await self.bus.read(AES_STATUS)
        if deny & (1 << 2):
            return None, "denied"
        out = b""
        for i in range(4):
            w, err = await self.bus.read(AES_DOUT + i)
            if err:
                return None, "DOUT read faulted"
            out += w.to_bytes(4, "big")
        return out, None

    async def aes_dout(self):
        out = []
        for i in range(4):
            w, e = await self.bus.read(AES_DOUT + i)
            self.check(e == 0, "AES_DOUT read faulted")
            out.append(w)
        return from_words(out)

    async def aes_start_watch(self, value, when):
        """Write AES_CTRL, then read AES_STATUS from the very next cycle until
        the operation ends: DONE must be 0 on every read that is BUSY or
        precedes it, and 1 afterwards."""
        err, st = await self.bus.write_then_read(AES_CTRL, value, AES_STATUS)
        self.check(err == 0, f"{when}: start faulted")
        self.check(st & 0x6 == 0, f"{when}: first AES_STATUS read {st:#x}")
        busy_seen = 0
        for _ in range(5_000):
            st, _ = await self.bus.read(AES_STATUS)
            if st & 1:
                busy_seen += 1
                self.check(st == 1, f"{when}: AES_STATUS {st:#x} while busy")
            elif busy_seen:
                break
            else:
                self.check(st == 0, f"{when}: AES_STATUS {st:#x} before busy")
        self.check(busy_seen > 0, f"{when}: never busy")
        for _ in range(3):                 # sticky, and a read does not clear
            st, _ = await self.bus.read(AES_STATUS)
            self.check(st == 2, f"{when}: AES_STATUS {st:#x} after completion")

    async def irq_done(self):
        v, _ = await self.bus.read(IRQ_PEND)
        return v & 1

    async def feed_gap(self):
        """Let the serializer drain: the FEED gate refuses a word written while
        the previous one is still serializing (class 3 by 0009). MSG_READY
        stays high through the drain, so wait for five consecutive high probes."""
        ok = 0
        while ok < 5:
            await self.cycles(1)
            st, _ = await self.bus.read(HMAC_STATUS)
            ok = ok + 1 if st & (1 << 2) else 0

    async def hmac_run(self, slot, msg):
        if await self.bus.write(HMAC_CTRL, (slot & 3) << 4 | 1):
            return None, "start faulted"
        ready = await self.poll(HMAC_STATUS, 1 << 2, 20_000)
        if ready is None:
            return None, "MSG_READY never rose"
        return await self.hmac_feed(msg, ready)

    async def hmac_feed(self, msg, ready):
        """Feed a message to a started HMAC operation and read the MAC."""
        n = len(msg)
        ctl_err = None
        if n == 0:
            if await self.bus.write(HMAC_MSG_CTL, (1 << 3) | (1 << 2)):
                ctl_err = f"MSG_CTL faulted (status {ready:#x})"
            if await self.bus.write(HMAC_MSG_DATA, 0):
                ctl_err = f"MSG_DATA faulted (status {ready:#x})"
        else:
            full, rem = divmod(n, 4)
            for i in range(full - (rem == 0)):
                if i:
                    await self.feed_gap()
                if await self.bus.write(HMAC_MSG_DATA, words(msg[4 * i:])[0]):
                    ctl_err = f"MSG_DATA faulted (status {ready:#x})"
            await self.feed_gap()
            if rem == 0:
                if await self.bus.write(HMAC_MSG_CTL, 3 | (1 << 2)):   # 4 bytes + LAST
                    ctl_err = f"MSG_CTL faulted (status {ready:#x})"
                if await self.bus.write(HMAC_MSG_DATA, words(msg[-4:])[0]):
                    ctl_err = f"MSG_DATA faulted (status {ready:#x})"
            else:
                if await self.bus.write(HMAC_MSG_CTL, (rem - 1) | (1 << 2)):
                    ctl_err = f"MSG_CTL faulted (status {ready:#x})"
                tail = msg[-rem:].ljust(4, b"\x00")
                if await self.bus.write(HMAC_MSG_DATA, words(tail)[0]):
                    ctl_err = f"MSG_DATA faulted (status {ready:#x})"
        if ctl_err:
            st, _ = await self.bus.read(HMAC_STATUS)
            return None, f"{ctl_err} now {st:#x}"
        st = await self.poll(HMAC_STATUS, 1 << 1, 60_000)
        if st is None:
            return None, "MAC_VALID never rose"
        tag = b""
        for i in range(8):
            w, err = await self.bus.read(HMAC_MAC + i)
            if err:
                return None, "MAC read faulted"
            tag += w.to_bytes(4, "big")
        return tag, None

    async def drbg_seed(self, reseed=False):
        """Instantiate (or reseed) from the stub's words; update the model."""
        before = len(self.stub.pops)
        if await self.bus.write(DRBG_CTRL, 2 if reseed else 1):
            return "DRBG_CTRL faulted"
        st = await self.poll(DRBG_STATUS, 1 << 1, 2_000_000)
        if st is None:
            return "DRBG never finished"
        err = (st >> 2) & 3
        if err:
            return f"DRBG err {err}"
        pops = [w for _, _, w in self.stub.pops[before:]]
        want = 8 if reseed else 16
        if len(pops) != want:
            return f"stub popped {len(pops)} words, want {want}"
        raw = from_words(pops)
        if reseed:
            self.drbg_model.reseed(raw)
        else:
            self.drbg_model.instantiate(raw[:32], raw[32:])
        return None

    async def drbg_generate(self, bits):
        if await self.bus.write(DRBG_CTRL, (bits & 0x7FF) << 16 | 3):
            return None, "generate faulted"
        st = await self.poll(DRBG_STATUS, 1 << 1, 200_000)
        if st is None:
            return None, "generate never finished"
        err = (st >> 2) & 3
        if err:
            return None, f"err {err}"
        out = b""
        for i in range(4):
            w, e = await self.bus.read(DRBG_OUT + i)
            if e:
                return None, "OUT read faulted"
            out += w.to_bytes(4, "big")
        return out, None

    async def drbg_window(self):
        """(DRBG_STATUS.BLK_VALID, the four DRBG_OUT words as bytes)."""
        out = []
        for i in range(4):
            w, e = await self.bus.read(DRBG_OUT + i)
            self.check(e == 0, "DRBG_OUT read faulted")
            out.append(w)
        st, _ = await self.bus.read(DRBG_STATUS)
        return st >> 7 & 1, from_words(out)

    async def drbg_window_closed(self, when):
        valid, out = await self.drbg_window()
        self.check(valid == 0, f"BLK_VALID high {when}")
        self.check(out == bytes(16), f"DRBG_OUT not zero {when}: {out.hex()}")

    async def drbg_window_open(self, block, when):
        """Read twice: BLK_VALID is sticky and a read does not consume."""
        for _ in range(2):
            valid, out = await self.drbg_window()
            self.check(valid == 1, f"BLK_VALID low {when}")
            self.check(out == block, f"DRBG_OUT wrong {when}: {out.hex()}")

    async def drbg_command_closes(self, value, when):
        """Write DRBG_CTRL and check the window on every poll until DONE."""
        self.check(await self.bus.write(DRBG_CTRL, value) == 0, f"{when}: faulted")
        busy_seen = 0
        for _ in range(100_000):
            valid, out = await self.drbg_window()
            st, _ = await self.bus.read(DRBG_STATUS)
            if st >> 1 & 1:
                return st
            busy_seen += st & 1
            self.check(valid == 0 and out == bytes(16),
                       f"window open {when}, before DONE: {valid} {out.hex()}")
        self.check(False, f"{when}: never finished")
        return 0

    async def sw_zeroize(self):
        if await self.bus.write(CTRL, 1):
            self.check(False, "ZEROIZE write faulted")
        for _ in range(200):
            await self.cycles(1)
            st, _ = await self.bus.read(STATUS)
            if st & 0x7 == ST_UNSEEDED and st >> 16 == 0:
                return
        self.check(False, "software ZEROIZE never settled")

    async def seed_and_derive(self):
        """Common setup: DRBG seeded, slot 0 AES-enc, slot 1 AES-dec,
        slot 2 HMAC, slot 3 loaded key. Returns True on success."""
        e = await self.drbg_seed()
        self.check(e is None, f"instantiate: {e}")
        if e:
            return False
        errs = []
        e, _ = await self.kdf_derive(0, 0b0001, self.rng.randbytes(32))
        if e:
            errs.append(f"slot0: {e}")
        e, _ = await self.kdf_derive(1, 0b0010, self.rng.randbytes(32))
        if e:
            errs.append(f"slot1: {e}")
        e, _ = await self.kdf_derive(2, 0b0100, self.rng.randbytes(32))
        if e:
            errs.append(f"slot2: {e}")
        load_key = self.rng.randbytes(32)
        e = await self.kdf_load(3, 0b0100, load_key)
        if e:
            errs.append(f"slot3: {e}")
        self.check(not errs, "seed_and_derive: " + "; ".join(errs))
        return not errs

    def secrets(self):
        """Every 32-bit word of key material the block currently holds."""
        forb = set(words(self.root))
        for _, val in self.slot.values():
            forb |= set(words(val))
        forb |= set(words(self.drbg_model.key))
        forb |= set(words(self.drbg_model.v))
        for _, _, w in self.stub.pops:
            forb.add(w)
        return forb


async def clear_faults(t):
    v, _ = await t.bus.read(FAULT_CLS)
    if v:
        await t.bus.write(FAULT_CLS, v)
    v, _ = await t.bus.read(IRQ_PEND)
    if v:
        await t.bus.write(IRQ_PEND, v)


@cocotb.test()
async def test_status_regs(dut):
    t = Top(dut)
    await t.reset()

    st, err = await t.bus.read(STATUS)
    t.check(not err and st & 0x7 == ST_UNSEEDED, f"post-reset STATE {st & 7:#x} err={err}")
    t.check(st >> 3 & 1 == 0 and st >> 16 == 0 and not (st >> 5) & 1,
            f"post-reset busy/slots/seeded: {st:#010x}")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc == 1, f"ZCAUSE after reset {zc:#x}, want bit 0")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq == 0, f"IRQ_PEND after reset {irq:#x}")
    mask, _ = await t.bus.read(IRQ_MASK)
    t.check(mask == 0, f"IRQ_MASK after reset {mask:#x}")
    t.check(bit(dut.irq_o) == 0, "irq_o high after reset with mask clear")

    # W1C on ZCAUSE: write 1 clears, write 0 does not resurrect
    err = await t.bus.write(ZCAUSE, 1)
    t.check(not err, "ZCAUSE W1C write faulted")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc == 0, f"ZCAUSE not cleared: {zc:#x}")
    err = await t.bus.write(ZCAUSE, 0)
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc == 0, f"ZCAUSE write-0 changed it: {zc:#x}")

    # IRQ_MASK is RW with one live bit
    await t.bus.write(IRQ_MASK, 0xFFFF_FFFF)
    mask, _ = await t.bus.read(IRQ_MASK)
    t.check(mask == 1, f"IRQ_MASK reserved bits not reserved: {mask:#x}")

    # fault classes 1, 2, 4 (class 3 gates are test_kats/test_escalation)
    cases = [
        (0x06, "read", "undefined 0x06", 1),
        (0x30, "read", "undefined 0x30", 1),
        (0x7F, "write", "undefined 0x7F", 1),
        (0x100, "read", "high address bit", 1),
        (STATUS, "write", "write to STATUS", 2),
        (CTRL, "read", "read of CTRL", 4),
        (AES_DIN, "read", "read of AES_DIN", 4),
        (KEY_LOAD, "read", "read of KEY_LOAD", 4),
    ]
    seen = 0
    for addr, kind, what, cls in cases:
        if kind == "read":
            data, err = await t.bus.read(addr)
            t.check(err == 1 and data == 0, f"{what}: err={err} dat={data:#x}")
        else:
            err = await t.bus.write(addr, 0)
            t.check(err == 1, f"{what}: write not refused (err={err})")
        fc, _ = await t.bus.read(FAULT_CLS)
        t.check(fc >> (cls - 1) & 1 == 1, f"{what}: FAULT_CLS class {cls} not recorded ({fc:#x})")
        seen |= 1 << (cls - 1)
        st, _ = await t.bus.read(STATUS)
        t.check(st >> 4 & 1 == 1, f"{what}: STATUS.FAULT not set")
        irq, _ = await t.bus.read(IRQ_PEND)
        t.check(irq & 2 == 2, f"{what}: ERROR pending not set")
        st, _ = await t.bus.read(STATUS)
        t.check(st & 0x7 == ST_UNSEEDED and st >> 16 == 0,
                f"{what}: single violation disturbed state ({st:#010x})")
        await t.bus.write(FAULT_CLS, 0xF)
        await t.bus.write(IRQ_PEND, 0x7)
        t.check(not t.drain_proto(), f"{what}: protocol violation on the bus")
    t.check(seen == 0b1011, f"classes exercised: {seen:#b}")  # class 3: test_kats/test_escalation

    # CTRL is write-only but a no-bit write is legal and stores nothing
    err = await t.bus.write(CTRL, 0)
    t.check(err == 0, "CTRL write with no bits refused")
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_UNSEEDED, "no-op CTRL write disturbed state")

    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_irq_sticky(dut):
    """Directed: an event landing on a bus-write cycle is still captured.

    0009 requires IRQ_PEND and ZCAUSE sticky. The pre-fix exclusive
    clear/set branches swallowed an event whose cycle coincided with a
    write -- the TRNG alarm lost to the IRQ_MASK write that enables the
    interrupt (IRQ_PEND.ALARM never sets, irq_o stays low), or to the
    ZCAUSE W1C clear itself (the alarm cause record lost). trng_alarm is a
    top-level port and alarm_ev is high exactly two clk cycles after the
    first edge that samples it, so the coincidence is placed without any
    hierarchical access. The TOP_NEG_IRQ_STICKY control restores the
    swallowing and must make this test fail.
    """
    t = Top(dut)
    await t.reset()
    await t.wait_ready()

    async def align_alarm_write():
        """Raise the alarm and leave the coroutine one cycle before the bus
        write that must land on its alarm_ev pulse. next_edge() resumes right
        after the stub drives the port (edge_event is set just after
        _outputs), so the next clk rising edge A is the first one that
        samples it (a1 <- 1); alarm_ev is high during the (A+1, A+2) cycle
        and a write issued now is sampled by the DUT at A+2, its last cycle."""
        t.stub.raise_alarm()
        await t.stub.next_edge()
        await RisingEdge(dut.clk)              # A: a1 samples the alarm
        await RisingEdge(dut.clk)              # A+1: alarm_ev high now

    # -- phase 1: the IRQ_MASK write that enables interrupts, on the event --
    await align_alarm_write()
    err = await t.bus.write(IRQ_MASK, 1)      # hit lands on the alarm_ev cycle
    t.check(err == 0, f"IRQ_MASK write on the alarm_ev cycle faulted (err={err})")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq & 4 == 4, f"ALARM pending swallowed by a same-cycle IRQ_MASK write ({irq:#x})")
    t.check(bit(dut.irq_o) == 1, "irq_o low with ALARM pending and mask on")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & 2 == 2, f"ZCAUSE alarm cause not recorded ({zc:#x})")

    # -- recovery: the sibling's sequencer clears the alarm at the source --
    for _ in range(500_000):
        await t.cycles(1)
        st, _ = await t.bus.read(STATUS)
        if not (st >> 7) & 1:
            break
    else:
        t.check(False, "TRNG_ALARM mirror never cleared after recovery")
        assert not t.fails, "first failing check: " + t.fails[0]
        return

    # -- phase 2: a ZCAUSE W1C clear on the event cycle (all four bits) --
    await align_alarm_write()
    err = await t.bus.write(ZCAUSE, 0xF)      # hit lands on the alarm_ev cycle
    t.check(err == 0, f"ZCAUSE write on the alarm_ev cycle faulted (err={err})")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & 2 == 2, f"alarm cause swallowed by a same-cycle ZCAUSE W1C write ({zc:#x})")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq & 4 == 4, f"ALARM pending not set on the second alarm ({irq:#x})")

    await t.bus.write(ZCAUSE, 0xF)
    await t.bus.write(IRQ_PEND, 0x7)

    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_kats(dut):
    t = Top(dut)
    await t.reset()
    await t.wait_ready()

    # ---- AES: FIPS 197 vectors with the vector key loaded into slot 3 ----
    vectors = vectorlib.parse_fips197(vectorlib.check_provenance("fips197.txt"))
    for section, v in vectors:
        key = v["KEY"]
        e = await t.kdf_load(3, 0b0001, key + bytes(16))
        t.check(e is None, f"{section}: AES-enc load: {e}")
        got, why = await t.aes_run(3, 0, v["PLAINTEXT"])
        t.check(got == v["CIPHERTEXT"], f"{section} encrypt: {why} got={got and got.hex()}")
        await t.sw_zeroize()                    # a mask change needs a fresh slot
        e = await t.kdf_load(3, 0b0010, key + bytes(16))
        t.check(e is None, f"{section}: AES-dec load: {e}")
        got, why = await t.aes_run(3, 1, v["CIPHERTEXT"])
        t.check(got == v["PLAINTEXT"], f"{section} decrypt: {why}")
        await t.sw_zeroize()
        await clear_faults(t)

    # ---- derived-slot AES: derivation + release + core, against the model ----
    e, _ = await t.kdf_derive(0, 0b0001, t.rng.randbytes(32))
    t.check(e is None, f"derived AES-enc slot: {e}")
    got, why = await t.aes_run(0, 0, FIPS_PT)
    t.check(got == model_aes.encrypt_block(t.slot[0][1][:16], FIPS_PT),
            f"derived-key encrypt: {why}")
    e, _ = await t.kdf_derive(1, 0b0010, t.rng.randbytes(32))
    t.check(e is None, f"derived AES-dec slot: {e}")
    ct = model_aes.encrypt_block(t.slot[0][1][:16], FIPS_PT)
    ct1 = model_aes.encrypt_block(t.slot[1][1][:16], FIPS_PT)
    got, why = await t.aes_run(1, 1, ct1)
    t.check(got == FIPS_PT, f"derived-key decrypt: {why} got={got and got.hex()} want={FIPS_PT.hex()}")

    # ---- HMAC: RFC 4231 cases 1-3. Case 4 fits the slot and is untested.
    # Case 5 truncates the tag. Cases 6-7 exceed the bus key slot. ----
    cases = vectorlib.parse_rfc4231(vectorlib.check_provenance("rfc4231.txt"))
    for case in (1, 2, 3):
        key, data, want = cases[case]
        e = await t.kdf_load(3, 0b0100, key.ljust(32, b"\x00"))
        t.check(e is None, f"RFC 4231 case {case} load: {e}")
        got, why = await t.hmac_run(3, data)
        t.check(got == want, f"RFC 4231 case {case}: {why} got={got and got.hex()}")
        got, why = await t.hmac_run(3, data)  # back-to-back op on the same slot
        t.check(got == want, f"RFC 4231 case {case} rerun: {why}")
        await clear_faults(t)
    # model cross-checks: empty message, partial final word, multi-word
    slot2_key = t.rng.randbytes(32)
    e = await t.kdf_load(2, 0b0100, slot2_key)
    t.check(e is None, f"model hmac load: {e}")
    for msg in (b"", b"abc", b"a" * 6, bytes(range(24))):
        got, why = await t.hmac_run(2, msg)
        t.check(got == model_hmac(slot2_key, msg), f"hmac {msg[:4]!r}..: {why}")

    # ---- KDF refusals surface on the bus ----
    t.check(await t.kdf_lock(0) == 0, "lock write faulted")
    e, st = await t.kdf_derive(0, 0b0001, t.rng.randbytes(32))
    t.check(e is not None and "err code 1" in e, f"derive into locked slot: {e}")
    e, _ = await t.kdf_derive(3, 0b0001, t.rng.randbytes(32))
    t.check(e is not None, f"derive over loaded slot: {e}")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq & 2 == 2, "KDF refusal did not set ERROR pending")
    await clear_faults(t)

    # ---- DENY paths: no block runs, status says so ----
    got, why = await t.aes_run(2, 0, bytes(16))     # slot 2 is HMAC-only
    t.check(got is None and why == "denied", f"AES on HMAC slot ran: {got}")
    st, _ = await t.bus.read(AES_STATUS)
    t.check(st >> 2 & 1 == 1 and st & 1 == 0, f"AES_STATUS deny/busy {st:#x}")
    await clear_faults(t)

    # ---- class 3 gates: AES_CTRL / KDF_CTRL / DRBG_CTRL while busy ----
    await t.sw_zeroize()                    # the lock test left slot 0 locked
    await clear_faults(t)
    e, _ = await t.kdf_derive(0, 0b0001, t.rng.randbytes(32))
    t.check(e is None, f"gate setup slot0: {e}")
    for i, w in enumerate(words(FIPS_PT)):
        await t.bus.write(AES_DIN + i, w)
    await t.bus.write(AES_CTRL, 1)          # accepted start, block now runs
    err = await t.bus.write(AES_CTRL, 1)    # while busy: class 3
    t.check(err == 1, "AES_CTRL write while busy not refused")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc & (1 << 2) == 1 << 2, f"busy AES_CTRL write: FAULT_CLS bit 2 not set ({fc:#x})")
    await t.poll(AES_STATUS, 1 << 1, 100)
    got = b""
    for i in range(4):
        w, _ = await t.bus.read(AES_DOUT + i)
        got += w.to_bytes(4, "big")
    t.check(got == model_aes.encrypt_block(t.slot[0][1][:16], FIPS_PT),
            f"original block disturbed by the refused write: {got.hex()}")
    await clear_faults(t)

    # the write must be refused while the DRBG is mid-instantiate, which then
    # completes untouched
    if await t.bus.write(DRBG_CTRL, 1):
        t.check(False, "instantiate write faulted")
    err = await t.bus.write(DRBG_CTRL, 1)   # while the DRBG is busy: class 3
    t.check(err == 1, "DRBG_CTRL write while busy not refused")
    await t.poll(DRBG_STATUS, 1 << 1, 2_000_000)
    st, _ = await t.bus.read(DRBG_STATUS)
    t.check((st >> 2) & 3 == 0, f"instantiate disturbed by the refused write: {st:#x}")
    await clear_faults(t)

    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_aes_done(dut):
    """AES_STATUS.DONE is sticky only until the next START (0009; #446)."""
    t = Top(dut)
    await t.reset()
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    t.check(await t.kdf_load(0, 0b0001, key + bytes(16)) is None, "load slot 0")
    for i, w in enumerate(words(FIPS_PT)):
        await t.bus.write(AES_DIN + i, w)
    want = model_aes.encrypt_block(key, FIPS_PT)
    start = 0 << 4 | 1                     # slot 0, encrypt
    denied = 0 << 4 | 1 << 1 | 1           # slot 0 is encrypt-only

    # back to back: each operation hides the previous DONE and raises its own
    for n in ("first", "second", "third"):
        await t.bus.write(IRQ_PEND, 1)
        t.check(await t.irq_done() == 0, f"{n}: IRQ_PEND.DONE did not clear")
        await t.aes_start_watch(start, f"{n} operation")
        t.check(await t.aes_dout() == want, f"{n}: AES_DOUT")
        t.check(await t.irq_done() == 1, f"{n}: IRQ_PEND.DONE not raised")
        await t.bus.write(IRQ_PEND, 1)
        await t.cycles(20)
        t.check(await t.irq_done() == 0, f"{n}: IRQ_PEND.DONE raised twice")

    # denied start: DENY, no DONE, no interrupt; AES_DOUT keeps the last
    # permitted result (the core is not restarted)
    err, st = await t.bus.write_then_read(AES_CTRL, denied, AES_STATUS)
    t.check(err == 0 and st & 0x2 == 0, f"denied: first read {err} {st:#x}")
    for _ in range(40):
        st, _ = await t.bus.read(AES_STATUS)
        t.check(st == 4, f"denied: AES_STATUS {st:#x}")
    t.check(await t.irq_done() == 0, "denied: IRQ_PEND.DONE raised")
    t.check(await t.aes_dout() == want, "denied: AES_DOUT changed")
    await t.aes_start_watch(start, "operation after a denied start")

    # a START written on the very cycle the previous operation completes.
    # Writes while busy are refused (one class 3 violation per operation, no
    # escalation), so the first accepted delay is that cycle.
    for delay in range(100):
        await clear_faults(t)
        t.check(await t.bus.write(AES_CTRL, start) == 0, "sweep: start faulted")
        await t.cycles(delay)
        err, st = await t.bus.write_then_read(AES_CTRL, start, AES_STATUS)
        if not err:
            t.check(st & 0x2 == 0, f"start at completion: first read {st:#x}")
            for _ in range(100):
                st, _ = await t.bus.read(AES_STATUS)
                if not st & 1:
                    break
                t.check(st == 1, f"start at completion: {st:#x} while busy")
            t.check(st == 2, f"start at completion: ends {st:#x}")
            break
        await t.poll_clear(AES_STATUS, 1, 100)
    else:
        t.check(False, "sweep never got a start accepted")
    t.check(delay > 0, "sweep never saw a busy refusal")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_aes_din_gate(dut):
    """AES_DIN (0x12-0x15) is gated on AES busy (0009 table, 0013; #449).

    A write to any of the four words while the core is busy is class 3: err_o
    without ack_o, FAULT_CLS bit 2, and the input register unchanged -- seen
    through the block's result on a second run, since the running block
    sampled its input at start and the bus is the only access here. The same
    write while idle is accepted. It counts toward the escalation like every
    class-3 write: a second one inside the operation zeroizes, and one during
    a key load zeroizes on its own. Back-to-back transfers sample every two
    rising edges; a block started at E0 is busy at E2..E11 (encrypt) or
    E2..E21 (decrypt).
    """
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    key = t.slot[0][1][:16]
    pt = words(FIPS_PT)
    poison = [~w & 0xFFFF_FFFF for w in pt]
    want = model_aes.encrypt_block(key, FIPS_PT)

    # -- while idle the write is accepted and the next block uses it --
    for j, w in enumerate(pt):
        t.check(await t.bus.write(AES_DIN + j, w) == 0, f"idle: DIN[{j}] write faulted")
    t.check(await t.bus.write(AES_DIN + 1, poison[1]) == 0, "idle: AES_DIN[1] write refused")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc == 0, f"idle: AES_DIN write recorded a fault ({fc:#x})")
    block = from_words([pt[0], poison[1], pt[2], pt[3]])
    t.check(await t.bus.write(AES_CTRL, 1) == 0, "idle: start faulted")
    st = await t.poll(AES_STATUS, 1 << 1, 500)
    t.check(st is not None, "idle: AES never finished")
    got = await t.aes_dout()
    t.check(got == model_aes.encrypt_block(key, block),
            f"idle: accepted AES_DIN write not used: {got.hex()}")

    # -- while busy: one refused write per operation, at each of the words --
    for i in range(4):
        for j, w in enumerate(pt):
            t.check(await t.bus.write(AES_DIN + j, w) == 0, f"word {i}: DIN[{j}] write faulted")
        await clear_faults(t)
        t.check(await t.bus.write(AES_CTRL, 1) == 0, f"word {i}: start faulted")    # E0
        werr, st = await t.bus.write_then_read(AES_DIN + i, poison[i], AES_STATUS)  # E2, E4
        t.check(werr == 1, f"word {i}: AES_DIN write while busy not refused")
        t.check(st == 1, f"word {i}: AES_STATUS {st:#x} after the refused write, want busy")
        fc, _ = await t.bus.read(FAULT_CLS)
        t.check(fc == 1 << 2, f"word {i}: FAULT_CLS {fc:#x}, want bit 2 only")
        irq, _ = await t.bus.read(IRQ_PEND)
        t.check(irq & 2 == 2, f"word {i}: ERROR pending not set")
        st = await t.poll(AES_STATUS, 1 << 1, 200)
        t.check(st is not None, f"word {i}: AES never finished")
        t.check(await t.aes_dout() == want, f"word {i}: the running block was disturbed")
        t.check(await t.bus.write(AES_CTRL, 1) == 0, f"word {i}: rerun start faulted")
        st = await t.poll(AES_STATUS, 1 << 1, 200)
        t.check(st is not None, f"word {i}: rerun never finished")
        got = await t.aes_dout()
        t.check(got == want, f"word {i}: a refused AES_DIN write changed the input "
                             f"register: {got.hex()}")
        st, _ = await t.bus.read(STATUS)
        t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
                f"word {i}: one refused write disturbed the block ({st:#010x})")

    # -- a second refused write inside one operation escalates --
    await clear_faults(t)
    t.check(await t.bus.write(AES_CTRL, 1) == 0, "pair: start faulted")             # E0
    t.check(await t.bus.write(AES_DIN, poison[0]) == 1, "pair: first write not refused")  # E2
    st, _ = await t.bus.read(STATUS)                                                # E4
    t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
            f"pair: the first write escalated ({st:#010x})")
    t.check(await t.bus.write(AES_DIN + 1, poison[1]) == 1, "pair: second write not refused")
    st = await t.wait_state(ST_FAULT_Z)
    t.check(st is not None, "pair: two refused AES_DIN writes in one operation did not escalate")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 2) == 1 << 2, f"pair: ZCAUSE {zc:#x}")

    # -- one refused write during a key load escalates on its own --
    await t.bus.write(CTRL, 1)
    await t.wait_state(ST_UNSEEDED)
    await clear_faults(t)
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    for j, w in enumerate(pt):
        t.check(await t.bus.write(AES_DIN + j, w) == 0, f"load: DIN[{j}] write faulted")
    t.check(await t.bus.write(AES_CTRL, 1 << 4 | 1 << 1 | 1) == 0, "load: start faulted")  # E0, decrypt
    t.check(await t.bus.write(KDF_CTRL, 0b0100 << 16 | 3 << 4 | 1 << 2) == 0,              # E2
            "load: LOAD_BEGIN faulted")
    t.check(await t.bus.write(KEY_LOAD, 0x12345678) == 0, "load: first KEY_LOAD word faulted")
    t.check(await t.bus.write(AES_DIN + 2, poison[2]) == 1,                               # E6
            "load: AES_DIN write while AES busy during a key load not refused")
    st = await t.wait_state(ST_FAULT_Z)
    t.check(st is not None, "load: the write during a key load did not escalate")
    await t.cycles(8)
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0 and not (st >> 5) & 1, f"load: escalation left state ({st:#010x})")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 2) == 1 << 2, f"load: ZCAUSE {zc:#x}")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0] + " | " + "; ".join(t.fails)


async def refused_class3(t, when, slots):
    """The second of two consecutive writes was refused as class 3: err_o,
    FAULT_CLS bit 2, the ERROR pending bit, and no escalation."""
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc & (1 << 2) == 1 << 2, f"{when}: FAULT_CLS bit 2 not set ({fc:#x})")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq & 2 == 2, f"{when}: ERROR pending not set ({irq:#x})")
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY and st >> 16 == slots,
            f"{when}: single refusal disturbed STATE or slots ({st:#010x})")


@cocotb.test()
async def test_aes_consecutive_start(dut):
    """A second AES_CTRL START on the cycle right after the first (#454).

    The master keeps stb_i high across the pair, so the second write lands
    on the decision cycle of the first start, before BUSY has risen. It is
    refused as class 3, and the start in flight runs with the first write's
    own slot and direction. Before the fix the second write was acknowledged
    and its SLOT and DECRYPT, combinationally, drove the first start: the
    block ran under the second slot's key or under the zero key while
    DENY blamed the second request. All four allow/deny orders of the pair
    are covered: allow-allow and allow-deny in the loop, deny-allow and
    deny-deny after it (#462).
    """
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    e = await t.drbg_seed()
    t.check(e is None, f"instantiate: {e}")
    e, _ = await t.kdf_derive(0, 0b0001, t.rng.randbytes(32))     # encrypt only
    t.check(e is None, f"slot 0: {e}")
    e, _ = await t.kdf_derive(1, 0b0011, t.rng.randbytes(32))     # both directions
    t.check(e is None, f"slot 1: {e}")
    if t.fails:
        assert False, "first failing check: " + t.fails[0]
    key0, key1 = t.slot[0][1][:16], t.slot[1][1][:16]
    for i, w in enumerate(words(FIPS_PT)):
        await t.bus.write(AES_DIN + i, w)
    enc0 = model_aes.encrypt_block(key0, FIPS_PT)
    enc1 = model_aes.encrypt_block(key1, FIPS_PT)
    dec1 = model_aes.decrypt_block(key1, FIPS_PT)
    dec_zero = model_aes.decrypt_block(bytes(16), FIPS_PT)

    def ctrl(slot, decrypt):
        return (slot & 3) << 4 | decrypt << 1 | 1

    # (first write, second write, what the first must produce, what ran
    #  instead before the fix). The second is permitted and names another
    # slot or direction, or is forbidden by its slot's use-mask.
    rows = (
        ("slot 1 encrypt", ctrl(0, 0), ctrl(1, 0), enc0, enc1),
        ("slot 0 decrypt, forbidden", ctrl(0, 0), ctrl(0, 1), enc0, dec_zero),
        ("slot 1 decrypt", ctrl(0, 0), ctrl(1, 1), enc0, dec1),
        ("slot 1 decrypt after a slot 1 encrypt", ctrl(1, 0), ctrl(1, 1), enc1, dec1),
    )
    last = None
    for what, first, second, want, ran_before in rows:
        when = f"encrypt then {what}"
        await clear_faults(t)
        await t.bus.write(IRQ_PEND, 1)
        errs = await t.bus.writes2(AES_CTRL, first, AES_CTRL, second)
        t.check(errs == [0, 1], f"{when}: write responses {errs}, want [0, 1]")
        await refused_class3(t, when, 0b11)
        st = await t.poll(AES_STATUS, (1 << 1) | (1 << 2), 5_000)
        t.check(st is not None and st & (1 << 2) == 0,
                f"{when}: the first start was denied ({st and hex(st)})")
        await t.poll_clear(AES_STATUS, 1, 100)
        st, _ = await t.bus.read(AES_STATUS)
        t.check(st == 2, f"{when}: AES_STATUS {st:#x}, want DONE without DENY")
        got = await t.aes_dout()
        t.check(got == want, f"{when}: block ran under the second write's slot or "
                             f"direction: got {got.hex()}")
        t.check(got != ran_before, f"{when}: block is what ran before the fix")
        t.check(got != dec_zero, f"{when}: block ran under the zero key")
        t.check(await t.irq_done() == 1, f"{when}: IRQ_PEND.DONE not raised")
        last = want

    # the first start denied by the ladder (slot 0 is encrypt-only); the
    # second write, permitted or denied by its own slot, is refused too:
    # nothing runs, DENY names the first and nothing replaces it, and
    # AES_DOUT keeps the last result
    rows = (
        ("slot 0 encrypt", ctrl(0, 0)),
        ("undefined slot 2 encrypt", ctrl(2, 0)),
    )
    for what, second in rows:
        when = f"denied slot 0 decrypt then {what}"
        await clear_faults(t)
        await t.bus.write(IRQ_PEND, 1)
        errs = await t.bus.writes2(AES_CTRL, ctrl(0, 1), AES_CTRL, second)
        t.check(errs == [0, 1], f"{when}: write responses {errs}, want [0, 1]")
        await refused_class3(t, when, 0b11)
        st = await t.poll(AES_STATUS, 1 << 2, 100)
        t.check(st is not None, f"{when}: DENY never rose")
        for _ in range(200):
            st, _ = await t.bus.read(AES_STATUS)
            t.check(st == 4, f"{when}: AES_STATUS {st:#x}, want DENY only")
        t.check(await t.irq_done() == 0, f"{when}: IRQ_PEND.DONE raised")
        t.check(await t.aes_dout() == last, f"{when}: AES_DOUT changed")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0] + " | " + "; ".join(t.fails)


@cocotb.test()
async def test_hmac_consecutive_start(dut):
    """The HMAC_CTRL counterpart of test_aes_consecutive_start, in all four
    allow/deny orders, and the abort path: HMAC_CTRL with only CLEAR set, on
    the cycle after a START, is exempt from the gate and still aborts the
    operation (#454, 0009)."""
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()      # slot 0 AES-enc, slot 2 and 3 HMAC
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    key2, key3 = t.slot[2][1], t.slot[3][1]
    msg = b"consecutive start"
    mac2 = model_hmac(key2, msg)
    mac3 = model_hmac(key3, msg)
    mac_zero = model_hmac(bytes(32), msg)

    def ctrl(slot):
        return (slot & 3) << 4 | 1

    async def hmac_idle():
        """CLEAR alone: back to idle with no MAC, so a later DENY check
        does not read the previous operation's MAC_VALID."""
        await t.bus.write(HMAC_CTRL, 1 << 1)
        st = await t.poll_clear(HMAC_STATUS, 1, 100)
        t.check(st is not None, "HMAC never idle after CLEAR")

    rows = (
        ("slot 3", ctrl(3), mac3),
        ("slot 0, forbidden", ctrl(0), mac_zero),
    )
    for what, second, ran_before in rows:
        when = f"slot 2 then {what}"
        await clear_faults(t)
        await t.bus.write(IRQ_PEND, 1)
        errs = await t.bus.writes2(HMAC_CTRL, ctrl(2), HMAC_CTRL, second)
        t.check(errs == [0, 1], f"{when}: write responses {errs}, want [0, 1]")
        await refused_class3(t, when, 0b1111)
        ready = await t.poll(HMAC_STATUS, 1 << 2, 20_000)
        t.check(ready is not None and ready & (1 << 3) == 0,
                f"{when}: the first start was denied ({ready and hex(ready)})")
        tag, why = await t.hmac_feed(msg, ready)
        t.check(why is None, f"{when}: {why}")
        st, _ = await t.bus.read(HMAC_STATUS)
        t.check(st & 0b1001 == 0 and st & 2 == 2,
                f"{when}: HMAC_STATUS {st:#x}, want MAC_VALID without DENY")
        t.check(tag == mac2, f"{when}: MAC ran under the second write's slot: "
                             f"got {tag and tag.hex()}")
        t.check(tag != ran_before, f"{when}: MAC is what ran before the fix")
        t.check(tag != mac_zero, f"{when}: MAC ran under the zero key")
        t.check(await t.irq_done() == 1, f"{when}: IRQ_PEND.DONE not raised")

    # the first start denied by the ladder (slot 0 is AES-encrypt-only);
    # the second write, permitted (slot 2) or denied (slot 1, AES-decrypt
    # only), is refused too: nothing runs, DENY names the first and nothing
    # replaces it
    rows = (
        ("slot 2", ctrl(2)),
        ("denied slot 1", ctrl(1)),
    )
    for what, second in rows:
        when = f"denied slot 0 then {what}"
        await hmac_idle()
        await clear_faults(t)
        await t.bus.write(IRQ_PEND, 1)
        errs = await t.bus.writes2(HMAC_CTRL, ctrl(0), HMAC_CTRL, second)
        t.check(errs == [0, 1], f"{when}: write responses {errs}, want [0, 1]")
        await refused_class3(t, when, 0b1111)
        st = await t.poll(HMAC_STATUS, 1 << 3, 100)
        t.check(st is not None, f"{when}: DENY never rose")
        for _ in range(200):
            st, _ = await t.bus.read(HMAC_STATUS)
            t.check(st & 0b0011 == 0, f"{when}: HMAC_STATUS {st:#x}, an operation ran")
        t.check(await t.irq_done() == 0, f"{when}: IRQ_PEND.DONE raised")

    # CLEAR alone on the cycle after a START: accepted, and it aborts
    when = "slot 2 START then CLEAR"
    await hmac_idle()
    await clear_faults(t)
    await t.bus.write(IRQ_PEND, 7)
    errs = await t.bus.writes2(HMAC_CTRL, ctrl(2), HMAC_CTRL, 1 << 1)
    t.check(errs == [0, 0], f"{when}: write responses {errs}, want [0, 0]")
    st = await t.poll_clear(HMAC_STATUS, 1, 100)
    t.check(st is not None, f"{when}: HMAC still busy")
    for _ in range(400):
        st, _ = await t.bus.read(HMAC_STATUS)
        t.check(st & 0b0011 == 0, f"{when}: HMAC_STATUS {st:#x}, the aborted operation ran")
    t.check(await t.irq_done() == 0, f"{when}: IRQ_PEND.DONE raised")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc == 0, f"{when}: the abort write was refused ({fc:#x})")
    tag, why = await t.hmac_run(2, msg)
    t.check(why is None and tag == mac2, f"HMAC after the abort: {why}")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0] + " | " + "; ".join(t.fails)


@cocotb.test()
async def test_hmac_abort(dut):
    """HMAC_CTRL CLEAR while HMAC is busy is the abort, and is accepted (0009, 0013; #449).

    The class-3 gate exempts CLEAR set and START clear, whatever SLOT holds:
    the write is acknowledged, records no fault and drops busy with no MAC.
    START set is not exempt while busy, CLEAR set or not: the write is
    refused as class 3 and the running operation is not aborted.
    """
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    slot2_key = t.slot[2][1]
    start = 2 << 4 | 1

    async def open_hmac(label):
        t.check(await t.bus.write(HMAC_CTRL, start) == 0, f"{label}: start faulted")
        ready = await t.poll(HMAC_STATUS, 1 << 2, 20_000)
        t.check(ready is not None and ready & 1, f"{label}: HMAC not busy after start")

    for label, abort in (("CLEAR", 1 << 1), ("CLEAR with SLOT 3", 1 << 1 | 3 << 4)):
        await clear_faults(t)
        t.check(await t.bus.write(IRQ_PEND, 1) == 0, f"{label}: IRQ_PEND write faulted")
        await open_hmac(label)
        # an empty message, then the abort while the core finalizes
        t.check(await t.bus.write(HMAC_MSG_CTL, (1 << 3) | (1 << 2)) == 0, f"{label}: MSG_CTL faulted")
        t.check(await t.bus.write(HMAC_MSG_DATA, 0) == 0, f"{label}: MSG_DATA faulted")
        werr, st = await t.bus.write_then_read(HMAC_CTRL, abort, HMAC_STATUS)
        t.check(werr == 0, f"{label}: abort while busy refused (err={werr})")
        t.check(st & 3 == 0, f"{label}: HMAC_STATUS {st:#x} right after the abort")
        fc, _ = await t.bus.read(FAULT_CLS)
        t.check(fc == 0, f"{label}: the abort recorded a fault ({fc:#x})")
        for _ in range(600):                 # longer than the finalization takes
            st, _ = await t.bus.read(HMAC_STATUS)
            t.check(st & 3 == 0, f"{label}: HMAC_STATUS {st:#x} after the abort")
        st, _ = await t.bus.read(STATUS)
        t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
                f"{label}: the abort disturbed the block ({st:#010x})")
        t.check(await t.irq_done() == 0, f"{label}: DONE raised by an aborted operation")

    # -- CLEAR with a word partly serialized: the serializer is dropped too --
    await clear_faults(t)
    await open_hmac("partial word")
    t.check(await t.bus.write(HMAC_MSG_DATA, 0x61626364) == 0, "partial word: MSG_DATA faulted")
    t.check(await t.bus.write(HMAC_CTRL, 1 << 1) == 0, "partial word: abort refused")
    await t.cycles(600)
    # nothing is running, so two violations are two first violations
    for n in range(2):
        _, err = await t.bus.read(HMAC_CTRL)        # read of a WO register
        t.check(err == 1, f"partial word: violation {n} not refused")
        await t.cycles(4)
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
            f"partial word: the aborted operation's window stayed open ({st:#010x})")
    await clear_faults(t)
    msg = b"after the abort"
    tag, why = await t.hmac_run(2, msg)
    t.check(why is None, f"partial word: fresh message after the abort: {why}")
    t.check(tag == model_hmac(slot2_key, msg), "partial word: MAC of the fresh message")

    # -- START with CLEAR while busy: class 3, refused, and nothing is aborted --
    await clear_faults(t)
    await open_hmac("start|clear")
    werr, st = await t.bus.write_then_read(HMAC_CTRL, start | 1 << 1, HMAC_STATUS)
    t.check(werr == 1, "start|clear: START|CLEAR while busy not refused")
    t.check(st & 1 == 1, f"start|clear: a refused START|CLEAR aborted the operation ({st:#x})")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc == 1 << 2, f"start|clear: FAULT_CLS {fc:#x}, want bit 2 only")
    # the operation is still open: an empty message completes it
    t.check(await t.bus.write(HMAC_MSG_CTL, (1 << 3) | (1 << 2)) == 0, "start|clear: MSG_CTL faulted")
    t.check(await t.bus.write(HMAC_MSG_DATA, 0) == 0, "start|clear: MSG_DATA faulted")
    st = await t.poll(HMAC_STATUS, 1 << 1, 60_000)
    t.check(st is not None, "start|clear: MAC_VALID never rose after a refused START|CLEAR")
    tag = b""
    for i in range(8):
        w, e = await t.bus.read(HMAC_MAC + i)
        t.check(e == 0, "start|clear: MAC read faulted")
        tag += w.to_bytes(4, "big")
    t.check(tag == model_hmac(slot2_key, b""), "start|clear: MAC after a refused START|CLEAR")
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
            f"start|clear: one refused write disturbed the block ({st:#010x})")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0] + " | " + "; ".join(t.fails)


@cocotb.test()
async def test_escalation_window(dut):
    """The escalation window is the operation exactly (0013; #449).

    A violation refused inside an operation stops counting the cycle the
    operation ends. An encrypt block started at E0 is busy at E2..E11 and
    idle at E12, and back-to-back transfers sample every two rising edges, so
    a violation at E2 is inside the operation and the next at E12 is in the
    first cycle after it. The second must not zeroize; neither when a command
    write opens a new operation at E12 and the violation lands inside that
    one at E14. A second violation inside the new operation (E20) still does.
    Before the fix the flag was kept until a clock edge with no operation,
    and the E12 violation zeroized.
    """
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    for j, w in enumerate(words(FIPS_PT)):
        t.check(await t.bus.write(AES_DIN + j, w) == 0, f"DIN[{j}] write faulted")

    async def run_block(restart):
        """Start a block at E0, one violation at E2, status at E4..E10; with
        restart, a new start at E12 (the first cycle after the block)."""
        t.check(await t.bus.write(AES_CTRL, 1) == 0, "start faulted")
        _, err = await t.bus.read(CTRL)                      # E2: in the operation
        t.check(err == 1, "first violation not refused")
        for e in (4, 6, 8, 10):
            st, _ = await t.bus.read(AES_STATUS)
            t.check(st == 1, f"AES_STATUS {st:#x} at E{e}, want busy")
        if restart:
            t.check(await t.bus.write(AES_CTRL, restart) == 0, "restart at E12 faulted")

    # -- a violation in the first cycle after the operation --
    await clear_faults(t)
    t.check(await t.bus.write(ZCAUSE, 0xF) == 0, "ZCAUSE write faulted")
    await run_block(0)
    _, err = await t.bus.read(CTRL)                          # E12: after the operation
    t.check(err == 1, "violation after the operation not refused")
    await t.cycles(8)
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
            f"a violation after the operation zeroized ({st:#010x})")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 2) == 0, f"ZCAUSE escalation bit set after the operation ({zc:#x})")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc == 1 << 3, f"FAULT_CLS {fc:#x}, want class 4 only")

    # -- a command write in that cycle: the new operation counts from zero --
    await clear_faults(t)
    t.check(await t.bus.write(ZCAUSE, 0xF) == 0, "ZCAUSE write faulted")
    await run_block(1 << 4 | 1 << 1 | 1)                     # decrypt: busy E14..E33
    _, err = await t.bus.read(CTRL)                          # E14: first violation of the new one
    t.check(err == 1, "violation in the new operation not refused")
    st, _ = await t.bus.read(STATUS)                         # E16
    t.check(st & 0x7 == ST_READY and st >> 16 == 0b1111,
            f"a violation inside the new operation counted the old one ({st:#010x})")
    zc, _ = await t.bus.read(ZCAUSE)                         # E18
    t.check(zc & (1 << 2) == 0, f"ZCAUSE escalation bit set inside the new operation ({zc:#x})")
    _, err = await t.bus.read(CTRL)                          # E20: second violation inside it
    t.check(err == 1, "second violation in the new operation not refused")
    st = await t.wait_state(ST_FAULT_Z)
    t.check(st is not None, "second violation inside the new operation did not escalate")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 2) == 1 << 2, f"ZCAUSE {zc:#x}")

    for v in t.drain_proto():
        t.check(False, v)
    assert not t.fails, "first failing check: " + t.fails[0] + " | " + "; ".join(t.fails)



@cocotb.test()
async def test_drbg(dut):
    t = Top(dut)
    await t.reset()
    await t.wait_ready()

    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_UNSEEDED and not (st >> 5) & 1, "not UNSEEDED at boot")

    # generate before instantiate: refused, error 1, no output
    out, why = await t.drbg_generate(128)
    t.check(why == "err 1" and out is None, f"generate before instantiate: {why}")
    await t.drbg_window_closed("after a generate refused before instantiate")
    await clear_faults(t)

    # GEN_BITS above 128: ERR=3 without starting the core (0009)
    err = await t.bus.write(DRBG_CTRL, (256 << 16) | 3)
    t.check(err == 0, "oversized generate refused on the bus")
    st = await t.poll(DRBG_STATUS, 1 << 1, 100)
    t.check(st is not None, "oversized generate: DONE not sticky")
    t.check((st >> 2) & 3 == 3, f"oversized generate: ERR {st}")
    st2, _ = await t.bus.read(DRBG_STATUS)
    t.check(st2 & 1 == 0, "oversized generate started the core")
    st3, _ = await t.bus.read(STATUS)
    t.check(st3 >> 15 & 1 == 0, "DRBG_BUSY with a refused generate")
    await clear_faults(t)

    # instantiate from the stub's words; model agrees; output matches
    e = await t.drbg_seed()
    t.check(e is None, f"instantiate: {e}")
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY and st >> 5 & 1 == 1, f"post-instantiate STATUS {st:#010x}")
    await t.drbg_window_closed("before the first generate")
    out, why = await t.drbg_generate(128)
    t.check(why is None and out == t.drbg_model.generate(16), f"generate 128: {why}")
    await t.drbg_window_open(out, "after completion")

    # a following generate: closed while it runs, then the new block
    st = await t.drbg_command_closes(128 << 16 | 3, "during a following generate")
    t.check(st & 1 == 0 and (st >> 2) & 3 == 0, f"following generate: {st:#x}")
    await t.drbg_window_open(t.drbg_model.generate(16), "after a following generate")

    # every other accepted command closes the window: a refused generate
    # (oversized at the top level, zero bits in the core) and CMD 0
    for value, err, when in (((256 << 16) | 3, 3, "after an oversized generate"),
                             (3, 3, "after a zero-bit generate"),
                             (0, 0, "after CMD 0")):
        out, why = await t.drbg_generate(128)
        t.check(why is None and out == t.drbg_model.generate(16), f"generate {when}: {why}")
        await t.drbg_window_open(out, "before the closing command")
        t.check(await t.bus.write(DRBG_CTRL, value) == 0, f"{when}: faulted")
        await t.cycles(50)
        st, _ = await t.bus.read(DRBG_STATUS)
        t.check((st >> 2) & 3 == err, f"{when}: ERR {st:#x}")
        await t.drbg_window_closed(when)
    await clear_faults(t)
    out, why = await t.drbg_generate(128)
    t.check(why is None and out == t.drbg_model.generate(16), f"generate before reseed: {why}")
    await t.drbg_window_open(out, "before reseed")

    # reseed from 8 fresh words; model agrees
    e = await t.drbg_seed(reseed=True)
    t.check(e is None, f"reseed: {e}")
    await t.drbg_window_closed("after a following reseed")
    out, why = await t.drbg_generate(128)
    t.check(why is None and out == t.drbg_model.generate(16), f"generate after reseed: {why}")

    # instantiate again: the previous block does not survive it
    await t.drbg_window_open(out, "before re-instantiate")
    t.stub.pops.clear()
    e = await t.drbg_seed()
    t.check(e is None, f"instantiate over a seeded DRBG: {e}")
    await t.drbg_window_closed("after a following instantiate")
    out, why = await t.drbg_generate(128)
    t.check(why is None and out == t.drbg_model.generate(16), f"generate before zeroize: {why}")
    await t.drbg_window_open(out, "before zeroize")

    # software ZEROIZE: state gone, UNSEEDED, then re-instantiate works
    await t.sw_zeroize()
    st, _ = await t.bus.read(STATUS)
    t.check(not (st >> 5) & 1 and st >> 16 == 0, f"post-zeroize seeded/slots {st:#010x}")
    await t.drbg_window_closed("after zeroize")
    t.stub.pops.clear()
    e = await t.drbg_seed()
    t.check(e is None, f"re-instantiate after zeroize: {e}")
    out, why = await t.drbg_generate(128)
    t.check(why is None and out == t.drbg_model.generate(16), f"generate after re-instantiate: {why}")

    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_zeroize(dut):
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0b1111 and st & 0x7 == ST_READY, f"setup STATUS {st:#010x}")

    # -- software ZEROIZE --
    await t.bus.write(ZCAUSE, 0xF)
    await t.sw_zeroize()
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0 and st >> 20 == 0 and not (st >> 5) & 1,
            f"sw ZEROIZE left state: {st:#010x}")
    t.check(st & 0x7 == ST_UNSEEDED, f"sw ZEROIZE STATE {st & 7}")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 3) == 1 << 3, f"ZCAUSE bit 3 not set ({zc:#x})")

    # -- zeroize during an in-flight operation --
    await clear_faults(t)
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    for i, w in enumerate(words(FIPS_PT)):
        await t.bus.write(AES_DIN + i, w)
    await t.bus.write(AES_CTRL, 1)          # slot 0, encrypt starts
    st, _ = await t.bus.read(AES_STATUS)
    t.check(st & 1 == 1, "AES not busy right after start")
    await t.bus.write(CTRL, 1)              # ZEROIZE mid-block
    st = await t.poll_clear(AES_STATUS, 1, 50)
    t.check(st is not None, "AES still busy after ZEROIZE")
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0 and not (st >> 5) & 1, f"mid-op zeroize left state {st:#010x}")
    out, _ = await t.bus.read(AES_DOUT)
    t.check(out == 0, f"partial AES result visible after zeroize: {out:#x}")
    zc, _ = await t.bus.read(ZCAUSE)
    t.check(zc & (1 << 3) == 1 << 3, f"mid-op zeroize ZCAUSE {zc:#x}")

    # -- TRNG alarm: ALARM_ZEROIZED, then recovery at the source --
    await clear_faults(t)
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    await t.bus.write(IRQ_MASK, 1)
    t.stub.raise_alarm()
    st = await t.wait_state(ST_ALARM_Z)
    if st is not None:
        t.check(st >> 16 == 0 and st >> 20 == 0 and not (st >> 5) & 1,
                f"alarm left key state: {st:#010x}")
        zc, _ = await t.bus.read(ZCAUSE)
        t.check(zc & 2 == 2, f"ZCAUSE alarm bit not set ({zc:#x})")
        irq, _ = await t.bus.read(IRQ_PEND)
        t.check(irq & 4 == 4, f"ALARM pending not set ({irq:#x})")
        t.check(bit(dut.irq_o) == 1, "irq_o low with ALARM pending and mask on")
    # recovery: the sibling's sequencer clears the alarm; back to UNSEEDED
    st = await t.wait_state(ST_UNSEEDED, 500_000)
    if st is not None:
        t.check(not (st >> 7) & 1, f"TRNG_ALARM mirror still set after recovery ({st:#010x})")
    await t.bus.write(ZCAUSE, 0xF)
    await t.bus.write(IRQ_PEND, 0x7)
    await t.sw_zeroize()                    # settle before re-seeding
    await clear_faults(t)
    t.stub.pops.clear()
    e = await t.drbg_seed()
    t.check(e is None, f"instantiate after alarm recovery: {e}")

    # -- TRNG gated while seeded: RESEED_REQUIRED, keys and DRBG kept --
    e, _ = await t.kdf_derive(0, 0b0001, t.rng.randbytes(32))
    t.check(e is None, f"gated-test derive: {e}")
    st, _ = await t.bus.read(STATUS)
    t.check(st & 0x7 == ST_READY, f"gated test needs READY, got {st & 7}")
    t.stub.gated_force = 1
    st = await t.wait_state(ST_RESEED_REQ)
    if st is not None:
        t.check(st >> 6 & 1 == 1, "TRNG_GATED mirror not set while gated")
        t.check(st >> 16 != 0, f"gated cleared the slots: {st:#010x}")
        t.check(st >> 5 & 1 == 1, "gated dropped SEEDED (keys and DRBG kept)")
    t.stub.gated_force = 0
    st = await t.wait_state(ST_READY)
    t.check(st is not None, "never returned to READY after ungated")

    assert not t.fails, "first failing check: " + t.fails[0]


ROOT_DERIVE = 0b0001 << 16 | 1 << 8 | 1    # slot 0 from the root


async def withdraw_on_write(t, retry):
    """Drop root_key_valid so that one rising edge (the abort edge) samples it
    low together with a KDF_CTRL write, then use the very next cycle: repeat
    the write with valid restored (retry) or read KDF_STATUS. Returns (first
    write's err, the retry's err or the status word)."""
    d = t.d
    await FallingEdge(d.clk)
    d.root_key_valid.value = 0
    d.cyc_i.value = 1
    d.stb_i.value = 1
    d.we_i.value = 1
    d.adr_i.value = KDF_CTRL
    d.dat_i.value = ROOT_DERIVE
    await RisingEdge(d.clk)
    werr = bit(d.err_o)
    await FallingEdge(d.clk)
    if retry:
        d.root_key_valid.value = 1
    else:
        d.we_i.value = 0
        d.adr_i.value = KDF_STATUS
    await RisingEdge(d.clk)
    second = bit(d.err_o) if retry else bit(d.dat_o)
    await FallingEdge(d.clk)
    d.cyc_i.value = 0
    d.stb_i.value = 0
    d.we_i.value = 0
    return werr, second


async def withdraw_alone(t):
    """Drop root_key_valid with no write and read IRQ_PEND on three consecutive
    edges: the abort edge and the two after it. Each value is the register as it
    stood going into that edge."""
    d = t.d
    await FallingEdge(d.clk)
    d.root_key_valid.value = 0
    d.cyc_i.value = 1
    d.stb_i.value = 1
    d.we_i.value = 0
    d.adr_i.value = IRQ_PEND
    seen = []
    for _ in range(3):
        await RisingEdge(d.clk)
        seen.append(bit(d.dat_o))
    await FallingEdge(d.clk)
    d.cyc_i.value = 0
    d.stb_i.value = 0
    return seen


@cocotb.test()
async def test_root_key_valid(dut):
    """STATUS[9], refusal and withdrawal of the root key (decision record 0015)."""
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    if not await t.seed_and_derive():
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    ctx = t.rng.randbytes(32)

    st, _ = await t.bus.read(STATUS)
    t.check(st >> 9 & 1 == 1, "STATUS[9] low with root_key_valid high")
    slots = st >> 16
    dut.root_key_valid.value = 0
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 9 & 1 == 0, "STATUS[9] high with root_key_valid low")
    err, _ = await t.kdf_derive(0, 0b0001, ctx)
    t.check(err == "KDF err code 7", f"root DERIVE with valid low: {err}")
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == slots, f"refused root DERIVE changed slots ({st:#010x})")

    # withdrawal alone, pending bits clear: ERROR sets one edge after the abort.
    # The concurrent-write case below cannot show this, because the refused
    # write sets the same sticky bit by itself.
    dut.root_key_valid.value = 1
    await clear_faults(t)
    err = await t.bus.write(KDF_CTRL, ROOT_DERIVE)
    t.check(not err, "derive write faulted")
    st, _ = await t.bus.read(KDF_STATUS)
    t.check(st & 1 == 1, "ladder not busy before lone withdrawal")
    seen = await withdraw_alone(t)
    t.check(seen == [0, 0, 2], f"IRQ_PEND around a lone withdrawal: {seen}")

    # withdrawn while the ladder is busy, with a write on the same edge
    dut.root_key_valid.value = 1
    await clear_faults(t)
    err = await t.bus.write(KDF_CTRL, 0b0001 << 16 | 1 << 8 | 1)  # slot 0, root
    t.check(not err, "derive write faulted")
    st, _ = await t.bus.read(KDF_STATUS)
    t.check(st & 1 == 1, "ladder not busy before withdrawal")
    # first idle cycle, and a write on the sampled withdrawal edge itself
    werr, st = await withdraw_on_write(t, retry=False)
    t.check(werr == 1, "KDF_CTRL on the withdrawal edge not refused")
    t.check(st & 0xF7 == (1 << 2 | 7 << 4), f"KDF_STATUS after withdrawal: {st:#x}")
    cls, _ = await t.bus.read(FAULT_CLS)
    t.check(cls == 0x4, f"FAULT_CLS after concurrent write: {cls:#x}")
    irq, _ = await t.bus.read(IRQ_PEND)
    t.check(irq & 3 == 2, f"IRQ_PEND after withdrawal: {irq:#x}")

    # retry on the first available edge: it must not inherit the abort's error
    await clear_faults(t)
    dut.root_key_valid.value = 1
    err = await t.bus.write(KDF_CTRL, ROOT_DERIVE)
    t.check(not err, "second derive write faulted")
    st, _ = await t.bus.read(KDF_STATUS)
    t.check(st & 1 == 1, "ladder not busy before second withdrawal")
    _, retry_err = await withdraw_on_write(t, retry=True)
    t.check(not retry_err, "earliest retry faulted")
    st, _ = await t.bus.read(KDF_STATUS)
    t.check(st & 0xF7 == 1, f"KDF_STATUS of earliest retry: {st:#x}")
    st = await t.poll(KDF_STATUS, (1 << 1) | (1 << 2), 20_000)
    t.check(st is not None and st & 0xF7 == 1 << 1,
            f"earliest retry completion: {st}")

    err, _ = await t.kdf_derive(0, 0b0001, ctx)
    t.check(err is None, f"root DERIVE after withdrawal: {err}")

    # a locked destination is refused before the root key is checked
    t.check(await t.kdf_lock(0) == 0, "lock write faulted")
    dut.root_key_valid.value = 0
    err = await t.bus.write(KDF_CTRL, ROOT_DERIVE)
    t.check(not err, "locked-slot derive write faulted")
    st, _ = await t.bus.read(KDF_STATUS)
    t.check(st & 0xF7 == (1 << 2 | 1 << 4),
            f"KDF_STATUS, locked slot with valid low: {st:#x}")
    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_escalation(dut):
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return

    # -- second violation within one (derivation) operation escalates --
    ctx = t.rng.randbytes(32)
    for i, w in enumerate(words(ctx)):
        await t.bus.write(KDF_CTX + i, w)
    err = await t.bus.write(KDF_CTRL, 0b0001 << 16 | 1 << 8 | 1)  # slot 0, root
    t.check(err == 0, "derive write faulted")
    _, err = await t.bus.read(CTRL)
    t.check(err == 1, "first in-operation violation not refused")
    fc, _ = await t.bus.read(FAULT_CLS)
    t.check(fc & (1 << 3) == 1 << 3, f"first violation: FAULT_CLS bit 4 not set ({fc:#x})")
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0b1111, f"first violation disturbed slots ({st:#010x})")
    _, err = await t.bus.read(CTRL)                   # second, same operation
    t.check(err == 1, "second violation not refused")
    st = await t.wait_state(ST_FAULT_Z)
    if st is not None:
        await t.cycles(8)                             # the zeroize pulse settles
        st, _ = await t.bus.read(STATUS)
        t.check(st >> 16 == 0, f"escalation left slots: {st:#010x}")
        t.check(not (st >> 5) & 1, f"escalation left SEEDED: {st:#010x}")
        zc, _ = await t.bus.read(ZCAUSE)
        t.check(zc & (1 << 2) == 1 << 2, f"ZCAUSE escalation bit not set ({zc:#x})")
    # recovery: software ZEROIZE from FAULT_ZEROIZED -> UNSEEDED
    await t.bus.write(CTRL, 1)
    st = await t.wait_state(ST_UNSEEDED)
    t.check(st is not None, "software ZEROIZE did not recover from FAULT_ZEROIZED")

    # -- any violation during key load escalates immediately --
    await clear_faults(t)
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    slot_key = t.rng.randbytes(4) + bytes(28)         # one word, then a violation
    err = await t.bus.write(KDF_CTRL, 0b0100 << 16 | 3 << 4 | 1 << 2)  # LOAD_BEGIN
    t.check(err == 0, "LOAD_BEGIN faulted")
    err = await t.bus.write(KEY_LOAD, words(slot_key)[0])
    t.check(err == 0, "first KEY_LOAD word faulted")
    _, err = await t.bus.read(CTRL)                   # violation inside the window
    t.check(err == 1, "key-load violation not refused")
    st = await t.wait_state(ST_FAULT_Z)
    if st is not None:
        await t.cycles(8)                             # the zeroize pulse settles
        st, _ = await t.bus.read(STATUS)
        t.check(st >> 16 == 0, f"key-load escalation left slots: {st:#010x}")
        zc, _ = await t.bus.read(ZCAUSE)
        t.check(zc & (1 << 2) == 1 << 2, f"key-load ZCAUSE {zc:#x}")
    await t.bus.write(CTRL, 1)
    await t.wait_state(ST_UNSEEDED)

    # -- a busy-gated KDF_CTRL write is a violation; second one escalates --
    await clear_faults(t)
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    err = await t.bus.write(KDF_CTRL, 0b0001 << 16 | 1 << 8 | 1)  # derive, accepted
    t.check(err == 0, "derive write faulted")
    err = await t.bus.write(KDF_CTRL, 0b0001 << 16 | 1 << 8 | 1)  # busy: class 3
    t.check(err == 1, "KDF_CTRL write while busy not refused")
    st, _ = await t.bus.read(STATUS)
    t.check(st >> 16 == 0b1111 and st & 0x7 != ST_FAULT_Z,
            f"first busy-gate write escalated early ({st:#010x})")
    err = await t.bus.write(KDF_CTRL, 0b0001 << 16 | 1 << 8 | 1)  # still busy
    t.check(err == 1, "second busy-gate write not refused")
    st = await t.wait_state(ST_FAULT_Z)
    t.check(st is not None, "busy-gate pair did not escalate")

    assert not t.fails, "first failing check: " + t.fails[0]


@cocotb.test()
async def test_key_readback(dut):
    t = Top(dut)
    await t.reset()
    await t.wait_ready()
    ok = await t.seed_and_derive()
    if not ok:
        assert not t.fails, "first failing check: " + t.fails[0]
        return
    out, why = await t.drbg_generate(128)
    t.check(why is None, f"readback generate: {why}")

    forb = t.secrets()
    t.check(len(forb) > 20, "secret word set suspiciously small")

    leak = []
    for addr in range(0x80):
        data, err = await t.bus.read(addr)
        if addr in WRITE_ONLY or addr in UNDEFINED:
            t.check(err == 1 and data == 0,
                    f"addr 0x{addr:02X}: err={err} dat={data:#x} (want refused/zero)")
        else:
            t.check(err == 0, f"addr 0x{addr:02X}: readable register faulted")
            if err == 0 and data != 0 and data in forb:
                leak.append((addr, data))
    t.check(not leak, f"KEY MATERIAL READABLE: {leak}")

    assert not t.fails, "first failing check: " + t.fails[0]

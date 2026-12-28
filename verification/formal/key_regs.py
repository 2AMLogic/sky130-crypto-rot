#!/usr/bin/env python3
"""The P-10 register list of crypto_rot_top (issue #443): every register of
every RTL module, classified, and the flat names the two proof flows bind to.

ONE list, two readers, so they cannot drift:

  * verification/formal/crypto_rot_top/cone_p12.py -- the structural netlist
    checks: P-12's cones use the KEY registers (plus the root_key input);
    the P-10 clear-term fallback uses every register P-10 asserts (KEY and
    SCRATCH).
  * verification/formal/zeroize/ -- the P-10 SymbiYosys flow: gen.py builds
    the observation ports from this table, and fv_p10.v asserts that the KEY
    and SCRATCH registers are zero after each zeroize event.

Classes:

  KEY       key material per spec/key-isolation-properties.md ("root key,
            derived slot contents, AES round keys, HMAC K0/ipad/opad states,
            KDF intermediate values, DRBG Key/V, and the seed buffer") and
            the engine working registers that hold it. P-9's set; P-10 says
            reset and software ZEROIZE clear the same set.
  SCRATCH   not key material, but cleared by every event and named by
            section 5 of the spec ("KDF scratch") or by the key ladder's own
            zeroize list (rtl/keyladder/keyladder.v header): the captured
            derivation parameters, the user context and the slot metadata.
            Asserted with the KEY registers.
  CONTROL   state, counters, flags and status bits: no key or data.
  EXCLUDED  a data register deliberately NOT asserted, with the reason.

Widths are those of the shipped parameters (INST_WORDS 16, RESEED_WORDS 8,
RESEED_INTERVAL 65536). gen.py reads each register's actual declaration, so
an observation never depends on the numbers here; the netlist flow compares
them (a register may be narrower after synthesis where bits are constant).

Standard library only.
"""

from __future__ import annotations

KEY, SCRATCH, CONTROL = "key", "scratch", "control"

_SEQ_REASON = (
    "sibling register-bus sequencer: NOT cleared by zeroize by design -- it must keep "
    "running while a held alarm keeps zeroize asserted -- and cleared by reset only. It "
    "holds no key material: the sequencer state, a write strobe, an address and one of "
    "three constants (0x3, 0x4, 0x7); rtl/trng_if/trng_if.v header")

# module -> register -> (width, class) or (width, EXCLUDED, reason)
REGISTERS: dict[str, dict[str, tuple]] = {
    "crypto_rot_top": {
        "rs1": (1, CONTROL), "rs2": (1, CONTROL), "g1": (1, CONTROL), "g2": (1, CONTROL),
        "a1": (1, CONTROL), "a2": (1, CONTROL), "alarm_d": (1, CONTROL),
        "load_seq_q": (1, CONTROL), "zrun_q": (2, CONTROL), "fault_q": (1, CONTROL),
        "fault_cls_q": (4, CONTROL), "zcause_q": (4, CONTROL),
        "aes_req_q": (1, CONTROL), "aes_dec_q": (1, CONTROL), "aes_done_s": (1, CONTROL),
        "aes_deny_s": (1, CONTROL), "aes_done_d": (1, CONTROL), "aes_slot_q": (2, CONTROL),
        "aes_din_q": (128, "excluded",
                      "AES input block: host-written data (AES_DIN), not key material, and not one "
                      "of P-9's registers. The RTL does clear it on zr; the engine's working copy "
                      "of it, u_aes.state_q, is in the list"),
        "hmac_req_q": (1, CONTROL), "hmac_deny_s": (1, CONTROL), "macv_d": (1, CONTROL),
        "hmac_slot_q": (2, CONTROL), "ctl_nb_q": (2, CONTROL), "ctl_last_q": (1, CONTROL),
        "ctl_empty_q": (1, CONTROL), "ser_iq": (2, CONTROL), "ser_q": (1, CONTROL),
        "ser_wq": (32, "excluded",
                   "HMAC message word being serialized: host-written message data "
                   "(HMAC_MSG_DATA), never key material (the KDF's PRF is a separate "
                   "hmac_sha256 instance). Cleared by rst_n only, not by zr. A stale word is "
                   "never consumed: it is read only while ser_q is 1, every zeroize clears "
                   "ser_q, and ser_q is set only by a new HMAC_MSG_DATA write, which "
                   "overwrites the word. The engine's copy of the message, u_hmac.core.w, "
                   "is in the list"),
        "ctx_q": (256, SCRATCH),
        "kdf_done_s": (1, CONTROL), "kdf_err_s": (1, CONTROL), "kdf_errc_s": (4, CONTROL),
        "drbg_done_s": (1, CONTROL), "drbg_err_s": (2, CONTROL), "drbg_gen_s": (1, CONTROL),
        "state_q": (3, CONTROL),
        "irq_mask_q": (1, CONTROL), "irq_done_q": (1, CONTROL), "irq_err_q": (1, CONTROL),
        "irq_alarm_q": (1, CONTROL),
    },
    "keyladder": {
        "s0": (256, KEY), "s1": (256, KEY), "s2": (256, KEY), "s3": (256, KEY),
        "v0": (1, SCRATCH), "v1": (1, SCRATCH), "v2": (1, SCRATCH), "v3": (1, SCRATCH),
        "m0": (4, SCRATCH), "m1": (4, SCRATCH), "m2": (4, SCRATCH), "m3": (4, SCRATCH),
        "l0": (1, SCRATCH), "l1": (1, SCRATCH), "l2": (1, SCRATCH), "l3": (1, SCRATCH),
        "d0": (2, SCRATCH), "d1": (2, SCRATCH), "d2": (2, SCRATCH), "d3": (2, SCRATCH),
        "state": (3, CONTROL), "cnt": (6, SCRATCH), "par_root": (1, SCRATCH),
        "par_sel": (2, SCRATCH), "dst": (2, SCRATCH), "mask_q": (4, SCRATCH),
        "ctx_q": (256, SCRATCH), "done_pulse": (1, CONTROL), "err_pulse": (1, CONTROL),
        "err_code": (4, CONTROL), "rel_deny": (1, CONTROL),
    },
    "hmac_sha256": {
        "state": (4, CONTROL), "mac_v": (1, CONTROL), "cnt": (6, CONTROL), "lkcnt": (7, CONTROL),
        "k0": (512, KEY), "inner": (256, KEY),
    },
    "sha256_core": {
        "state": (2, CONTROL), "fresh": (1, CONTROL), "final_blk": (1, CONTROL),
        "spill": (1, CONTROL), "pad80": (1, CONTROL), "dvalid": (1, CONTROL),
        "len": (61, CONTROL), "t": (6, CONTROL),
        "w": (512, KEY), "hh": (256, KEY),
        "a": (32, KEY), "b": (32, KEY), "c": (32, KEY), "d": (32, KEY),
        "e": (32, KEY), "f": (32, KEY), "g": (32, KEY), "h": (32, KEY),
    },
    "aes_core": {
        "state_q": (128, KEY), "rk_q": (128, KEY),
        "rnd_q": (4, CONTROL), "phase_q": (2, CONTROL), "done_q": (1, CONTROL),
    },
    "drbg_top": {
        "t_q": (3, CONTROL), "reseed_q": (1, CONTROL), "gen_q": (1, CONTROL),
        "err_q": (2, CONTROL), "done_q": (1, CONTROL), "seed_req_q": (1, CONTROL),
        "release_q": (1, CONTROL), "cmd_inst_q": (1, CONTROL), "cmd_reseed_q": (1, CONTROL),
        "cmd_gen_q": (1, CONTROL), "gbits_q": (11, CONTROL),
    },
    "ctr_drbg": {
        "state_q": (4, CONTROL), "op_q": (2, CONTROL), "seeded_q": (1, CONTROL),
        "ctr_q": (17, CONTROL), "iter_q": (1, CONTROL), "blk_q": (4, CONTROL),
        "ocnt_q": (1, CONTROL), "gcnt_q": (4, CONTROL), "gtot_q": (4, CONTROL),
        "err_q": (2, CONTROL), "done_q": (1, CONTROL), "bv_q": (1, CONTROL), "bl_q": (1, CONTROL),
        "key_q": (128, KEY), "v_q": (128, KEY), "chain_q": (128, KEY), "tk_q": (128, KEY),
        "tx_q": (128, KEY), "t0_q": (128, KEY), "prov_q": (256, KEY), "bd_q": (128, KEY),
    },
    "trng_if": {
        "rs1": (1, CONTROL), "rs2": (1, CONTROL), "c1": (1, CONTROL), "c2": (1, CONTROL),
        "c3": (1, CONTROL), "a1": (1, CONTROL), "a2": (1, CONTROL), "zr_q": (1, CONTROL),
        "zr_d1": (1, CONTROL), "trst_q": (1, CONTROL), "prev_bad_q": (1, CONTROL),
        "ordy_q": (1, CONTROL), "collecting_q": (1, CONTROL), "ready_q": (1, CONTROL),
        "reseed_q": (1, CONTROL), "wcount_q": (5, CONTROL),
        "seed_q": (512, KEY),
        "sq_q": (3, "excluded", _SEQ_REASON), "we_q": (1, "excluded", _SEQ_REASON),
        "addr_q": (4, "excluded", _SEQ_REASON), "wdata_q": (32, "excluded", _SEQ_REASON),
    },
}


# Instance paths of the shipped top, in the order the observation ports
# concatenate (direct-cleared group first, then the registered group).
RTL_SOURCES = {
    "sha256_core": "rtl/sha256/sha256_core.v",
    "hmac_sha256": "rtl/hmac/hmac_sha256.v",
    "keyladder": "rtl/keyladder/keyladder.v",
    "aes_core": "rtl/aes/aes_core.v",
    "ctr_drbg": "rtl/drbg/ctr_drbg.v",
    "trng_if": "rtl/trng_if/trng_if.v",
    "drbg_top": "rtl/drbg/drbg_top.v",
    "crypto_rot_top": "rtl/crypto_rot_top.v",
}
TOP = "crypto_rot_top"
# path prefix -> module ("" is the top)
INSTANCES: tuple[tuple[str, str], ...] = (
    ("", "crypto_rot_top"),
    ("u_kdf", "keyladder"), ("u_kdf.prf", "hmac_sha256"), ("u_kdf.prf.core", "sha256_core"),
    ("u_hmac", "hmac_sha256"), ("u_hmac.core", "sha256_core"),
    ("u_aes", "aes_core"),
    ("u_drbg", "drbg_top"), ("u_drbg.u_drbg", "ctr_drbg"),
    ("u_drbg.u_aes", "aes_core"), ("u_drbg.u_if", "trng_if"),
)
# child instance name -> parent module (the splice connects f_key/f_rest up this tree)
CHILDREN = {
    "crypto_rot_top": (("u_kdf", "keyladder"), ("u_hmac", "hmac_sha256"),
                       ("u_aes", "aes_core"), ("u_drbg", "drbg_top")),
    "keyladder": (("prf", "hmac_sha256"),),
    "hmac_sha256": (("core", "sha256_core"),),
    "drbg_top": (("u_drbg", "ctr_drbg"), ("u_aes", "aes_core"), ("u_if", "trng_if")),
}
# The registers below these prefixes clear from trng_if's registered zeroize
# (zr_q, one cycle after the top-level level); everything else clears from
# the top-level zr directly (rtl/crypto_rot_top.v: ZR drives keyladder,
# aes_core, drbg_top.sw_zeroize and the HMAC clear; drbg_top's zeroize is
# u_if.zeroize = zr_q).
REGISTERED_PREFIX = "u_drbg"


def flat(prefix: str, reg: str) -> str:
    return f"{prefix}.{reg}" if prefix else reg


def regs_of(kind: str) -> list[tuple[str, int]]:
    """[(flat name, width)] of every register of one class, in list order."""
    out = []
    for prefix, module in INSTANCES:
        for reg, spec in REGISTERS[module].items():
            if spec[1] == kind:
                out.append((flat(prefix, reg), spec[0]))
    return out


def excluded() -> dict[str, tuple[int, str]]:
    """{flat name: (width, reason)} of every EXCLUDED register."""
    return {flat(p, r): (s[0], s[2]) for p, m in INSTANCES
            for r, s in REGISTERS[m].items() if s[1] == "excluded"}


def is_registered(name: str) -> bool:
    """True for a flat register name that clears from the registered zr_q."""
    return name == REGISTERED_PREFIX or name.startswith(REGISTERED_PREFIX + ".")


# Key-bearing registers, by flat net name: P-12's cone check and P-10's
# structural clear-term fallback (cone_p12.py). KEY only: the SCRATCH
# registers are not key material, and slot_valid / slot_locked reach the
# STATUS register by design.
KEY_NETS = tuple(n for n, _ in regs_of(KEY))
# Every register P-10 asserts zero: the structural fallback checks each has
# a clear term.
CLEAR_NETS = tuple(n for n, _ in regs_of(KEY)) + tuple(n for n, _ in regs_of(SCRATCH))


if __name__ == "__main__":
    for kind in (KEY, SCRATCH, CONTROL):
        print(kind, len(regs_of(kind)), sum(w for _, w in regs_of(kind)))
    print("excluded", len(excluded()))

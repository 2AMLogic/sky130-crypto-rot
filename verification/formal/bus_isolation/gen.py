#!/usr/bin/env python3
"""Stage the bus-level P-1 formal sources (issue #488). Standard library only.

Writes scratch copies with observation ports into --stage; no file under rtl/
is edited. The engine stand-ins are the P-4 flow's (../engine_release).

  top_f.v, keyladder_f.v    the top and the ladder for miter.v. f_keep is every
                            non-key register, f_slots the four slot values
  aes_tie.v, sha_tie.v, hmac_tie.v, drbg_tie.v, ctr_tie.v
                            the real engine modules with their control
                            registers as ports, for the tie checks (tie.v)
  one mutated copy per negative control (the *_MUTANTS tables)

`--check-state design.json` checks that every flip-flop of the flattened
abstract-engine block is in f_keep or is one of the 1024 slot bits, so no
register is left out of the comparison by accident.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
P4 = HERE.parent / "engine_release"

_spec = importlib.util.spec_from_file_location("p4_gen", P4 / "gen.py")
p4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(p4)
replace = p4.replace

SLOTS = ["s3", "s2", "s1", "s0"]
# every register of the top (the P-4 list without the ladder), then the ladder's
# registers other than the slot values
TOP_KEEP = [r for r in p4.KEEP if r != "f_kl"] + ["f_kl"]
KL_KEEP = [r for r in p4.KL_STATE if r not in SLOTS]
KEEP_W = 1024
# the control inputs the engine stand-ins receive. The tie checks assume they
# are equal in the two copies; miter.v asserts it (p1_eng). gen_bits counts
# only with req_gen: otherwise it is raw dat_i.
TOP_ENG = ("zr, aes_start, aes_dec, aes_din_q, hmac_start, hmac_clear, hmac_in_valid, "
           "hmac_in_data, hmac_in_last, hmac_in_empty, u_drbg_req, "
           "(u_drbg_req[0] ? drbg_genb : 11'd0), kl_zr, f_kl_eng")
ENG_W = 256
# ladder -> PRF: start, clear, in_valid, in_data, in_last
KL_ENG = "h_start, h_clear, (state == S_MSG), msg_byte, (cnt == 6'd51)"


def keyladder_copy(src: str) -> str:
    src = replace(src, "    output reg          rel_deny\n);",
                  "    output reg          rel_deny,\n"
                  "    output wire [511:0] f_kl,\n"
                  "    output wire [1023:0] f_slots,\n"
                  "    output wire [11:0]  f_kl_eng,\n"
                  "    output wire [10:0]  f_kl_seq\n);")
    return replace(src, "\nendmodule",
                   f"\n    assign f_kl = {{{', '.join(KL_KEEP)}}};\n"
                   f"    assign f_slots = {{{', '.join(SLOTS)}}};\n"
                   f"    assign f_kl_eng = {{{KL_ENG}}};\n"
                   "    // slot valids, the eighth-word commit of a load, sequencer\n"
                   "    assign f_kl_seq = {slot_valid, ld_word && cnt == 6'd7 && rst_n && !zeroize,\n"
                   "                       state, par_root, dst};\nendmodule")


def top_copy(src: str) -> str:
    src = replace(src, "    output wire [31:0]  trng_bus_wdata\n);",
                  "    output wire [31:0]  trng_bus_wdata,\n"
                  f"    output wire [{KEEP_W - 1}:0] f_keep,\n"
                  f"    output wire [{ENG_W - 1}:0] f_eng,\n"
                  "    output wire [1023:0] f_slots,\n"
                  "    output wire [383:0] f_keys,\n"
                  "    output wire [14:0]  f_ev,\n"
                  "    output wire [2:0]   f_drbg\n);\n"
                  "    wire [511:0] f_kl;\n    wire [11:0]  f_kl_eng;\n    wire [10:0]  f_kl_seq;\n"
                  "    wire [2:0]   u_drbg_req;")
    src = replace(src, ".rel_deny(rel_deny));",
                  ".rel_deny(rel_deny),\n        .f_kl(f_kl), .f_slots(f_slots), "
                  ".f_kl_eng(f_kl_eng), .f_kl_seq(f_kl_seq));")
    tail = f"""
    assign u_drbg_req = {{drbg_ctrl_wr & (drbg_cmd == 2'd1) & ~drbg_reject,
                         drbg_ctrl_wr & (drbg_cmd == 2'd2) & ~drbg_reject,
                         drbg_ctrl_wr & (drbg_cmd == 2'd3) & ~drbg_reject}};
    assign f_keep = {{{', '.join(TOP_KEEP)}}};
    assign f_eng  = {{{TOP_ENG}}};
    assign f_keys = {{aes_key, hmac_key}};
    // for the DRBG err assumption of miter.v
    assign f_drbg = {{drbg_done, drbg_err}};
    // for the covers: ladder sequencer, ladder zeroize, engine starts
    assign f_ev   = {{f_kl_seq, kl_zr, aes_start, hmac_start, wr & d_kdf_ctrl & hit}};
endmodule"""
    return replace(src, "\nendmodule", tail)


def observe(src: str, anchor: str, regs: str, width: int) -> str:
    """`src` with `regs` as an extra output f_ctl, the port list ending at `anchor`."""
    src = replace(src, anchor + "\n);",
                  f"{anchor},\n    output wire [{width - 1}:0] f_ctl\n);")
    return replace(src, "\nendmodule", f"\n    assign f_ctl = {{{regs}}};\nendmodule")


def aes_tie(src: str) -> str:
    return observe(p4.aes_shell(src), "output wire [127:0] block_out",
                   "phase_q, rnd_q, done_q", 16)


def sha_tie(src: str) -> str:
    return observe(src, "output wire         digest_valid",
                   "state, fresh, final_blk, spill, pad80, dvalid, len, t", 80)


def hmac_tie(src: str) -> str:
    src = replace(src, "output wire         busy\n);",
                  "output wire         busy,\n    output wire [31:0]  f_ctl,\n"
                  "    output wire [15:0]  f_core\n);")
    return replace(src, "\nendmodule",
                   "\n    assign f_ctl = {state, mac_v, cnt, lkcnt};\n"
                   "    assign f_core = {core_rst_n, core_scrub, c_valid, c_last, c_empty};\nendmodule")


def drbg_tie(src: str) -> str:
    src = replace(src, "    output wire [31:0]  trng_bus_wdata\n);",
                  "    output wire [31:0]  trng_bus_wdata,\n"
                  "    output wire [127:0] f_ctl\n);\n    wire [63:0] f_cctl;")
    src = replace(src, ".aes_out(aes_out));", ".aes_out(aes_out), .f_ctl(f_cctl));")
    # drbg_top has no reset on gen_q, reseed_q, gbits_q and err_q. Each is
    # observed only where it is used, so power-up values are not compared.
    return replace(src, "\nendmodule",
                   "\n    wire f_busy = (t_q != T_IDLE);\n"
                   "    assign f_ctl = {t_q, done_q, seed_req_q, release_q,\n"
                   "                    cmd_inst_q, cmd_reseed_q, cmd_gen_q, zeroize, aes_start,\n"
                   "                    f_busy && gen_q, f_busy && !gen_q && reseed_q,\n"
                   "                    (f_busy && gen_q) ? gbits_q : 11'd0,\n"
                   "                    (done_q || t_q == T_REL) ? err_q : 2'd0, f_cctl};\nendmodule")


def ctr_tie(src: str) -> str:
    # its own FORMAL block (P-7, P-8) belongs to drbg-trng-formal, not here
    src = replace(src, "`ifdef FORMAL", "`ifdef CTR_DRBG_OWN_FORMAL", 2)
    return observe(src, "input  wire [127:0] aes_out",
                   "state_q, op_q, seeded_q, ctr_q, iter_q, blk_q, ocnt_q, gcnt_q, gtot_q,\n"
                   "                    err_q, done_q, bv_q, bl_q", 64)


# staged file -> (old, new): one planted defect each, applied to a scratch copy
TOP_MUTANTS = {
    # a slot bit reaches a status read: the FAULT bit of STATUS (0x00)
    "top_leakstatus.v": ("(|fault_cls_q), eng_busy, state_q};",
                         "((|fault_cls_q) | f_slots[0]), eng_busy, state_q};"),
    # a slot bit reaches the interrupt pin
    "top_leakirq.v": ("assign irq_o = irq_mask_q & (irq_done_q | irq_err_q | irq_alarm_q);",
                      "assign irq_o = irq_mask_q & (irq_done_q | irq_err_q | irq_alarm_q | f_slots[0]);"),
}
HMAC_MUTANTS = {
    # the sequencer's timing depends on a key bit: the tie on in_ready is false
    "hmac_keytime.v": ("if (cnt == 6'd63)",
                       "if (cnt == ((state == S_IPAD && k0[511]) ? 6'd3 : 6'd63))"),
}
# the P-4 stand-ins this flow reuses
SHARED = ("aes_abstract.v", "hmac_abstract.v", "drbg_abstract.v", "sha256_abstract.v",
          "trng_if_shell.v")
LOCAL = ("miter.v", "tie.v", "p1.sby")


def stage(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    rtl = {n: (REPO / f"rtl/{d}/{n}.v").read_text() for d, n in (
        ("keyladder", "keyladder"), ("aes", "aes_core"), ("sha256", "sha256_core"),
        ("hmac", "hmac_sha256"), ("drbg", "drbg_top"), ("drbg", "ctr_drbg"))}
    (out / "keyladder_f.v").write_text(keyladder_copy(rtl["keyladder"]))
    top = (REPO / "rtl/crypto_rot_top.v").read_text()
    (out / "top_f.v").write_text(top_copy(top))
    for name, (old, new) in TOP_MUTANTS.items():
        (out / name).write_text(top_copy(replace(top, old, new)))
    (out / "aes_tie.v").write_text(aes_tie(rtl["aes_core"]))
    (out / "sha_tie.v").write_text(sha_tie(rtl["sha256_core"]))
    (out / "hmac_tie.v").write_text(hmac_tie(rtl["hmac_sha256"]))
    for name, (old, new) in HMAC_MUTANTS.items():
        (out / name).write_text(hmac_tie(replace(rtl["hmac_sha256"], old, new)))
    (out / "drbg_tie.v").write_text(drbg_tie(rtl["drbg_top"]))
    (out / "ctr_tie.v").write_text(ctr_tie(rtl["ctr_drbg"]))
    # trng_if_shell.v repeats the zeroize path of trng_if line for line
    trng_if = (REPO / "rtl/trng_if/trng_if.v").read_text()
    for line in p4.TRNG_ZEROIZE:
        replace(trng_if, line, line)
    for name in SHARED:
        shutil.copy(P4 / name, out / name)
    for name in LOCAL:
        shutil.copy(HERE / name, out / name)


def check_state(design: Path) -> None:
    """Every flip-flop bit is compared (f_keep) or is a slot bit (f_slots)."""
    mod = json.loads(design.read_text())["modules"]["crypto_rot_top"]
    keep = set(mod["ports"]["f_keep"]["bits"])
    slots = set(mod["ports"]["f_slots"]["bits"])
    flops = [c for c in mod["cells"].values() if "ff" in c["type"].lower()]
    names = {b: n for n, v in mod["netnames"].items() if not n.startswith("$") for b in v["bits"]}
    bits = [b for c in flops for b in c["connections"]["Q"]]
    missing = sorted({names.get(b, str(b)) for b in bits if b not in keep | slots})
    secret = sum(b in slots for b in bits)
    if not flops or missing or secret != 1024 or keep & slots:
        sys.exit(f"state list wrong: missing {missing}, slot flip-flop bits {secret}")
    print(f"state list complete: {len(bits)} flip-flop bits, {len(bits) - secret} compared, "
          f"{secret} slot bits free to differ")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=Path)
    ap.add_argument("--check-state", type=Path)
    a = ap.parse_args()
    if a.stage:
        stage(a.stage)
    if a.check_state:
        check_state(a.check_state)
    return 0


if __name__ == "__main__":
    sys.exit(main())

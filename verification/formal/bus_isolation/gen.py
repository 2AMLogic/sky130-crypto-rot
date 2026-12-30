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
import re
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

# Every pin of every engine instance, classified. A pin that is in no class, or
# a classified pin that is not connected, refuses the stage.
#   ctl    control input: observed as the instance receives it (its own
#          connection expression, at the pin's width) and compared by miter.v
#          or tie.v, whose tie checks assume it equal
#   tied   handshake output: assumed equal across the copies from step 4 on
#   data   key or data: free to differ
#   fixed  must be connected exactly so (shared pins and constants)
#   reset  the ctl pin, and its active level, that must hold through steps 0-3
AES = {"ctl": {"zeroize": 1, "start": 1, "decrypt": 1, "block_in": 128},
       "tied": ("busy", "done"), "data": ("key_in", "block_out"), "fixed": {"clk": "clk"},
       "reset": ("zeroize", 1)}
HMAC = {"ctl": {"rst_n": 1, "clear": 1, "start": 1, "in_valid": 1, "in_data": 8, "in_last": 1,
                "in_empty": 1},
        "tied": ("in_ready", "mac_valid", "busy"), "data": ("key", "mac"),
        "fixed": {"clk": "clk", "key_long": "1'b0", "key_len": "6'd32", "lk_valid": "1'b0",
                  "lk_ready": "", "lk_data": "8'd0", "lk_last": "1'b0", "lk_empty": "1'b0"},
        "reset": ("rst_n", 0)}
# the ladder reads no `busy` answer that needs a tie
PRF = dict(HMAC, tied=("in_ready", "mac_valid"), data=("key", "mac", "busy"))
TRNG_PINS = ("trng_clk", "trng_out_data", "trng_out_valid", "trng_gated", "trng_startup_done",
             "trng_alarm", "trng_rst_n", "trng_out_ready", "trng_bus_addr", "trng_bus_we",
             "trng_bus_re", "trng_bus_wdata")
DRBG = {"ctl": {"rst_n": 1, "sw_zeroize": 1, "req_inst": 1, "req_reseed": 1, "req_gen": 1,
                "gen_bits": 11},
        "tied": ("busy", "done", "seeded", "reseed_required", "alarm_zeroized"),
        "data": ("err", "blk_valid", "blk_last", "blk_data"),
        "fixed": {p: p for p in ("clk",) + TRNG_PINS}, "reset": ("rst_n", 0)}
SHA = {"ctl": {"rst_n": 1, "scrub": 1, "in_valid": 1, "in_last": 1, "in_empty": 1},
       "tied": ("in_ready", "digest_valid"), "data": ("in_data", "digest"),
       "fixed": {"clk": "clk"}, "reset": ("rst_n", 0)}
TRNG_IF = {"ctl": {"seed_req": 1, "seed_release": 1},
           "tied": ("seed_ready", "alarm_zeroized"), "data": ("seed", "zeroize"),
           "fixed": {**{p: p for p in ("clk", "rst_n", "sw_zeroize") + TRNG_PINS},
                     # no reset: tie.v compares it only while drbg_top is busy
                     "seed_reseed": "reseed_q"},
           "reset": None}

# the engines of the two-copy top: instance name -> classes
TOP_INSTANCES = (("aes_core", "u_aes", AES), ("hmac_sha256", "u_hmac", HMAC),
                 ("drbg_top", "u_drbg", DRBG))
TIED = ([f"{inst}.{p}" for _, inst, c in TOP_INSTANCES for p in c["tied"]]
        + [f"u_kdf.prf.{p}" for p in PRF["tied"]])


def width(classes: dict) -> int:
    return sum(classes["ctl"].values())


ENG_W = sum(width(c) for _, _, c in TOP_INSTANCES) + width(PRF)


def closing(text: str, start: int) -> int:
    """The index of the `)` that closes the `(` just before `start`."""
    depth = 1
    for i in range(start, len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if not depth:
            return i
    sys.exit("unbalanced instance: the RTL changed")


def pins(src: str, module: str, inst: str) -> dict:
    """pin -> connection expression of the one `module ... inst (...)` in `src`."""
    found = list(re.finditer(rf"^\s*{module}\s+(?:#\(.*\)\s*)?{inst}\s*\(", src, re.M))
    if len(found) != 1:
        sys.exit(f"expected one {module} {inst}, found {len(found)}: the RTL changed")
    body = src[found[0].end():closing(src, found[0].end())]
    out, at = {}, 0
    while m := re.compile(r"[\s,]*\.(\w+)\s*\(").match(body, at):
        end = closing(body, m.end())
        out[m[1]] = body[m.end():end].strip()
        at = end + 1
    if body[at:].strip():
        sys.exit(f"{inst}: unread port list text {body[at:].strip()!r}: the RTL changed")
    return out


def taps(src: str, module: str, inst: str, classes: dict, tag: str) -> tuple:
    """(wire declarations, ctl wires {pin: name}, tied nets, reset-held bit)."""
    got = pins(src, module, inst)
    want = set(classes["ctl"]) | set(classes["tied"]) | set(classes["data"]) | set(classes["fixed"])
    if set(got) != want:
        sys.exit(f"{inst}: unclassified or unconnected pins {sorted(set(got) ^ want)}")
    for pin, expr in classes["fixed"].items():
        if got[pin] != expr:
            sys.exit(f"{inst}.{pin} must be {expr!r}, is {got[pin]!r}: the RTL changed")
    wires = {p: f"f_{tag}_{p}" for p in classes["ctl"]}
    decls = "".join(f"    wire [{w - 1}:0] {wires[p]} = {got[p]};\n" for p, w in classes["ctl"].items())
    reset = None
    if classes["reset"]:
        pin, level = classes["reset"]
        reset = wires[pin] if level else f"~{wires[pin]}"
    return decls, wires, [got[p] for p in classes["tied"]], reset


def concat(items) -> str:
    return "{" + ", ".join(items) + "}"


def keyladder_copy(src: str) -> str:
    decls, wires, tied, reset = taps(src, "hmac_sha256", "prf", PRF, "prf")
    src = replace(src, "    output reg          rel_deny\n);",
                  "    output reg          rel_deny,\n"
                  "    output wire [511:0] f_kl,\n"
                  "    output wire [1023:0] f_slots,\n"
                  f"    output wire [{width(PRF) - 1}:0]  f_kl_eng,\n"
                  f"    output wire [{len(tied) - 1}:0]   f_kl_hs,\n"
                  "    output wire         f_kl_rst,\n"
                  "    output wire [10:0]  f_kl_seq\n);")
    return replace(src, "\nendmodule",
                   f"\n    assign f_kl = {concat(KL_KEEP)};\n"
                   f"    assign f_slots = {concat(SLOTS)};\n"
                   f"{decls}"
                   f"    assign f_kl_eng = {concat(wires.values())};\n"
                   f"    assign f_kl_hs = {concat(tied)};\n"
                   f"    assign f_kl_rst = {reset};\n"
                   "    // slot valids, the eighth-word commit of a load, sequencer\n"
                   "    assign f_kl_seq = {slot_valid, ld_word && cnt == 6'd7 && rst_n && !zeroize,\n"
                   "                       state, par_root, dst};\nendmodule")


def top_copy(src: str) -> str:
    decls, ctl, hs, rst = "", [], [], []
    for module, inst, classes in TOP_INSTANCES:
        d, wires, tied, reset = taps(src, module, inst, classes, inst)
        decls += d
        # gen_bits counts only with req_gen: otherwise it is raw dat_i
        if inst == "u_drbg":
            wires["gen_bits"] = f"({wires['req_gen']} ? {wires['gen_bits']} : 11'd0)"
        ctl += wires.values()
        hs += tied
        rst.append(reset)
    hs_w = len(TIED)
    src = replace(src, "    output wire [31:0]  trng_bus_wdata\n);",
                  "    output wire [31:0]  trng_bus_wdata,\n"
                  f"    output wire [{KEEP_W - 1}:0] f_keep,\n"
                  f"    output wire [{ENG_W - 1}:0] f_eng,\n"
                  f"    output wire [{hs_w - 1}:0]  f_hs,\n"
                  f"    output wire [{len(rst)}:0]   f_rst,\n"
                  "    output wire [1023:0] f_slots,\n"
                  "    output wire [383:0] f_keys,\n"
                  "    output wire [14:0]  f_ev,\n"
                  "    output wire [2:0]   f_drbg\n);\n"
                  f"    wire [511:0] f_kl;\n    wire [{width(PRF) - 1}:0]  f_kl_eng;\n"
                  f"    wire [{len(PRF['tied']) - 1}:0]   f_kl_hs;\n    wire         f_kl_rst;\n"
                  "    wire [10:0]  f_kl_seq;")
    src = replace(src, ".rel_deny(rel_deny));",
                  ".rel_deny(rel_deny),\n        .f_kl(f_kl), .f_slots(f_slots), "
                  ".f_kl_eng(f_kl_eng), .f_kl_hs(f_kl_hs),\n        "
                  ".f_kl_rst(f_kl_rst), .f_kl_seq(f_kl_seq));")
    tail = f"""
{decls}    assign f_keep = {concat(TOP_KEEP)};
    assign f_eng  = {concat(ctl + ["f_kl_eng"])};
    assign f_hs   = {concat(hs + ["f_kl_hs"])};
    assign f_rst  = {concat(rst + ["f_kl_rst"])};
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
    decls, wires, tied, reset = taps(src, "sha256_core", "core", SHA, "core")
    src = replace(src, "output wire         busy\n);",
                  "output wire         busy,\n    output wire [31:0]  f_ctl,\n"
                  f"    output wire [{width(SHA) - 1}:0]   f_core,\n"
                  f"    output wire [{len(tied) - 1}:0]   f_hs,\n    output wire         f_rst\n);")
    return replace(src, "\nendmodule",
                   f"\n{decls}"
                   "    assign f_ctl = {state, mac_v, cnt, lkcnt};\n"
                   f"    assign f_core = {concat(wires.values())};\n"
                   f"    assign f_hs = {concat(tied)};\n"
                   f"    assign f_rst = {reset};\nendmodule")


def drbg_tie(src: str) -> str:
    if_decls, seed, if_tied, _ = taps(src, "trng_if", "u_if", TRNG_IF, "if")
    aes_decls, aes, aes_tied, reset = taps(src, "aes_core", "u_aes", AES, "aes")
    tied = if_tied + aes_tied
    src = replace(src, "    output wire [31:0]  trng_bus_wdata\n);",
                  "    output wire [31:0]  trng_bus_wdata,\n"
                  f"    output wire [{len(tied) - 1}:0]   f_hs,\n    output wire         f_rst,\n"
                  "    output wire [255:0] f_ctl\n);\n    wire [63:0] f_cctl;")
    src = replace(src, ".aes_out(aes_out));", ".aes_out(aes_out), .f_ctl(f_cctl));")
    # drbg_top has no reset on gen_q, reseed_q, gbits_q and err_q. Each is
    # observed only where it is used, so power-up values are not compared.
    # aes_core's block_in is data (tie_aes leaves it free), so it is left out.
    return replace(src, "\nendmodule",
                   f"\n{if_decls}{aes_decls}"
                   f"    assign f_hs = {concat(tied)};\n"
                   f"    assign f_rst = {reset};\n"
                   "    wire f_busy = (t_q != T_IDLE);\n"
                   f"    assign f_ctl = {{t_q, done_q, {seed['seed_req']}, {seed['seed_release']},\n"
                   "                    cmd_inst_q, cmd_reseed_q, cmd_gen_q,\n"
                   f"                    {aes['zeroize']}, {aes['start']}, {aes['decrypt']},\n"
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
    # a slot bit reaches a control pin of an abstract engine, which ignores it:
    # only the comparison of the pin itself can see this
    "top_drbgpin.v": (".req_gen(drbg_ctrl_wr & (drbg_cmd == 2'd3) & ~drbg_reject),",
                      ".req_gen(drbg_ctrl_wr & (drbg_cmd == 2'd3) & ~drbg_reject | f_slots[0]),"),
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

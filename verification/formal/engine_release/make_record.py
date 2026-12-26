#!/usr/bin/env python3
"""Verdict (and optionally record) for the P-4 flow run by run.sh (issue #445).

Reads the SymbiYosys work directories under --stage. Fails (exit 1) unless every
task meets its EXPECT row:

  * p1, p2, p3, p3_flag, p4 (the four statements) PASS in `mode prove`
    (BMC + k-induction);
  * each cover task reaches every cover statement of its block in props.vh;
  * each negative control FAILS with a trace, and every assertion it fails
    belongs to the named property (a control that trips some other assertion
    does not count);
  * the observed state list is complete, and p4.sby's task list is EXPECT's.

With no --check-only it also writes an append-only record under
verification/records/engine-release-formal/records/. Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HERE_DIR = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "flow/common"))

import record_lib  # noqa: E402
from record_lib import pin, run, sby_depth, sby_mode  # noqa: E402

EXPERIMENT = "engine-release-formal"
# The inputs OUTSIDE this directory (record_lib adds the files beside this one).
INPUTS = (
    "rtl/crypto_rot_top.v",
    "rtl/keyladder/keyladder.v",
    "rtl/aes/aes_core.v",
    "rtl/hmac/hmac_sha256.v",
    "rtl/drbg/drbg_top.v",
    "rtl/drbg/ctr_drbg.v",
    "rtl/trng_if/trng_if.v",
    "spec/decision-records/0009-register-map.md",
    "spec/decision-records/0012-drbg-out-blk-valid.md",
    "spec/key-isolation-properties.md",
    "spec/target-spec.md",
)

# task -> (expected status, assertion-name prefix a FAIL must be about, what it is
#          [, covers that must be reached])
EXPECT = {
    "p1": ("PASS", None, "statement 1: windows zero unless valid, zero while busy, own carrier's word"),
    "p1_drbg": ("PASS", None, "statement 1, DRBG: BLK_VALID's lifetime and the completed generate's block"),
    "cover_drbg": ("PASS", None, "non-vacuity of `p1_drbg`: a nonzero block read through the real DRBG", 1),
    "cover_hmac": ("PASS", None, "directed witness: acknowledged nonzero HMAC_MAC read through the real sequencer", 1),
    "neg_p1_drbgidle": ("FAIL", "p4_1d_drbg_", "BLK_VALID lost on an idle cycle"),
    "neg_p1_drbgblock": ("FAIL", "p4_1d_drbg_", "block register rewritten after the output block"),
    "finding_p3_b2b": ("FAIL", "p4_3f_", "recorded finding: a denied START in the decision cycle is sampled"),
    "p2": ("PASS", None, "statement 2: no read outside the windows, no register, depends on a carrier"),
    "p3": ("PASS", None, "statement 3: a denied START starts no engine and sets DENY"),
    "p3_flag": ("PASS", None, "statement 3, the flags: valid flags rise only from a started, running engine"),
    "p4": ("PASS", None, "statement 4: after a zeroize every window reads zero"),
    "cover_win": ("PASS", None, "non-vacuity: each window returns a nonzero result (free engines)", 4),
    "cover_req": ("PASS", None, "non-vacuity: a denied and a permitted start, per engine", 4),
    "cover_aes": ("PASS", None, "non-vacuity over the real AES control: result, zeroize, starts", 4),
    "neg_p1_aesgate": ("FAIL", "p4_1_aes_", "valid gate removed: aes_core `block_out` ungated"),
    "neg_p1_hmacgate": ("FAIL", "p4_1_hmac_", "valid gate removed: hmac_sha256 `mac` ungated"),
    "neg_p1_drbggate": ("FAIL", "p4_1_drbg_", "valid gate removed: DRBG_OUT not gated by BLK_VALID"),
    "neg_p2_status": ("FAIL", "p4_2_", "carrier wired to a status register: STATUS.FAULT ORs `aes_blk[0]`"),
    "neg_p3_aesmask": ("FAIL", "p4_3_aes_", "mask check bypassed for AES (`a_ok` without the mask)"),
    "neg_p3_hmacmask": ("FAIL", "p4_3_hmac_", "mask check bypassed for HMAC (`KL_NEG_MASK`)"),
}
COVER_BLOCKS = {"cover_win": "P4_COVER_WIN", "cover_req": "P4_COVER_REQ", "cover_aes": "P4_COVER_AES",
                "cover_drbg": "P4_COVER_DRBG", "cover_hmac": "P4_COVER_HMAC"}


def covers_in(define: str) -> int:
    """The cover statements of one `ifdef block of props.vh."""
    text = (HERE_DIR / "props.vh").read_text()
    m = re.search(r"`ifdef " + define + r"\n(.*?)\n`endif", text, re.S)
    if not m:
        sys.exit(f"props.vh has no {define} block")
    return len(re.findall(r"\bcov_\w+:\s*cover", m.group(1)))


def collect(stage: Path, task: str) -> dict:
    d = stage / f"p4_{task}"
    r = {"task": task, "status": "MISSING", "depth": sby_depth(d), "mode": sby_mode(d),
         "failed": [], "trace": False, "reached": 0}
    if not (d / "status").exists():
        return r
    r["status"] = (d / "status").read_text().split()[0]
    log = (d / "logfile.txt").read_text()
    r["failed"] = sorted(set(re.findall(r"Assert failed in \w+: (\w+)", log)))
    r["reached"] = len(set(re.findall(r"Reached cover statement in step \d+ at \w+: (\w+)", log)))
    r["trace"] = any((d / "engine_0").glob("trace*.vcd"))
    return r


def judge(r: dict, want_covers: int) -> str | None:
    """None when the row meets its expectation, else why it does not."""
    want, prefix, _ = EXPECT[r["task"]][:3]
    if r["status"] != want:
        return f"expected {want}, got {r['status']}"
    if r["depth"] is None or r["mode"] is None:
        return "the run's config.sby names no depth or mode"
    if r["task"].startswith("p") and r["mode"] != "prove":
        return f"a proof must run in mode prove, ran {r['mode']}"
    if r["task"].startswith("cover"):
        if r["mode"] != "cover" or r["reached"] != want_covers:
            return f"ran {r['mode']}, reached {r['reached']} of {want_covers} cover statements"
    if want == "FAIL":
        if not r["trace"] or not r["failed"]:
            return "no counterexample trace"
        other = [a for a in r["failed"] if not a.startswith(prefix)]
        if other:
            return f"failed on {other}, not on {prefix}*"
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=Path, required=True)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    st = args.stage

    sby_text = (HERE_DIR / "p4.sby").read_text()
    tasks = [ln.split()[0] for ln in
             sby_text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    ok = sorted(tasks) == sorted(EXPECT)
    if not ok:
        print("p4.sby [tasks] and EXPECT disagree")
    # the cover rows of EXPECT state what props.vh's blocks hold
    for task, define in COVER_BLOCKS.items():
        n = covers_in(define)
        ok &= EXPECT[task][3] == n
        if EXPECT[task][3] != n:
            print(f"{task}: EXPECT names {EXPECT[task][3]} covers, {define} has {n}")

    runs = [collect(st, t) for t in EXPECT]
    print("engine release (P-4) formal:")
    for r in runs:
        want_covers = EXPECT[r["task"]][3] if r["task"] in COVER_BLOCKS else 0
        why = judge(r, want_covers)
        ok &= why is None
        print(f"  {r['task']:18s} {r['status']:8s} {'ok' if why is None else 'UNEXPECTED: ' + why}")
    state = (st / "state.txt").read_text().strip() if (st / "state.txt").exists() else ""
    if not state.startswith("state list complete"):
        ok = False
        print("  state list not confirmed complete")
    print("RESULT:", "PASS" if ok else "FAIL")
    if not ok:
        return 1
    if args.check_only:
        return 0

    rev = record_lib.require_clean_inputs(INPUTS, generator=__file__)
    tv = record_lib.tool_versions()
    venv = REPO / ".venv/bin"
    meta = {"tool_versions": {
        "yosys": run(str(venv / "yosys"), "-V"),
        "yowasp_yosys": tv["yowasp_yosys"],
        "yosys_wasm": tv["yosys_wasm"],
        "sby": "SymbiYosys from the yowasp-yosys wheel (yowasp-sby)",
        "z3": run(str(venv / "z3"), "--version"),
        "z3_solver_wheel": pin("Z3_SOLVER_VERSION"),
        "python": tv["python"],
    }}

    def row(r):
        want, _, what = EXPECT[r["task"]][:3]
        proof = want == "PASS" and r["task"].startswith("p")
        depth = (f"unbounded (k-induction, k = {r['depth']})" if proof
                 else f"{r['mode']}, depth {r['depth']}")
        seen = ", ".join(f"`{a}`" for a in r["failed"]) or (
            f"{r['reached']}/{EXPECT[r['task']][3]} covers reached" if r["task"] in COVER_BLOCKS else "-")
        return f"| `{r['task']}` | {what} | {r['status']} | {depth} | {seen} |"

    def table(pred):
        return ("| Task | What | Result | Depth | Failed assertions / covers |\n"
                "|---|---|---|---|---|\n" + "\n".join(row(r) for r in runs if pred(r["task"])))

    body = f"""- **Claim**: the four P-4 statements of issue #445 on `rtl/crypto_rot_top.v`, RTL only (the spec marks P-4 R), with the abstractions below. **Not a netlist proof** (see "What this supports"). No claim about the strength of a released output; no security, certification or side-channel claim.
- **Design provenance**: RTL, read by the pinned Yosys at the revision above. No file under `rtl/` is edited; `gen.py` splices observation ports and `props.vh` into scratch copies under `flow/build/`, replaces the AES round-function results by free values in a scratch copy of `aes_core.v`, and builds each mutant from a scratch copy.
- **Run configuration** ({{timestamp}}): `./scripts/setup-env.sh --tools-only` then `./verification/formal/engine_release/run.sh --record`; engine `smtbmc z3`, two tasks at a time. Bus inputs (back-to-back accesses included), root key, TRNG pins and (after four reset cycles) `rst_n` are free, except in the directed witnesses `cover_hmac`, `cover_drbg`, `neg_p1_drbgidle` and `neg_p1_drbgblock`, which fix every bus input.

## Proofs and covers

{table(lambda t: t.startswith("p") or t.startswith("cover"))}

{state}. This is the register list statement 2 compares.

## The statements, as proven

1. **Valid gates** (`p1`). `AES_DOUT` (0x16-0x19) reads zero unless `aes_done` (the core's `done`, not `AES_STATUS.DONE`) and shows `block_out`'s word while it is high; `HMAC_MAC` (0x28-0x2F) reads zero unless `mac_valid` and shows `mac`'s word while it is high; while its engine is busy each window reads zero. `DRBG_OUT` (0x62-0x65) reads zero unless `BLK_VALID` and shows `blk_data`'s word while it is high; `BLK_VALID` rises only in the cycle after an accepted generate completes with `ERR` = 0, and an accepted `DRBG_CTRL` write clears it. **Lifetime and block** (`p1_drbg`, over the real `drbg_top` and `ctr_drbg`): in every cycle out of reset `BLK_VALID` equals an independent reference (the last accepted `DRBG_CTRL` write was a generate of at most 128 bits, it has completed with `ERR` = 0, and no zeroize came since), and while it is high `blk_data` and `DRBG_OUT` are the block `ctr_drbg` emitted on `blk_valid` for that generate, exactly one per generate. The window and CTRL addresses come from decision record 0009's table (`gen.py` generates the decode).
2. **Only through the result windows** (`p2`, `miter.v`). Two copies of the block from the same reset see the same bus, root key and TRNG pins and the same engine handshakes and PRF (so the same slot values); only the three carriers (`block_out`, `mac`, `blk_data`) differ, free and independent per copy at every cycle. **Over time, at every cycle from reset, not at one state**: every register of the block is equal in the two copies, and so are `ack_o`, `err_o` and `irq_o`; `dat_o` is equal on every selected access outside the windows. Addresses allowed to differ: **0x16-0x19, 0x28-0x2F, 0x62-0x65** (and only on a selected access; an access with `adr_i[15:7]` nonzero is refused with zero data in both). Since every reachable control state is covered with the carriers free, this includes the single-state reading.
3. **Denied starts** (`p3` over the free engines, `p3_flag` over the real control). Every start an engine samples follows a permitted START write in the cycle before and samples that request's slot (and, for AES, direction), unless a second START is written in that decision cycle (see the finding below). A START write whose slot is invalid or whose use-mask bit (0 AES-enc, 1 AES-dec, 2 HMAC) is clear, decided from the bus write, `slot_valid` and the ladder's masks one cycle before the RTL's `rel_deny`: the engine's `start` stays low until a later START write or a zeroize, and the engine's `DENY` status is set in the cycle after the decision (unless a START written in the decision cycle replaces the request, or a zeroize). The flags: a completion event comes only from an engine that was running, an engine goes busy only through its `start`, and `DONE` is set only in the cycle after the core's completion edge. So, outside the finding below, a denied request raises no valid flag of its own; a flag and result from an earlier permitted operation may remain. The DRBG uses no slot; statement 3 does not apply to it.
4. **After a zeroize** (`p4`). After the first clock edge with the zeroize level (`zr`: reset, alarm, escalation or software `ZEROIZE`) high, `block_out` and `mac` are zero and `BLK_VALID` is clear, and a read of any window returns zero. The window then stays zero until the engine is started again (statement 3's flag properties) or a generate completes (statement 1), by the valid gates of statement 1.

## Negative controls (each must fail the matching property)

{table(lambda t: t.startswith("neg_"))}

## Abstractions

- **Set A** (`p2`, `p3`, `cover_win`, `cover_req`, and the ladder-side controls): `aes_core`, `hmac_sha256` (both instances) and `drbg_top` are replaced by modules whose outputs are unconstrained every cycle, so every ordering of `busy`, `done`, `in_ready`, `mac_valid`, `seeded`, `alarm_zeroized` and every data value occurs, including ones the real engines cannot produce. A proof over set A holds for every engine behaviour. `keyladder` is the real RTL, so the use-mask and validity logic is its own.
- **Set R** (`p1`, `p3_flag`, `p4`, `cover_aes`, and the gate controls): `aes_core` is the real RTL with its four round-function results (forward and inverse key step, SubBytes/ShiftRows, the inverse round) replaced by free values; its control (`phase_q`, `rnd_q`, `done_q`), its zeroize and the `block_out` gate are the real ones. `hmac_sha256` is the real RTL (both instances) over `sha256_core` replaced by free `in_ready`, `digest` and `digest_valid`; `mac_v`, `busy` and the `mac` gate are the real ones. `drbg_top` stays free. **Any behaviour of the real round functions is among the free values**, so these proofs hold for the real datapaths; they say nothing about what the datapaths compute.
- **Set D** (`p1_drbg`): `drbg_top` and `ctr_drbg` are the real RTL (observation ports added; `ctr_drbg`'s own `FORMAL` block is left out). `trng_if` is a stand-in with the real zeroize path line for line and a free seed and handshake. All AES instances and HMAC are free.\n- **Witnesses**: `cover_hmac` runs the real ladder and `hmac_sha256` over a hash core that is always ready with a fixed digest. `cover_drbg` and the two DRBG controls fix the seed and use an AES stand-in that is always done, with a block that changes per start. They show reachability and sensitivity, not generality.\n- **Hidden**: `trng_if` beyond its zeroize path, the sibling, and the values the round functions produce.

## `DRBG_OUT`: what changed since the issue, and what is open

- The issue was written against the RTL before #447 (record 0012): then `DRBG_OUT` showed the core's block register with no gate and `BLK_VALID` was a one-cycle pulse. **This proof is against the current RTL**: `DRBG_OUT` is gated by the sticky `BLK_VALID` and agrees with 0009 as amended by 0012 ("zero while `BLK_VALID` is low"). The ungated mutant is the `neg_p1_drbggate` control. Nothing in this run disagrees with 0009 or 0012 on `DRBG_OUT`.
- **The block**: that the window shows the completed generate's block is proven by `p1_drbg`. That the block is the correct CTR_DRBG output is not part of this flow (known-answer tests).\n\n## Property and spec text: observations, not edits

- **Finding (`finding_p3_b2b`, expected to FAIL).** A START written in the decision cycle of a permitted START of the same engine drives the slot and direction that the earlier request's engine start samples. If the second request is denied, the engine still starts, on the ladder's zero key, and can later raise `DONE` with that result although `DENY` is set. No slot key is used without its mask bit. Statement 3 does not hold for this access pattern; the RTL is not changed here.
- **Zeroize clears one edge late.** "After a zeroize, all three windows read zero" holds after the first clock edge with the level high. In the cycle the level rises (software `ZEROIZE`, escalation, or the synchronized alarm) the earlier result is still readable: the clears are synchronous and the DRBG flags clear in the cycle after the level. Consistent with P-9's bounded response; stated here because the issue's sentence does not carry the one-cycle bound.
- **Back-to-back START writes.** A START written in the decision cycle of a denied request replaces it: `DENY` is not set for the first request (the RTL clears it on the CTRL write). Statement 3's DENY clause is stated with that exception.
- **`dat_o` outside an access.** With no access selected, `dat_o` shows the read mux for the current `adr_i`, including a carrier at a window address (and at an address with `adr_i[15:7]` set, whose low bits name a window: the mux ignores those bits; a selected access there is refused with zero data). No transfer samples it. Statement 2 is stated on selected accesses.

## What this supports of the P-2 and P-12 carrier cut, and what stays open

The netlist proofs (`verification/records/crypto-rot-top-netlist-formal/`) cut three result carriers out of `dat_o`'s cone and rely on P-4 for what reaches the bus through them.

- **Supported (RTL, this record)**: on the RTL, the three carriers reach `dat_o` only at their windows (statement 2, which also shows no other register of the block takes a carrier); each window is closed unless its valid flag is high and is cleared by zeroize; the engines take a slot key only when its mask permits (see the finding above); after zeroize the AES and HMAC output ports read zero.
- **Stays open**: (a) this is **not a netlist proof**: synthesis could restructure the read mux or the gates, and P-13 (netlist/RTL equivalence) is not started, so on the netlist the cut is still backed by the structural cone check alone, which does not show that the gate logic survives; (b) `u_hmac.core.hh` is cut as a carrier, but with the hash core abstracted this proof does not show that `hh` is zero after a zeroize (the HMAC `mac` is, through `mac_v`); (c) the AES result after zeroize is checked at `block_out` (the output gate), not at `u_aes.state_q`, the register the netlist cut names; (d) P-1 non-interference over whole operations is not claimed.

## Links

- Issue #445; spec/key-isolation-properties.md P-4; spec/target-spec.md section 5; decision records 0005, 0009, 0012.
"""
    record_lib.write_record(EXPERIMENT, rev, INPUTS, meta, body, generator=__file__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Verdict (and optionally record) for the P-4 flow run by run.sh (issue #445).

Reads the SymbiYosys work directories under --stage. Fails (exit 1) unless every
task meets its EXPECT row:

  * p1, p1_drbg, p2, p3, p3_flag, p4 (the four qualified statements) PASS in `mode prove`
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

# task -> (expected status, assertion prefix or tuple of exact names allowed on FAIL, what it is
#          [, covers that must be reached])
EXPECT = {
    "p1": ("PASS", None, "statement 1: windows zero unless valid, zero while busy, own carrier's word"),
    "p1_drbg": ("PASS", None, "statement 1, DRBG status bit, window enable and completed block"),
    "p2": ("PASS", None, "statement 2, engine output ports cannot affect selected reads outside the windows or top-level and ladder state"),
    "p3": ("PASS", None, "statement 3, denied START and request binding, with consecutive START writes allowed"),
    "p3_flag": ("PASS", None, "statement 3, the flags: valid flags rise only from a started, running engine"),
    "p4": ("PASS", None, "statement 4: after a zeroize every window reads zero"),
    "cover_drbg": ("PASS", None, "real DRBG reports a valid block and returns a nonzero result", 2),
    "cover_hmac": ("PASS", None, "directed witness: acknowledged nonzero HMAC_MAC read through the real sequencer", 1),
    "cover_win": ("PASS", None, "non-vacuity: each window returns a nonzero result (free engines)", 4),
    "cover_req": ("PASS", None, "non-vacuity: a denied and a permitted start, per engine, and a second START "
                                "refused on the decision cycle while the first is bound", 6),
    "cover_aes": ("PASS", None, "non-vacuity over the real AES control: result, zeroize, starts", 4),
    "neg_p1_drbgstatus": ("FAIL", "p4_1d_drbg_status_valid", "only bit 7 of DRBG_STATUS is stuck low"),
    "neg_p1_drbgidle": ("FAIL", "p4_1d_drbg_", "BLK_VALID lost on an idle cycle"),
    "neg_p1_drbgblock": ("FAIL", "p4_1d_drbg_", "block register rewritten after the output block"),
    "neg_p1_aesgate": ("FAIL", "p4_1_aes_", "valid gate removed: aes_core `block_out` ungated"),
    "neg_p1_hmacgate": ("FAIL", "p4_1_hmac_", "valid gate removed: hmac_sha256 `mac` ungated"),
    "neg_p1_drbggate": ("FAIL", "p4_1_drbg_", "valid gate removed: DRBG_OUT not gated by BLK_VALID"),
    "neg_p2_status": ("FAIL", "p4_2_", "carrier wired to a status register: STATUS.FAULT ORs `aes_blk[0]`"),
    "neg_p3_aesmask": ("FAIL", "p4_3_aes_", "mask check bypassed for AES (`a_ok` without the mask)"),
    "neg_p3_hmacmask": ("FAIL", "p4_3_hmac_", "mask check bypassed for HMAC (`KL_NEG_MASK`)"),
    "neg_p3_b2b_bind": ("FAIL", ("p4_3_aes_start_bound", "p4_3_hmac_start_bound"),
                            "class 3 gate without the pending-START term (before #454): an acknowledged "
                            "second START drives the start in flight, so the binding fails"),
    "neg_p3_b2b_deny": ("FAIL", ("p4_3_aes_deny_set", "p4_3_hmac_deny_set"),
                            "the same gate: the acknowledged second START replaces a denied request "
                            "and clears its DENY, so the DENY clause fails"),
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
         "failed": [], "cex_step": None, "trace": False, "reached": 0}
    if not (d / "status").exists():
        return r
    r["status"] = (d / "status").read_text().split()[0]
    log = (d / "logfile.txt").read_text()
    r["failed"] = sorted(set(re.findall(r"Assert failed in \w+: (\w+)", log)))
    failure = re.search(r"failed assertion .* step (\d+)", log)
    if failure:
        r["cex_step"] = int(failure.group(1))
    r["reached"] = len(set(re.findall(r"Reached cover statement in step \d+ at \w+: (\w+)", log)))
    r["trace"] = any((d / "engine_0").glob("trace*.vcd"))
    return r


def judge(r: dict, want_covers: int) -> str | None:
    """None when the row meets its expectation, else why it does not."""
    want, allowed, _ = EXPECT[r["task"]][:3]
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
        if isinstance(allowed, tuple):
            other = [a for a in r["failed"] if a not in allowed]
            expected = " or ".join(allowed)
        else:
            other = [a for a in r["failed"] if not a.startswith(allowed)]
            expected = f"{allowed}*"
        if other:
            return f"failed on {other}, not on {expected}"
    return None


def result_rows(runs: list[dict]) -> str:
    """One row per judged task, using its observed status, depth and log evidence."""
    rows = []
    for r in runs:
        task = r["task"]
        expected, _, description = EXPECT[task][:3]
        depth = f"{r['mode']}, depth {r['depth']}"
        evidence = "-"
        if r["mode"] == "prove" and r["status"] == "PASS":
            depth = f"unbounded (k-induction, k = {r['depth']})"
        elif r["failed"]:
            evidence = ", ".join(f"`{name}`" for name in r["failed"])
            if r["cex_step"] is not None:
                evidence += f" (step {r['cex_step']})"
        elif task in COVER_BLOCKS:
            evidence = f"{r['reached']}/{EXPECT[task][3]} covers reached"
        rows.append(f"| `{task}` | {description} | {expected} | {r['status']} | {depth} | {evidence} |")
    return "\n".join(rows)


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

    body = f"""- **Claim**: P-4 on `rtl/crypto_rot_top.v` (#445), within the RTL and port boundaries below. Statement 3 carries no exception: every engine start is bound to the START write that authorised it, with back-to-back START writes allowed and no input assumption (#462). **Not a netlist proof** (see "What this supports"). No claim about the strength of a released output; no security, certification or side-channel claim.
- **Design provenance**: RTL, read by the pinned Yosys at the revision above. No file under `rtl/` is edited; `gen.py` splices observation ports and `props.vh` into scratch copies under `flow/build/`, replaces the AES round-function results by free values in a scratch copy of `aes_core.v`, and builds each mutant from a scratch copy.
- **Run configuration** ({{timestamp}}): `./scripts/setup-env.sh --tools-only` then `./verification/formal/engine_release/run.sh --record`; engine `smtbmc z3`, two tasks at a time. Bus inputs (back-to-back accesses included), root key, TRNG pins and (after four reset cycles) `rst_n` are free, except in the directed witnesses `cover_hmac`, `cover_drbg`, `neg_p1_drbgstatus`, `neg_p1_drbgidle` and `neg_p1_drbgblock`, which fix every bus input.

## Task results

The `neg_*` tasks exercise injected defects; `neg_p3_b2b_bind` and `neg_p3_b2b_deny` run the statement 3 properties on the class 3 gate as it stood before #454. The depth column gives the configured bound or induction depth.

| Task | What | Expected | Observed | Depth | Failed assertions / covers |
|---|---|---|---|---|---|
{result_rows(runs)}

{state}. This count covers the top-level and key-ladder registers in the abstract-engine model used by statement 2.

## The statements, as proven

1. **Valid gates** (`p1`). `AES_DOUT` (0x16-0x19) reads zero unless `aes_done` (the core's `done`, not `AES_STATUS.DONE`) and shows `block_out`'s word while it is high; `HMAC_MAC` (0x28-0x2F) reads zero unless `mac_valid` and shows `mac`'s word while it is high; while its engine is busy each window reads zero. `DRBG_OUT` (0x62-0x65) reads zero unless `BLK_VALID` and shows `blk_data`'s word while it is high; `BLK_VALID` rises only in the cycle after an accepted generate completes with `ERR` = 0, and an accepted `DRBG_CTRL` write clears it. **Lifetime and block** (`p1_drbg`, over the real `drbg_top` and `ctr_drbg`): in every cycle out of reset `BLK_VALID` equals an independent reference (the last accepted `DRBG_CTRL` write was a generate of at most 128 bits, it has completed with `ERR` = 0, and no zeroize came since). On every acknowledged read of `DRBG_STATUS` (0x61), `dat_o[7]` equals that same reference. While it is high `blk_data` and `DRBG_OUT` are the block `ctr_drbg` emitted on `blk_valid` for that generate, exactly one per generate. The window, status and CTRL addresses come from decision record 0009's table (`gen.py` generates the decode).
2. **Only through the result windows** (`p2`, `miter.v`). Two copies of the block from the same reset see the same bus, root key and TRNG pins and the same engine handshakes and PRF (so the same slot values); only the three engine output ports (`block_out`, `mac`, `blk_data`) differ, free and independent per copy at every cycle. **Over time, at every cycle from reset, not at one state**: all observed top-level and key-ladder registers are equal in the two copies, and so are `ack_o`, `err_o` and `irq_o`; `dat_o` is equal on every selected access outside the windows. Addresses allowed to differ: **0x16-0x19, 0x28-0x2F, 0x62-0x65** (and only on a selected access; an access with `adr_i[15:7]` nonzero is refused with zero data in both). Since every reachable control state is covered with the carriers free, this includes the single-state reading.
3. **Denied starts** (`p3` over the free engines, `p3_flag` over the real control). Every start an engine samples follows a permitted START write in the cycle before and samples that request's slot (and, for AES, direction), with no exception. A request is an acknowledged START write: a CTRL START written on the decision cycle of another is refused by the bus (class 3, a start of that engine pending; #454, and P-11's record), so it is not a request, replaces nothing, and lends the start in flight neither its slot nor its direction. A START write whose slot is invalid or whose use-mask bit (0 AES-enc, 1 AES-dec, 2 HMAC) is clear, decided from the bus write, `slot_valid` and the ladder's masks one cycle before the RTL's `rel_deny`: the engine's `start` stays low until a later START write or a zeroize, and the engine's `DENY` status is set in the cycle after the decision (unless a zeroize). The flags: a completion event comes only from an engine that was running, an engine goes busy only through its `start`, and `DONE` is set only in the cycle after the core's completion edge. So a denied request raises no valid flag of its own; a flag and result from an earlier permitted operation may remain. The DRBG uses no slot; statement 3 does not apply to it.
4. **After a zeroize** (`p4`). After the first clock edge with the zeroize level (`zr`: reset, alarm, escalation or software `ZEROIZE`) high, `block_out` and `mac` are zero and `BLK_VALID` is clear, and a read of any window returns zero. The window then stays zero until the engine is started again (statement 3's flag properties) or a generate completes (statement 1), by the valid gates of statement 1.

## Abstractions

- **Set A** (`p2`, `p3`, `cover_win`, `cover_req`, and the ladder-side controls): `aes_core`, `hmac_sha256` (both instances) and `drbg_top` are replaced by modules whose outputs are unconstrained every cycle, so every ordering of `busy`, `done`, `in_ready`, `mac_valid`, `seeded`, `alarm_zeroized` and every data value occurs, including ones the real engines cannot produce. A proof over set A holds for every engine behaviour. `keyladder` is the real RTL, so the use-mask and validity logic is its own.
- **Set R** (`p1`, `p3_flag`, `p4`, `cover_aes`, and the gate controls): `aes_core` is the real RTL with its four round-function results (forward and inverse key step, SubBytes/ShiftRows, the inverse round) replaced by free values; its control (`phase_q`, `rnd_q`, `done_q`), its zeroize and the `block_out` gate are the real ones. `hmac_sha256` is the real RTL (both instances) over `sha256_core` replaced by free `in_ready`, `digest` and `digest_valid`; `mac_v`, `busy` and the `mac` gate are the real ones. `drbg_top` stays free. **Any behaviour of the real round functions is among the free values**, so these proofs hold for the real datapaths; they say nothing about what the datapaths compute.
- **Set D** (`p1_drbg`): `drbg_top` and `ctr_drbg` are the real RTL (observation ports added; `ctr_drbg`'s own `FORMAL` block is left out). `trng_if` is a stand-in with the real zeroize path line for line and a free seed and handshake. All AES instances and HMAC are free.\n- **Witnesses**: `cover_hmac` runs the real ladder and `hmac_sha256` over a hash core that is always ready with a fixed digest. `cover_drbg` and the three directed DRBG controls fix the seed and use an AES stand-in that is always done, with a block that changes per start. They show reachability and sensitivity, not generality.\n- **Hidden**: `trng_if` beyond its zeroize path, the sibling, and the values the round functions produce.

## `DRBG_OUT`: what changed since the issue, and what is open

- The issue was written against the RTL before #447 (record 0012): then `DRBG_OUT` showed the core's block register with no gate and `BLK_VALID` was a one-cycle pulse. **This proof is against the current RTL**: `DRBG_OUT` is gated by the sticky `BLK_VALID` and agrees with 0009 as amended by 0012 ("zero while `BLK_VALID` is low"). The ungated mutant is the `neg_p1_drbggate` control. Nothing in this run disagrees with 0009 or 0012 on `DRBG_OUT`.
- **The block**: that the window shows the completed generate's block is proven by `p1_drbg`. That the block is the correct CTR_DRBG output is not part of this flow (known-answer tests).\n\n## Property and spec text: observations, not edits

- **Decision-cycle START (#462), closed.** Before #454 a START written on the decision cycle of a pending request was acknowledged and, combinationally, drove the start in flight; the earlier records of this flow carried that as a must-fail task and qualified statement 3 by it. The binding and the DENY clause are now proven without the exception and without an input assumption: bus inputs stay free, back-to-back accesses included. The gate that makes this so is exercised by `neg_p3_b2b_bind` and `neg_p3_b2b_deny`, which fail on the binding and on the DENY clause respectively, and `cover_req` reaches the refused second write for each engine while the first request's start is bound.
- **Zeroize clears one edge late.** "After a zeroize, all three windows read zero" holds after the first clock edge with the level high. In the cycle the level rises (software `ZEROIZE`, escalation, or the synchronized alarm) the earlier result is still readable: the clears are synchronous and the DRBG flags clear in the cycle after the level. Consistent with P-9's bounded response; stated here because the issue's sentence does not carry the one-cycle bound.
- **Back-to-back START writes.** A START written on the decision cycle of another, permitted or denied, is refused on the bus and replaces nothing: a permitted first request runs with its own operands. If the first request is denied, the engine sets `DENY` in the cycle after the decision unless zeroized.
- **`dat_o` outside an access.** With no access selected, `dat_o` shows the read mux for the current `adr_i`, including a carrier at a window address (and at an address with `adr_i[15:7]` set, whose low bits name a window: the mux ignores those bits; a selected access there is refused with zero data). No transfer samples it. Statement 2 is stated on selected accesses.

## What this supports of the P-2 and P-12 carrier cut, and what stays open

The netlist proofs (`verification/records/crypto-rot-top-netlist-formal/`) cut three result carriers out of `dat_o`'s cone and rely on P-4 for what reaches the bus through them.

- **Downstream of the engine output ports.** With equal handshakes and ladder PRF outputs, varying `u_aes.block_out`, `u_hmac.mac` and `u_drbg.blk_data` leaves `f_keep` (top-level and key-ladder state), `ack_o`, `err_o` and `irq_o` equal. The two copies agree on `dat_o` on selected accesses outside the three windows. Statement 1 separately checks the word and valid gate for each window. After the zeroize edge the AES and HMAC ports and the DRBG window read zero.
- **Upstream of those ports.** The structural cuts are at `u_aes.state_q`, `u_hmac.core.hh` and `u_drbg.u_drbg.bd_q`. Engine state is outside the two-copy comparison. For example, the HMAC sequencer can capture the core digest in `inner`. The real-control checks observe the AES and HMAC output gates, and `p1_drbg` relates the emitted block to the later software read. Other internal fanout, internal clearing of the cut registers, and isolation along the internal paths to the ports remain open here.
- **Netlist evidence.** The mapped design has a separate structural cone check. These RTL tasks do not establish mapped gate behaviour, P-13 equivalence, or P-1 non-interference over whole operations.

## Links

- Issues #445, #454, #462; spec/key-isolation-properties.md P-4; spec/target-spec.md section 5; decision records 0005, 0009, 0012.
"""
    record_lib.write_record(EXPERIMENT, rev, INPUTS, meta, body, generator=__file__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Verdict (and optionally record) for the P-11 flow run by run.sh (issue #444).

Reads the SymbiYosys work directories under --stage. Fails (exit 1) unless every
task meets its EXPECT row:

  * p1..p6 (the six statements) PASS in `mode prove` (BMC + k-induction);
  * cover reaches every cover statement in props.vh;
  * each negative control FAILS with a trace, and every assertion it fails
    belongs to the named property (a control that trips some other assertion
    does not count); the aes_din, window and clear controls restore the three
    defects #449 closed (record 0013);
  * the observed state list is complete, and p11.sby's task list is EXPECT's.

With no --check-only it also writes an append-only record under
verification/records/bus-fault-formal/records/. Standard library only.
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

EXPERIMENT = "bus-fault-formal"
# The inputs OUTSIDE this directory (record_lib adds the files beside this one).
INPUTS = (
    "rtl/crypto_rot_top.v",
    "rtl/keyladder/keyladder.v",
    "verification/check_regmap.py",
    "verification/formal/engine_release/aes_abstract.v",
    "verification/formal/engine_release/hmac_abstract.v",
    "spec/decision-records/0009-register-map.md",
    "spec/decision-records/0013-bus-fault-gates-and-escalation-window.md",
    "spec/key-isolation-properties.md",
    "spec/target-spec.md",
)

# task -> (expected status, assertion-name prefix a FAIL must be about, what it is)
EXPECT = {
    "p1": ("PASS", None, "statement 1: refused access -> zero, err_o, no ack_o, FAULT_CLS"),
    "p2": ("PASS", None, "statement 2: refused access has no effect beyond fault/status bits"),
    "p3": ("PASS", None, "statement 3: second violation in an operation zeroizes"),
    "p4": ("PASS", None, "statement 4: violation during a key load zeroizes"),
    "p5": ("PASS", None, "statement 5: a single violation outside a key load does not zeroize (no qualification)"),
    "p6": ("PASS", None, "statement 6: FAULT_ZEROIZED left only by ZEROIZE or reset"),
    "cover": ("PASS", None, "non-vacuity"),
    "neg_p1_faultcls": ("FAIL", "p11_1_fault_cls1", "`TOP_NEG_FAULT` build (undefined address not recorded)"),
    "neg_p1_datgate": ("FAIL", "p11_1_refused_zero", "mutant: `dat_o` ungated"),
    "neg_p2_cmdpath": ("FAIL", "p11_2_", "mutant: `cmd_derive` decoded from `wr`, not from the accepted access"),
    "neg_p3_second": ("FAIL", "p11_esc_zr", "mutant: second-violation term removed"),
    "neg_p4_keyload": ("FAIL", "p11_esc_zr", "mutant: key-load term removed"),
    "neg_p5_always": ("FAIL", "p11_5_no_", "mutant: every violation escalates"),
    "neg_p6_unstick": ("FAIL", "p11_6_sticky", "mutant: FAULT_ZEROIZED left on any non-violation cycle"),
    "neg_p1_aes_din": ("FAIL", "p11_1_refused_", "mutant: AES_DIN write while AES busy not gated (the F1 RTL, #449)"),
    "neg_p4_aes_din": ("FAIL", "p11_esc_zr", "the same mutant: that write during a key load does not zeroize (statement 4)"),
    "neg_p5_window": ("FAIL", "p11_5_no_", "mutant: the window flag counts in the cycle after an operation (the F2 RTL, #449)"),
    "neg_p1_clear_exempt": ("FAIL", "p11_1_", "mutant: the CLEAR exemption removed, an abort while busy is refused (0013)"),
    "neg_p1_clear_wide": ("FAIL", "p11_1_refused_", "mutant: START with CLEAR also exempt while busy (0013)"),
}


def collect(stage: Path, task: str) -> dict:
    d = stage / f"p11_{task}"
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


def judge(r: dict, covers: int) -> str | None:
    """None when the row meets its expectation, else why it does not."""
    want, prefix, _ = EXPECT[r["task"]]
    if r["status"] != want:
        return f"expected {want}, got {r['status']}"
    if r["depth"] is None or r["mode"] is None:
        return "the run's config.sby names no depth or mode"
    if r["task"].startswith("p") and r["mode"] != "prove":
        return f"a proof must run in mode prove, ran {r['mode']}"
    if r["task"] == "cover" and r["reached"] != covers:
        return f"reached {r['reached']} of {covers} cover statements"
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

    covers = len(re.findall(r"^\s*cov_\w+:\s*cover", (HERE_DIR / "props.vh").read_text(), re.M))
    sby_text = (HERE_DIR / "p11.sby").read_text()
    tasks = [ln.split()[0] for ln in
             sby_text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    ok = sorted(tasks) == sorted(EXPECT)
    if not ok:
        print("p11.sby [tasks] and EXPECT disagree")

    runs = [collect(st, t) for t in EXPECT]
    print("bus fault (P-11) formal:")
    for r in runs:
        why = judge(r, covers)
        ok &= why is None
        print(f"  {r['task']:26s} {r['status']:8s} {'ok' if why is None else 'UNEXPECTED: ' + why}")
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
        want, _, what = EXPECT[r["task"]]
        depth = f"unbounded (k-induction, k = {r['depth']})" if r["mode"] == "prove" and want == "PASS" \
            else f"{r['mode']}, depth {r['depth']}"
        seen = ", ".join(f"`{a}`" for a in r["failed"]) or (
            f"{r['reached']}/{covers} covers reached" if r["task"] == "cover" else "-")
        return f"| `{r['task']}` | {what} | {r['status']} | {depth} | {seen} |"

    def table(pred):
        return ("| Task | What | Result | Depth | Failed assertions / covers |\n"
                "|---|---|---|---|---|\n" + "\n".join(row(r) for r in runs if pred(r["task"])))

    body = f"""- **Claim**: the P-11 statements of issue #444 on the bus front end of `rtl/crypto_rot_top.v`, RTL only (the spec marks P-11 R), with the engines abstracted. The three exceptions of record 20261225-083049-293319d (F1-F3, #449) are closed by `rtl/crypto_rot_top.v` and decision record 0013: the class-3 definition is the 0009 table with no carve-out, and statement 5 holds for every master with no qualification. These properties show the zeroize level and the lifecycle state, **not that the slots are cleared** (P-10, #443, is separate). Not full bus non-interference (P-1). No netlist claim, no security, certification or side-channel claim.
- **Design provenance**: RTL, read by the pinned Yosys at the revision above. No file under `rtl/` is edited; `gen.py` splices observation ports and `props.vh` into scratch copies under `flow/build/`, and builds each mutant from a scratch copy.
- **Run configuration** ({{timestamp}}): `./scripts/setup-env.sh --tools-only` then `./verification/formal/bus_fault/run.sh --record`; engine `smtbmc --stbv z3`. Bus inputs, root key, TRNG pins and (after four reset cycles) `rst_n` are free.

## Proofs and covers

{table(lambda t: t.startswith("p") or t == "cover")}

{state}. This is the list statement 2 compares, plus the engine and ladder command inputs.

## Negative controls (each must fail the matching property)

{table(lambda t: t.startswith("neg_"))}

## The three findings of the previous record, closed (#449, record 0013)

The properties were not changed to fit the RTL in the previous record, and are not changed here: each finding moved into the proofs, and the RTL behaviour that produced it is now a negative control that must fail.

- **F1 (closed in the RTL).** 0009 gates `AES_DIN` (0x12-0x15) on AES busy. The class-3 term now gates every `AES_DIN` word while AES is busy, so such a write returns `err_o` without `ack_o`, leaves the input register unchanged, sets `FAULT_CLS` bit 2 and counts toward the escalation, during a key load included. p1, p3, p4 and p5 no longer exclude the case; `ref_g_aes` includes all four DIN addresses from the 0009 table. `neg_p1_aes_din` and `neg_p4_aes_din` restore the old term and fail statements 1 and 4.
- **F2 (closed in the RTL).** The block's window flag is still set by a refused violation inside an operation and cleared on the first clock edge with none on, so it is high in the cycle after an operation; it now counts only while an operation is on, as defined below. A violation in the first cycle after an operation is a first violation, whatever was refused inside it. p5 is proven with no assumption on `stb_i`: `p11_5_inv_fault` is now `!fault_q || ref_seen`, with no guard cycles. `neg_p5_window` restores the old escalation term and fails statement 5.
- **F3 (the CLEAR exemption is unchanged, and an accepted abort resets the serializer).** 0013 reads "with only the `CLEAR` bit set" as `CLEAR` set and `START` clear: `SLOT` and the reserved bits are not examined, because without `START` they have no effect and the abort must work while busy. `P11_LITERAL_CLEAR` is withdrawn with its finding task. Two controls bound the exemption: `neg_p1_clear_exempt` removes it (an abort while busy is refused) and `neg_p1_clear_wide` widens it to `START` with `CLEAR`; both fail statement 1.

## Definitions and assumptions

- **Violation classes** come from the 0009 table (`gen.py` generates the address decode from it) and its "Gate meanings", not from the RTL's `cls1`..`cls4`. The gate and window terms read engine `busy` / `in_ready`, the serializer flag `ser_q` and the key ladder's state `S_LOAD`. The `HMAC_CTRL` exemption is 0013's: `CLEAR` set and `START` clear.
- The monitor tracks a **pending START** from a START write acknowledged on the previous cycle with zeroize low. It applies the pending gate to `AES_CTRL` and `HMAC_CTRL`. A `HMAC_CTRL` write with `CLEAR` set and `START` clear is exempt regardless of `SLOT`, including during the pending cycle (#454).
- **Operation** is the span 0013 fixes (the RTL header's definition, from #87): an engine busy, a key-load sequence open (ladder in `S_LOAD`, i.e. `load_seq_q & kdf_busy`), or an HMAC message word being serialized. A command write or the cycle after a key load falls inside the window whenever one of these conditions still holds. The window closes when the last condition ends.
- **Engine encoding**: `--stbv` has `write_smt2` represent each module's state as a bit vector instead of an uninterpreted sort (so no memories as arrays). The p2 reset base case uses the eight-step depth from #454, followed by induction. It is used because with the default encoding z3 did not finish the miter's base case at step 8 in more than 20 minutes, on the RTL before and after this change (the run of the previous record, on an RTL without #446 and #447, had finished). With `--stbv` the flow completes in a few minutes.
- **Count restart**: the monitor forgets an earlier violation when the operation ends, when it requires an escalation, and when the block is observed to escalate (`escalate_now`), because a zeroize aborts the operation.
- **Leading edge** (p3, p4, p6 use free bus inputs, back-to-back accesses included): a violation in the cycle after an accepted command write, before the engine reports busy, is outside the window if all engines are idle, the key-load sequence is closed and the serializer is idle. In that case the violation need not be remembered (0013). A master that reaches it needs a second violation inside the operation to zeroize.
- **State exceptions to statements 3 and 4**: with `drbg_alarm_zeroized` high in UNSEEDED, READY or RESEED_REQUIRED the next state is ALARM_ZEROIZED; in RESET the state ignores the escalation. The zeroize level is asserted in both cases.
- **Three cycles** means at least the three cycles after the triggering access, with reset high; a new escalation or software `ZEROIZE` reloads the count, and reset or the alarm hold the level independently.
- **Statement 2** compares two copies from the same reset, one of which sees each refused access as an idle bus, up to the first escalation. Bits allowed to differ: `FAULT_CLS`, `IRQ_PEND.ERROR` and the fault-window flag (and, in the cycle after an escalation, the zeroize count, `ZCAUSE` and `STATE`). It does not cover effects after an escalation.
- Observed, outside P-11: in FAULT_ZEROIZED a TRNG alarm does not move the state to ALARM_ZEROIZED (the zeroize level is still driven by the alarm).

## What the engine abstraction allows and hides

- **Allows**: `aes_core`, `hmac_sha256` (both instances, `hmac_abstract.v`) and `drbg_top` are replaced by modules whose outputs are unconstrained every cycle, so every ordering of `busy`, `done`, `in_ready`, `mac_valid`, `seeded`, `alarm_zeroized` and every data value occurs, including ones the real engines cannot produce. In p2 the two copies share these values. `keyladder` is the real RTL (with the abstract HMAC inside), so the key-load window and slot writes are its own.
- **Hides**: whether an engine actually starts, finishes, aborts or clears its registers on `start`, `clear` or zeroize; any effect inside an engine; `trng_if` and the sibling entirely (inside `drbg_top`). The properties are about what the top level and the ladder drive and hold.

## Links

- Issues #444 and #449; record 20261225-083049-293319d; spec/key-isolation-properties.md P-11; spec/target-spec.md section 5; decision records 0005, 0009, 0013.
"""
    record_lib.write_record(EXPERIMENT, rev, INPUTS, meta, body, generator=__file__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

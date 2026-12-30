#!/usr/bin/env python3
"""Verdict (and optionally record) for the bus-level P-1 flow run by run.sh
(issue #488).

Reads the SymbiYosys work directories under --stage. Fails (exit 1) unless every
task meets its EXPECT row: proofs PASS in `mode prove` (BMC + k-induction), each
cover task reaches every cover statement of its block of miter.v, each negative control FAILS with a trace on the named assertions only,
the state list is complete and p1.sby's task list is EXPECT's.

With no --check-only it also writes an append-only record under
verification/records/bus-isolation-formal/records/. Standard library only.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path

HERE_DIR = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "flow/common"))

import record_lib  # noqa: E402
from record_lib import pin, run, sby_depth, sby_mode  # noqa: E402

EXPERIMENT = "bus-isolation-formal"
P4 = "verification/formal/engine_release"
# The inputs OUTSIDE this directory (record_lib adds the files beside this one).
INPUTS = (
    "rtl/crypto_rot_top.v",
    "rtl/keyladder/keyladder.v",
    "rtl/aes/aes_core.v",
    "rtl/sha256/sha256_core.v",
    "rtl/hmac/hmac_sha256.v",
    "rtl/drbg/drbg_top.v",
    "rtl/drbg/ctr_drbg.v",
    "rtl/trng_if/trng_if.v",
    f"{P4}/gen.py",
    f"{P4}/aes_abstract.v",
    f"{P4}/hmac_abstract.v",
    f"{P4}/drbg_abstract.v",
    f"{P4}/sha256_abstract.v",
    f"{P4}/trng_if_shell.v",
    "spec/decision-records/0009-register-map.md",
    "spec/key-isolation-properties.md",
)

# task -> (expected status, mode, assertions allowed to fail, what it is)
EXPECT = {
    "p1": ("PASS", "prove", (), "the two-copy check: `dat_o` (outside the exception), `ack_o`, `err_o`, "
                                "`irq_o`, non-key state and engine control inputs are equal"),
    "cover": ("PASS", "cover", (), "non-vacuity of the two-copy setup, free bus"),
    "cover_root": ("PASS", "cover", (), "non-vacuity with a root-derived slot; directed bus inputs"),
    "tie_aes": ("PASS", "prove", (), "`aes_core`: `busy`, `done` do not depend on key or block"),
    "tie_sha": ("PASS", "prove", (), "`sha256_core`: `in_ready`, `digest_valid` do not depend on the data"),
    "tie_hmac": ("PASS", "prove", (), "`hmac_sha256`: `in_ready`, `mac_valid`, `busy` do not depend on key "
                                      "or data"),
    "tie_drbg": ("PASS", "prove", (), "`drbg_top` + `ctr_drbg`: its tied flags do not depend on seed or "
                                      "AES blocks"),
    "read_only": ("FAIL", "bmc", ("p1_dat",), "the exception as #488 words it (`dat_o` differs on window "
                                              "**reads** only): does not hold"),
    "neg_leak_status": ("FAIL", "bmc", ("p1_dat",), "planted leak: a slot bit ORed into `STATUS.FAULT`"),
    "neg_leak_irq": ("FAIL", "bmc", ("p1_irq",), "planted leak: a slot bit ORed into `irq_o`"),
    "neg_drbg_pin": ("FAIL", "bmc", ("p1_eng",), "planted leak: a slot bit ORed into the DRBG `req_gen` "
                                                 "pin, which the stand-in ignores"),
    "neg_tie_hmac": ("FAIL", "bmc", ("tie_hmac_in_ready", "tie_hmac_core_in", "tie_inv"),
                     "planted defect: the HMAC ipad length depends on a key bit"),
}


def covers(task: str) -> int:
    """The cover statements of miter.v that `task` compiles."""
    text = (HERE_DIR / "miter.v").read_text()
    free, wit = re.search(r"\n`ifndef P1_WITNESS\n(.*?)\n`else\n(.*?)\n`endif", text, re.S).groups()
    block = {"cover": free, "cover_root": wit}.get(task, "")
    return len(re.findall(r"\bcov_\w+:\s*cover", block))


def ties() -> list[str]:
    """The engine outputs miter.v assumes equal (gen.py's instance table)."""
    spec = importlib.util.spec_from_file_location("bus_isolation_gen", HERE_DIR / "gen.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.TIED


def collect(stage: Path, task: str) -> dict:
    d = stage / f"p1_{task}"
    r = {"task": task, "status": "MISSING", "depth": sby_depth(d), "mode": sby_mode(d),
         "failed": [], "cex_step": None, "trace": False, "reached": {}}
    if not (d / "status").exists():
        return r
    r["status"] = (d / "status").read_text().split()[0]
    log = (d / "logfile.txt").read_text()
    r["failed"] = sorted(set(re.findall(r"Assert failed in \w+: (\w+)", log)))
    failure = re.search(r"failed assertion .* step (\d+)", log)
    if failure:
        r["cex_step"] = int(failure.group(1))
    r["reached"] = {name: int(step) for step, name in
                    re.findall(r"Reached cover statement in step (\d+) at \w+: (\w+)", log)}
    r["trace"] = any((d / "engine_0").glob("trace*.vcd"))
    return r


def judge(r: dict, want_covers: int) -> str | None:
    """None when the row meets its expectation, else why it does not."""
    want, mode, allowed, _ = EXPECT[r["task"]]
    if r["status"] != want:
        return f"expected {want}, got {r['status']}"
    if r["depth"] is None or r["mode"] != mode:
        return f"must run in mode {mode} with a depth, ran {r['mode']} depth {r['depth']}"
    if mode == "cover" and len(r["reached"]) != want_covers:
        return f"reached {len(r['reached'])} of {want_covers} cover statements"
    if want == "FAIL":
        if not r["trace"] or not r["failed"]:
            return "no counterexample trace"
        other = [a for a in r["failed"] if a not in allowed]
        if other:
            return f"failed on {other}, not only on {' or '.join(allowed)}"
    return None


def result_rows(runs: list[dict]) -> str:
    rows = []
    for r in runs:
        want, _, _, what = EXPECT[r["task"]]
        depth = f"{r['mode']}, depth {r['depth']}"
        evidence = "-"
        if r["mode"] == "prove" and r["status"] == "PASS":
            depth = f"BMC + k-induction, k = {r['depth']}"
        elif r["failed"]:
            evidence = ", ".join(f"`{name}`" for name in r["failed"])
            if r["cex_step"] is not None:
                evidence += f" (step {r['cex_step']})"
        elif r["reached"]:
            evidence = ", ".join(f"`{n}` (step {s})" for n, s in sorted(r["reached"].items()))
        rows.append(f"| `{r['task']}` | {what} | {want} | {r['status']} | {depth} | {evidence} |")
    return "\n".join(rows)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=Path, required=True)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    st = args.stage

    sby_text = (HERE_DIR / "p1.sby").read_text()
    tasks = [ln.split()[0] for ln in
             sby_text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    ok = sorted(tasks) == sorted(EXPECT)
    if not ok:
        print("p1.sby [tasks] and EXPECT disagree")

    runs = [collect(st, t) for t in EXPECT]
    print("bus isolation (P-1) formal:")
    for r in runs:
        why = judge(r, covers(r['task']))
        ok &= why is None
        print(f"  {r['task']:16s} {r['status']:8s} {'ok' if why is None else 'UNEXPECTED: ' + why}")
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
    by_task = {r["task"]: r for r in runs}
    tied = ", ".join(f"`{name}`" for name in ties())

    body = f"""- **Claim**: P-1 at the bus of `rtl/crypto_rot_top.v` (#488): two copies from the same reset, with the same control inputs and bus accesses and different key values, show the same `ack_o`, `err_o` and `irq_o` in every compared cycle (see Startup) and the same `dat_o` except on reads of, and idle cycles addressing, the result windows of record 0009. **The narrower requirement of #488, `dat_o` differing on window reads only, does NOT hold** (task `read_only`), so #488 is not met in full. Proven by k-induction (k = {by_task['p1']['depth']}), so for every cycle count, **over abstract engine models and under the ties listed below**. **RTL only, not a netlist proof.** No security, certification or side-channel claim.
- **Design provenance**: RTL, read by the pinned Yosys at the revision above. No file under `rtl/` is edited; `gen.py` splices observation ports into scratch copies under `flow/build/`, and builds each mutant from a scratch copy.
- **Run configuration** ({{timestamp}}): `./scripts/setup-env.sh --tools-only` then `./verification/formal/bus_isolation/run.sh --record`; engine `smtbmc z3`, two tasks at a time. After startup, inputs are free apart from the assumptions below; `cover_root` also fixes the bus.

## Startup: what is observed

`miter.v` assumes `rst_n` low in the first four cycles (steps 0-3) from an arbitrary initial state. The bus, state and engine-input assertions (`p1_dat`, `p1_ack`, `p1_err`, `p1_irq`, `p1_state`, `p1_eng`) are enabled from the fifth cycle (step 4) and stay enabled, later resets included. Nothing is claimed about the outputs in steps 0-3. The handshake ties are assumed from step 4 only, the interval the tie checks prove them over; before it the stand-in outputs are independent in the two copies. `p1_reset` asserts in steps 0-3 that every engine is held in reset or zeroize.

## Task results

| Task | What | Expected | Observed | Depth | Failed assertions / covers |
|---|---|---|---|---|---|
{result_rows(runs)}

{state}.

## What differs between the two copies

- **Root key**: `root_key` is free and independent per copy in every cycle. `root_key_valid` is shared.
- **Software-loaded key words**: `dat_i` is free per copy exactly when `cyc_i & stb_i & we_i & (adr_i == 16'h004C) & ack_o` (an accepted `KEY_LOAD` write), and equal in every other cycle: `assume (f_key_word || dat_i_a == dat_i_b)`. A refused `KEY_LOAD` write and every other access carry the same data.
- **Derived slot values**: the ladder's PRF result (`mac` of `u_kdf.prf`) is free per copy.
- **DRBG state**: `drbg_top` is abstract; its `blk_data` is free per copy.
- **AES and HMAC results**: `block_out` and the top instance's `mac` are free per copy.
- Everything else (`rst_n`, `cyc_i`, `stb_i`, `we_i`, `adr_i`, all TRNG pins) is shared, and free otherwise, back-to-back accesses included.

## The exception (the whole of it)

In `p1`, `dat_o` is not compared in two cases, both at word addresses 0x16-0x19 (`AES_DOUT`), 0x28-0x2F (`HMAC_MAC`) and 0x62-0x65 (`DRBG_OUT`):

1. a read: `cyc_i & stb_i & !we_i` with `adr_i[15:7] == 0`;
2. no access selected (`!(cyc_i & stb_i)`) with `adr_i[6:0]` in a window. The read mux follows `adr_i` without a selected access, so the window word is on `dat_o` then, although nothing is transferred.

Case 2 is wider than #488 allows. Task `read_only` removes it and fails on `p1_dat` (counterexample step in the table): with no access selected, `dat_o` differs between the copies in a window word. Whether to gate the read mux in the RTL or to revise the requirement is not decided here.

`ack_o`, `err_o` and `irq_o` are never excepted. Writes to a window address and selected accesses with `adr_i[15:7]` nonzero are compared.

## Ties across the copies, and what supports each

The engines are the P-4 stand-ins (`../engine_release/*_abstract.v`): every output is unconstrained in every cycle. These {len(ties())} outputs, and no others, are assumed equal across the two copies, from step 4 on: {tied}.

| Tied | Support |
|---|---|
| `u_aes` `busy`, `done` | `tie_aes`, on `aes_core` with its real control and its four round-function results free (the P-4 shell) |
| `u_hmac` `in_ready`, `mac_valid`, `busy`; `u_kdf.prf` `in_ready`, `mac_valid` | `tie_hmac`, on the real `hmac_sha256` sequencer with `key_long` = 0 and `key_len` = 32 as at both instances; its hash core's `in_ready` and `digest_valid` are tied, and `tie_sha` checks those on the real `sha256_core` |
| `u_drbg` `busy`, `done`, `seeded`, `reseed_required`, `alarm_zeroized` | `tie_drbg`, on the real `drbg_top` and `ctr_drbg` |
| `u_drbg` `err`, only while `done` is high (a separate assumption in `miter.v`) | `tie_drbg` (`tie_drbg_err`, the same condition). `err` has no reset, so it is left free per copy while `done` is low |
| inside `tie_drbg`: `trng_if` `seed_ready`, `alarm_zeroized` | **Not proven.** Written justification: `trng_if` has no key input. Its inputs are the TRNG pins (shared) and `rst_n`, `sw_zeroize`, `seed_req`, `seed_release` and `seed_reseed`, which carry no key value; `seed_reseed` is compared only while `drbg_top` is busy. The seed itself is left free per copy |
| inside `tie_drbg`: the DRBG's `aes_core` `busy`, `done` | `tie_aes` |

Each tie check assumes its engine is in reset or zeroize in steps 0-3 and has equal control inputs from step 4 on (independent before). The top proof asserts both (`p1_reset`; `p1_eng`: the AES, HMAC, PRF and DRBG start, clear, zeroize, valid and message inputs), and `tie.v` does the same for the hash core inside `hmac_sha256` and the AES core inside `drbg_top`. Each compared input is read from the instance's own connection expression (`gen.py`, which refuses a pin it has not classified); `neg_drbg_pin` is the control for that. So the arguments compose by induction over cycles. That composition is an argument made here, not a machine-checked step. Timing independent of key is therefore shown for these RTL engines at cycle level, apart from the `trng_if` row. It says nothing about electrical timing or power.

## Depth

The BMC depth actually unrolled from reset is **{by_task['p1']['depth']}**, the base case of `p1`, which is below the ~70 cycles of the spec's P-1 row. The k-induction step then closes, so the assertions hold at every depth of this model: the compared non-key state (`p1_state`) is equal again after any cycle that starts with it equal, whatever the engines do, and no unrolling to an operation's length is needed. A plain BMC to depth 80 was tried and dropped: it adds nothing to the induction and did not get past step 15 in about 9 minutes on a loaded host. The abstract engines can finish in any number of cycles, including the real ones. The covers do run past 70 cycles (`cover_root`).

## Limits

- In the earlier records 20261229-210456-d98b8b3 and 20261229-211935-8f57be3 the software-load cover could be met by an aborted load, and `err` was tied in every cycle.
- RTL only. The netlist re-proof that the spec's N mark asks for is open; the mark is not changed.
- Over abstract engines: that a result window shows nothing but the engine's defined output is not shown here (P-4 covers its gates), and no property of the algorithms is claimed. Leakage through `AES_DOUT`, `HMAC_MAC` or `DRBG_OUT` values is the allowed dependence and is not examined.
- The TRNG interface outputs (`trng_*`) are not compared: P-1 names the host bus. They are P-14.
- Side channels (timing within a cycle, power, EM, faults) are out of scope.

## Links

- Issue #488; spec/key-isolation-properties.md P-1; decision records 0005, 0009; `verification/records/engine-release-formal/`.
"""
    record_lib.write_record(EXPERIMENT, rev, INPUTS, meta, body, generator=__file__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

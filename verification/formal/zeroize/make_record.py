#!/usr/bin/env python3
"""Verdict (and optionally record) for the P-10 flow run by run.sh (issue #443).

Reads the SymbiYosys work directories under --stage. Fails (exit 1) unless
every task meets its EXPECT row:

  * prove PASSes in `mode prove` (BMC from reset + k-induction, unbounded);
  * cover reaches every cover statement (one per P-10 register);
  * every negative control FAILS with a trace, on the assertion it is named
    for (a control that trips some other assertion does not count);
  * the register list is complete (gen.py --check-regs, state.txt);
  * the simulation witness on the real datapath reports every P-10 register
    nonzero at some cycle (vacuity.txt).

With --netlist, the netlist tasks are judged separately: a bounded or
unbounded netlist attempt that stops at its depth or time cap is recorded
at the depth it reached (not a failure); a PASS is recorded as proven; a
FAIL (a counterexample on the mapped netlist) is a finding and fails the
run; the netlist negative control must FAIL.

With no --check-only it also writes an append-only record under
verification/records/zeroize-formal/records/. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE_DIR = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "flow/common"))
sys.path.insert(0, str(HERE_DIR.parent))
sys.path.insert(0, str(HERE_DIR))

import record_lib  # noqa: E402
from record_lib import pin, run, sby_depth, sby_mode, sby_steps_checked  # noqa: E402
import key_regs  # noqa: E402
import gen  # noqa: E402

EXPERIMENT = "zeroize-formal"
# The inputs OUTSIDE this directory (record_lib adds the files beside this one).
INPUTS = (
    "rtl/sha256/sha256_core.v",
    "rtl/hmac/hmac_sha256.v",
    "rtl/keyladder/keyladder.v",
    "rtl/aes/aes_core.v",
    "rtl/drbg/ctr_drbg.v",
    "rtl/trng_if/trng_if.v",
    "rtl/drbg/drbg_top.v",
    "rtl/crypto_rot_top.v",
    "verification/formal/key_regs.py",
    "spec/key-isolation-properties.md",
    "spec/target-spec.md",
)
NETLIST_INPUTS = (
    "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v",
    "verification/rtl/crypto_rot_top/netlist/synthesize-envelope.json",
)

# task -> (expected status, assertion-name prefix a FAIL must be about, what it is)
EXPECT = {
    "prove": ("PASS", None, "the real datapath: zr one cycle ago -> every direct-cleared register is zero; "
                           "zr two cycles ago -> every registered-group register is zero (the claim)"),
    "prove_abstract": ("PASS", None, "the same on the round-abstracted copies (cross-check)"),
    "cover": ("PASS", None, "vacuity, round-abstracted model: the registers a slot release, a derivation start or a seed word loads can be nonzero"),
    "cover_real": ("PASS", None, "vacuity, real datapath: the same registers"),
    "neg_sw": ("FAIL", "p10_direct", "`TOP_NEG_ZEROIZE` (the ladder's zeroize input disconnected): "
                                      "the key ladder's registers survive a software ZEROIZE"),
    "neg_esc": ("FAIL", "p10_direct", "`TOP_NEG_ZEROIZE`: the key ladder's registers survive an escalation"),
    "neg_alarm": ("FAIL", "p10_direct", "`TOP_NEG_ZEROIZE`: the key ladder's registers survive a synchronized alarm"),
    "neg_reset_clear": ("FAIL", "p10_direct", "u_aes.state_q's clear removed: it survives a reset"),
    "neg_sw_clear": ("FAIL", "p10_direct", "u_aes.state_q's clear removed: it survives a software ZEROIZE"),
    "neg_esc_clear": ("FAIL", "p10_direct", "u_aes.state_q's clear removed: it survives an escalation"),
    "neg_alarm_clear": ("FAIL", "p10_direct", "u_aes.state_q's clear removed: it survives a synchronized alarm"),
    "neg_early_direct": ("FAIL", "p10_direct_early", "bound 1 is tight: the response is not there in the zr cycle"),
    "neg_early_reg": ("FAIL", "p10_reg_early", "bound 2 is tight: the registered group is not clear one cycle after zr"),
    "neg_early_event": ("FAIL", "p10_ev_sw_early", "the event link is live and tight: zr is not there in the ZEROIZE write cycle"),
}
NET_EXPECT = {
    "net_bmc": ("bounded check from reset, the two statements at the stated depth", "abc bmc3"),
    "net_prove": ("unbounded proof attempt with property-directed reachability", "abc pdr"),
    "net_neg_early": ("negative control: the response claimed in the zr cycle must FAIL", "abc bmc3"),
}


def collect(d: Path, task: str) -> dict:
    r = {"task": task, "status": "MISSING", "depth": sby_depth(d), "mode": sby_mode(d),
         "failed": [], "trace": False, "reached": 0, "steps": None, "induction": False,
         "only_target": False, "secs": None}
    if not (d / "status").exists():
        return r
    r["status"] = (d / "status").read_text().split()[0]
    log = (d / "logfile.txt").read_text()
    r["failed"] = sorted(set(re.findall(r"Assert failed in \w+: (\w+)", log)))
    r["reached"] = len(set(re.findall(r"Reached cover statement in step \d+ at \S+: (p10_cov_\w+)", log)))
    # smtbmc writes a VCD trace; the abc engines (aigsmt none) an AIGER witness
    r["trace"] = any((d / "engine_0").glob("trace*.vcd")) or any((d / "engine_0").glob("trace*.aiw"))
    r["steps"] = sby_steps_checked(log)
    eng = d / "engine_0" / "logfile.txt"
    if r["steps"] is None and eng.exists():
        engine_log = eng.read_text()
        m = re.search(r"was asserted in frame (\d+)", engine_log)
        if m:
            r["steps"] = int(m.group(1))
        elif task == "net_prove" and r["status"] in ("TIMEOUT", "UNKNOWN"):
            # ABC PDR revisits frames in its anytime passes. This is search
            # progress, not a bounded proof depth.
            frames = re.findall(r"^\s*(\d+)\s*:\s+.*\bT/O\s*=", engine_log, re.M)
            r["steps"] = max(map(int, frames), default=None)
    # smtbmc's induction counts its step index DOWN from the depth, so the last
    # index is not an induction length: record only whether it passed
    r["induction"] = bool(re.search(r"engine_0\.induction:.*Status: passed", log))
    cfg = d / "config.sby"
    r["only_target"] = cfg.exists() and "-DP10_ONLY_TARGET" in cfg.read_text()
    m = re.findall(r"Elapsed clock time \[H:MM:SS \(secs\)\]: \S+ \((\d+)\)", log)
    r["secs"] = int(m[-1]) if m else None
    return r


def judge(r: dict, covers: int) -> str | None:
    """None when the row meets its expectation, else why it does not."""
    want, prefix, _ = EXPECT[r["task"]]
    if r["status"] != want:
        return f"expected {want}, got {r['status']}"
    if r["depth"] is None or r["mode"] is None:
        return "the run's config.sby names no depth or mode"
    if r["task"].startswith("prove") and r["mode"] != "prove":
        return f"the proof must run in mode prove, ran {r['mode']}"
    if r["task"].startswith("cover"):
        want = covers
        if r["mode"] != "cover":
            return f"the vacuity check must run in mode cover, ran {r['mode']}"
        if r["reached"] != want:
            return f"reached {r['reached']} of {want} cover statements"
    if want == "FAIL":
        if not r["trace"] or not r["failed"]:
            return "no counterexample trace"
        other = [a for a in r["failed"] if not a.startswith(prefix)]
        if other:
            return f"failed on {other}, not on {prefix}*"
    return None


def judge_net(r: dict) -> str | None:
    """A netlist attempt: PASS, or a run that stopped at its cap (TIMEOUT,
    reached depth), is recorded; a FAIL (counterexample) or ERROR is not."""
    want = "FAIL" if r["task"] == "net_neg_early" else "PASS_OR_CAP"
    if want == "FAIL":
        if r["status"] != "FAIL" or not r["trace"]:
            return f"expected FAIL with a trace, got {r['status']}"
        # an unnamed failure identifies the target only if it is the one assertion
        if not r["failed"] and not r["only_target"]:
            return "the failed assertion is not identified and the target is not the only one enabled"
        other = [a for a in r["failed"] if a != "p10_direct_early"]
        return f"failed on {other}, not on p10_direct_early" if other else None
    if r["status"] == "PASS":
        return None
    if r["status"] in ("TIMEOUT", "UNKNOWN") and r["steps"] is not None:
        return None
    if r["status"] == "FAIL":
        return ("FAIL: a counterexample on the mapped netlist (a finding; see the record)")
    return f"expected PASS, a run stopped at its cap, or FAIL, got {r['status']}"


def netrow(r: dict) -> str:
    description, engine = NET_EXPECT[r["task"]]
    failed = ", ".join(f"`{a}`" for a in r["failed"]) or "-"
    if r["status"] == "PASS":
        result = ("PASS, unbounded" if r["mode"] == "prove"
                  else f"PASS through depth {r['depth']}")
    elif r["status"] == "FAIL":
        result = f"FAIL in frame {r['steps']}"
        if r["trace"]:
            result += " (AIGER witness)"
        if not r["failed"] and r["only_target"]:
            failed = "`p10_direct_early` (only enabled assertion)"
    elif engine == "abc pdr":
        result = f"{r['status']}, unbounded proof incomplete (highest PDR frame visited: {r['steps']})"
    else:
        result = f"{r['status']} after step {r['steps']}"
    return (f"| `{r['task']}` | {description} | `{engine}` | {result} | "
            f"`{r['mode']}`, depth {r['depth']} | {failed} |")


def survivors(stage: Path, task: str, layout: list[tuple[str, int, int]]) -> list[str]:
    """The P-10 registers that are nonzero in the last cycle of a failing
    trace, read from sby's VCD (f_key's last value; a VCD binary value drops
    its leading zeros, so it is padded back to the declared width)."""
    vcds = sorted((stage / f"p10_run_{task}" / "engine_0").glob("trace*.vcd"))
    if not vcds:
        return []
    ident, width, value = None, None, None
    for line in vcds[0].read_text().splitlines():
        parts = line.split()
        if line.startswith("$var wire") and "f_key" in parts:
            ident, width = parts[3], int(parts[2])
        elif ident and line.startswith("b") and parts[1:2] == [ident]:
            value = parts[0][1:]
    if ident is None or value is None:
        return []
    bits = value.replace("x", "0").rjust(width, "0")
    out = []
    for name, pos, w in layout:
        if any(bits[width - 1 - b] == "1" for b in range(pos, pos + w)):
            out.append(name)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=Path, required=True)
    ap.add_argument("--netlist-stage", type=Path,
                    help="read the netlist attempt from this directory (a run.sh --netlist stage's "
                         "netlist/ subdirectory) instead of <stage>/netlist")
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args()
    st = args.stage
    nst = args.netlist_stage or (st / "netlist")

    layout = gen.offsets()
    covers = len(re.findall(r"^\s*p10_cov_\w+:\s*cover", (st / "p10_covers.v").read_text(), re.M))
    covers_real = covers
    if covers != len(gen.COVERS_REAL) or set(gen.COVERS_REAL) - {n for n, _, _ in layout}:
        print(f"p10_covers.v has {covers} covers, COVERS_REAL names {len(gen.COVERS_REAL)}")
        ok = False
    sby_text = (HERE_DIR / "p10.sby").read_text()
    tasks = [ln.split()[0] for ln in
             sby_text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    ok = sorted(tasks) == sorted(EXPECT) and covers == len(gen.COVERS_REAL)
    if not ok:
        print("p10.sby [tasks] and EXPECT disagree, or the covers do not match the list")

    runs = [collect(st / f"p10_run_{t}", t) for t in EXPECT]
    print("zeroize (P-10) formal:")
    for r in runs:
        why = judge(r, covers)
        ok &= why is None
        print(f"  {r['task']:18s} {r['status']:8s} {'ok' if why is None else 'UNEXPECTED: ' + why}")
    state = (st / "state.txt").read_text().strip() if (st / "state.txt").exists() else ""
    if not state.startswith("register list complete"):
        ok = False
        print("  register list not confirmed complete")
    witness = (st / "vacuity.txt").read_text() if (st / "vacuity.txt").exists() else ""
    wok = f"VACUITY-SIM: all {len(layout)} P-10 registers were nonzero in operation" in witness
    ok &= wok
    print("  simulation witness: " + ("every P-10 register nonzero" if wok else "INCOMPLETE: " + witness.strip()[-200:]))

    net = []
    net_finding = False
    if (nst / "bind.txt").exists():
        net = [collect(nst / f"p10_net_run_{t}", t) for t in NET_EXPECT]
        print("netlist attempt:")
        for r in net:
            why = judge_net(r)
            if why and why.startswith("FAIL:"):
                net_finding = True      # recorded as the finding it is; see below
                print(f"  {r['task']:18s} {r['status']:8s} depth {r['depth']} reached {r['steps']}"
                      f" FINDING: a counterexample on the mapped netlist")
                continue
            ok &= why is None
            print(f"  {r['task']:18s} {r['status']:8s} depth {r['depth']} reached {r['steps']}"
                  f"{' induction passed' if r['induction'] else ''} {'ok' if why is None else 'UNEXPECTED: ' + why}")
    # a netlist counterexample always fails the run. NETLIST_FINDING=record only
    # permits appending the record that reports it; it changes no result
    print("RESULT:", "PASS" if ok and not net_finding else "FAIL")
    status = 0 if ok and not net_finding else 1
    if not ok or args.check_only:
        return status
    if net_finding and os.environ.get("NETLIST_FINDING") != "record":
        print("  netlist counterexample: not recorded; set NETLIST_FINDING=record "
              "to write the record with the finding")
        return status

    inputs = INPUTS + (NETLIST_INPUTS if net else ())
    rev = record_lib.require_clean_inputs(inputs, generator=__file__)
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
    witness_lines = [ln for ln in ((st / "vacuity.txt").read_text().splitlines()
                                   if (st / "vacuity.txt").exists() else []) if ln.startswith("VACUITY-SIM")]
    if net:
        abc = shutil.which(os.environ.get("ABC", "yosys-abc"))
        if not abc:
            sys.exit("cannot identify the ABC executable used by SymbiYosys")
        meta["tool_versions"]["abc_binary"] = record_lib.sha256(Path(abc))
        env = json.loads((REPO / NETLIST_INPUTS[1]).read_text())
        meta["netlist"] = {
            "path": NETLIST_INPUTS[0],
            "content_hash": record_lib.sha256(REPO / NETLIST_INPUTS[0]),
            "envelope_netlist_sha256": env.get("netlist_sha256"),
            "instance_count": env.get("instance_count"),
            "pdk": "open_pdks " + record_lib.open_pdks_revision(Path(os.environ.get(
                "PDK_ROOT", str(Path.home() / ".ciel")))),
            "deck": "sky130_fd_sc_hd__tt_025C_1v80",
            "liberty_hash": record_lib.sha256(nst / "sky130_fd_sc_hd.lib"),
        }

    prove = next(r for r in runs if r["task"] == "prove")
    prove_abs = next(r for r in runs if r["task"] == "prove_abstract")
    cov = next(r for r in runs if r["task"] == "cover")
    cov_real = next(r for r in runs if r["task"] == "cover_real")

    def row(r: dict, table: dict) -> str:
        want, _, what = table[r["task"]]
        if r["status"] == "PASS" and r["mode"] == "prove":
            depth = f"unbounded (k-induction passed; BMC base case and configured depth {r['depth']})"
        else:
            depth = f"{r['mode']}, depth {r['depth']}"
        seen = ", ".join(f"`{a}`" for a in r["failed"]) or (
            f"{r['reached']}/{covers if r['task'] == 'cover' else covers_real} covers reached"
            if r["task"].startswith("cover") else "-")
        if want == "FAIL" and r["task"] != "neg_early_event":
            alive = survivors(st, r["task"], layout)
            seen += "; nonzero after the event: " + (", ".join(f"`{n}`" for n in alive) or "none read")
        return f"| `{r['task']}` | {what} | {r['status']} | {depth} | {seen} |"

    def table(pred, rows=runs, expect=EXPECT) -> str:
        return ("| Task | What | Result | Depth | Failed assertions / covers |\n"
                "|---|---|---|---|---|\n"
                + "\n".join(row(r, expect) for r in rows if pred(r["task"])))

    key = key_regs.regs_of(key_regs.KEY)
    scratch = key_regs.regs_of(key_regs.SCRATCH)
    control = key_regs.regs_of(key_regs.CONTROL)
    excl = key_regs.excluded()

    def group(rows):
        by_mod: dict[str, list[str]] = {}
        for n, w in rows:
            by_mod.setdefault(n.rsplit(".", 1)[0] if "." in n else "(top)", []).append(
                f"`{n.rsplit('.', 1)[-1]}` ({w})")
        return "; ".join(f"{m}: {', '.join(v)}" for m, v in by_mod.items())

    direct_w = gen.widths("crypto_rot_top")[0] - gen.widths("drbg_top")[0]
    reg_w = gen.widths("drbg_top")[0]
    failed_net = [r["task"] for r in net if r["status"] == "FAIL" and r["task"] != "net_neg_early"]
    net_finding_text = ""
    if failed_net:
        net_finding_text = (f"**Netlist counterexample.** In this run {', '.join(f'`{t}`' for t in failed_net)} "
                            "FAILED on the mapped netlist as modelled, while the same statements are proven on "
                            "the RTL. The cause is not established by this run.")
    net_text = ""
    if net:
        net_text = f"""
## Netlist attempt ({meta['netlist']['deck']}, committed `klt synthesize` netlist)

Netlist `{meta['netlist']['path']}`, sha256 `{meta['netlist']['content_hash']}` ({meta['netlist']['instance_count']} instances, {meta['netlist']['pdk']}); its envelope names `{meta['netlist']['envelope_netlist_sha256']}`. The netlist was flattened with the pinned Yosys through the liberty models (`read_liberty -ignore_miss_func`), the P-10 registers were bound by their surviving hierarchical names at the RTL widths (gen.py --netlist refused any other width, and any member whose name, offset or width in `f_key` differs from the RTL harness), and the same two statements were run from reset with `abc bmc3` (`net_bmc`) and `abc pdr` (`net_prove`). These netlist tasks check the two response bounds from `zr`. The four event-to-`zr` assertions run on RTL. Matching the layout matters because the low 1920 bits use the registered clear bound. The former KEY-then-SCRATCH order put the direct-cleared `ctx_q` in that group, so a legal context write triggered the old frame-4 failure (#458).

| Task | What | Engine | Result | Mode, depth | Failed assertions |
|---|---|---|---|---|---|
{chr(10).join(netrow(r) for r in net)}

{net_finding_text}

This is the whole of the netlist claim: nothing is carried from the RTL proof by an equivalence argument (P-13 is open).
"""

    command = "./verification/formal/zeroize/run.sh --record" + (" --netlist" if net else "")
    body = f"""- **Claim**: P-10 of `spec/key-isolation-properties.md` on `rtl/crypto_rot_top.v`: a reset, the software `ZEROIZE` command, a synchronized TRNG alarm and the bus-fault escalation each clear every register of the list below, within the stated number of clock cycles, and keep them clear while the zeroize level is held. **Unbounded** (k-induction over every state, BMC from reset as the base case), on the real RTL datapath. The netlist section reports the independent checks starting at `zr` when run. The same register list is asserted for all four events, which is P-10's "the same set of registers as P-9". No security, certification or side-channel claim.
- **Design provenance**: RTL, read by the pinned Yosys at the revision above. No file under `rtl/` is edited; `gen.py` splices observation ports into scratch copies under `flow/build/` and builds each mutant from a scratch copy (`TOP_NEG_ZEROIZE` is an existing RTL define). The DUT sources are read without `-formal`, which would also define the `FORMAL` macro and switch on the RTL's own P-7/P-8 assertions; only the wrapper is read with it.
- **Run configuration** ({{timestamp}}): `./scripts/setup-env.sh --tools-only` then `{command}`. The RTL engine is `smtbmc z3`. Every input is free after the first cycle (no bus assumption); `rst_n` is low in the first cycle and free afterwards, so a reset during operation is covered too.

## The two statements

`zr` is the top-level zeroize level (`~rs2 | alarm_s2 | zr_pend`): reset holds it as a level, the synchronized alarm holds it while the alarm is asserted, and a software `ZEROIZE` or an escalation holds it for three cycles (`zrun_q`). The clears are synchronous, so the bound is counted in clock edges after `zr`:

| Statement | Claim | Bound | Registers |
|---|---|---|---|
| `p10_direct` | `zr` high one cycle ago -> zero now | 1 edge after `zr` | {direct_w} bits: the key ladder and its PRF, the HMAC engine, the AES engine, the KDF context (all take `zr` directly) |
| `p10_reg` | `zr` high two cycles ago -> zero now | 2 edges after `zr` | {reg_w} bits: the DRBG, its private AES and the seed buffer (`trng_if` registers `zr` into `zr_q`, and `drbg_top.zeroize` is `zr_q`) |

Evaluated every cycle, the same two statements are the hold: while `zr` stays high, a register is zero one (or two) cycles after each cycle of the level. Relative to the event rather than to `zr`: the alarm and reset assert `zr` in the cycle they are seen (`alarm_s2`, `~rs2`), so their bounds are 1 and 2; a software `ZEROIZE` write or the escalating access asserts `zr` from the next cycle, so theirs are 2 and 3. P-9's "<= 4 cycles after the synchronizer" holds with margin. Both bounds are tight (`neg_early_*`). A register may be reloaded, by a new bus command, after the level is released; that is operation, not a missed clear.

## Every event raises `zr`

The statements above start at `zr`. `p10_ev_*`, proven by the same `prove` tasks, tie every occurrence of each event to it: `p10_ev_reset` (`rst_n` low -> `zr` in the same cycle), `p10_ev_alarm` (`trng_alarm` sampled -> `zr` two cycles later), `p10_ev_sw` (an accepted CTRL.ZEROIZE bus write -> `zr` in the next cycle) and `p10_ev_esc` (`escalate_now` -> `zr` in the next cycle). Composed with the table above they give the event-relative bounds. `neg_early_event` claims the software case one cycle early and fails.

## Proof and vacuity

{table(lambda t: not t.startswith("neg_"))}

Both proofs close by k-induction (configured depth {prove['depth']} and {prove_abs['depth']}) with no hand-written strengthening.

**Vacuity, two parts.** (1) The formal covers start from a clean state (`P10_CLEAN_INIT`: every P-10 register zero in the first cycle), so each nonzero value they reach was loaded by a real path; they cover the {covers} registers that a slot release, a derivation start or a collected seed word loads (listed in `gen.py` `COVERS_REAL`), on both models, to depth {cov['depth']}. A formal cover to the depth a whole hash, a derivation or a DRBG instantiate needs is not tractable on this design with the open flow, so (2) `vacuity_tb.v` (Icarus, real datapath) drives one operation of every engine and checks that every one of the {len(layout)} registers was nonzero at some cycle: software key loads into slots 0 and 3, derivations from the root into slot 1 and from slot 1 into slot 2 with user contexts, locks on the four slots, an HMAC over one message word, an AES encryption, a DRBG instantiate and a 128-bit generate. It reported: `{witness_lines[-1] if witness_lines else "missing"}`.

## Register list (`verification/formal/key_regs.py`, one list for this flow and the structural check)

{state}. Of {gen.widths('crypto_rot_top')[0] + gen.widths('crypto_rot_top')[1]} flip-flop bits of the block, {gen.widths('crypto_rot_top')[0]} are asserted zero (f_key) and {gen.widths('crypto_rot_top')[1]} are observed only (f_rest).

- **KEY, {len(key)} registers, {sum(w for _, w in key)} bits** (P-9's set, key material): {group(key)}
- **SCRATCH, {len(scratch)} registers, {sum(w for _, w in scratch)} bits** (section 5 "KDF scratch" and the ladder's own zeroize list: user context, captured derivation parameters, slot valid/mask/lock/depth, the load counter): {group(scratch)}
- **CONTROL, {len(control)} registers, {sum(w for _, w in control)} bits** (state, counters, flags, status; observed, not asserted): {group(control)}
- **EXCLUDED, {len(excl)} registers** (observed, not asserted, with the reason):
{chr(10).join(f"  - `{n}` ({w}): {r}" for n, (w, r) in excl.items())}

The list is checked, not only reviewed: `gen.py` refuses a classified register that is not a declared `reg` of its module at the declared width, and `--check-regs` refuses a flip-flop of the flattened block that is in neither port. A register added to the RTL fails the run until it is classified.

## Negative controls (each must fail the matching statement)

All controls start with clear P-10 registers (`P10_CLEAN_INIT`). The seven mutant tasks isolate their named event source. The three early controls test the two register bounds and the software event link on the unmodified design.

{table(lambda t: t.startswith("neg_"))}

`TOP_NEG_ZEROIZE` disconnects only the key ladder's `zeroize` input; the ladder also clears on `!rst_n`, so that build cannot fail the reset case, and the reset control uses the second mutant instead (`u_aes.state_q`, which has no reset of its own and is cleared only through `zeroize`).

## Definitions and assumptions

- **Reset** is `rst_n` low for at least one clock edge with the clock running (the clears are synchronous); a mid-operation reset is the same event.
- **The register list is P-9's** plus what section 5's reset row adds ("KDF scratch"). Host-written input staging registers (`aes_din_q`, `ser_wq`) are not key material and are not asserted; see EXCLUDED for why each is left out.
- **Not covered**: the TRNG interface beyond `trng_if`'s own registers; clock-domain timing of the alarm synchronizer (modelled as an ordinary register chain, as in P-9); whether an engine's *computation* is correct; P-1 at the bus, P-4, P-11, P-13.
{net_text}
## Links

- Issue #443; spec/key-isolation-properties.md P-10 (and P-9 for the register set); spec/target-spec.md section 5; `verification/formal/crypto_rot_top/cone_p12.py` (the structural clear-term check over the same list); `verification/records/bus-fault-formal/` (P-11, the escalation trigger); `verification/records/drbg-trng-formal/` (P-9).
"""
    record_lib.write_record(EXPERIMENT, rev, inputs, meta, body, generator=__file__)
    return status


if __name__ == "__main__":
    sys.exit(main())

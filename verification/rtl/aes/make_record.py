#!/usr/bin/env python3
"""Verdict (and optionally record) for the AES-128 core flow run by run.sh.

Reads flow/build/aes/{sim,synth}.json.
Fails (exit 1) unless the simulation passed and the synthesis status is ok with
no latches, combinational loops or multi-driven nets. With no --check-only it
also writes an append-only record under
verification/records/aes-core-sim-synth/records/. Standard library only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "flow/common"))

import record_lib  # noqa: E402

NAME = "aes"
EXPERIMENT = "aes-core-sim-synth"
# The inputs OUTSIDE this directory. The tracked files beside this generator
# are derived by record_lib.own_inputs(), and the shared flow helpers by
# shared_inputs(); neither is listed here (issues #124, #146).
INPUTS = (
    "rtl/aes/aes_core.v",
    "verification/model/aes.py",
    "verification/model/vectorlib.py",
    "verification/vectors/fips197.txt",
    "verification/vectors/sp800-38a-ecb.txt",
)


def body(ctx) -> str:
    sim, syn = ctx.sim, ctx.syn
    summary = ctx.summary
    args = ctx.args
    seeded = ctx.power_up is not None
    mode = " --power-up" if seeded else (" --gate-level" if ctx.gate else "")
    seeded_provenance = (
        " It was then run once more per seed with every flop's power-up value seeded "
        "(see Power-up zeroize below)." if seeded else "")
    seeded_convention = (
        " Seeded power-up: from each committed seed's power-up state, one `zeroize` edge must "
        "leave `state_q`, `rk_q`, `rnd_q`, `phase_q` and `done_q` all-zero with no unknown bit, "
        "read before the first vector." if seeded else "")
    return f"""- **Claim**: `rtl/aes/aes_core.v` (AES-128, one round per cycle on a 128-bit state, on-the-fly key schedule, ECB, encrypt and decrypt) produces the published ciphertexts and plaintexts for the vectors listed under Result, and takes 11 clock cycles to encrypt and 21 to decrypt a block (decision record 0004), as measured in the testbench. A correctness and cycle-count claim for the cipher core only; it says nothing about key isolation (the formal properties are other issues), side channels or any timing at 50 MHz.
- **Design provenance**: {ctx.gate_provenance}{seeded_provenance}
- **Run configuration**: `./scripts/setup-env.sh` then `./verification/rtl/aes/run.sh{mode} --record`. Simulation: `klt functional-verification verification/rtl/aes/sim-request.json` (engine icarus, `random_seed` 1, one DUT instance). Synthesis: `klt synthesize verification/rtl/aes/synth-request.json --pdk sky130A --pdk-root {args.pdk_root}`, liberty corner `tt_025C_1v80`, single corner, pre-P&R, cell area only, no clock target. No STA was run.
- **Statistical convention**: deterministic; zero-mismatch pass/fail. Vectors: FIPS 197 Appendix B and C.1 and SP 800-38A F.1.1/F.1.2 (provenance sidecars checked), each in both directions; 100 random key/block pairs in both directions against `verification/model/aes.py`; start while busy ignored; `block_out` zero while busy; `zeroize` mid-block (encrypt and decrypt) clearing the state, round-key and round-counter registers; round-key register clear at completion.{seeded_convention}
- **Result**: PASS. Simulation: {sim['passed_count']}/{sim['test_count']} tests passed ({summary}). Latency is measured in the bench as rising edges from the edge that accepts `start` through the edge after which `done` is seen high. Negative control: `./verification/rtl/aes/run.sh --negative-control` flips one S-box output bit (`AES_NEG_CTRL`) and the bench fails, naming the first failing vector. Synthesis: status `{syn['status']}`, {syn['instance_count']} instances, {syn['area_um2']} um2 ({syn['sequential_area_um2']} um2 sequential), no latches, combinational loops or multi-driven nets. Timing is `null`, so this record makes no timing claim; the spec figures remain target, unmeasured against STA.
{ctx.gate_level}{powerup_bullets(ctx.power_up, ctx.power_up_control) if seeded else ""}{ctx.klt_provenance}
- **Links**: `rtl/aes/aes_core.v`, `verification/rtl/aes/`, `docs/environment.md`, `spec/target-spec.md` section 1, `spec/decision-records/0004-aes-datapath-width.md`.
"""


def _compact(name: str, value: str) -> str:
    """`name=value`, with a run of unknown bits counted instead of spelled out."""
    if value and set(value) <= {"X", "Z"}:
        return f"{name} = {len(value)} unknown bits"
    return f"{name}={value}"


def powerup_bullets(p, c) -> str:
    """The seeded power-up bullets from power-up.json `p` and the paired control's
    verdict file `c`; the empty string when the run was not a power-up run."""
    if p is None:
        return ""
    runs = [r for case in p["testcases"].values() for r in case["runs"]]
    states = {}
    for r in runs:
        tokens = r.get("power_up", "").split()
        bad = [t for t in tokens if "=" not in t]
        if bad:
            raise SystemExit(f"power-up record: seed {r['seed']}: unparseable field(s) {bad} "
                             "in its POWER-UP line")
        state = dict(t.split("=", 1) for t in tokens)
        missing = [k for k in ("zeroize_at", "checked_at") if k not in state]
        if missing:
            raise SystemExit(f"power-up record: seed {r['seed']}: its POWER-UP line has no "
                             f"{', '.join(missing)}, so the zeroize edge it sampled is unknown")
        states[r["seed"]] = state
    zeroize_at = sorted({s["zeroize_at"] for s in states.values()})
    checked_at = sorted({s["checked_at"] for s in states.values()})
    per_seed = "; ".join(
        f"seed {r['seed']} {r['status'].upper()} (at the zeroize edge: "
        + ", ".join(_compact(k, v) for k, v in states[r["seed"]].items()
                    if k not in ("zeroize_at", "checked_at")) + ")"
        for r in runs)
    vectors = "; ".join(f"{tc}: {case['passed_count']}/{case['test_count']} passed"
                       for tc, case in sorted(p["testcases"].items()))
    detecting = [str(h["seed"]) for h in c["detecting"]]
    missed = [str(s) for s in c["not_detecting"]] + \
             [f"{s} (failed a later check only)" for s in c["failed_elsewhere"]]
    register, observed = "none", ""
    unknown = False
    if c["detecting"]:
        name, _, value = c["detecting"][0]["assertion"].split("startup zeroize: ", 1)[1] \
            .split(" (expected", 1)[0].partition("=")
        register, observed = name, _compact(name, value)
        unknown = bool(value) and set(value) <= {"X", "Z"}
    how = ("the register held a seeded value that zeroize did not clear"
           if not unknown else
           f"the register powered up unknown, not seeded: in the control netlist {c['enable_flops']} of "
           f"its flops are enable flops (`edfxtp`, which Yosys produces once the zeroize mux is gone and "
           f"the next state is a pure hold-or-update; the other {c['plain_flops']} are plain `dfxtp`), "
           "and the shim forces only D -- a data enable that depends on state still being seeded on "
           "the same capture edge is unknown there, so those flops hold unknown through the window. "
           "klt counts them in `state_elements` all the same")
    own_bit = ("every flop drew its own bit" if p["state_elements"] == p["d_nets"]
               else "flops sharing a D net share one drawn value")
    return f"""- **Power-up zeroize (seeded gate-level, issue #187)**: the same bench, once per seed, against the netlist above -- the same sha256:{p['netlist_sha256']} the shim derived the flops from, so the flops seeded are the flops simulated -- with klt `options.initial_state` at mode `{p['mode']}`, seeds {p['seeds']}, capture clock `{p['clock']}`. klt built once and ran the bench once per seed; each run has its own results XML, whose sha256 the report recorded and this record's `power_up.runs` entries carry. The shim forces the `D` pin of every sequential instance through the clock's first falling-rising-falling sequence and releases them on its second falling edge; klt reports `state_elements` {p['state_elements']} and `d_nets` {p['d_nets']}, so {own_bit}. {p['state_elements'] - 263} of the {p['state_elements']} are flops Yosys derived for intermediate wires (`enc_sr`, `inv_sub_bytes`, `rcon` and unnamed buses) alongside the 263 architectural register bits (state_q 128, rk_q 128, rnd_q 4, phase_q 2, done_q 1); the seeds randomize all of them. Bench sequence, read back from every seed's own log: `start` and `zeroize` low through the shim's sequence, one further full cycle for the release to settle, `zeroize` asserted at t = {', '.join(zeroize_at)} and so sampled by the rising edge a half period (10 ns) later -- the second rising edge after the capture edge -- and the registers read at the settled falling edge t = {', '.join(checked_at)}, before any `start`. Checked registers: `state_q`, `rk_q`, `rnd_q`, `phase_q` (IDLE) and `done_q`, each required to be all-zero with no unknown bit. Per seed: {per_seed}. The committed vector set then passed on every seed ({vectors}). **Pre-layout, no SDF back-annotation**: `options.sdf` is `{json.dumps(p['sdf'])}`; cell models and delay model as above; a functional check of the mapped gates that makes NO timing claim. The claim is scoped to the recorded seed set.
- **Power-up negative control**: run in the same invocation as the positive runs above, on a separately synthesized netlist (sha256:{c['netlist_sha256']}) built with `{c['define']}`, which {c['mutation']}; the same seeds {c['seeds']} powered it up through the same shim (klt reported `state_elements` {c['state_elements']} and `d_nets` {c['d_nets']} there). The flow exits 0 only because `klt` exited non-zero AND the startup assertion stands in a FAILING seed's own fresh results XML, which that seed's report entry hashes -- a later vector failure is not accepted as this evidence. Seeds whose startup assertion names the fault: {', '.join(detecting) or 'none'}; the first of them read `{observed}` in `{register}` -- {how}. Seeds not detecting it: {', '.join(missed) or 'none'}. The first vector loads every one of these registers, so without the startup check this fault surfaces only in the mid-block scrub check later in the bench.
- **Why AES alone**: `rtl/sha256/sha256_core.v` has an explicit `rst_n`, so its power-up contract is a reset contract that its own benches exercise; the no-reset contract -- zeroize as the only clearing path -- is `aes_core`'s, and only it was seeded here. SHA-256 was neither run nor seeded in this mode.
"""


def main() -> int:
    return record_lib.main(name=NAME, experiment=EXPERIMENT, inputs=INPUTS,
                           generator=__file__,
                           author="Loom builder agent (issues #43, #179)", body=body)


if __name__ == "__main__":
    sys.exit(main())

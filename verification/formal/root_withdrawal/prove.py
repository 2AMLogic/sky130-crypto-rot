"""Check decision 0015's withdrawal edge on RTL and the mapped key ladder.

Run with .venv/bin/python verification/formal/root_withdrawal/prove.py after
scripts/setup-env.sh. The clean and KL_NEG_ROOT_HOLD designs use the real HMAC
and SHA-256 datapaths. Each SAT query starts with arbitrary register values.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "flow/common"))
sys.path.insert(0, str(HERE.parent))
import record_lib  # noqa: E402
from netlist_graph import splice  # noqa: E402

SOURCES = ["rtl/sha256/sha256_core.v", "rtl/hmac/hmac_sha256.v", "rtl/keyladder/keyladder.v"]
NETLIST = "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
INPUTS = [*SOURCES, NETLIST, "spec/decision-records/0015-root-port-timing.md",
          "verification/formal/netlist_graph.py", "flow/common/synth_variant.py",
          "flow/common/netlist_path.py"]
STAGE = ROOT / "flow/build/formal/root-withdrawal"

# Sample every slot's value, valid, mask, lock and depth at the withdrawal edge.
SLOT_OBSERVER = """
    wire [4*(256+1+4+1+2)-1:0] slot_snapshot = {s0,s1,s2,s3, v0,v1,v2,v3, m0,m1,m2,m3,
                                   l0,l1,l2,l3, d0,d1,d2,d3};
    reg [$bits(slot_snapshot)-1:0] previous_slots;
    always @(posedge clk) previous_slots <= slot_snapshot;
    (* keep *) wire slots_held = (slot_snapshot == previous_slots);
"""
SCRATCH = ["prf.k0", "prf.inner"] + [
    "prf.core." + name for name in ("w", "hh", *"abcdefgh")
]


def check(source, read_design, directory, mutant):
    # Only the observation logic is inserted, after mapping for a netlist run.
    (directory / "observed.v").write_text(splice(source.read_text(), SLOT_OBSERVER, "keyladder"))
    commands = [*read_design, "prep -flatten -top keyladder", "memory_map", "dffunmap", "opt_clean"]
    cleared = " ".join(f"-prove {reg} 0" for reg in SCRATCH)
    outcome = ("-prove slots_held 1 -prove busy 0 -prove ctx_q 0 "
               "-prove done_pulse 0 -prove err_pulse 1 -prove err_code 7")
    for state in (1, 2, 3):  # S_START (capture), S_MSG, S_WAIT (includes slot-write edge)
        inputs = (f"-set-at 1 state {state} -set-at 1 par_root 1 -set-at 1 root_key_valid 0 "
                  "-set-at 1 rst_n 1 -set-at 1 zeroize 0")
        # Require a model of each precondition before proving the transition.
        commands.append(f"sat -seq 1 {inputs} -falsify -prove root_key_valid 1")
        transition = f"sat -seq 2 {inputs} -prove-skip 1"
        if mutant:
            # A checker/synthesis error cannot satisfy -falsify. Require a
            # counterexample specifically to clearing the key-bearing registers.
            commands.append(f"{transition} -falsify {cleared}")
        else:
            commands.append(f"{transition} -verify {cleared} {outcome}")
    deck = directory / "withdrawal.ys"
    deck.write_text("\n".join(commands) + "\n")
    subprocess.run([ROOT / ".venv/bin/yosys", "-Q", "-q", "-l", "proof.log", deck.name], cwd=directory, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true", help="append the result with its input hashes")
    args = parser.parse_args()
    os.environ["PATH"] = str(ROOT / ".venv/bin") + os.pathsep + os.environ["PATH"]
    pdk = Path(os.environ.get("PDK_ROOT", Path.home() / ".ciel")).resolve()
    liberty = pdk / "sky130A/libs.ref/sky130_fd_sc_hd/lib/sky130_fd_sc_hd__tt_025C_1v80.lib"
    if args.record:
        record_lib.check_pdk(pdk)
        revision = record_lib.require_clean_inputs(INPUTS, generator=__file__)

    mutant_net = STAGE / "root_hold/keyladder.v"
    for design in ("clean", "root_hold"):
        mutant = design == "root_hold"
        work = STAGE / design
        rtl_dir = work / "rtl"
        rtl_dir.mkdir(parents=True, exist_ok=True)
        define = "-DKL_NEG_ROOT_HOLD" if mutant else ""
        rtl = " ".join(f'"{ROOT / path}"' for path in SOURCES[:-1])
        check(ROOT / SOURCES[-1], [f"read_verilog -sv -noautowire {define} {rtl} observed.v"],
              rtl_dir, mutant)
        print(f"{design}/rtl: all three withdrawal states met their expectation", flush=True)

        net = ROOT / NETLIST
        if mutant:
            subprocess.run([sys.executable, ROOT / "flow/common/synth_variant.py",
                            work / "synth", mutant_net, "keyladder", "--define", "KL_NEG_ROOT_HOLD",
                            "--", *SOURCES], check=True)
            net = mutant_net
        net_dir = work / "net"
        net_dir.mkdir(parents=True, exist_ok=True)
        check(net, [f'read_liberty -overwrite -ignore_miss_dir -ignore_miss_func "{liberty}"',
                    "read_verilog -sv -noautowire observed.v"], net_dir, mutant)
        print(f"{design}/net: all three withdrawal states met their expectation", flush=True)

    if args.record:
        if record_lib.require_clean_inputs(INPUTS, generator=__file__) != revision:
            raise SystemExit("HEAD changed during the proof")
        versions = record_lib.tool_versions()
        versions["yosys"] = record_lib.run(str(ROOT / ".venv/bin/yosys"), "-V")
        provenance = {"tool_versions": versions, "open_pdks": record_lib.pin("CIEL_SKY130_VERSION"),
                      "liberty_sha256": record_lib.sha256(liberty),
                      "control_netlist_sha256": record_lib.sha256(mutant_net)}
        record_lib.write_record("root-withdrawal-formal", revision, INPUTS, provenance, """
- **Claim.** In each of START, MSG and WAIT during a root derivation, sampling valid low
  with reset released and zeroize low clears the key-bearing HMAC/SHA registers and context,
  preserves all four slots and their metadata, and returns the ladder to idle with
  `E_ROOT_INVALID`, one error pulse and no completion pulse on that edge.
- **Method.** Yosys SAT, two frames, arbitrary starting registers. The first frame fixes
  only the ladder state, root selection, valid, reset and zeroize. Each of the three
  preconditions has a SAT witness. The second frame checks the post-edge values, including
  equality to a sampled copy of the 1,056 slot bits. HMAC and SHA use their real datapaths.
- **Result.** All three transition proofs passed on RTL and on the `keyladder` module of
  the committed top-level netlist. For each state, `KL_NEG_ROOT_HOLD` produced a
  counterexample to scratch clearing on RTL and on a separately mapped control netlist.
  Mapping and cell models use `sky130_fd_sc_hd__tt_025C_1v80`.
- **Scope.** This single-edge property at the ladder boundary assumes an in-flight root
  derivation. Bus acceptance, interrupt timing and physical path delay are outside its scope.
- **Reproduce.** `.venv/bin/python verification/formal/root_withdrawal/prove.py --record`
""", generator=__file__)


if __name__ == "__main__":
    main()

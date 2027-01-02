"""Prove the ctr_drbg counter increment: v_inc == V + 1 mod 2^128 (issue #521).

Run with .venv/bin/python verification/formal/drbg_increment/prove.py after
scripts/setup-env.sh --tools-only. scripts/ci-verify.sh runs it.

The increment is a parallel prefix AND, so a wrong bit in it can matter only
for rare values of V that no bench reaches. The checker below is inserted into
a build copy of rtl/drbg/ctr_drbg.v, read fresh on each run. Every register
starts at an arbitrary value, so one SAT query covers all 2^128 values of V.
The negative control is the same query on the same RTL with bit 99 of the
first prefix level inverted: Yosys must find a counterexample. Exit 0 only if
the proof closes and the control is caught. This is a correctness claim only.
"""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
from netlist_graph import splice  # noqa: E402

SOURCE = ROOT / "rtl/drbg/ctr_drbg.v"
STAGE = ROOT / "flow/build/formal/drbg-increment"
YOSYS = ROOT / ".venv/bin/yosys"

CHECKER = "    (* keep *) wire v_inc_ok = (v_inc == v_q + 128'd1);"
LEVEL0 = "assign prefix[0] = v_q;"
FAULT = "assign prefix[0] = v_q ^ (128'd1 << 99);"


def check(name: str, rtl: str, expect: str) -> bool:
    """Run the query; `expect` is sat's -verify (proven) or -falsify (counterexample).

    Either flag makes Yosys exit non-zero on the other outcome, and a read or
    elaboration error is non-zero too, so a broken control is not a caught one.
    """
    work = STAGE / name
    work.mkdir(parents=True, exist_ok=True)
    (work / "observed.v").write_text(splice(rtl, CHECKER, "ctr_drbg"))
    (work / "increment.ys").write_text(
        # -noautowire: a renamed v_q or v_inc is an error, not a free wire.
        "read_verilog -sv -noautowire observed.v\n"
        "prep -flatten -top ctr_drbg\n"
        f"sat -seq 1 {expect} -prove v_inc_ok 1 -show v_q -show v_inc\n")
    done = subprocess.run([YOSYS, "-Q", "-q", "-l", "proof.log", "increment.ys"], cwd=work)
    print(f"  {'ok  ' if done.returncode == 0 else 'FAIL'}  {name}: expected "
          f"{'a proof' if expect == '-verify' else 'a counterexample'}, "
          f"yosys exit {done.returncode} ({(work / 'proof.log').relative_to(ROOT)})", flush=True)
    return done.returncode == 0


def main() -> int:
    if not YOSYS.exists():
        print(f"error: {YOSYS} missing; run ./scripts/setup-env.sh --tools-only first.", file=sys.stderr)
        return 2
    rtl = SOURCE.read_text()
    if rtl.count(LEVEL0) != 1:
        print(f"error: expected one `{LEVEL0}` in {SOURCE}; update the fault of the negative control.",
              file=sys.stderr)
        return 1
    results = [check("committed", rtl, "-verify"),
               check("neg_bit99", rtl.replace(LEVEL0, FAULT), "-falsify")]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

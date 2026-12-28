"""The top-level record must cover the suite committed with its report."""

import subprocess
import sys
from pathlib import Path

TOP = Path(__file__).parent / "rtl/crypto_rot_top"


def test_committed_suite_has_spec_mapping(tmp_path):
    report = TOP / "functional-verification-report.json"
    (tmp_path / "sim.json").write_bytes(report.read_bytes())
    # Run with the same local imports as make_record.py, isolated from other
    # cores' identically named record generators.
    check = """
from pathlib import Path
import sys
import make_record

ok, message, _ = make_record.fv_extra_check(Path(sys.argv[1]))
if not ok:
    raise SystemExit(message)
"""
    subprocess.run([sys.executable, "-c", check, str(tmp_path)], cwd=TOP, check=True)

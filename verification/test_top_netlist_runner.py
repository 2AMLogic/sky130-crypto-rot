"""A crashed structural check must fail the top-level netlist runner."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.fixture()
def checkout(tmp_path):
    runner = Path("verification/formal/crypto_rot_top/run.sh")
    dest = tmp_path / runner
    dest.parent.mkdir(parents=True)
    shutil.copy(Path(__file__).resolve().parents[1] / runner, dest)
    # The cone checker normally exits zero for an expected property failure.
    # Inject a process failure at one chosen check, including the final mutant.
    dest.with_name("cone_p12.py").write_text("""
import json, os, sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("--out") + 1])
if out.name == os.environ["CRASH_AT"]:
    raise SystemExit(23)
census = {"scan_capable": ["sky130_fd_sc_hd__sdfxtp_1", "sky130_fd_sc_hd__sedfxtp_1"],
          "cells": 2, "families": []}
out.write_text(json.dumps({"checks": {"cell_scopes": {"liberty_census": census}}}))
""")
    netdir = tmp_path / "verification/rtl/crypto_rot_top/netlist"
    netdir.mkdir(parents=True)
    (netdir / "crypto_rot_top_synth.v").write_bytes(b"clean")
    (netdir / "synthesize-envelope.json").write_text(json.dumps({
        "netlist_sha256": hashlib.sha256(b"clean").hexdigest(),
    }))
    (netdir / "flow-log.ys").write_text("abc -dont_use sky130_fd_sc_hd__lpflow_* "
                                       "-dont_use sky130_fd_sc_hd__probe*\n")
    (netdir / "check-fresh.sh").symlink_to(shutil.which("true"))
    rtl = tmp_path / "rtl/crypto_rot_top.v"
    rtl.parent.mkdir()
    rtl.write_text("    assign dat_o = viol ? 32'd0 : rdata;\n")
    synth = tmp_path / "flow/common/synth_variant.py"
    synth.parent.mkdir(parents=True)
    synth.write_text("from pathlib import Path\nimport sys\nPath(sys.argv[2]).write_bytes(b'mutant')\n")
    bins = tmp_path / ".venv/bin"
    bins.mkdir(parents=True)
    for tool in ("klt", "yosys"):
        (bins / tool).symlink_to(shutil.which("true"))
    lib = tmp_path / "sky130A/libs.ref/sky130_fd_sc_hd/lib/sky130_fd_sc_hd__tt_025C_1v80.lib"
    lib.parent.mkdir(parents=True)
    lib.touch()
    return dest


@pytest.mark.parametrize("crash", ["", "result_ctrl_scan.json", "result_ctrl_scan2.json",
                                   "result_ctrl_scope.json", "result_ctrl_port.json", "result_neg.json"])
def test_runner_propagates_checker_status(checkout, tmp_path, crash):
    result = subprocess.run([checkout], cwd=tmp_path, capture_output=True, text=True,
                            env={**os.environ, "PDK_ROOT": str(tmp_path), "CRASH_AT": crash})
    assert result.returncode == (23 if crash else 0), result.stderr
    assert ("all checks met their expectation" in result.stdout) == (not crash)

"""Tests for verification/formal/netlist_equiv/prove.py, the P-13 driver.

klt is replaced by a fake, so no proof runs here. The one test that needs the
real naming of a specialized module is skipped where yosys is not installed.
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DRIVER = Path(__file__).resolve().parent / "formal/netlist_equiv/prove.py"
_spec = importlib.util.spec_from_file_location("netlist_equiv_prove", DRIVER)
prove = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prove)

REFUSAL = ("request.opaque_cut 'u_aes': on gold, a macro output reaches a procedural "
           "'if' or 'case' condition, which the two-state proof cannot model")
PARAMS = [("INST_WORDS", "16"), ("RESEED_WORDS", "8"), ("RESEED_INTERVAL", "65536")]


def run_driver(monkeypatch, tmp_path, argv, returncode=0, stdout="", stderr="",
               during=None):
    """Run main() with klt faked; returns (exit status, summary)."""
    real = subprocess.run

    def fake(cmd, *args, **kwargs):
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "klt 0.0-fake\n", "")
        if "equiv" in cmd:
            if during:
                during(Path(cmd[cmd.index("equiv") + 1]).parent)
            return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)
        return real(cmd, *args, **kwargs)

    out = tmp_path / "summary.json"
    monkeypatch.setattr(prove, "HERE", tmp_path)
    monkeypatch.setattr(prove.subprocess, "run", fake)
    monkeypatch.setattr(sys, "argv", ["prove.py", *argv, "--out", str(out)])
    status = prove.main()
    return status, json.loads(out.read_text())


def klt_error(message):
    return json.dumps({"schema_version": 1,
                       "error": {"command": "equiv", "message": message}})


def test_completed_report_records_the_hashes_klt_read(monkeypatch, tmp_path):
    report = {"status": "inconclusive", "diagnostics": [], "provenance": {"input": {
        "source_hashes": {"gold": [{"sha256": "a" * 64}], "gate": [{"sha256": "b" * 64}]}}}}
    status, summary = run_driver(monkeypatch, tmp_path, ["sha256_core"],
                                 returncode=4, stdout=json.dumps(report))
    assert status == 0
    assert summary["input_hash_source"] == "klt_report"
    assert summary["rtl"] == {"rtl/sha256/sha256_core.v": "a" * 64}
    assert summary["gate_file_sha256"] == summary["netlist"]["sha256"] == "b" * 64
    assert summary["diagnostics"] == []


def test_no_report_records_the_inputs_captured_before_launch(monkeypatch, tmp_path):
    netlist = tmp_path / "netlist.v"
    netlist.write_text("before\n")
    monkeypatch.setattr(prove, "NETLIST", netlist)
    monkeypatch.setattr(prove, "ROOT", tmp_path)
    source = tmp_path / "rtl/sha256/sha256_core.v"
    source.parent.mkdir(parents=True)
    source.write_text("before\n")
    real = subprocess.run
    monkeypatch.setattr(prove.subprocess, "run", lambda cmd, *a, **k: (
        subprocess.CompletedProcess(cmd, 0, "rev\n", "") if cmd[0] == "git"
        else real(cmd, *a, **k)))

    def edit(_work):
        netlist.write_text("after\n")
        source.write_text("after\n")

    status, summary = run_driver(monkeypatch, tmp_path, ["sha256_core"], returncode=1,
                                 stderr=klt_error("boom"), during=edit)
    before = hashlib.sha256(b"before\n").hexdigest()
    assert status == 1
    assert summary["input_hash_source"] == "captured_before_launch"
    assert summary["netlist"]["sha256"] == summary["gate_file_sha256"] == before
    assert summary["rtl"] == {"rtl/sha256/sha256_core.v": before}


@pytest.mark.parametrize("proof, message, verdict, expected", [
    ("bus_logic", REFUSAL, "inconclusive", 0),
    ("bus_logic", "request.timeout_s must be positive", "error", 1),
    ("sha256_core", "request.timeout_s must be positive", "error", 1),
    ("sha256_core", REFUSAL, "error", 1),
])
def test_only_an_unsupported_cut_is_inconclusive(monkeypatch, tmp_path, proof,
                                                 message, verdict, expected):
    monkeypatch.setattr(prove, "drbg_paramod", lambda params, work: _netlist_paramod())
    status, summary = run_driver(monkeypatch, tmp_path, [proof], returncode=1,
                                 stderr=klt_error(message))
    assert (status, summary["verdict"]) == (expected, verdict)
    assert message in summary["diagnostics"][0]["message"]


def test_unexpected_failure_without_a_report_fails(monkeypatch, tmp_path):
    status, summary = run_driver(monkeypatch, tmp_path, ["sha256_core"],
                                 returncode=-9, stderr="Killed")
    assert (status, summary["verdict"], summary["reason"]) == (1, "error", "no_report")


def test_second_run_of_a_proof_cannot_take_the_lock(monkeypatch, tmp_path):
    probe = ("import fcntl, os, sys\n"
             "try:\n    fcntl.flock(os.open(sys.argv[1], os.O_RDONLY),"
             " fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
             "except BlockingIOError:\n    sys.exit(7)\n")
    seen = []
    real = subprocess.run

    def during(work):
        seen.append(real([sys.executable, "-c", probe, str(work)]).returncode)

    run_driver(monkeypatch, tmp_path, ["sha256_core"], returncode=1,
               stderr=klt_error("boom"), during=during)
    work = tmp_path / "sha256_core/proof"
    assert seen == [7]
    assert real([sys.executable, "-c", probe, str(work)]).returncode == 0


def _netlist_paramod():
    return prove.DRBG_PARAMOD.search(prove.NETLIST.read_text()).group(0)


def test_rtl_parameters_are_read_from_the_instance():
    rtl = (prove.ROOT / "rtl/crypto_rot_top.v").read_text()
    assert prove.drbg_params(rtl) == PARAMS


def test_netlist_specialization_mismatch_is_rejected():
    text = prove.NETLIST.read_text()
    prove.check_drbg_specialization(text, _netlist_paramod())
    with pytest.raises(SystemExit, match="do not match"):
        prove.check_drbg_specialization(text, "\\$paramod$%s\\drbg_top " % ("0" * 40))


@pytest.mark.skipif(shutil.which(os.environ.get("YOSYS", "yosys")) is None,
                    reason="yosys not installed")
def test_yosys_name_tells_the_parameters_apart(tmp_path):
    assert prove.drbg_paramod(PARAMS, tmp_path) == _netlist_paramod()
    other = PARAMS[:2] + [("RESEED_INTERVAL", "65537")]
    assert prove.drbg_paramod(other, tmp_path) != _netlist_paramod()

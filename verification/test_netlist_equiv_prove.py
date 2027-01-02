"""Tests for verification/formal/netlist_equiv/prove.py, the P-13 driver.

klt is replaced by a fake, so no proof runs here. Tests that elaborate RTL
to check specialization names and parameter values skip when yosys is absent.
"""

import hashlib
import importlib.util
import json
import os
import re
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
needs_yosys = pytest.mark.skipif(
    shutil.which(os.environ.get("YOSYS", "yosys")) is None, reason="yosys not installed")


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


@needs_yosys
def test_yosys_name_tells_the_parameters_apart(tmp_path):
    assert prove.drbg_paramod(PARAMS, tmp_path) == _netlist_paramod()
    other = PARAMS[:2] + [("RESEED_INTERVAL", "65537")]
    assert prove.drbg_paramod(other, tmp_path) != _netlist_paramod()


@pytest.mark.parametrize("mount", [None, "/src=/src"])
def test_elaboration_paths_follow_the_yowasp_mounts(monkeypatch, tmp_path, mount):
    """Relative under YoWASP's default mounts, absolute under explicit ones."""
    if mount is None:
        monkeypatch.delenv("YOWASP_MOUNT", raising=False)
    else:
        monkeypatch.setenv("YOWASP_MOUNT", mount)
    paths = []

    def fake(cmd, *args, **kwargs):
        paths.extend(re.findall(r'"([^"]+)"', cmd[-1]))
        Path(paths[-1]).write_text('{"modules": {}}')
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(prove.subprocess, "run", fake)
    assert prove.elaborate("wrapper", tmp_path, "module wrapper; endmodule\n") == {}
    assert len(paths) == len(prove.SPECIALIZED) + 2  # RTL, wrapper, JSON output
    assert {os.path.isabs(p) for p in paths} == {mount is not None}


RST_N = {"input": "rst_n", "active_level": 0}
ZEROIZE = {"input": "zeroize", "active_level": 1}

NEW_PROOFS = {
    # proof: (RTL sources, FSM encoding, reset input, specialized gate)
    "hmac_sha256": (["hmac/hmac_sha256", "sha256/sha256_core"],
                    "hmac_sha256.fsm", RST_N, False),
    "ctr_drbg": (["drbg/ctr_drbg"], "ctr_drbg.fsm", ZEROIZE, True),
    "trng_if": (["trng_if/trng_if"], None, RST_N, True),
    "drbg_top": (["drbg/drbg_top", "drbg/ctr_drbg", "trng_if/trng_if",
                  "aes/aes_core"], "drbg_top.fsm", RST_N, True),
}


def _netlist_names():
    """The specializations as the committed netlist spells them."""
    text = prove.NETLIST.read_text()
    return {m: re.search(r"\\\$paramod\$[0-9a-f]+\\%s " % m, text).group(0)
            for m in prove.SPECIALIZED}


def fake_elaboration(monkeypatch, names):
    """Stand in for the two yosys-backed steps, so no yosys is needed."""
    monkeypatch.setattr(prove, "specializations", lambda params, work: names)
    monkeypatch.setattr(prove, "check_gold_parameters", lambda params, work: None)


def test_cli_has_all_eight_proofs_each_with_a_request():
    assert set(prove.PROOFS) == {"sha256_core", "aes_core", "keyladder",
                                 "bus_logic", *NEW_PROOFS}
    for name in prove.PROOFS:
        assert (DRIVER.parent / name / "proof/request.json").is_file(), name


@pytest.mark.parametrize("proof", NEW_PROOFS)
def test_new_request_and_gate_selection(monkeypatch, tmp_path, proof):
    sources, fsm, reset, specialized = NEW_PROOFS[proof]
    sources = ["rtl/%s.v" % s for s in sources]
    gate = prove.NETLIST.read_text()
    if specialized:
        names = _netlist_names()
        fake_elaboration(monkeypatch, names)
        gate = prove.plain_names(gate, names)
    report = {"status": "equivalent", "diagnostics": [], "provenance": {"input": {
        "source_hashes": {
            "gold": [{"sha256": hashlib.sha256((prove.ROOT / s).read_bytes()).hexdigest()}
                     for s in sources],
            "gate": [{"sha256": hashlib.sha256(gate.encode()).hexdigest()}]}}}}
    status, summary = run_driver(monkeypatch, tmp_path, [proof],
                                 stdout=json.dumps(report))
    assert (status, summary["verdict"]) == (0, "equivalent")
    assert summary["netlist"]["sha256"] == hashlib.sha256(
        prove.NETLIST.read_bytes()).hexdigest()

    work = tmp_path / proof / "proof"
    request = json.loads((work / "request.json").read_text())
    resolve = lambda path: (work / path).resolve()
    assert [resolve(p) for p in request["gold"]["sources"]] == [
        prove.ROOT / s for s in sources]
    assert request["gold"]["top"] == request["gate"]["top"] == proof
    (used,) = request["gate"]["sources"]
    assert resolve(used) == (work / "netlist_plain.v" if specialized
                             else prove.NETLIST).resolve()
    assert re.search(r"^module %s ?\(" % proof, resolve(used).read_text(), re.M)
    assert request.get("reset") == reset
    assert request.get("fsm_encoding") == (
        os.path.relpath(tmp_path / fsm, work) if fsm else None)
    assert "opaque_cut" not in request

    committed = json.loads((DRIVER.parent / proof / "proof/request.json").read_text())
    for side in ("gold", "gate"):
        assert committed[side]["top"] == proof
    assert committed.get("reset") == reset
    assert committed["gold"]["sources"] == [
        os.path.relpath(prove.ROOT / s, DRIVER.parent / proof / "proof")
        for s in sources]


@pytest.mark.parametrize("proof", ["ctr_drbg", "trng_if", "drbg_top"])
def test_specialized_gate_file_must_be_what_klt_read(monkeypatch, tmp_path, proof):
    fake_elaboration(monkeypatch, _netlist_names())
    count = len(prove.PROOFS[proof]["rtl"])
    report = {"status": "equivalent", "diagnostics": [], "provenance": {"input": {
        "source_hashes": {"gold": [{"sha256": "a" * 64}] * count,
                          "gate": [{"sha256": "b" * 64}]}}}}
    with pytest.raises(SystemExit, match="input changed"):
        run_driver(monkeypatch, tmp_path, [proof], stdout=json.dumps(report))


def test_child_specialization_mismatch_is_rejected():
    text = prove.NETLIST.read_text()
    names = _netlist_names()
    prove.check_child_specializations(text, names)
    for module in ("ctr_drbg", "trng_if"):
        other = dict(names, **{module: "\\$paramod$%s\\%s " % ("0" * 40, module)})
        with pytest.raises(SystemExit, match="do not match|does not match"):
            prove.check_child_specializations(text, other)


@needs_yosys
def test_gold_parameters_must_be_the_instance_parameters(tmp_path):
    prove.check_gold_parameters(PARAMS, tmp_path)
    with pytest.raises(SystemExit, match="parameter defaults"):
        prove.check_gold_parameters([("INST_WORDS", "12"), *PARAMS[1:]], tmp_path)


@needs_yosys
@pytest.mark.parametrize("source, old, new", [
    # An expression default whose leading digits are the instance's value.
    ("trng_if/trng_if", r"(parameter RESEED_WORDS\s*=\s*8)", r"\1 + 1"),
    ("drbg/ctr_drbg", r"(parameter RESEED_WORDS\s*=\s*8)", r"\1 + 1"),
    # An override of the child that is not what drbg_top was given.
    ("drbg/drbg_top", r"(trng_if #\(.*\.RESEED_WORDS\(RESEED_WORDS)", r"\1 + 1"),
])
def test_gold_parameter_mismatch_is_seen_through_expressions(monkeypatch, tmp_path,
                                                             source, old, new):
    for path in prove.SPECIALIZED.values():
        copy = tmp_path / path
        copy.parent.mkdir(parents=True, exist_ok=True)
        text = (prove.ROOT / path).read_text()
        if path == "rtl/%s.v" % source:
            text, count = re.subn(old, new, text)
            assert count == 1
        copy.write_text(text)
    monkeypatch.setattr(prove, "ROOT", tmp_path)
    with pytest.raises(SystemExit, match="parameter defaults"):
        prove.check_gold_parameters(PARAMS, tmp_path)


def test_netlist_replaced_during_preparation_is_not_proven(monkeypatch, tmp_path):
    original = prove.NETLIST.read_text()
    names = _netlist_names()
    gate = prove.plain_names(original, names)
    fake_elaboration(monkeypatch, names)
    for path in ("rtl/crypto_rot_top.v", "rtl/trng_if/trng_if.v"):
        copy = tmp_path / path
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes((prove.ROOT / path).read_bytes())
    monkeypatch.setattr(prove, "ROOT", tmp_path)
    netlist = tmp_path / "netlist.v"
    netlist.write_text(original)

    def replace(params, work):
        netlist.write_text(original + "// replaced\n")
        return names

    monkeypatch.setattr(prove, "specializations", replace)
    monkeypatch.setattr(prove, "NETLIST", netlist)
    report = {"status": "equivalent", "diagnostics": [], "provenance": {"input": {
        "source_hashes": {
            "gold": [{"sha256": hashlib.sha256(
                (prove.ROOT / "rtl/trng_if/trng_if.v").read_bytes()).hexdigest()}],
            "gate": [{"sha256": hashlib.sha256(gate.encode()).hexdigest()}]}}}}
    real = subprocess.run
    monkeypatch.setattr(prove.subprocess, "run", lambda cmd, *a, **k: (
        subprocess.CompletedProcess(cmd, 0, "rev\n", "") if cmd[0] == "git"
        else real(cmd, *a, **k)))
    _, summary = run_driver(monkeypatch, tmp_path, ["trng_if"],
                            stdout=json.dumps(report))
    # The gate file and the netlist hash both come from the validated snapshot.
    assert (tmp_path / "trng_if/proof/netlist_plain.v").read_text() == gate
    assert summary["netlist"]["sha256"] == hashlib.sha256(original.encode()).hexdigest()


def test_control_falls_back_to_a_nor2_where_no_nand2_drives_a_flop():
    text = prove.plain_names(prove.NETLIST.read_text(), _netlist_names())
    mutated, change = prove.mutate(text, "trng_if")
    assert (change["from"], change["to"]) == (
        "sky130_fd_sc_hd__nor2_1", "sky130_fd_sc_hd__nand2_1")
    assert mutated != text
    assert prove.mutate(text, "sha256_core")[1]["from"] == "sky130_fd_sc_hd__nand2_1"


@needs_yosys
def test_yosys_names_every_specialization_under_u_drbg(tmp_path):
    assert prove.specializations(PARAMS, tmp_path) == _netlist_names()

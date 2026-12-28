"""Freshness and specification coverage for the top-level verification report."""

import json
import shutil
import subprocess
from importlib import metadata
from pathlib import Path

import pytest

TOP = Path(__file__).resolve().parent / "rtl/crypto_rot_top"
EXTRA_BENCH_INPUTS = [
    "verification/__init__.py",
    "verification/model/__init__.py",
    "verification/model/sha256.py",
    "verification/vectors/fips197.txt.source.json",
    "verification/vectors/rfc4231.txt.source.json",
]


@pytest.fixture
def fv(monkeypatch):
    # Each core exposes an identically named make_record module. Use the
    # top-level bench's imports, as run.sh does.
    monkeypatch.syspath_prepend(str(TOP))
    import fv_report
    return fv_report


@pytest.fixture
def checkout(fv, monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    setup = "scripts/setup-env.sh"
    for rel in (*fv.freshness_inputs(), setup, fv.repo_rel(fv.REPORT), fv.repo_rel(fv.ENVELOPE)):
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fv.REPO / rel, dest)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    monkeypatch.setattr(fv, "REPO", repo)
    monkeypatch.setattr(fv, "HERE", repo / fv.DIR)
    monkeypatch.setattr(fv, "REPORT", fv.HERE / fv.REPORT.name)
    monkeypatch.setattr(fv, "ENVELOPE", fv.HERE / fv.ENVELOPE.name)
    import record_lib
    monkeypatch.setattr(record_lib, "REPO", repo)
    return repo


def require_pinned_klt(fv):
    try:
        installed = metadata.version("klayout-tools")
    except metadata.PackageNotFoundError:
        installed = None
    if installed != fv.pin("KLT_VERSION"):
        pytest.skip("requires the pinned klayout-tools package")


def test_committed_suite_has_spec_mapping(fv, monkeypatch, tmp_path):
    import make_record

    monkeypatch.setattr(fv, "_check_report", lambda *args: (0, ""))
    (tmp_path / "sim.json").write_bytes(fv.REPORT.read_bytes())
    ok, message, data = make_record.fv_extra_check(tmp_path)
    assert ok, message
    assert make_record.SPEC_ROWS in make_record.INPUTS
    assert make_record.SPEC_ROWS not in fv.freshness_inputs()
    assert "Case 4 fits the 32-byte bus key slot" in data["coverage_table"]
    assert "50-byte HMAC message" in data["coverage_table"]


def test_dirty_spec_blocks_record(fv, checkout):
    import make_record
    import record_lib

    rel = make_record.SPEC_ROWS
    spec = checkout / rel
    spec.parent.mkdir()
    shutil.copyfile(TOP.parents[2] / rel, spec)
    subprocess.run(["git", "add", "-A"], cwd=checkout, check=True)
    subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                    "commit", "-qm", "Baseline"], cwd=checkout, check=True)
    spec.write_bytes(spec.read_bytes() + b"\n")
    with pytest.raises(SystemExit, match=rel):
        record_lib.require_clean_inputs(make_record.INPUTS)


@pytest.mark.parametrize("rel", EXTRA_BENCH_INPUTS)
def test_changed_bench_input_is_stale(fv, checkout, capsys, rel):
    path = checkout / rel
    path.write_bytes(path.read_bytes() + b"\n")
    assert fv.check() == 3
    assert rel in capsys.readouterr().err


def test_missing_envelope_input_is_stale(fv, checkout, capsys):
    envelope = json.loads(fv.ENVELOPE.read_bytes())
    omitted = envelope["inputs"].pop()
    fv.ENVELOPE.write_text(json.dumps(envelope))
    assert fv.check() == 3
    assert f"{omitted['path']}: missing from input list" in capsys.readouterr().err


def test_stale_report_cannot_be_resealed(fv, checkout, capsys):
    require_pinned_klt(fv)
    assert fv.check() == 0
    saved = fv.REPORT.read_bytes()
    request = json.loads((fv.HERE / fv.REQUEST).read_bytes())
    source_index = request["sources"].index("tb_top.v")
    source_field = f"environment.sources[{source_index}].sha256"
    src = fv.HERE / "tb_top.v"
    src.write_bytes(src.read_bytes() + b"\n")
    # Model the previous sync behavior with fresh inputs and an old report.
    envelope = json.loads(fv.ENVELOPE.read_bytes())
    envelope["inputs"] = fv.snapshot()
    fv.ENVELOPE.write_text(json.dumps(envelope))
    resealed = fv.ENVELOPE.read_bytes()
    assert fv.check() == 3
    assert source_field in capsys.readouterr().err
    assert fv.sync(fv.REPORT, fv.snapshot()) == 3
    assert source_field in capsys.readouterr().err
    assert fv.REPORT.read_bytes() == saved
    assert fv.ENVELOPE.read_bytes() == resealed


def test_sync_checks_python_inputs_captured_before_run(fv, checkout, capsys):
    require_pinned_klt(fv)
    before = fv.snapshot()
    rel = "verification/model/sha256.py"
    path = checkout / rel
    path.write_bytes(path.read_bytes() + b"\n")
    assert fv.sync(fv.REPORT, before) == 3
    assert rel in capsys.readouterr().err


@pytest.mark.parametrize("name,pinned", [("KLT_VERSION", "klt"), ("COCOTB_VERSION", "cocotb")])
def test_report_must_match_producer_pins(fv, checkout, capsys, name, pinned):
    setup = checkout / "scripts/setup-env.sh"
    setup.write_text(setup.read_text().replace(f'{name}="{fv.pin(name)}"', f'{name}="99.0.0"'))
    assert fv.check() == 3
    assert f"{pinned} 99.0.0" in capsys.readouterr().err


def test_verify_run_reports_mismatched_engine(fv, monkeypatch, tmp_path):
    monkeypatch.setattr(fv, "_check_report", lambda *args: (0, ""))
    sim = json.loads(fv.REPORT.read_bytes())
    sim["environment"]["engine_version"] = "other"
    (tmp_path / "sim.json").write_text(json.dumps(sim))
    ok, message, data = fv.verify_run(tmp_path)
    assert not ok
    assert "committed report's verdict differs" in message
    assert not data

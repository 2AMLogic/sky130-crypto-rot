"""Selftests for scripts/setup-env.sh's --tools-only split and its CI callers.

scripts/setup-env.sh provisions in four steps: the venv, klt, the
digest-verified pinned yosys and z3, and the sky130A PDK fetch via ciel.
ci.yml's `verify` job runs only the bench subset (scripts/ci-verify.sh),
which never synthesizes, so it calls the provisioner with `--tools-only`
(issue #342): steps 1-3 unchanged -- every install and digest check still
runs -- and step 4 skipped. The no-argument form is what every synthesis
caller uses (ci.yml's `netlist-freshness` job, scripts/cold-start-benches.sh,
a developer), and it must keep fetching *and verifying* the PDK: "accidentally
skipping PDK validation for a synthesis caller" is the regression risk the
issue names, so the workflow is asserted too.

The real provisioner needs PyPI and a PDK download, so these tests run a
scratch copy against a fake .venv: the copy's two digest pins are seeded to
fixture files, pip is a no-op, and ciel records its call and lays down a tree
that names the revision it was given (or another one, on request). The
yosys.wasm digest is not faked: the copy's python3 answers the one script
step 3 feeds it -- flow/common/yowasp_digest.py, the reader every record
generator hashes the same module with (issue #356) -- by running the REAL
reader, under the test's own interpreter with -S, against a fixture
yowasp_yosys package on PYTHONPATH, so the provisioner's pass/fail decisions
are exercised against what that reader actually measures. The PDK root is
always inside the scratch directory, so nothing here can touch a real ~/.ciel.
Standard library plus pytest only; Linux `sha256sum`, as the script itself
needs for z3.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "setup-env.sh"
READER = REPO / "flow" / "common" / "yowasp_digest.py"
CI_YML = (REPO / ".github" / "workflows" / "ci.yml").read_text()

DIGEST_PIN = re.compile(r'^(YOWASP_YOSYS_WASM_SHA256|Z3_BIN_SHA256)="([0-9a-f]{64})"$', re.M)
PDK_REVISION = re.compile(r'^CIEL_SKY130_VERSION="([0-9a-f]+)"$', re.M)

# Larger than the reader's 1 MiB chunk, so the digest it measures here is a
# multi-chunk one. verification/test_record_lib.py hashes the same bytes.
WASM_BYTES = bytes(range(256)) * 6000

PYTHON_SHIM = """\
#!/bin/sh
case "$1" in
  -c)  echo "${{SETUP_TEST_VENV_VERSION:-3.13}}" ;;
  -m)  [ "$2" = klayout_tools.cli ] && echo "klt 0.9.2"; exit 0 ;;
  *yowasp_digest.py)  exec "{python}" -S "$1" ;;
esac
"""

CIEL_SHIM = """\
#!/bin/sh
echo "$*" >> "$SETUP_TEST_CEIL_LOG"
for a in "$@"; do
  [ "$prev" = "--pdk-root" ] && root="$a"
  rev="$a"; prev="$a"
done
mkdir -p "$root/sky130A/libs.ref/sky130_fd_pr" "$root/sky130A/libs.ref/sky130_fd_sc_hd"
echo "open_pdks ${SETUP_TEST_SOURCES_REVISION:-$rev}" > "$root/sky130A/SOURCES"
"""


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provision(tmp_path: Path, *args: str, corrupt: str | None = None,
              sources_revision: str | None = None, yowasp: str = "installed"):
    """Run a scratch copy of setup-env.sh over a fake .venv.

    Returns (CompletedProcess, pdk_root, ciel_log). `corrupt` seeds that
    digest pin to a value no fixture hashes to; `sources_revision` makes the
    fake ciel's SOURCES name another open_pdks commit than the one it was
    asked for; `yowasp` is the state of the fixture package the digest reader
    finds -- "installed", "no-wasm" (a package that ships no module) or
    "not-installed".
    """
    root = tmp_path / "repo"
    bin_dir = root / ".venv" / "bin"
    (root / "scripts").mkdir(parents=True)
    (root / "flow/common").mkdir(parents=True)
    (root / "flow/common" / READER.name).write_bytes(READER.read_bytes())
    bin_dir.mkdir(parents=True)
    z3 = bin_dir / "z3"
    z3.write_bytes(b"not an SMT solver\n")
    seeds = {"YOWASP_YOSYS_WASM_SHA256": hashlib.sha256(WASM_BYTES).hexdigest(),
             "Z3_BIN_SHA256": _sha(z3)}
    if corrupt is not None:
        seeds[corrupt] = "0" * 64
    text = DIGEST_PIN.sub(
        lambda m: f'{m.group(1)}="{seeds.get(m.group(1), m.group(2))}"',
        SCRIPT.read_text(),
    )
    (root / "scripts" / "setup-env.sh").write_text(text)
    for name, body in (("python3", PYTHON_SHIM.format(python=sys.executable)),
                       ("pip", "#!/bin/sh\nexit 0\n"), ("ciel", CIEL_SHIM)):
        shim = bin_dir / name
        shim.write_text(body)
        shim.chmod(0o755)
    site = tmp_path / "site"
    if yowasp != "not-installed":
        (site / "yowasp_yosys").mkdir(parents=True)
        (site / "yowasp_yosys" / "__init__.py").write_text("")
        if yowasp == "installed":
            (site / "yowasp_yosys" / "yosys.wasm").write_bytes(WASM_BYTES)
    pdk_root, ciel_log = tmp_path / "pdk", tmp_path / "ciel.log"
    env = {
        **os.environ,
        "PDK_ROOT": str(pdk_root),
        "PYTHONPATH": str(site),
        "SETUP_TEST_CEIL_LOG": str(ciel_log),
    }
    if sources_revision is not None:
        env["SETUP_TEST_SOURCES_REVISION"] = sources_revision
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "setup-env.sh"), *args],
        env=env, capture_output=True, text=True,
    )
    return proc, pdk_root, ciel_log


def test_existing_venv_must_also_support_pinned_klt(tmp_path, monkeypatch):
    monkeypatch.setenv("SETUP_TEST_VENV_VERSION", "3.10")
    proc, _, _ = provision(tmp_path, "--tools-only")
    assert proc.returncode == 1
    assert ".venv/bin/python3 must run Python 3.11 to 3.13" in proc.stdout
    assert "== 2/4" not in proc.stdout


def test_tools_only_provisions_the_venv_tools_and_no_pdk(tmp_path):
    proc, pdk_root, ciel_log = provision(tmp_path, "--tools-only")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"yosys.wasm: sha256:{hashlib.sha256(WASM_BYTES).hexdigest()} (matches pin)" in proc.stdout
    assert "z3: " in proc.stdout and "matches pin" in proc.stdout
    assert "no PDK: --tools-only" in proc.stdout
    assert not ciel_log.exists()
    assert not (pdk_root / "sky130A").exists()


def test_wasm_digest_is_read_by_the_shared_reader_only():
    """Issue #356: no second probe. The heredoc and its tab-delimited status
    parsing are gone; the one reader every record generator uses is run instead."""
    text = SCRIPT.read_text()
    assert "flow/common/yowasp_digest.py" in text
    assert "import yowasp_yosys" not in text
    assert "<<'PY'" not in text
    assert "WASM_INFO" not in text


def test_no_arguments_fetches_the_pinned_pdk(tmp_path):
    proc, pdk_root, ciel_log = provision(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    revision = PDK_REVISION.search(SCRIPT.read_text()).group(1)
    assert (pdk_root / "sky130A" / "SOURCES").read_text().strip() == f"open_pdks {revision}"
    calls = ciel_log.read_text().splitlines()
    assert len(calls) == 1
    assert calls[0] == (
        f"enable --pdk-root {pdk_root} --pdk-family sky130"
        f" -l sky130_fd_pr -l sky130_fd_sc_hd {revision}"
    )
    assert "sky130A ready under" in proc.stdout


def test_no_arguments_refuses_a_pdk_tree_at_another_revision(tmp_path):
    proc, pdk_root, _ = provision(tmp_path, sources_revision="0" * 40)
    assert proc.returncode == 1
    assert "PDK revision mismatch" in proc.stdout
    assert "sky130A ready" not in proc.stdout


@pytest.mark.parametrize("pin, refusal", [
    ("YOWASP_YOSYS_WASM_SHA256", "pinned Yosys/ABC build identity does NOT match"),
    ("Z3_BIN_SHA256", "pinned z3 binary identity does NOT match"),
])
def test_tools_only_keeps_every_digest_check(tmp_path, pin, refusal):
    proc, pdk_root, _ = provision(tmp_path, "--tools-only", corrupt=pin)
    assert proc.returncode == 1
    assert refusal in proc.stdout
    assert not (pdk_root / "sky130A").exists()


def test_mismatched_wasm_pin_is_rejected_naming_both_digests(tmp_path):
    """The pin comparison survives the shared reader: what the reader measured,
    as the reader reports it, is named beside the pin it fails."""
    proc, pdk_root, _ = provision(tmp_path, "--tools-only", corrupt="YOWASP_YOSYS_WASM_SHA256")
    assert proc.returncode == 1
    assert "pinned Yosys/ABC build identity does NOT match" in proc.stdout
    assert f"  expected: sha256:{'0' * 64}\n" in proc.stdout
    assert f"  actual:   sha256:{hashlib.sha256(WASM_BYTES).hexdigest()}\n" in proc.stdout
    assert "Do NOT mint evidence records" in proc.stdout
    assert "(matches pin)" not in proc.stdout
    assert not (pdk_root / "sky130A").exists()


@pytest.mark.parametrize("yowasp, reason", [
    ("no-wasm", "no yosys.wasm at"),
    ("not-installed", "yowasp_yosys is not installed for"),
])
def test_unmeasurable_wasm_stops_the_provision(tmp_path, yowasp, reason):
    """Issue #356: a read that fails is a failure, never a digest. The reader's
    own reason is the FATAL detail, as one line -- no traceback -- and nothing
    after step 3 runs: no z3 pin check, no PDK fetch."""
    proc, pdk_root, ciel_log = provision(tmp_path, "--tools-only", yowasp=yowasp)
    assert proc.returncode == 1
    assert "FATAL: could not measure the installed YoWASP Yosys WebAssembly module." in proc.stdout
    detail = [line for line in proc.stdout.splitlines() if line.startswith("  detail: ")]
    assert len(detail) == 1 and reason in detail[0], proc.stdout
    assert "remove" in proc.stdout and "re-run this script" in proc.stdout
    assert "does NOT match" not in proc.stdout
    assert "Traceback" not in proc.stdout + proc.stderr
    assert "z3:" not in proc.stdout
    assert not ciel_log.exists()
    assert not (pdk_root / "sky130A").exists()


def _job(name: str) -> str:
    """The body of one job in ci.yml, up to the next line indented two spaces."""
    m = re.search(rf"^  {re.escape(name)}:\s*$(.*?)(?=^  \S|\Z)", CI_YML, re.S | re.M)
    assert m, f"ci.yml has no job '{name}'"
    return m.group(1)


def test_verify_job_restores_no_pdk_and_provisions_the_tools_only():
    verify = _job("verify")
    assert "actions/cache" not in verify
    assert re.search(r"^\s*run: \./scripts/setup-env\.sh --tools-only\s*$", verify, re.M)


def test_netlist_freshness_job_keeps_the_full_provisioner():
    freshness = _job("netlist-freshness")
    assert "actions/cache@v4" in freshness
    assert re.search(r"^\s*run: \./scripts/setup-env\.sh\s*$", freshness, re.M)


PYTHON_VERSION = re.compile(r'^\s*python-version:\s*"([0-9.]+)"\s*$', re.M)


def _select_interpreter(tmp_path: Path, version: str):
    """Run setup-env.sh's interpreter choice alone, with one fake `python3`
    that reports `version` as the only interpreter on PATH."""
    text = SCRIPT.read_text()
    start = text.index("supported_python() {")
    end = text.index("\n", text.index('echo "python3: ', start)) + 1
    (tmp_path / "select.sh").write_text(text[start:end])
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "python3"
    fake.write_text(f'#!/bin/sh\nif [ "$1" = --version ]; then echo "Python {version}.0"; '
                    f'else echo "{version}"; fi\n')
    fake.chmod(0o755)
    return subprocess.run(
        [shutil.which("bash"), str(tmp_path / "select.sh")],
        env={"PATH": str(bin_dir), "COCOTB_VERSION": "C", "KLT_VERSION": "K"},
        capture_output=True, text=True,
    )


@pytest.mark.parametrize("version, accepted", [
    ("3.10", False), ("3.11", True), ("3.13", True), ("3.14", False), ("unknown", False),
])
def test_the_interpreter_choice_is_bounded_by_both_pins(tmp_path, version, accepted):
    """cocotb refuses to build above 3.13 and the pinned klayout-tools needs
    3.11 or later. An interpreter outside that range is refused here, with
    both reasons, rather than by pip in the next step."""
    proc = _select_interpreter(tmp_path, version)
    assert proc.stderr == ""
    if accepted:
        assert proc.returncode == 0, proc.stdout
        assert proc.stdout.startswith(f"python3: Python {version}.0 (")
    else:
        assert proc.returncode == 1, proc.stdout
        assert proc.stdout.startswith("FATAL: no Python 3.11 to 3.13 interpreter found")
        assert "klayout-tools K" in proc.stdout and "cocotb C" in proc.stdout


@pytest.mark.parametrize("workflow", ["ci.yml", "signoff.yml"])
def test_every_workflow_interpreter_is_one_the_provisioner_accepts(tmp_path, workflow):
    """A job that installs the pinned klt on an interpreter the pin no longer
    supports fails at `pip install`, before any check runs: the signoff job
    did on Python 3.10 once the pin needed 3.11. Every interpreter a
    workflow names is one setup-env.sh's own choice accepts."""
    text = (REPO / ".github" / "workflows" / workflow).read_text()
    versions = sorted(set(PYTHON_VERSION.findall(text)))
    assert versions, f"{workflow} names no python-version"
    for index, version in enumerate(versions):
        scratch = tmp_path / str(index)
        scratch.mkdir()
        proc = _select_interpreter(scratch, version)
        assert proc.returncode == 0, f"{workflow} uses Python {version}: {proc.stdout}"

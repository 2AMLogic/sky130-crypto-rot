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
fixture files, its python3 answers the one heredoc the script feeds it, pip is
a no-op, and ciel records its call and lays down a tree that names the
revision it was given (or another one, on request). The PDK root is always
inside the scratch directory, so nothing here can touch a real ~/.ciel.
Standard library plus pytest only; Linux `sha256sum`, as the script itself
needs.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "setup-env.sh"
CI_YML = (REPO / ".github" / "workflows" / "ci.yml").read_text()

DIGEST_PIN = re.compile(r'^(YOWASP_YOSYS_WASM_SHA256|Z3_BIN_SHA256)="([0-9a-f]{64})"$', re.M)
PDK_REVISION = re.compile(r'^CIEL_SKY130_VERSION="([0-9a-f]+)"$', re.M)

PYTHON_SHIM = """\
#!/bin/sh
case "$1" in
  -)  cat >/dev/null
      printf 'OK\\t%s\\t%s\\n' "$SETUP_TEST_WASM" \\
          "$(sha256sum "$SETUP_TEST_WASM" | cut -d' ' -f1)" ;;
  -m)  [ "$2" = klayout_tools.cli ] && echo "klt 0.9.2"; exit 0 ;;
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
              sources_revision: str | None = None):
    """Run a scratch copy of setup-env.sh over a fake .venv.

    Returns (CompletedProcess, pdk_root, ciel_log). `corrupt` seeds that
    digest pin to a value no fixture hashes to; `sources_revision` makes the
    fake ciel's SOURCES name another open_pdks commit than the one it was
    asked for.
    """
    root = tmp_path / "repo"
    bin_dir = root / ".venv" / "bin"
    (root / "scripts").mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    wasm, z3 = tmp_path / "yosys.wasm", bin_dir / "z3"
    wasm.write_bytes(b"not a WebAssembly module\n")
    z3.write_bytes(b"not an SMT solver\n")
    seeds = {"YOWASP_YOSYS_WASM_SHA256": _sha(wasm), "Z3_BIN_SHA256": _sha(z3)}
    if corrupt is not None:
        seeds[corrupt] = "0" * 64
    text = DIGEST_PIN.sub(
        lambda m: f'{m.group(1)}="{seeds.get(m.group(1), m.group(2))}"',
        SCRIPT.read_text(),
    )
    (root / "scripts" / "setup-env.sh").write_text(text)
    for name, body in (("python3", PYTHON_SHIM), ("pip", "#!/bin/sh\nexit 0\n"),
                       ("ciel", CIEL_SHIM)):
        shim = bin_dir / name
        shim.write_text(body)
        shim.chmod(0o755)
    pdk_root, ciel_log = tmp_path / "pdk", tmp_path / "ciel.log"
    env = {
        **os.environ,
        "PDK_ROOT": str(pdk_root),
        "SETUP_TEST_WASM": str(wasm),
        "SETUP_TEST_CEIL_LOG": str(ciel_log),
    }
    if sources_revision is not None:
        env["SETUP_TEST_SOURCES_REVISION"] = sources_revision
    proc = subprocess.run(
        ["bash", str(root / "scripts" / "setup-env.sh"), f"--pdk-root={pdk_root}", *args],
        env=env, capture_output=True, text=True,
    )
    return proc, pdk_root, ciel_log


def test_tools_only_provisions_the_venv_tools_and_no_pdk(tmp_path):
    proc, pdk_root, ciel_log = provision(tmp_path, "--tools-only")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "yosys.wasm: sha256:" in proc.stdout and "(matches pin)" in proc.stdout
    assert "z3: " in proc.stdout and "matches pin" in proc.stdout
    assert "no PDK: --tools-only" in proc.stdout
    assert not ciel_log.exists()
    assert not (pdk_root / "sky130A").exists()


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

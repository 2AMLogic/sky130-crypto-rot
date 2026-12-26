"""Exercise the cold-start scheduler without the PDK or simulators."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = "scripts/cold-start-benches.sh"
CORES = ("aes", "drbg", "hmac", "keyladder", "crypto_rot_top", "trng_if")
SHA_CALLS = ["sha256 --million-a", "sha256 --negative-control"]
REMAINING_CALLS = [call for core in CORES for call in (core, f"{core} --negative-control")] + ["formal"]


def executable(root: Path, path: str, content: str) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content)
    file.chmod(0o755)


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    (tmp_path / "scripts").mkdir()
    shutil.copy2(ROOT / SCRIPT_PATH, tmp_path / SCRIPT_PATH)
    for path in ("scripts/setup-env.sh", ".venv/bin/python"):
        executable(tmp_path, path, "#!/bin/sh\nexit 0\n")
    for core in (*CORES, "sha256", "formal"):
        path = "verification/formal/run.sh" if core == "formal" else f"verification/rtl/{core}/run.sh"
        executable(tmp_path, path, f'''#!/bin/sh
call="{core}${{*:+ $*}}"
printf '%s\\n' "$call" >> "$BENCH_LOG"
case "$call" in
    "sha256 --million-a"|aes)
        if [ -n "${{BENCH_RELEASE:-}}" ]; then
            attempts=0
            while [ ! -e "$BENCH_RELEASE" ]; do
                [ "$attempts" -lt 200 ] || exit 1
                attempts=$((attempts + 1))
                sleep 0.1
            done
        fi
        ;;
esac
[ "$call" != "$BENCH_FAIL" ]
''')
    return tmp_path


def run_scheduler(checkout: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(checkout / SCRIPT_PATH)], env=env, capture_output=True, text=True, timeout=10,
    )


@pytest.mark.parametrize("failed", ("", "sha256 --million-a", "aes"))
def test_cold_start_waits_for_both_groups(checkout: Path, failed: str) -> None:
    """Each suite runs its controls and either group's failure fails the run."""
    log = checkout / "calls.log"
    result = run_scheduler(checkout, {**os.environ, "BENCH_LOG": str(log), "BENCH_FAIL": failed})
    calls = log.read_text().splitlines()
    sha = [call for call in calls if call.startswith("sha256")]
    remaining = [call for call in calls if not call.startswith("sha256")]
    assert sha == (SHA_CALLS[:1] if failed.startswith("sha256") else SHA_CALLS)
    assert remaining == (REMAINING_CALLS[:1] if failed == "aes" else REMAINING_CALLS)
    assert result.returncode == (1 if failed else 0), result.stderr


def test_attestation_timeout_stops_dispatch(checkout: Path) -> None:
    """Once klt times out, only already-running benches can finish."""
    source = json.loads((ROOT / "manifests/inventories/item-9.json").read_text())
    pinned = source["pins"]["tools"]["klayout-tools"]
    local_klt = ROOT / ".venv/bin/klt"
    klt = str(local_klt) if local_klt.is_file() else shutil.which("klt")
    if not klt:
        pytest.skip(f"requires pinned klt {pinned}")
    version = subprocess.check_output([klt, "--version"], text=True, timeout=10).strip()
    if version != f"klt {pinned}":
        pytest.skip(f"requires pinned klt {pinned}, found {version}")

    inventory = {
        **source,
        "testbenches": [SCRIPT_PATH],
        "cold_start": {**source["cold_start"], "timeout_s": 2},
    }
    (checkout / "item-9.json").write_text(json.dumps(inventory))
    subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
    original_log = checkout / "timed-out-calls.log"
    retry_log = checkout / "retry-calls.log"
    release = checkout / "release"
    retry_env = {**os.environ, "BENCH_LOG": str(retry_log), "BENCH_FAIL": ""}
    active = ["aes", "sha256 --million-a"]
    try:
        result = subprocess.run(
            [klt, "signoff", "--attest", "9", "--inventory", "item-9.json", "--format", "json"],
            cwd=checkout, env={**retry_env, "BENCH_LOG": str(original_log), "BENCH_RELEASE": str(release)},
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 3, result.stdout + result.stderr
        envelope = json.loads(result.stdout)
        cold_start = next(check for check in envelope["attestation"]["checks"] if check["role"] == "cold_start")
        assert cold_start["error"] == "timeout"
        assert sorted(original_log.read_text().splitlines()) == active

        retry = run_scheduler(checkout, retry_env)
        assert retry.returncode != 0 and "still running" in retry.stderr
        assert not retry_log.exists()
    finally:
        release.touch()

    # Retry as soon as the two active benches release the checkout.
    deadline = time.monotonic() + 5
    while True:
        retry = run_scheduler(checkout, retry_env)
        if retry.returncode == 0:
            break
        assert "still running" in retry.stderr and time.monotonic() < deadline, retry.stderr
        time.sleep(0.05)
    assert sorted(original_log.read_text().splitlines()) == active
    assert sorted(retry_log.read_text().splitlines()) == sorted(SHA_CALLS + REMAINING_CALLS)

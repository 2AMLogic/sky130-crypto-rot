"""Exercise the cold-start scheduler without the PDK or simulators."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/cold-start-benches.sh"
CORES = ("aes", "drbg", "hmac", "keyladder", "crypto_rot_top", "trng_if")


def executable(root: Path, path: str, content: str) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content)
    file.chmod(0o755)


@pytest.mark.parametrize("failed", ("", "sha256 --million-a", "aes"))
def test_cold_start_waits_for_both_groups(tmp_path: Path, failed: str) -> None:
    """Each suite runs its controls and either group's failure fails the run."""
    (tmp_path / "scripts").mkdir()
    shutil.copy2(SCRIPT, tmp_path / "scripts/cold-start-benches.sh")
    for path in ("scripts/setup-env.sh", ".venv/bin/python"):
        executable(tmp_path, path, "#!/bin/sh\nexit 0\n")
    for core in (*CORES, "sha256", "formal"):
        path = "verification/formal/run.sh" if core == "formal" else f"verification/rtl/{core}/run.sh"
        executable(tmp_path, path, f'''#!/bin/sh
call="{core}${{*:+ $*}}"
printf '%s\\n' "$call" >> "$BENCH_LOG"
[ "$call" != "$BENCH_FAIL" ]
''')

    log = tmp_path / "calls.log"
    result = subprocess.run(
        ["bash", str(tmp_path / "scripts/cold-start-benches.sh")],
        env={**os.environ, "BENCH_LOG": str(log), "BENCH_FAIL": failed},
        capture_output=True, text=True, check=False, timeout=10,
    )
    calls = log.read_text().splitlines()
    sha = [call for call in calls if call.startswith("sha256")]
    remaining = [call for call in calls if not call.startswith("sha256")]
    assert sha == (["sha256 --million-a"] if failed.startswith("sha256") else
                   ["sha256 --million-a", "sha256 --negative-control"])
    expected_remaining = [call for core in CORES for call in (core, f"{core} --negative-control")]
    assert remaining == (["aes"] if failed == "aes" else [*expected_remaining, "formal"])
    assert result.returncode == (1 if failed else 0), result.stderr

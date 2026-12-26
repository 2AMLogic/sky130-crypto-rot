"""The item 9 signer kills the cold-start command PID when it times out."""

import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest


DRIVER = Path(__file__).resolve().parents[1] / "scripts/cold-start-benches.sh"
CORES = ("sha256", "aes", "drbg", "hmac", "keyladder", "crypto_rot_top", "trng_if")


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    def executable(path, script):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/usr/bin/env bash\n" + script)
        path.chmod(0o755)

    driver = tmp_path / "scripts" / DRIVER.name
    executable(driver.parent / "setup-env.sh", "exit 0\n")
    shutil.copy2(DRIVER, driver)
    executable(tmp_path / ".venv/bin/python", "exit 0\n")
    # A killed shell cannot execute its EXIT trap. Keep the scratch dir in
    # the fixture so pytest also owns it on the timeout path.
    executable(tmp_path / "bin/mktemp", 'exec "$REAL_MKTEMP" -d "$PWD/tmp.XXXXXX"\n')
    monkeypatch.setenv("REAL_MKTEMP", shutil.which("mktemp"))
    monkeypatch.setenv("PATH", str(tmp_path / "bin") + os.pathsep + os.environ["PATH"])

    commands = [f"rtl/{core}" for core in CORES] + ["formal"]
    for command in commands:
        executable(
            tmp_path / "verification" / command / "run.sh",
            'echo "$0 ${1-}" >> calls\n'
            'if [[ -n ${BENCH_FD-} ]]; then\n'
            '  printf x >&"$BENCH_FD"\n'
            '  cat <&"$BENCH_FD" >/dev/null\n'
            'fi\n'
            '[[ "$0" != "${FAIL_BENCH-}" ]]\n',
        )
    return driver


def test_timeout_stops_dispatch(checkout, tmp_path):
    # A socket byte marks entry to a bench. The bench stays there until EOF,
    # so both the kill and the check for surviving workers are synchronized.
    monitor, benches = socket.socketpair()
    with monitor, benches:
        monitor.settimeout(10)
        env = {**os.environ, "BENCH_FD": str(benches.fileno())}
        with subprocess.Popen([checkout], env=env, pass_fds=(benches.fileno(),)) as driver:
            benches.close()
            try:
                assert monitor.recv(1) == b"x"
            finally:
                driver.kill()
                driver.wait(timeout=10)
                calls_at_timeout = (tmp_path / "calls").read_text()
                monitor.shutdown(socket.SHUT_WR)
            # Each surviving worker inherits the descriptor until it exits.
            while monitor.recv(1024):
                pass
    assert (tmp_path / "calls").read_text() == calls_at_timeout


def test_dispatch_runs_each_bench_and_propagates_failure(checkout, tmp_path, monkeypatch):
    expected = []
    for core in CORES:
        bench = f"./verification/rtl/{core}/run.sh"
        expected.extend([bench + (" --million-a" if core == "sha256" else ""),
                         bench + " --negative-control"])
    expected.append("./verification/formal/run.sh")

    subprocess.run([checkout], check=True)
    calls = tmp_path / "calls"
    assert [c.rstrip() for c in calls.read_text().splitlines()] == expected

    calls.unlink()
    monkeypatch.setenv("FAIL_BENCH", "./verification/rtl/aes/run.sh")
    assert subprocess.run([checkout]).returncode != 0
    assert [c.rstrip() for c in calls.read_text().splitlines()] == expected[:3]

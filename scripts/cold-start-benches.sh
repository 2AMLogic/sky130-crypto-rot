#!/usr/bin/env bash
#
# scripts/cold-start-benches.sh -- the T1 item 9 cold-start command: from a clean
# checkout, provision the pinned environment and run every testbench that backs a
# result in verification/records/, except the one named below.
#
#   ./scripts/cold-start-benches.sh
#
# Exit 0 only if every step exits 0. Each RTL run.sh exits 0 only if its simulation
# passed and synthesis is ok; each --negative-control run exits 0 only if the bench
# CAUGHT the injected fault, so a control is a control, not a pass claim.
# verification/formal/run.sh exits 0 only if every SymbiYosys task met its
# expectation, which for its reach_*/neg_* tasks means FAILING.
#
# Records this covers: sha256-core-sim-synth, aes-core-sim-synth, drbg-sim-synth,
# hmac-sha256-sim-synth, keyladder-sim-synth, crypto-rot-top-sim, trng-if-sim, and the RTL half of
# drbg-trng-formal.
#
# Records this does NOT cover, and why:
#   * keyladder-formal -- verification/formal/keyladder/run.sh. Its bounded
#     module-boundary P-1 runs are allowed 1500 s each (P1_TIMEOUT_S), which
#     exceeds the 1800 s `klt signoff --attest` allows one command. Run that
#     bench by hand; its header gives the command.
#   * drbg-trng-formal's netlist half -- `./verification/formal/run.sh
#     --netlist` (issue #177). The netlist tasks synthesize six klt netlists
#     (clean + four mutants + trng_if, needing the sky130A liberty at
#     tt_025C_1v80) and then prove P-7/P-8/P-9 on the mapped design; their
#     per-task solver cap is 1500 s, sized for a manual run, so the sum does
#     not fit the 1800 s single-command limit beside the rest of this script.
#     Run it by hand; run.sh's header gives the command.
#   * smoke-synthesis-sim -- retired. Its bench (flow/smoke/) is no longer in
#     the tree, so the record is history, not a reproducible claim.
#   * independent-rerun -- not a bench of its own: re-runs of the flows above.
#
# Prerequisite beyond ./scripts/setup-env.sh: the trng_if bench fetches the
# sibling's RTL at its pinned commit with `gh api`
# (verification/rtl/trng_if/fetch_trng.sh), so a GitHub credential must be in the
# environment (`gh auth login`, or GH_TOKEN) for this script to run start to
# finish. Without one, run `verification/rtl/trng_if/run.sh --skip-real` by hand
# instead; the stub benches still run, and the real-sibling half of the
# trng-if-sim record is then not covered.
#
# The SHA-256 million-`a` bench dominates wall time. It runs alongside the
# other cores, which use separate build directories.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

# Keep the lock on an inherited descriptor. If klt kills this shell on a
# timeout, a running bench still holds the lock until it finishes using
# the checkout. Keep the lock file in place so retries open the same inode.
mkdir -p flow/build
exec 9>>flow/build/cold-start.lock
python3 - <<'PY'
import fcntl

try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit("cold-start benches are still running in this checkout")
PY

# klayout-tools#5780: yosys's abc pass deadlocks when the temp path is long
# (yosys-abc's readline wraps the echoed `source' line and the protocol never
# completes, and klt kills yosys at its 300 s watchdog). The ambient TMPDIR can
# be long enough to trip that, and every synth step below goes through klt, so
# run the whole cold start with a short temp directory.
COLD_TMP="$(mktemp -d /tmp/coldstartXXXXXX)"
export TMPDIR="${COLD_TMP}"
# Remove the pinned short temp dir on the way out, error paths included
# (issue #207; set -euo pipefail makes the EXIT trap cover them).
trap 'rm -rf "${COLD_TMP}"' EXIT

./scripts/setup-env.sh
# pytest for the model and reuse checks; the same package CI installs.
.venv/bin/python -m pip install --quiet pytest

.venv/bin/python -m pytest verification/model
.venv/bin/python verification/check_reuse.py
.venv/bin/python -m pytest verification/test_check_reuse.py

# Run only a single command in the background. The main shell dispatches
# every other bench, so a klt timeout cannot leave a worker dispatching more.
run_remaining_benches() {
  for core in aes drbg hmac keyladder crypto_rot_top trng_if; do
    ./verification/rtl/${core}/run.sh || return
    ./verification/rtl/${core}/run.sh --negative-control || return
  done
  ./verification/formal/run.sh
}

./verification/rtl/sha256/run.sh --million-a >"${COLD_TMP}/sha256.log" 2>&1 &
SHA_PID=$!

# Drain the SHA-256 bench before cleanup, including when a foreground bench
# fails. Its control runs after the positive bench has released its outputs.
REMAINING_RC=0
run_remaining_benches >"${COLD_TMP}/remaining.log" 2>&1 || REMAINING_RC=$?
SHA_RC=0
wait "${SHA_PID}" || SHA_RC=$?
if [ "${SHA_RC}" -eq 0 ]; then
  ./verification/rtl/sha256/run.sh --negative-control >>"${COLD_TMP}/sha256.log" 2>&1 || SHA_RC=$?
fi
if [ "${SHA_RC}" -eq 0 ]; then cat "${COLD_TMP}/sha256.log"; fi
if [ "${REMAINING_RC}" -eq 0 ]; then cat "${COLD_TMP}/remaining.log"; fi
if [ "${SHA_RC}" -ne 0 ]; then cat "${COLD_TMP}/sha256.log"; fi
if [ "${REMAINING_RC}" -ne 0 ]; then cat "${COLD_TMP}/remaining.log"; fi
if [ "${SHA_RC}" -ne 0 ] || [ "${REMAINING_RC}" -ne 0 ]; then
  echo "RESULT: cold-start failure (SHA-256=${SHA_RC}, remaining=${REMAINING_RC})" >&2
  exit 1
fi

#!/usr/bin/env bash
#
# verification/formal/engine_release/run.sh -- P-4 on rtl/crypto_rot_top.v
# (issue #445), RTL only (the spec marks P-4 R): engine results reach the bus
# only through the valid result windows, and only from a slot whose use-mask
# permits the engine.
#
#   ./scripts/setup-env.sh --tools-only           # once: .venv (pinned yosys, sby, z3)
#   ./verification/formal/engine_release/run.sh            # run everything, print the verdict
#   ./verification/formal/engine_release/run.sh --record   # same, then write a record under
#                                                     # verification/records/engine-release-formal/records/
#
# Exit 0 only if every task meets its expectation (make_record.py's EXPECT
# table): proofs and covers PASS, every negative control FAILS with a
# counterexample on the property it is the control for, and the observed state
# list is complete. Solver runs are single-threaded, two at a time.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
STAGE="${REPO_ROOT}/flow/build/formal/engine_release"

CHECK_ONLY="--check-only"
for arg in "$@"; do
  case "${arg}" in
    --record) CHECK_ONLY="" ;;
    *) echo "unknown option: ${arg}" >&2; exit 2 ;;
  esac
done

for tool in sby yosys yosys-smtbmc z3; do
  if [ ! -x "${REPO_ROOT}/.venv/bin/${tool}" ]; then
    echo "error: ${REPO_ROOT}/.venv/bin/${tool} missing; run ./scripts/setup-env.sh --tools-only first." >&2
    exit 2
  fi
done
# The venv's bin/ must lead $PATH so the pinned yosys, sby and z3 run, not host ones.
export PATH="${REPO_ROOT}/.venv/bin:${PATH}"

rm -rf "${STAGE}"
python3 "${HERE}/gen.py" --stage "${STAGE}"
cd "${STAGE}"

echo "== state list: every flip-flop of the block is compared by statement 2 =="
yosys -q -p "read_verilog -formal -sv -DP4_NO_PROPS top_f.v keyladder_f.v aes_abstract.v hmac_abstract.v drbg_abstract.v; \
  prep -flatten -top crypto_rot_top; write_json design.json" > state.yosys.log 2>&1 \
  || { cat state.yosys.log >&2; exit 1; }
python3 "${HERE}/gen.py" --check-state design.json | tee state.txt

# Give each concurrent sby task its own work directory and status database.
tasks="$(sby -f p4.sby --dumptasks)"
long="cover_aes cover_hmac"
printf '%s\n' ${long} $(printf '%s\n' ${tasks} | grep -vxE 'cover_aes|cover_hmac') \
  | xargs -P 2 -I{} sh -c 'sby -f -d p4_{} p4.sby {} > {}.out 2>&1; grep -E "DONE \(" {}.out | tail -1 || echo "{}: sby did not finish"'

# A misspelt or hierarchical name becomes a free implicit wire in Yosys, which
# would silently weaken (or break) a property. Refuse any.
if grep -il "implicitly declared" state.yosys.log p4_*/logfile.txt; then
  echo "error: implicitly declared identifiers (see the files above)" >&2
  exit 1
fi

cd "${REPO_ROOT}"
# ${CHECK_ONLY} is deliberately unquoted: it is empty or the single flag.
python3 "${HERE}/make_record.py" --stage "${STAGE}" ${CHECK_ONLY}

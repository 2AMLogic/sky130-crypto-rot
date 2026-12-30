#!/usr/bin/env bash
#
# verification/formal/bus_isolation/run.sh -- P-1 at the bus of
# rtl/crypto_rot_top.v (issue #488), RTL only: two copies with different key
# values and the same bus accesses show the same dat_o / ack_o / err_o / irq_o,
# except dat_o on the result windows.
#
#   ./scripts/setup-env.sh --tools-only                     # once: .venv
#   ./verification/formal/bus_isolation/run.sh              # run everything, print the verdict
#   ./verification/formal/bus_isolation/run.sh --record     # same, then write a record under
#                                                  # verification/records/bus-isolation-formal/records/
#
# Exit 0 only if every task meets its expectation (make_record.py's EXPECT
# table) and the state list is complete. Solver runs are single-threaded, two at
# a time.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
STAGE="${REPO_ROOT}/flow/build/formal/bus_isolation"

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

echo "== state list: every flip-flop is compared, or is a slot bit =="
yosys -q -p "read_verilog -formal -sv top_f.v keyladder_f.v aes_abstract.v hmac_abstract.v drbg_abstract.v; \
  prep -flatten -top crypto_rot_top; write_json design.json" > state.yosys.log 2>&1 \
  || { cat state.yosys.log >&2; exit 1; }
python3 "${HERE}/gen.py" --check-state design.json | tee state.txt

# Without -d, sby puts every task's status database in p1/status.sqlite.
# Give each worker its own database in the work directory make_record.py reads.
tasks="$(sby -f p1.sby --dumptasks)"
xargs -n 1 -P 2 bash -c '
  task="$1"
  rc=0
  sby -f -d "p1_${task}" p1.sby "${task}" > "${task}.out" 2>&1 || rc=$?
  # A completed counterexample also exits nonzero. Let make_record.py judge it.
  if ! grep -F "DONE (" "${task}.out"; then
    echo "${task}: sby did not finish (exit ${rc}), see ${PWD}/${task}.out" >&2
    exit 1
  fi
' _ <<<"${tasks}" || exit 1

# A misspelt name becomes a free implicit wire in Yosys, which would silently
# weaken (or break) a property. Refuse any.
if grep -il "implicitly declared" state.yosys.log p1_*/logfile.txt; then
  echo "error: implicitly declared identifiers (see the files above)" >&2
  exit 1
fi

cd "${REPO_ROOT}"
# ${CHECK_ONLY} is deliberately unquoted: it is empty or the single flag.
python3 "${HERE}/make_record.py" --stage "${STAGE}" ${CHECK_ONLY}

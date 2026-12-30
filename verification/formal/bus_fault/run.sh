#!/usr/bin/env bash
#
# verification/formal/bus_fault/run.sh -- P-11 on the bus front end of
# rtl/crypto_rot_top.v (issue #444), RTL only (the spec marks P-11 R).
#
#   ./scripts/setup-env.sh --tools-only           # once: .venv (pinned yosys, sby, z3)
#   ./verification/formal/bus_fault/run.sh            # run everything, print the verdict
#   ./verification/formal/bus_fault/run.sh --record   # same, then write a record under
#                                                     # verification/records/bus-fault-formal/records/
#
# Exit 0 only if every task meets its expectation (make_record.py's EXPECT
# table): proofs and covers PASS, every negative control FAILS with a
# counterexample (the aes_din, window and clear controls restore the three
# defects #449 closed, record 0013), and the observed state list is complete.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
STAGE="${REPO_ROOT}/flow/build/formal/bus_fault"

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

echo "== state list: every flip-flop of the block is observed by statement 2 =="
yosys -q -p "read_verilog -formal -sv -DP11_NO_PROPS top_clean.v keyladder_f.v aes_abstract.v hmac_abstract.v engines_abstract.v; \
  prep -flatten -top crypto_rot_top; write_json design.json" > state.yosys.log 2>&1 \
  || { cat state.yosys.log >&2; exit 1; }
python3 "${HERE}/gen.py" --check-state design.json | tee state.txt

# the task list is p11.sby's own [tasks] section
tasks="$(sby -f p11.sby --dumptasks)"
for task in ${tasks}; do
  sby -f p11.sby "${task}" > "${task}.out" 2>&1 || true
  grep -E "DONE \(" "${task}.out" | tail -1 || echo "${task}: sby did not finish, see ${STAGE}/${task}.out"
done

# A misspelt or hierarchical name becomes a free implicit wire in Yosys, which
# would silently weaken (or break) a property. Refuse any.
if grep -il "implicitly declared" state.yosys.log p11_*/logfile.txt; then
  echo "error: implicitly declared identifiers (see the files above)" >&2
  exit 1
fi

cd "${REPO_ROOT}"
# ${CHECK_ONLY} is deliberately unquoted: it is empty or the single flag.
python3 "${HERE}/make_record.py" --stage "${STAGE}" ${CHECK_ONLY}

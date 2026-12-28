#!/usr/bin/env bash
#
# verification/formal/zeroize/run.sh -- P-10 (issue #443): reset, the software
# ZEROIZE command, a synchronized TRNG alarm and the bus-fault escalation each
# clear every register of the P-10 list in rtl/crypto_rot_top.v, and keep them
# clear while the zeroize level is held.
#
#   ./scripts/setup-env.sh --tools-only           # once: .venv (pinned yosys, sby, z3)
#   ./verification/formal/zeroize/run.sh [--netlist]
#   ./verification/formal/zeroize/run.sh --record [--netlist]
#
# Exit 0 only if every task meets its expectation (make_record.py's EXPECT
# table): the proof PASSES in mode prove, every cover is reached, every
# negative control FAILS with a trace on the assertion it is named for, and
# every flip-flop of the block is accounted for by the register list.
#
# The DUT is the real RTL with observation ports spliced into scratch copies
# by gen.py (nothing under rtl/ is edited). The claim (prove) is on the real
# datapath: no abstraction is needed, the proof closes on the full design. The
# same statements also run on copies whose AES and SHA-256 round functions are
# unconstrained (anyseq: every register, control path and clear branch stays
# the real RTL, only the value a data register loads when it is not clearing
# is freed -- sound for a cleared-after-the-event property): prove_abstract as
# a cross-check, and the per-register vacuity cover, which on the real datapath
# is tractable only to a shallow depth (cover_real).
#
# --netlist also runs the two statements on the committed klt-synthesized
# sky130_fd_sc_hd netlist (verification/rtl/crypto_rot_top/netlist/), read
# through the pinned liberty. Those tasks are bounded attempts with a time
# cap: the result is recorded as proven, bounded at the depth reached, or not
# reached, with the netlist hash; a netlist attempt that stops at its cap
# does not fail the run, a counterexample does.
#
# The vacuity witness is two-part: the formal covers (cover, cover_real) reach
# the registers a slot release, a derivation start or a seed word loads; the
# registers a whole hash, a derivation or a DRBG instantiate loads are too
# deep for a formal cover and are driven nonzero in simulation on the real
# datapath (vacuity_tb.v, Icarus), which must report every register nonzero.
#
# Knobs (environment): COVER_DEPTH (30), PROVE_DEPTH (12), CTL_DEPTH (30),
# NET_TIMEOUT (900), NET_DEPTH (12), PDK_ROOT, SBY_JOBS (default 1). Each
# independent task has its own work directory and timeout.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
STAGE="${REPO_ROOT}/flow/build/formal/zeroize"
NETDIR="${REPO_ROOT}/verification/rtl/crypto_rot_top/netlist"
PDK_ROOT="${PDK_ROOT:-${HOME}/.ciel}"
LIB="${PDK_ROOT}/sky130A/libs.ref/sky130_fd_sc_hd/lib/sky130_fd_sc_hd__tt_025C_1v80.lib"

CHECK_ONLY="--check-only"
NETLIST=0
for arg in "$@"; do
  case "${arg}" in
    --record) CHECK_ONLY="" ;;
    --netlist) NETLIST=1 ;;
    *) echo "unknown option: ${arg}" >&2; exit 2 ;;
  esac
done
COVER_DEPTH="${COVER_DEPTH:-30}"
PROVE_DEPTH="${PROVE_DEPTH:-12}"
CTL_DEPTH="${CTL_DEPTH:-30}"
NET_TIMEOUT="${NET_TIMEOUT:-900}"
NET_DEPTH="${NET_DEPTH:-12}"
SBY_JOBS="${SBY_JOBS:-1}"
[[ "${SBY_JOBS}" =~ ^[1-9][0-9]*$ ]] || { echo "SBY_JOBS must be a positive integer" >&2; exit 2; }

for tool in sby yosys yosys-smtbmc z3; do
  if [ ! -x "${REPO_ROOT}/.venv/bin/${tool}" ]; then
    echo "error: ${REPO_ROOT}/.venv/bin/${tool} missing; run ./scripts/setup-env.sh --tools-only first." >&2
    exit 2
  fi
done
command -v iverilog >/dev/null || { echo "error: iverilog not on PATH (the vacuity witness simulates)" >&2; exit 2; }
# The venv's bin/ must lead $PATH so the pinned yosys, sby and z3 run, not host ones.
export PATH="${REPO_ROOT}/.venv/bin:${PATH}"

rm -rf "${STAGE}"
mkdir -p "${STAGE}"
echo "== staging: observation ports spliced into scratch copies of the RTL =="
python3 "${HERE}/gen.py" --stage "${STAGE}" | tee "${STAGE}/staging.txt"
cd "${STAGE}"

echo "== register list: every flip-flop of the block is f_key (asserted) or f_rest (observed) =="
# the DUT alone, read exactly as the tasks read it (no -formal: see p10.sby)
yosys -q -p "read_verilog -sv sha256_core_f.v hmac_sha256_f.v keyladder_f.v aes_core_f.v \
  ctr_drbg_f.v trng_if_f.v drbg_top_f.v crypto_rot_top_f.v; \
  prep -flatten -top crypto_rot_top; write_json design.json" > state.yosys.log 2>&1 \
  || { cat state.yosys.log >&2; exit 1; }
python3 "${HERE}/gen.py" --check-regs design.json | tee state.txt

sed -e "s#@REAL@#_f#g" -e "s#@ABS@#_fa#g" -e "s#@REALM@#_fm#g" -e "s#@COVER_DEPTH@#${COVER_DEPTH}#g" \
    -e "s/^prove: depth 12$/prove: depth ${PROVE_DEPTH}/" \
    -e "s/^prove_abstract: depth 12$/prove_abstract: depth ${PROVE_DEPTH}/" \
    -e "s#@CTL_DEPTH@#${CTL_DEPTH}#g" p10.sby > p10_run.sby
grep -q "prove: depth ${PROVE_DEPTH}" p10_run.sby || { echo "error: prove depth knob did not land" >&2; exit 1; }
grep -q "ctl: depth ${CTL_DEPTH}" p10_run.sby || { echo "error: control depth knob did not land" >&2; exit 1; }
grep -q "@[A-Z_]*@" p10_run.sby && { echo "error: an unsubstituted token remains in p10_run.sby" >&2; exit 1; }

echo "== vacuity witness in simulation (real datapath, Icarus): every P-10 register nonzero =="
iverilog -g2012 -o vacuity.vvp vacuity_tb.v sha256_core_f.v hmac_sha256_f.v keyladder_f.v \
  aes_core_f.v ctr_drbg_f.v trng_if_f.v drbg_top_f.v crypto_rot_top_f.v 2> vacuity.compile.log \
  || { cat vacuity.compile.log >&2; exit 1; }
if grep -qi "implicitly declared\|not declared\|error" vacuity.compile.log; then
  echo "error: the vacuity bench did not elaborate cleanly:" >&2; cat vacuity.compile.log >&2; exit 1
fi
vvp -n vacuity.vvp | tee vacuity.txt

if [ "${NETLIST}" = 1 ]; then
  echo "== netlist attempt: the committed klt-synthesized sky130_fd_sc_hd netlist =="
  [ -f "${LIB}" ] || { echo "error: liberty ${LIB} not found (PDK_ROOT)" >&2; exit 1; }
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("  netlist sha256 " + d["netlist_sha256"] + ", " + str(d["instance_count"]) + " instances (synthesize-envelope.json)")' \
    "${NETDIR}/synthesize-envelope.json" | tee netlist-env.txt
  # klayout-tools#5780: yosys's abc pass deadlocks under a long TMPDIR
  NET_TMP="$(mktemp -d /tmp/kltp10XXXXXX)"
  export TMPDIR="${NET_TMP}"
  mkdir -p netlist
  echo "-- flatten with liberty models"
  yosys -q -p "read_liberty -overwrite -ignore_miss_dir -ignore_miss_func ${LIB}; \
    read_verilog ${NETDIR}/crypto_rot_top_synth.v; hierarchy -check -top crypto_rot_top; \
    flatten; opt_clean; write_verilog -noattr netlist/flat.v" > netlist/flatten.log 2>&1 \
    || { tail -n 20 netlist/flatten.log >&2; exit 1; }
  cp "${LIB}" netlist/sky130_fd_sc_hd.lib
  echo "-- bind the P-10 registers by name and splice the observation ports"
  python3 "${HERE}/gen.py" --netlist netlist/flat.v --stage netlist | tee netlist/bind.txt
  sed -e "s/^timeout 1500$/timeout ${NET_TIMEOUT}/" -e "s/@NET_DEPTH@/${NET_DEPTH}/g" \
      "${HERE}/p10_net.sby" > netlist/p10_net_run.sby
fi

# Dispatch the long netlist tasks first. Each task still runs its own sby
# command and writes the same logs and status consumed by make_record.py.
# Keep the two fields together for xargs so it can schedule both decks
# under one concurrency limit.
list_tasks() {
  sby -f "$1" --dumptasks | sed "s|^|$1 |"
}
{
  if [ "${NETLIST}" = 1 ]; then
    list_tasks netlist/p10_net_run.sby
  fi
  list_tasks p10_run.sby
} > tasks.txt

# -d gives each worker a private SymbiYosys status database as well.
xargs -n 2 -P "${SBY_JOBS}" bash -c '
  cd "$(dirname "$1")" || exit 1
  deck="$(basename "$1")"
  task="$2"
  sby -f -d "${deck%.sby}_${task}" "${deck}" "${task}" > "${task}.out" 2>&1 || true
  grep "DONE (" "${task}.out" | tail -1
' _ < tasks.txt

# Refuse implicit wires in either model. The record generator judges every
# task, including negative controls whose expected status is FAIL.
logs=(state.yosys.log p10_run_*/logfile.txt)
if [ "${NETLIST}" = 1 ]; then
  logs+=(netlist/p10_net_run_*/logfile.txt)
  rm -rf "${NET_TMP}"
fi
if grep -il "implicitly declared" "${logs[@]}"; then
  echo "error: implicitly declared identifiers (see the files above)" >&2
  exit 1
fi

cd "${REPO_ROOT}"
# ${CHECK_ONLY} is deliberately unquoted: it is empty or the single flag.
python3 "${HERE}/make_record.py" --stage "${STAGE}" ${CHECK_ONLY}

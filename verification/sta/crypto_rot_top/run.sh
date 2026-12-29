#!/usr/bin/env bash
#
# Pre-layout multi-corner STA of the committed crypto_rot_top netlist (issue
# #489): the netlist in verification/rtl/crypto_rot_top/netlist/, a 20 ns clock
# on `clk`, no I/O delays, ideal wires, every corner in sta-request.json.
# Nothing is synthesized. Estimates only: no parasitics.
#
#   ./scripts/setup-env.sh                              # once
#   ./verification/sta/crypto_rot_top/run.sh            # analyse
#   ./verification/sta/crypto_rot_top/run.sh --record   # and write the record
#
# `klt sta` gives the per-corner table; paths.tcl (plain openroad) adds the ten
# worst setup paths, which `klt sta` does not report. Needs openroad on PATH and
# the sky130A PDK under ${PDK_ROOT:-~/.ciel}. About 3 minutes. A timing miss
# does not fail the run: it is the measurement. --record needs every input
# committed.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
OUT="${REPO_ROOT}/flow/build/crypto_rot_top_sta"
export PDK_ROOT="${PDK_ROOT:-${HOME}/.ciel}"

RECORD=0
for arg in "$@"; do
  case "${arg}" in
    --record) RECORD=1 ;;
    *) echo "unknown option: ${arg}" >&2; exit 1 ;;
  esac
done

if [ ! -x "${REPO_ROOT}/.venv/bin/klt" ]; then
  echo "no ${REPO_ROOT}/.venv/bin/klt -- run ./scripts/setup-env.sh first" >&2
  exit 1
fi
export PATH="${REPO_ROOT}/.venv/bin:${PATH}"
cd "${REPO_ROOT}"   # a container-wrapper openroad mounts only the cwd

rm -rf "${OUT}"     # no stale report can reach the record
mkdir -p "${OUT}"

echo "== klt sta: every corner, one netlist =="
klt sta "${HERE}/sta-request.json" --pdk sky130A --pdk-root "${PDK_ROOT}" \
  --work-dir "${OUT}/klt" --format json > "${OUT}/sta.json"

LIB_DIR="${PDK_ROOT}/sky130A/libs.ref/sky130_fd_sc_hd"
CORNERS="$(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1]))["pdk"]["corners"])' "${HERE}/sta-request.json")"
for corner in ${CORNERS}; do
  echo "== worst paths: ${corner} =="
  mkdir -p "${OUT}/${corner}"
  # OPENROAD_ prefix: the container wrapper forwards only those variables.
  OPENROAD_STA_LIB="${LIB_DIR}/lib/sky130_fd_sc_hd__${corner}.lib" \
  OPENROAD_STA_TLEF="${LIB_DIR}/techlef/sky130_fd_sc_hd__nom.tlef" \
  OPENROAD_STA_LEF="${LIB_DIR}/lef/sky130_fd_sc_hd.lef" \
  OPENROAD_STA_NETLIST="${REPO_ROOT}/verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v" \
  OPENROAD_STA_TOP=crypto_rot_top \
  OPENROAD_STA_PERIOD=20 \
  OPENROAD_STA_OUT="${OUT}/${corner}" \
    openroad -no_init -exit "${HERE}/paths.tcl" > "${OUT}/${corner}/openroad.log" 2>&1 \
    || { cat "${OUT}/${corner}/openroad.log" >&2; exit 1; }
done

ARGS=(--pdk-root "${PDK_ROOT}")
[ "${RECORD}" -eq 1 ] && ARGS+=(--record)
python3 "${HERE}/make_record.py" "${ARGS[@]}"

#!/usr/bin/env bash
#
# verification/rtl/aes/run.sh -- simulate and synthesize rtl/aes/aes_core.v
# in the pinned environment.
#
#   ./scripts/setup-env.sh                              # once: .venv, pinned yosys, PDK
#   ./verification/rtl/aes/run.sh                       # cocotb + Icarus, then klt synthesize
#   ./verification/rtl/aes/run.sh --record              # same, then write a record under
#                                                       # verification/records/aes-core-sim-synth/records/
#   ./verification/rtl/aes/run.sh --sim-only            # simulation only: stop before synthesis
#                                                       # (what scripts/ci-verify.sh runs)
#   ./verification/rtl/aes/run.sh --timing             # pre-layout setup timing, no simulation:
#                                                       # synthesize at ss_100C_1v60 with a 20 ns
#                                                       # clock target, then klt sta on the netlist
#   ./verification/rtl/aes/run.sh --timing --record    # same, then write the shared pre-layout STA
#                                                       # record (verification/records/core-pre-layout-sta/;
#                                                       # sha256 must have run --timing already)
#   ./verification/rtl/aes/run.sh --negative-control    # one S-box output bit flipped: MUST fail
#                                                       # (exit 0 only if the bench catches it)
#   ./verification/rtl/aes/run.sh --gate-level          # also run the SAME bench against the
#                                                       # klt synthesize netlist of this run
#                                                       # (sky130_fd_sc_hd cells; the gate-level
#                                                       # run itself measured ~82 s)
#   ./verification/rtl/aes/run.sh --gate-level --record # same, and the record then carries the
#                                                       # netlist hash, cell models and delay model
#   ./verification/rtl/aes/run.sh --gate-level --negative-control
#                                                       # synthesize the S-box-corrupted build and
#                                                       # run the bench on THAT netlist: MUST fail
#   ./verification/rtl/aes/run.sh --power-up           # the gate-level run, then the SAME bench once
#                                                       # per committed seed with every flop's
#                                                       # power-up value seeded (klt
#                                                       # options.initial_state, mode random):
#                                                       # one zeroize edge must clear state_q, rk_q,
#                                                       # rnd_q, phase_q and done_q before the first
#                                                       # vector, and the vectors must pass on every
#                                                       # seed. Then its own negative control: a
#                                                       # netlist with the rk_q zeroize assignment
#                                                       # omitted MUST fail that startup check on at
#                                                       # least one seed (issue #187)
#   ./verification/rtl/aes/run.sh --power-up --record  # same, and the record carries the seeds, the
#                                                       # per-seed verdicts and power-up states, and
#                                                       # the seeds that detected the fault
#   ./verification/rtl/aes/run.sh --power-up --negative-control
#                                                       # the power-up control alone: MUST fail
#
# Exit 0 only if the simulation passed and the synthesis is ok with no latches.
# Synthesis is a single corner (tt_025C_1v80), pre-P&R, cell area only; no STA,
# no timing claim. --timing is the one mode that measures timing: a single
# corner (ss_100C_1v60), pre-layout, worst setup slack reported as data -- a
# negative slack does not fail the run, and the mode needs `openroad` on
# $PATH (klt sta shells out to it). It never runs in CI: no PDK, no openroad.
#
# --gate-level is pre-layout and carries no SDF, so it is a functional check of
# the mapped gates, not a timing one; the SDF-annotated post-route run is issue
# #82. It is deliberately NOT on CI's path (scripts/ci-verify.sh): it needs the
# PDK's cell models, and --sim-only (what CI runs) never synthesizes. --power-up
# is a gate-level run with the flops seeded, so the same holds for it.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME=aes
source "${HERE}/../../../flow/common/core_flow.sh"

GATE_LEVEL=0; TIMING=0; POWER_UP=0
# The committed power-up seeds (issue #187): each one is a reproducible binary
# pattern on every flop of the synthesized netlist, and the set is what the
# power-up record's claim is scoped to. The core's only clock captures them.
POWER_UP_SEEDS="1 2 3 4"
POWER_UP_CLOCK="clk"
# <define> <testcase> <what is omitted> <noun>: AES_NEG_PWRUP leaves rk_q out of
# the zeroize branch of rtl/aes/aes_core.v. The first vector loads rk_q from
# key_in, so only the startup check can catch it -- which is why the control
# is judged on that assertion and not on a failing vector.
POWER_UP_NEGCTL=(AES_NEG_PWRUP test_aes_core "omits the rk_q zeroize assignment" "zeroize clear")
CORE_FLOW_EXTRA_OPTS="--gate-level:GATE_LEVEL --timing:TIMING --power-up:POWER_UP"
core_flow_parse_opts "$@"
if [ "${TIMING}" = 1 ]; then
  if [ "${SIM_ONLY}" = 1 ] || [ "${NEG}" = 1 ] || [ "${GATE_LEVEL}" = 1 ]; then
    echo "error: --timing runs neither the simulations nor a negative control;" >&2
    echo "  combine it with nothing (or with --record alone)." >&2
    exit 2
  fi
  core_flow_setup
  core_flow_sta "aes_core"
  if [ "${RECORD}" = 1 ]; then
    python3 "${REPO_ROOT}/flow/common/make_timing_record.py" --pdk-root "${PDK_ROOT}"
  fi
  exit 0
fi

# The whole committed vector set runs at gate level: every internal register the
# bench reads hierarchically (state_q, rk_q, rnd_q) survives synthesis as a
# readable netlist wire, so no check is dropped and none is listed in the record
# as not run at gate level.
GATE_TESTCASES="test_aes_core"

core_flow_setup
# --power-up makes GATE_LEVEL 1, so its control is picked before the S-box one.
if [ "${NEG}" = 1 ] && [ "${POWER_UP}" = 1 ]; then
  core_flow_gate_negctl "${POWER_UP_NEGCTL[@]}" powerup-negctl
fi
if [ "${NEG}" = 1 ] && [ "${GATE_LEVEL}" = 1 ]; then
  core_flow_gate_negctl AES_NEG_CTRL test_aes_core \
    "AES_NEG_CTRL flips one S-box output bit" "S-box"
fi
[ "${NEG}" = 1 ] && core_flow_negctl AES_NEG_CTRL "flips one S-box output bit" "S-box"

core_flow_sim
core_flow_finish "${SIM_ONLY}" "${RECORD}"

#!/usr/bin/env bash
#
# flow/pnr/crypto_rot_top/run.sh -- place-and-route driver for the committed
# crypto_rot_top gate-level netlist (issues #295 and #47): the stale-netlist
# guard, then `klt place-and-route` -- floorplan (PDN preset sky130hd + tap
# cells, no scan insertion per spec/target-spec.md section 5) ->
# global/detailed placement -> clock-tree synthesis -> global/detailed route
# -> DEF->GDS merge.
#
#   ./scripts/setup-env.sh                          # once: .venv (klt, pinned yosys), PDK
#   ./flow/pnr/crypto_rot_top/run.sh --through-cts  # guard, then floorplan -> place -> CTS
#                                                    # on THIS host (~25 min single-threaded)
#   ./flow/pnr/crypto_rot_top/run.sh --through-cts --record
#                                                  # same, plus an append-only record under
#                                                  # verification/records/crypto-rot-top-pnr/
#   ./flow/pnr/crypto_rot_top/run.sh --record      # the full-route contract (#47): guard, then
#                                                  # ONE `--backend batch` fleet job, wait for
#                                                  # it, stage GDS/DEF/post-route netlist under
#                                                  # layout/, and write the route record.
#                                                  # Refused on a pin without single-unit
#                                                  # batch with the gap named -- no local
#                                                  # route starts, nothing is recorded.
#   ./flow/pnr/crypto_rot_top/run.sh --record --submit-only
#                                                  # the same job launched and left running:
#                                                  # writes the job manifest and exits
#   ./flow/pnr/crypto_rot_top/run.sh --record --attach
#                                                  # collect a --submit-only job: wait, stage,
#                                                  # record, exactly as --record would have
#   ./flow/pnr/crypto_rot_top/run.sh --record --local-full-route
#                                                  # deliberate manual opt-in: the full route
#                                                  # on THIS host. Not on any automated path;
#                                                  # run it in a window that fits.
#
# Exit 0 only if the committed netlist passed its freshness check
# (verification/rtl/crypto_rot_top/netlist/check-fresh.sh -- a stale netlist
# must not silently produce fresh P&R evidence), the run reports status "ok"
# at exactly the requested target_stage, and the response's power-delivery
# audit of the DEF says "complete". No timing claim is made or graded: the
# response's slack fields are estimates recorded as data, and the spec
# section 7 timing rows stay "target, unmeasured" until STA (#50). No
# security claim: a routed design is not a secure one (spec section 8).
#
# klt anchors its scratch to the request file's own directory
# (.klt/place-and-route/, gitignored next to it): the committed request's
# runs scratch under layout/, the stage-bounded request under flow/build/,
# and the batch request beside the committed netlist (see BATCH_REQUEST).
# The klt invocation always runs from the repo root so every path the engine
# touches sits inside the one tree a container-wrapped openroad could mount
# (the core_flow_sta convention).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Three directories below the repo root (flow/pnr/<design>/): ../../.. and
# not one less -- resolving REPO_ROOT one level short was the bug that made
# every invocation of #47's first --record attempt fail its own request
# check.
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
REQUEST="layout/place-and-route.json"
NETLIST="verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
CHECK_FRESH="verification/rtl/crypto_rot_top/netlist/check-fresh.sh"
OUT="${REPO_ROOT}/flow/build/pnr/crypto_rot_top"
PDK_ROOT="${PDK_ROOT:-${HOME}/.ciel}"
# The batch backend uploads the request file's OWN directory and refuses a
# netlist outside it (batch_input_outside_tree), so the derived batch request
# cannot live under flow/build/: it is derived into the committed netlist's
# directory and names that netlist. klt then installs the job's artifacts
# under that directory's .klt/place-and-route/ and writes the --submit-only
# manifest there (gitignored by name; the trng_if requests' precedent).
NETLIST_DIR="verification/rtl/crypto_rot_top/netlist"
BATCH_REQUEST="${NETLIST_DIR}/route-batch-request.json"
BATCH_STAGE_DIR="${NETLIST_DIR}/.klt/place-and-route"
BATCH_MANIFEST="${BATCH_STAGE_DIR}/par-submit.json"
# The fleet job timeout. The heavy image profile -- the only one klt
# place-and-route accepts -- stops a job at its own ceiling
# (BATCH_HEAVY_MAX_JOB_SECONDS, 7200 s in 2am's infra/aws/batch-fleet.env,
# read 2026-12-23) whatever the request asks, so the request stays just under
# it: klt's own timeout then fires first and the job ends as a clean
# batch_job_timeout with its logs collected, instead of being shot by the
# fleet watchdog. The thread count is the committed request's ("max": every
# vCPU of the fleet worker); the two single-threaded local route attempts
# that sized the old 10 h figure (issue #47) are not what a threaded fleet
# run costs. A route that outlives the ceiling needs a fleet-side change,
# not a larger number here.
ROUTE_JOB_TIMEOUT_S="${ROUTE_JOB_TIMEOUT_S:-6900}"
# The fleet is vCPU-budgeted; a launch into a full fleet is refused with
# batch_no_capacity, so every batch launch waits for capacity (2am#6872).
CAPACITY_WAIT_S="${CAPACITY_WAIT_S:-600}"
# OpenROAD threads for the two LOCAL modes. The committed request says
# "max", which is right for a fleet worker that owns its vCPUs and wrong for
# a shared dispatch host, so the local driver bounds its own load here.
LOCAL_THREADS="${LOCAL_THREADS:-2}"

fail() { echo "pnr: $*" >&2; exit 1; }

THROUGH_CTS=0; RECORD=0; LOCAL_FULL_ROUTE=0; SUBMIT_ONLY=0; ATTACH=0
for arg in "$@"; do
  case "${arg}" in
    --through-cts) THROUGH_CTS=1 ;;
    --record) RECORD=1 ;;
    --local-full-route) LOCAL_FULL_ROUTE=1 ;;
    --submit-only) SUBMIT_ONLY=1 ;;
    --attach) ATTACH=1 ;;
    *) echo "unknown option: ${arg}" >&2; exit 2 ;;
  esac
done
if [ "$((THROUGH_CTS + RECORD))" -eq 0 ]; then
  echo "error: pick a mode: --through-cts (the stage bound, with or without" >&2
  echo "  --record) or --record (the full-route contract; add" >&2
  echo "  --submit-only / --attach to split it across sessions, or" >&2
  echo "  --local-full-route only for a deliberate manual local route)." >&2
  exit 2
fi
if [ "${THROUGH_CTS}" = 1 ] && [ "$((LOCAL_FULL_ROUTE + SUBMIT_ONLY + ATTACH))" -ne 0 ]; then
  echo "error: --local-full-route, --submit-only and --attach qualify the full" >&2
  echo "  route (--record); --through-cts stops at CTS by construction." >&2
  exit 2
fi
if [ "${LOCAL_FULL_ROUTE}" = 1 ] && [ "$((SUBMIT_ONLY + ATTACH))" -ne 0 ]; then
  echo "error: --local-full-route runs here and --submit-only / --attach" >&2
  echo "  name a fleet job: pick one place for the route to run." >&2
  exit 2
fi
if [ "$((SUBMIT_ONLY + ATTACH))" -eq 2 ]; then
  echo "error: --submit-only launches a job and --attach collects one; a" >&2
  echo "  session does one or the other." >&2
  exit 2
fi

[ -f "${REPO_ROOT}/${REQUEST}" ] || fail "request ${REQUEST} missing"
[ -x "${REPO_ROOT}/.venv/bin/klt" ] || fail "${REPO_ROOT}/.venv/bin/klt missing; run ./scripts/setup-env.sh first"
# The venv's bin/ must lead $PATH so klt runs the pinned tools, never host ones.
export PATH="${REPO_ROOT}/.venv/bin:${PATH}"
mkdir -p "${OUT}"

# _freshness -- the stale-netlist guard, first on every path that is about to
# start OpenROAD (issue #295 step 1: a stale netlist must not silently
# produce fresh P&R evidence) or to collect a run that did, then the netlist
# hash every artifact of the run is bound to. Exit 3 is check-fresh's own
# staleness verdict.
_freshness() {
  echo "== netlist freshness (check-fresh.sh) =="
  local rc=0
  bash "${REPO_ROOT}/${CHECK_FRESH}" | tee "${OUT}/freshness.txt" || rc="${PIPESTATUS[0]}"
  if [ "${rc}" -eq 3 ]; then
    fail "committed netlist is STALE -- regenerate it before placing it"
  elif [ "${rc}" -ne 0 ]; then
    fail "check-fresh.sh failed (exit ${rc})"
  fi
  ( cd "${REPO_ROOT}" && sha256sum "${NETLIST}" )
}

# _derive_request <derived path> [key=json value ...] -- the ONE committed
# request is the contract (issue #295 curation); the stage bound and the
# batch block are derived into scratch instead of tracking a second copy
# that can drift. The derivation must not lose the property the committed
# request has -- a tree-relative netlist path that resolves to the committed
# bytes -- so compare the input byte for byte and re-anchor the committed
# path to the derived document's directory before OpenROAD starts.
_derive_request() {
  python3 - "${REPO_ROOT}/${REQUEST}" "$@" <<'PY'
import json, os, subprocess, sys
src, dst = sys.argv[1], sys.argv[2]
doc = json.load(open(src))
for kv in sys.argv[3:]:
    key, _, value = kv.partition("=")
    doc[key] = json.loads(value)
base = os.path.dirname(os.path.abspath(src))
resolved = doc["netlist"]
if not os.path.isabs(resolved):
    resolved = os.path.realpath(os.path.join(base, resolved))
root = os.path.dirname(os.path.dirname(os.path.abspath(src)))
committed = os.path.join(root, "verification", "rtl", "crypto_rot_top",
                         "netlist", "crypto_rot_top_synth.v")
if not os.path.isfile(resolved):
    raise SystemExit(f"pnr: the request's netlist {doc['netlist']!r} does not "
                     f"resolve from {src}")
cmp_rc = subprocess.run(["cmp", "-s", resolved, committed]).returncode
if cmp_rc == 1:
    raise SystemExit(f"pnr: the request's netlist {doc['netlist']!r} is not "
                     f"the committed {committed}")
if cmp_rc != 0:
    raise SystemExit(f"pnr: could not compare {resolved} with {committed} "
                     f"(cmp exit {cmp_rc})")
rel = os.path.relpath(committed, os.path.dirname(os.path.abspath(dst)))
doc["netlist"] = rel
os.makedirs(os.path.dirname(dst), exist_ok=True)
with open(dst, "w") as fh:
    json.dump(doc, fh, indent=2)
print(f"derived {os.path.relpath(dst, root)} "
      f"(netlist {rel}, verified same bytes as the committed netlist)")
PY
}

# _batch_capable -- exit 0 only if the INSTALLED klt accepts an explicit
# single-unit `--backend batch` place-and-route dispatch. A version number
# does not answer this (a pin bump by itself establishes nothing -- issue
# #295 curation), so the installed tree is probed directly:
# place_and_route_batch.resolve_backend is the exact gate
# `klt place-and-route --backend batch` passes through before any OpenROAD
# starts, and refused single-unit batch dispatch before klt 0.10.0
# (upstream 2AMLogic/klayout-tools#5799).
_batch_capable() {
  "${REPO_ROOT}/.venv/bin/python3" - > /dev/null 2> "${OUT}/batch-probe.txt" <<'PY'
from klayout_tools import place_and_route_batch

place_and_route_batch.resolve_backend("batch", {}, units=1)
PY
}

# _check_response <stage> <backend> -- the response contract, refused rather
# than half-trusted: status "ok"; the run reached EXACTLY the requested stage
# (a run that stopped short must not be recorded as though it had not -- klt
# reports success for any stage at or beyond the target, so equality, not
# membership, is the check); power delivery "complete" in the response's own
# audit of the DEF. The timing figures print as what they are: estimates,
# data only (STA is #50). One Python process loads the response once and
# reports the summaries and the refusals from that one document (issue #372:
# eight shell-quoted expressions each re-opened it before), and the stage's
# artifacts are verified from that same document (issue #400: a shell path
# reader re-opened it once per artifact after this check). Through CTS that
# is the DEF the record generator reads; after a full route the
# GDS/DEF/post-route netlist, all three verified before the first is copied
# out of gitignored scratch under layout/ together with the response, so a
# multi-hour route's output cannot rot there. Arguments: the expected stage,
# and the backend the run used ("batch" or "local").
#
# A local run reports each artifact as a repo-scoped path envelope. A fleet
# run cannot: the runner has no git checkout, so klt's portable rewrite
# reports its own outputs as {"path": null, "scope": "external"} even after
# the artifacts are installed under BATCH_STAGE_DIR. For a batch run an
# unscoped field therefore falls back to the artifact klt installed there
# under its documented name (<top>.gds, <top>.def, <top>.v), which is the
# only place the job's output can be. Staging is not a claim by itself: the
# record generator binds each staged file by hash or refuses.
_check_response() {
  python3 - "${OUT}/pnr.json" "$1" "${REPO_ROOT}" "$2" "${REPO_ROOT}/${BATCH_STAGE_DIR}" <<'PY'
import json, os, subprocess, sys

response, stage, repo, backend, stage_dir = sys.argv[1:6]
d = json.load(open(response))

def fail(msg):
    sys.stdout.flush()  # the summaries printed so far lead the refusal, as before
    raise SystemExit(f"pnr: {msg}")

print("status:", d["status"], "stage_reached:", d["stage_reached"])
if d["status"] != "ok":
    fail(f"place-and-route did not complete (status {d['status']})")
if d["stage_reached"] != stage:
    fail(f"run stopped at stage {d['stage_reached']}, not {stage}")
print("  die", d["die_area_um2"], "um2, core", d["core_area_um2"],
      "um2, utilization", d["utilization_pct"], "%")
print("  worst setup slack", d.get("worst_slack_ns"),
      "ns (pre-route estimate, data only; STA is #50)")
placed = d["power"]["placed"]
if placed["status"] != "complete":
    fail(f"power delivery incomplete in the audited DEF: {placed.get('missing')}")
print("  power delivery:", placed["status"], "(tapcells", placed.get("tapcells"),
      "endcaps", placed.get("endcaps"), "special_nets", placed.get("special_nets"),
      ")")
print("  warnings:", d["warnings"])

def repo_file(field):  # the file a {path, scope:"repo"} envelope names, or None
    env = d.get(field)
    if not (isinstance(env, dict) and env.get("scope") == "repo" and env.get("path")):
        return None
    # REPO_ROOT/path rather than os.path.join, as the shell reader resolved
    # it: a repo-scoped path stays under the repo even when written absolute.
    path = f"{repo}/{env['path']}"
    return path if os.path.isfile(path) else None

def routed_file(field, name, refusal):
    env = d.get(field)
    if isinstance(env, dict) and env.get("scope") == "repo" and env.get("path"):
        # REPO_ROOT/path rather than os.path.join, as the shell reader
        # resolved it: a repo-scoped path stays under the repo even when
        # written absolute. A named file that is not there is a refusal,
        # never a reason to fall back to an older job's output.
        path = f"{repo}/{env['path']}"
        if os.path.isfile(path):
            return path
        fail(refusal)
    if backend == "batch":
        # the documented install location of a collected fleet job's output
        path = os.path.join(stage_dir, name)
        if os.path.isfile(path):
            print(f"  {field}: external in the fleet report; staged from "
                  f"{os.path.relpath(path, repo)}")
            return path
    fail(refusal)

if stage == "cts":
    # make_record.py reads and validates this DEF itself (_cts_def); here it
    # only refuses a run that left none.
    if repo_file("unrouted_def_path") is None:
        fail("the CTS DEF is missing from the response (unrouted_def_path)")
else:
    # each routed artifact: its response field, its klt file name, its
    # destination, its refusal
    routed = (
        ("gds_path", "crypto_rot_top.gds", "layout/crypto_rot_top.gds", "routed GDS missing from the response"),
        ("def_path", "crypto_rot_top.def", "layout/crypto_rot_top.def", "routed DEF missing from the response"),
        ("verilog_path", "crypto_rot_top.v", "layout/crypto_rot_top_pnr.v", "post-route netlist missing from the response"),
    )
    staged = []  # (source, destination), collected whole before the first copy
    for field, name, destination, refusal in routed:
        staged.append((routed_file(field, name, refusal), os.path.join(repo, destination)))
    staged.append((response, os.path.join(repo, "layout/place-and-route-envelope.json")))
    print("== staging the routed artifacts under layout/ ==", flush=True)
    for src, dst in staged:
        # cp keeps an existing destination's permissions when restaging.
        rc = subprocess.run(["cp", src, dst]).returncode
        if rc:
            raise SystemExit(rc)
    print("  route complete; staged layout/crypto_rot_top.{gds,def}, crypto_rot_top_pnr.v,")
    print("  place-and-route-envelope.json.")
PY
}

if [ "${RECORD}" = 1 ] && [ "${THROUGH_CTS}" = 0 ] && [ "${LOCAL_FULL_ROUTE}" = 0 ]; then
  # Every batch path (blocking, --submit-only, --attach) is the full-route
  # contract. The capability refusal comes BEFORE the freshness guard:
  # refusing is a usage decision, not a run, and must not spend two minutes
  # of synthesis first.
  if ! _batch_capable; then
    {
      echo "  installed klt refuses single-unit batch place-and-route:"
      sed -e 's/^/    /' "${OUT}/batch-probe.txt" 2>/dev/null || true
    } >&2
    fail "the full detailed route (issue #47) cannot be dispatched from this host: an explicit single-unit --backend batch place-and-route is refused by the installed klt pin (it needs klayout-tools 0.10.0 or later, 2AMLogic/klayout-tools#5799; a 0.10.0 client lands on an image without OpenROAD, so 0.10.1 or later). No local route is started by default. Deliberate manual run in a window that fits: ./flow/pnr/crypto_rot_top/run.sh --record --local-full-route"
  fi
fi
if [ "${ATTACH}" = 1 ]; then
  # Before the two-minute guard: nothing to collect is a usage error.
  [ -f "${REPO_ROOT}/${BATCH_MANIFEST}" ] \
    || fail "no --submit-only manifest at ${BATCH_MANIFEST}; launch first: ./flow/pnr/crypto_rot_top/run.sh --record --submit-only"
elif [ "${SUBMIT_ONLY}" = 1 ] && [ -f "${REPO_ROOT}/${BATCH_MANIFEST}" ]; then
  # A second launch would overwrite the manifest of a job that may still be
  # running, leaving it to hold a fleet slot nobody collects.
  fail "a submitted job is already on record (${BATCH_MANIFEST}): collect it with --record --attach, or delete that manifest once its job is done"
fi

# The modes share one guard, dispatch and response check (issue #424: each
# had a copy per mode). The guard runs once; the mode then names the request
# it dispatches, the backend, and the stage the response must report.
_freshness
KLT_ARGS=(--pdk sky130A --pdk-root "${PDK_ROOT}" --format json)
if [ "${THROUGH_CTS}" = 1 ]; then
  MODE_REQUEST="${OUT}/cts-request.json"; MODE_STAGE="cts"; MODE_BACKEND="local"
  echo "== place-and-route through CTS (klt place-and-route, target_stage cts, local) =="
  _derive_request "${MODE_REQUEST}" 'target_stage="cts"'
  ( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
      --backend local --threads "${LOCAL_THREADS}" ) > "${OUT}/pnr.json"
elif [ "${LOCAL_FULL_ROUTE}" = 1 ]; then
  MODE_REQUEST="${REQUEST}"; MODE_STAGE="route"; MODE_BACKEND="local"
  echo "== full route, LOCAL (deliberate manual opt-in) =="
  ( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
      --backend local --threads "${LOCAL_THREADS}" ) > "${OUT}/pnr.json"
else
  MODE_REQUEST="${REPO_ROOT}/${BATCH_REQUEST}"; MODE_STAGE="route"; MODE_BACKEND="batch"
  _derive_request "${MODE_REQUEST}" \
    "batch={\"job_timeout_s\": ${ROUTE_JOB_TIMEOUT_S}}"
  if [ "${ATTACH}" = 1 ]; then
    echo "== full route: collecting the submitted fleet job (klt place-and-route --attach) =="
    ( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
        --backend batch --attach "${REPO_ROOT}/${BATCH_MANIFEST}" ) > "${OUT}/pnr.json"
  elif [ "${SUBMIT_ONLY}" = 1 ]; then
    echo "== full route: launching one fleet job (klt place-and-route --backend batch --submit-only, job timeout ${ROUTE_JOB_TIMEOUT_S} s) =="
    ( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
        --backend batch --submit-only --wait-for-capacity "${CAPACITY_WAIT_S}" ) \
      > "${OUT}/submit.json"
    python3 - "${OUT}/submit.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
print(f"submitted: job {s['job_id']}, target stage {s['target_stage']}, "
      f"launched {s.get('launched_at')}; it keeps running after this session.")
print("collect it with: ./flow/pnr/crypto_rot_top/run.sh --record --attach")
PY
    exit 0
  else
    echo "== full route (klt place-and-route --backend batch, job timeout ${ROUTE_JOB_TIMEOUT_S} s) =="
    ( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
        --backend batch --wait-for-capacity "${CAPACITY_WAIT_S}" ) > "${OUT}/pnr.json"
  fi
fi
_check_response "${MODE_STAGE}" "${MODE_BACKEND}"

if [ "${RECORD}" = 1 ]; then
  echo "== record (verification/records/crypto-rot-top-pnr/) =="
  if [ "${THROUGH_CTS}" = 1 ]; then
    python3 "${HERE}/make_record.py" --out-dir "${OUT}" --pdk-root "${PDK_ROOT}"
  else
    python3 "${HERE}/make_record.py" --route --out-dir "${OUT}" --pdk-root "${PDK_ROOT}"
  fi
else
  echo "== scratch run only; --through-cts --record also writes the record =="
fi

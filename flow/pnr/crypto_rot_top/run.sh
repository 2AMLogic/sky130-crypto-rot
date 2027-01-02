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
#   ./flow/pnr/crypto_rot_top/run.sh --status      # one status read of the submitted job:
#                                                  # no guard, no launch, nothing collected
#   ROUTE_JOB_ID=<id> ROUTE_REQUEST_SHA256=<digest> \
#     ./flow/pnr/crypto_rot_top/run.sh --record --attach
#                                                  # collect a job submitted from ANOTHER
#                                                  # checkout (--submit-only prints both
#                                                  # values); ROUTE_JOB_ID alone is enough
#                                                  # for --status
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
NETLIST_DIR="verification/rtl/crypto_rot_top/netlist"
NETLIST="${NETLIST_DIR}/crypto_rot_top_synth.v"
CHECK_FRESH="${NETLIST_DIR}/check-fresh.sh"
OUT="${REPO_ROOT}/flow/build/pnr/crypto_rot_top"
PDK_ROOT="${PDK_ROOT:-${HOME}/.ciel}"
# The batch backend uploads the request file's OWN directory and refuses a
# netlist outside it (batch_input_outside_tree), so the derived batch request
# cannot live under flow/build/: it is derived into the committed netlist's
# directory and names that netlist. klt then installs the job's artifacts
# under that directory's .klt/place-and-route/ and writes the --submit-only
# manifest there (gitignored by name; the trng_if requests' precedent).
BATCH_REQUEST="${NETLIST_DIR}/route-batch-request.json"
BATCH_STAGE_DIR="${NETLIST_DIR}/.klt/place-and-route"
BATCH_MANIFEST="${BATCH_STAGE_DIR}/par-submit.json"
# The fleet image profile and the job timeout measured against it. klt
# place-and-route accepts two profiles, both on the fleet's OpenROAD image:
# "heavy" (klt's default: 16-vCPU workers, a 7200 s whole-job ceiling,
# BATCH_HEAVY_MAX_JOB_SECONDS) and "heavylong" (32-vCPU workers, 28800 s,
# BATCH_HEAVYLONG_MAX_JOB_SECONDS) -- both ceilings as 2am's
# infra/aws/batch-fleet.env stated them on 2027-01-01. The route of this
# block did not finish under heavy: job klt-par-1116356a6181 (2026-12-29,
# 16 vCPU) ended batch_job_timeout at 6900 s. So the derived request names
# heavylong, which needs klayout-tools 0.10.16 or later
# (2AMLogic/klayout-tools#11988); an older klt is refused by the capability
# probe below rather than left to run under the 2 h ceiling. The worker
# stops a job at the lower of this timeout and the profile's ceiling, so the
# timeout stays just under the ceiling: klt's own limit then fires first and
# the job ends as a clean batch_job_timeout with the stage files it had
# written collected, inside the fleet's stale-job margin. The thread count
# is the committed request's ("max": every vCPU of the fleet worker).
# Whether 8 h is enough is unmeasured; a route that outlives it needs a
# fleet-side change or a cheaper flow, not a larger number here.
ROUTE_IMAGE_PROFILE="${ROUTE_IMAGE_PROFILE:-heavylong}"
ROUTE_JOB_TIMEOUT_S="${ROUTE_JOB_TIMEOUT_S:-28500}"
# The fleet is vCPU-budgeted; a launch into a full fleet is refused with
# batch_no_capacity, so every batch launch waits for capacity (2am#6872).
CAPACITY_WAIT_S="${CAPACITY_WAIT_S:-600}"
# A job submitted from ANOTHER checkout. The route can outlive the session
# that launched it by hours, and klt's submit manifest -- the only handle
# --attach takes -- is gitignored scratch of the launching checkout, which a
# later session on another host does not have. --submit-only therefore
# prints the two values that are not derivable here: the job id, and the
# digest of the flow-defining request the job was submitted from. With both
# set and no manifest present, --attach rebuilds the manifest (see
# _rebuild_manifest); --status needs only the id.
ROUTE_JOB_ID="${ROUTE_JOB_ID:-}"
ROUTE_REQUEST_SHA256="${ROUTE_REQUEST_SHA256:-}"
# OpenROAD threads for the two LOCAL modes. The committed request says
# "max", which is right for a fleet worker that owns its vCPUs and wrong for
# a shared dispatch host, so the local driver bounds its own load here.
LOCAL_THREADS="${LOCAL_THREADS:-2}"

fail() { echo "pnr: $*" >&2; exit 1; }

THROUGH_CTS=0; RECORD=0; LOCAL_FULL_ROUTE=0; SUBMIT_ONLY=0; ATTACH=0; STATUS=0
for arg in "$@"; do
  case "${arg}" in
    --through-cts) THROUGH_CTS=1 ;;
    --record) RECORD=1 ;;
    --local-full-route) LOCAL_FULL_ROUTE=1 ;;
    --submit-only) SUBMIT_ONLY=1 ;;
    --attach) ATTACH=1 ;;
    --status) STATUS=1 ;;
    *) echo "unknown option: ${arg}" >&2; exit 2 ;;
  esac
done
if [ "${STATUS}" = 1 ] && [ "$#" -ne 1 ]; then
  echo "error: --status reads the submitted job's state and does nothing" >&2
  echo "  else; it takes no other option." >&2
  exit 2
fi
if [ "$((THROUGH_CTS + RECORD + STATUS))" -eq 0 ]; then
  echo "error: pick a mode: --through-cts (the stage bound, with or without" >&2
  echo "  --record), --record (the full-route contract; add" >&2
  echo "  --submit-only / --attach to split it across sessions, or" >&2
  echo "  --local-full-route only for a deliberate manual local route), or" >&2
  echo "  --status (read the submitted fleet job's state)." >&2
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
  python3 - "${REPO_ROOT}/${REQUEST}" "${REPO_ROOT}/${NETLIST}" "$@" <<'PY'
import json, os, subprocess, sys
src, committed, dst = sys.argv[1:4]
doc = json.load(open(src))
for kv in sys.argv[4:]:
    key, _, value = kv.partition("=")
    doc[key] = json.loads(value)
base = os.path.dirname(os.path.abspath(src))
resolved = doc["netlist"]
if not os.path.isabs(resolved):
    resolved = os.path.realpath(os.path.join(base, resolved))
root = os.path.dirname(os.path.dirname(os.path.abspath(src)))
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
# single-unit `--backend batch` place-and-route dispatch on the image
# profile this driver asks for. A version number does not answer this (a pin
# bump by itself establishes nothing -- issue #295 curation), so the
# installed tree is probed directly: place_and_route_batch.resolve_backend
# is the exact gate `klt place-and-route --backend batch` passes through
# before any OpenROAD starts, and refused single-unit batch dispatch before
# klt 0.10.0 (upstream 2AMLogic/klayout-tools#5799); PAR_IMAGE_PROFILES is
# the list request.batch.image_profile is validated against, and gained
# "heavylong" in klt 0.10.16 (upstream 2AMLogic/klayout-tools#11988). A klt
# without that list fails the import, which is the same refusal.
_batch_capable() {
  ROUTE_IMAGE_PROFILE="${ROUTE_IMAGE_PROFILE}" \
    "${REPO_ROOT}/.venv/bin/python3" - > /dev/null 2> "${OUT}/batch-probe.txt" <<'PY'
import os

from klayout_tools import place_and_route_batch
from klayout_tools.place_and_route_batch_job import PAR_IMAGE_PROFILES

place_and_route_batch.resolve_backend("batch", {}, units=1)
profile = os.environ["ROUTE_IMAGE_PROFILE"]
if profile not in PAR_IMAGE_PROFILES:
    raise SystemExit(f"image profile {profile!r} is not one this klt accepts "
                     f"for place-and-route (it accepts {PAR_IMAGE_PROFILES})")
PY
}

# _job_status <job id> <output file> -- one status read of a fleet job by id
# (klt place-and-route --job-status). It launches, collects and stages
# nothing, and needs no netlist: the committed request only tells klt which
# fleet to ask. The payload names the fleet's bucket, so it stays in build
# scratch and the callers print a summary without it.
_job_status() {
  ( cd "${REPO_ROOT}" && klt place-and-route "${REQUEST}" --pdk sky130A \
      --pdk-root "${PDK_ROOT}" --backend batch --job-status "$1" --format json ) > "$2"
}

# _submitted_job_id -- the job this checkout knows about: the one its submit
# manifest records, else ROUTE_JOB_ID. Naming a different job than the
# manifest's is refused rather than resolved silently either way.
_submitted_job_id() {
  python3 - "${REPO_ROOT}/${BATCH_MANIFEST}" "${BATCH_MANIFEST}" "${ROUTE_JOB_ID}" <<'PY'
import json, os, sys
manifest, shown, named = sys.argv[1:4]
recorded = json.load(open(manifest)).get("job_id") if os.path.isfile(manifest) else None
if recorded and named and recorded != named:
    raise SystemExit(f"pnr: ROUTE_JOB_ID names {named}, but {shown} records "
                     f"{recorded}: unset ROUTE_JOB_ID, or delete that manifest "
                     "once its job is done")
if not (recorded or named):
    raise SystemExit(f"pnr: no submitted job is known here: no manifest at {shown} "
                     "and ROUTE_JOB_ID is not set; launch one with "
                     "./flow/pnr/crypto_rot_top/run.sh --record --submit-only")
print(recorded or named)
PY
}

# _rebuild_manifest <temporary path> -- prepare the manifest of a job launched from
# another checkout, so `klt place-and-route --attach` can collect it here.
# Only what klt's documented manifest requires is written: the job id and
# the request digest are the submitting session's (ROUTE_JOB_ID,
# ROUTE_REQUEST_SHA256), the bucket, region and jobs prefix come from the
# job's own status read, and the profile and timeout are this driver's. The
# digest is deliberately NOT recomputed from this checkout's request: klt
# compares it with the request --attach is given and refuses on a mismatch
# (par_manifest_mismatch), which is what keeps a job that routed another
# request from being collected as this one's. The deck hashes are left out;
# klt then resolves them from the PDK at --pdk-root, as for an older
# manifest. The launch time is left out too: klt does not read it back, and
# the status read states when the job started, not when it was launched.
# This hand-writes a klt-owned file because klt has no attach-by-job-id;
# 2AMLogic/klayout-tools#12597 asks for one, and this function goes when it
# lands.
_rebuild_manifest() {
  _job_status "${ROUTE_JOB_ID}" "${OUT}/job-status.json"
  python3 - "${OUT}/job-status.json" "$1" \
      "${ROUTE_JOB_ID}" "${ROUTE_REQUEST_SHA256}" "${ROUTE_IMAGE_PROFILE}" \
      "${ROUTE_JOB_TIMEOUT_S}" "$(basename "${BATCH_REQUEST}")" <<'PY'
import json, re, sys
status_path, manifest, job_id, digest, profile, timeout, request = sys.argv[1:8]
if not re.fullmatch(r"[0-9a-f]{64}", digest):
    raise SystemExit("pnr: ROUTE_REQUEST_SHA256 must be the 64 hex digits "
                     "--submit-only printed as request_sha256")
st = json.load(open(status_path))
if not st.get("known_state", True):
    raise SystemExit(f"pnr: the fleet does not know a job {job_id} "
                     f"(state {st.get('state')!r}); nothing to collect")
bucket, uri = st.get("bucket"), st.get("job_uri")
head, tail = f"s3://{bucket}/", f"/{job_id}"
if not (bucket and isinstance(uri, str) and uri.startswith(head)
        and uri.endswith(tail) and len(uri) > len(head) + len(tail)):
    raise SystemExit(f"pnr: the status read of {job_id} does not name where "
                     "the job lives (bucket and job_uri); cannot rebuild its manifest")
doc = {
    "schema_version": 1,
    "job_id": job_id,
    "bucket": bucket,
    "region": st["region"],
    "jobs_prefix": uri[len(head):-len(tail)],
    "request": request,
    "request_sha256": digest,
    "image_profile": profile,
    "job_timeout_s": float(timeout),
    "hdl_toplevel": "crypto_rot_top",
    "target_stage": "route",
}
with open(manifest, "w") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
print(f"prepared a temporary manifest for job {job_id} (state {st.get('state')}), "
      "submitted from another checkout")
PY
}

# klt installs over the previous run. Move only the three route outputs
# aside under the checkout lock, leaving par-submit.json and logs in place.
# An omitted artifact must be missing when we check the new report.
_set_aside_batch_outputs() {
  local path previous=""
  for path in "${REPO_ROOT}/${BATCH_STAGE_DIR}"/crypto_rot_top.{gds,def,v}; do
    [ -e "${path}" ] || [ -L "${path}" ] || continue
    if [ -z "${previous}" ]; then
      previous="$(mktemp -d "${OUT}/previous-route.XXXXXX")"
      echo "saving prior fleet outputs in ${previous}"
    fi
    mv "${path}" "${previous}/"
  done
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
# the artifacts are installed under BATCH_STAGE_DIR. Only the three paths
# cleared by _set_aside_batch_outputs can establish fresh batch output,
# even if the report names a repo-scoped path. Staging alone makes no claim. The
# record generator binds each staged file by hash or refuses.
#
# The run must also have placed the committed netlist's BYTES, checked here
# before anything is staged. klt's --attach compares the request's fields
# and the Liberty deck, never the netlist itself, and a job collected from
# another checkout (ROUTE_JOB_ID) routed whatever that checkout had at the
# same path. make_record.py refuses such a record as well, but it runs after
# the copy, which would leave a route of another netlist under layout/.
_check_response() {
  python3 - "${OUT}/pnr.json" "$1" "${REPO_ROOT}" "$2" "${REPO_ROOT}/${BATCH_STAGE_DIR}" \
    "${REPO_ROOT}/${NETLIST}" <<'PY'
import hashlib, json, os, subprocess, sys

response, stage, repo, backend, stage_dir, netlist = sys.argv[1:7]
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

placed_hash = ((d.get("provenance") or {}).get("input") or {}).get("content_hash")
with open(netlist, "rb") as fh:
    committed_hash = "sha256:" + hashlib.sha256(fh.read()).hexdigest()
if placed_hash != committed_hash:
    fail(f"the run placed a different netlist ({placed_hash}) than the committed "
         f"one ({committed_hash}); nothing is staged or recorded")

def repo_file(field):  # the file a {path, scope:"repo"} envelope names, or None
    env = d.get(field)
    if not (isinstance(env, dict) and env.get("scope") == "repo" and env.get("path")):
        return None
    # REPO_ROOT/path rather than os.path.join, as the shell reader resolved
    # it: a repo-scoped path stays under the repo even when written absolute.
    path = f"{repo}/{env['path']}"
    return path if os.path.isfile(path) else None

def routed_file(field, name, refusal):
    if backend != "batch":
        return repo_file(field) or fail(refusal)
    path = os.path.join(stage_dir, name)
    if not os.path.isfile(path) or os.path.islink(path):
        fail(refusal)
    env = d.get(field)
    if isinstance(env, dict) and env.get("scope") == "repo":
        if repo_file(field) != path:
            fail(refusal)
    else:
        print(f"  {field}: external in the fleet report; staged from "
              f"{os.path.relpath(path, repo)}")
    return path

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

if [ "${STATUS}" = 1 ]; then
  JOB_ID="$(_submitted_job_id)"
  echo "== fleet job ${JOB_ID}: one status read (klt place-and-route --job-status) =="
  # A read can run while --attach is waiting. Keep its response private.
  STATUS_FILE="$(mktemp "${OUT}/job-status.XXXXXX")"
  trap 'rm -f "${STATUS_FILE}"' EXIT
  _job_status "${JOB_ID}" "${STATUS_FILE}"
  python3 - "${STATUS_FILE}" <<'PY'
import json, sys
st = json.load(open(sys.argv[1]))
inst = st.get("instance") or {}
print(f"state: {st.get('state')} ({st.get('detail') or 'no detail'}), "
      f"terminal: {st.get('terminal')}")
# The fleet writes this status at state changes, not continuously: for a
# running job "last written" is when it started executing, and only a
# finished job has an elapsed time worth printing.
print(f"  started {st.get('started_at')}, status last written {st.get('updated_at')}")
if st.get("terminal"):
    print(f"  ran {st.get('elapsed_seconds')} s, exit code {st.get('exit_code')}")
print(f"  worker {inst.get('instance_type')}, {inst.get('vcpus')} vCPU")
if st.get("terminal"):
    print("the job has ended; collect it with: "
          "./flow/pnr/crypto_rot_top/run.sh --record --attach")
else:
    print("the job has not ended; --record --attach would wait for it. "
          "Do not submit another.")
PY
  exit 0
fi

# klt's own lock starts after the manifest check and synthesis, and ends
# before staging. Keep this descriptor open through the entire run. Local
# modes share freshness.txt, pnr.json and layout/ with fleet collections.
exec 9>>"${OUT}/run.lock"
python3 - 9 <<'PY'
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit("pnr: another place-and-route run is active in this checkout")
PY

if [ "${RECORD}" = 1 ] && [ "${THROUGH_CTS}" = 0 ] && [ "${LOCAL_FULL_ROUTE}" = 0 ]; then
  # Both bare --record and --record --submit-only launch a fleet job.
  # A job named here or saved in this checkout may still hold a fleet slot.
  if [ "${ATTACH}" = 0 ]; then
    if [ -n "${ROUTE_JOB_ID}" ]; then
      fail "ROUTE_JOB_ID names a submitted job (${ROUTE_JOB_ID}): collect it with --record --attach, or unset it to launch a new one"
    elif [ -f "${REPO_ROOT}/${BATCH_MANIFEST}" ]; then
      fail "a submitted job is already on record (${BATCH_MANIFEST}): collect it with --record --attach, or delete that manifest once its job is done"
    fi
  fi

  # Every batch path (blocking, --submit-only, --attach) is the full-route
  # contract. The capability refusal comes BEFORE the freshness guard:
  # refusing is a usage decision, not a run, and must not spend two minutes
  # of synthesis first.
  if ! _batch_capable; then
    {
      echo "  installed klt refuses single-unit batch place-and-route on the ${ROUTE_IMAGE_PROFILE} profile:"
      sed -e 's/^/    /' "${OUT}/batch-probe.txt" 2>/dev/null || true
    } >&2
    fail "the full detailed route (issue #47) cannot be dispatched from this host: an explicit single-unit --backend batch place-and-route on the ${ROUTE_IMAGE_PROFILE} image profile is refused by the installed klt pin (single-unit batch needs klayout-tools 0.10.0 or later, 2AMLogic/klayout-tools#5799; a 0.10.0 client lands on an image without OpenROAD, so 0.10.1 or later; the heavylong profile needs 0.10.16 or later, 2AMLogic/klayout-tools#11988). No local route is started by default. Deliberate manual run in a window that fits: ./flow/pnr/crypto_rot_top/run.sh --record --local-full-route"
  fi
fi
PENDING_MANIFEST=""
if [ "${ATTACH}" = 1 ]; then
  # Before the two-minute guard: nothing to collect is a usage error, and a
  # job named from another checkout gets its manifest rebuilt (one status
  # read) before any synthesis is spent.
  if [ -f "${REPO_ROOT}/${BATCH_MANIFEST}" ]; then
    _submitted_job_id > /dev/null   # a ROUTE_JOB_ID naming another job is refused
  elif [ -n "${ROUTE_JOB_ID}" ] && [ -n "${ROUTE_REQUEST_SHA256}" ]; then
    # klt checks the supplied digest on --attach. A failed attempt must
    # leave the caller free to retry with a corrected digest.
    mkdir -p "${REPO_ROOT}/${BATCH_STAGE_DIR}"
    PENDING_MANIFEST="$(mktemp "${REPO_ROOT}/${BATCH_MANIFEST}.XXXXXX")"
    trap 'rm -f "${PENDING_MANIFEST}"' EXIT
    _rebuild_manifest "${PENDING_MANIFEST}"
  else
    fail "no --submit-only manifest at ${BATCH_MANIFEST}; launch first: ./flow/pnr/crypto_rot_top/run.sh --record --submit-only -- or, for a job submitted from another checkout, set ROUTE_JOB_ID and ROUTE_REQUEST_SHA256 to the two values its --submit-only printed"
  fi
fi

# The modes share one guard, dispatch and response check (issue #424: each
# had a copy per mode; #47's batch expansion had grown the dispatch back to
# five). The guard runs once; the mode then selects everything the ONE klt
# invocation runs with -- the request, the backend (also handed to the
# response checker), the extra arguments and the output file -- and the
# stage the response must report.
_freshness
KLT_ARGS=(--pdk sky130A --pdk-root "${PDK_ROOT}" --format json)
MODE_OUTPUT="pnr.json"
if [ "${THROUGH_CTS}" = 1 ]; then
  MODE_REQUEST="${OUT}/cts-request.json"; MODE_STAGE="cts"; MODE_BACKEND="local"
  MODE_ARGS=(--threads "${LOCAL_THREADS}")
  echo "== place-and-route through CTS (klt place-and-route, target_stage cts, local) =="
  _derive_request "${MODE_REQUEST}" 'target_stage="cts"'
elif [ "${LOCAL_FULL_ROUTE}" = 1 ]; then
  MODE_REQUEST="${REQUEST}"; MODE_STAGE="route"; MODE_BACKEND="local"
  MODE_ARGS=(--threads "${LOCAL_THREADS}")
  echo "== full route, LOCAL (deliberate manual opt-in) =="
else
  MODE_REQUEST="${REPO_ROOT}/${BATCH_REQUEST}"; MODE_STAGE="route"; MODE_BACKEND="batch"
  _derive_request "${MODE_REQUEST}" \
    "batch={\"image_profile\": \"${ROUTE_IMAGE_PROFILE}\", \"job_timeout_s\": ${ROUTE_JOB_TIMEOUT_S}}"
  if [ "${ATTACH}" = 1 ]; then
    MODE_ARGS=(--attach "${PENDING_MANIFEST:-${REPO_ROOT}/${BATCH_MANIFEST}}")
    echo "== full route: collecting the submitted fleet job (klt place-and-route --attach) =="
  elif [ "${SUBMIT_ONLY}" = 1 ]; then
    MODE_ARGS=(--submit-only --wait-for-capacity "${CAPACITY_WAIT_S}")
    MODE_OUTPUT="submit.json"
    echo "== full route: launching one fleet job (klt place-and-route --backend batch --submit-only, profile ${ROUTE_IMAGE_PROFILE}, job timeout ${ROUTE_JOB_TIMEOUT_S} s) =="
  else
    MODE_ARGS=(--wait-for-capacity "${CAPACITY_WAIT_S}")
    echo "== full route (klt place-and-route --backend batch, profile ${ROUTE_IMAGE_PROFILE}, job timeout ${ROUTE_JOB_TIMEOUT_S} s) =="
  fi
  if [ "${SUBMIT_ONLY}" = 0 ]; then
    _set_aside_batch_outputs
  fi
fi
( cd "${REPO_ROOT}" && klt place-and-route "${MODE_REQUEST}" "${KLT_ARGS[@]}" \
    --backend "${MODE_BACKEND}" "${MODE_ARGS[@]}" ) > "${OUT}/${MODE_OUTPUT}"
if [ -n "${PENDING_MANIFEST}" ]; then
  mv "${PENDING_MANIFEST}" "${REPO_ROOT}/${BATCH_MANIFEST}"
  trap - EXIT
fi
if [ "${SUBMIT_ONLY}" = 1 ]; then
  python3 - "${OUT}/submit.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
print(f"submitted: job {s['job_id']}, target stage {s['target_stage']}, "
      f"launched {s.get('launched_at')}; it keeps running after this session.")
print("read its state with: ./flow/pnr/crypto_rot_top/run.sh --status")
print("collect it with: ./flow/pnr/crypto_rot_top/run.sh --record --attach")
print("from another checkout (no manifest there), put this in front of either:")
print(f"  ROUTE_JOB_ID={s['job_id']} ROUTE_REQUEST_SHA256={s.get('request_sha256')}")
PY
  exit 0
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

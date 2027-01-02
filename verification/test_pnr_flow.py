"""Tests for the crypto_rot_top place-and-route runner and record generator (issue #295).

The runner tests exercise the real run.sh with stub tools. They check that
netlist freshness is verified before klt runs, the CTS request resolves the
committed netlist, and a full route uses the requested backend. The record
tests exercise the generator directly with small DEF and response fixtures.
"""

import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PNR_RUN = REPO / "flow/pnr/crypto_rot_top/run.sh"
PNR_REQUEST = REPO / "layout/place-and-route.json"
PNR_NETLIST = "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"

_KLT_STUB = """#!%(python)s
# Answers as `klt place-and-route` would for the request it was handed: the
# stage comes from the request document itself and the input hash from the
# netlist that document resolves -- so a derived request that stopped
# resolving the committed netlist fails here, visibly. STUB_RESPONSE_PATCH
# (a JSON object) is merged over that answer, so a refusal case -- an error
# status, a run that stopped at another stage, incomplete power delivery --
# is one environment variable away. --submit-only answers with the manifest
# a launch leaves behind; --job-status answers one status read of the named
# job (STUB_JOB_STATE sets its state) and touches nothing, the netlist
# included; STUB_FLEET_EXTERNAL=1 makes a full route answer the
# way a fleet runner does -- artifacts installed under .klt/place-and-route/,
# every path {"path": null, "scope": "external"} (the runner has no git
# checkout).
import hashlib, json, os, sys
with open(os.environ["STUB_LOG"], "a") as fh:
    fh.write("klt " + " ".join(sys.argv[1:]) + "\\n")
if "--job-status" in sys.argv[1:]:
    job = sys.argv[sys.argv.index("--job-status") + 1]
    state = os.environ.get("STUB_JOB_STATE", "running")
    json.dump({"schema_version": 1, "job_id": job, "bucket": "stub-bucket",
               "region": "stub-region-1", "job_uri": "s3://stub-bucket/stub/jobs/" + job,
               "state": state, "terminal": state != "running",
               "known_state": state != "pending", "detail": "stub",
               "started_at": "2026-12-23T00:00:10Z", "updated_at": "2026-12-23T00:00:20Z",
               "elapsed_seconds": 10, "exit_code": "",
               "instance": {"instance_type": "stub.8xlarge", "vcpus": "32"}},
              sys.stdout, indent=2)
    raise SystemExit(0)
req_path = next(a for a in sys.argv[1:] if not a.startswith("-") and a.endswith(".json"))
base = os.path.dirname(os.path.abspath(req_path))
req = json.load(open(req_path))
net = req["netlist"]
net = net if os.path.isabs(net) else os.path.normpath(os.path.join(base, net))
h = hashlib.sha256(open(net, "rb").read()).hexdigest()
stage = req.get("target_stage", "route")
batch = sys.argv[sys.argv.index("--backend") + 1] == "batch"
scratch = os.path.join(base, ".klt", "place-and-route" if batch else "stub")
os.makedirs(scratch, exist_ok=True)
repo = os.environ["STUB_REPO"]
def envelope(path):
    return {"path": os.path.relpath(path, repo), "scope": "repo"}
if "--submit-only" in sys.argv[1:]:
    manifest = os.path.join(scratch, "par-submit.json")
    with open(manifest, "w") as fh:
        json.dump({"schema_version": 1, "job_id": "klt-par-stub"}, fh)
    json.dump({"schema_version": 1, "status": "submitted", "job_id": "klt-par-stub",
               "target_stage": stage, "launched_at": "2026-12-23T00:00:00Z",
               "request_sha256": "ab" * 32,
               "manifest_path": manifest}, sys.stdout, indent=2)
    raise SystemExit(0)
if "--attach" in sys.argv[1:]:
    submitted = json.load(open(sys.argv[sys.argv.index("--attach") + 1]))
    expected = os.environ.get("STUB_REQUEST_SHA256")
    if expected and submitted["request_sha256"] != expected:
        raise SystemExit("par_manifest_mismatch")
resp = {
    "status": "ok", "stage_reached": stage, "hdl_toplevel": "crypto_rot_top",
    "engine": "openroad", "engine_version": "stub",
    "die_area_um2": 1.25, "core_area_um2": 1.0, "utilization_pct": 41.7,
    "worst_slack_ns": None, "warnings": [],
    "unrouted_def_path": None, "def_path": None, "gds_path": None,
    "verilog_path": None,
    "power": {"placed": {"status": "complete", "tapcells": 40,
                          "endcaps": 30, "special_nets": 2, "missing": []}},
    "provenance": {
        "klt_version": "0.8.0-stub",
        "pdk": {"name": "sky130A", "version": "stub"},
        "deck": {"name": "sky130_fd_sc_hd__tt_025C_1v80",
                  "content_hash": "sha256:" + "0" * 64},
        "input": {"content_hash": "sha256:" + h},
    },
}
if stage == "cts":
    cts_def = os.path.join(scratch, "crypto_rot_top.cts.def")
    with open(cts_def, "w") as fh:
        fh.write("COMPONENTS 3 ;\\n- a sky130_fd_sc_hd__buf_1 ;\\n"
                 "- b sky130_fd_sc_hd__buf_2 ;\\n- c sky130_fd_sc_hd__dfxtp_1 ;\\n"
                 "END COMPONENTS\\n")
    resp["unrouted_def_path"] = envelope(cts_def)
else:
    paths = {}
    for ext in ("def", "gds", "v"):
        paths[ext] = os.path.join(scratch, "crypto_rot_top." + ext)
        if ext == os.environ.get("STUB_OMIT_ARTIFACT"):
            continue
        if ext == "gds" and os.environ.get("STUB_READ_ONLY_GDS"):
            os.replace(os.environ["STUB_READ_ONLY_GDS"], paths[ext])
            continue
        with open(paths[ext], "w") as fh:
            fh.write("stub " + ext + "\\n")
    if os.environ.get("STUB_FLEET_EXTERNAL") == "1":
        external = {"path": None, "scope": "external"}
        resp["def_path"] = resp["gds_path"] = resp["verilog_path"] = dict(external)
    else:
        resp["def_path"] = envelope(paths["def"])
        resp["gds_path"] = envelope(paths["gds"])
        resp["verilog_path"] = envelope(paths["v"])
resp.update(json.loads(os.environ.get("STUB_RESPONSE_PATCH", "{}")))
json.dump(resp, sys.stdout, indent=2)
"""

_FRESH_STUB = """#!/usr/bin/env bash
echo "freshness-guard-ran" >> %(log)s
if [ -n "${STUB_RESUME_GUARD:-}" ]; then
    while [ ! -f "$STUB_RESUME_GUARD" ]; do sleep 0.02; done
fi
echo "check-fresh: fresh (stub)"
exit %(rc)s
"""

# The venv python3 stub: real Python for everything else run.sh does with it
# (the JSON helpers and the request derivation are code under test), and the
# one controlled answer the capability probe asks for -- see the stub's own
# header for how the probe's invocation shape is recognized.
_PY_PROBE_STUB = """#!/usr/bin/env bash
# `python3 -` (stdin heredoc, the capability probe's exact shape -- nothing
# else in run.sh invokes it that way) gets the controlled answer; every other
# invocation is real Python, so the JSON helpers and the request derivation
# stay code under test. With STUB_PY_LOG set, every invocation is logged
# first (the probe's included) as ONE line -- a newline inside a `-c`
# program is flattened, so a log line is an invocation and a test can count
# the Python processes run.sh starts and see their arguments.
[ -z "${STUB_PY_LOG:-}" ] || echo "python3 ${*//$'\\n'/ }" >> "${STUB_PY_LOG}"
if [ "$#" -eq 1 ] && [ "$1" = "-" ]; then exit %(probe_rc)s; fi
exec %(python)s "$@"
"""

# A stand-in for the record generator: it logs its arguments, so a test can
# tell which modes reach it and with what. The record itself is the
# generator tests' subject, at the end of this module.
_RECORD_STUB = """\
import os, sys
with open(os.environ["STUB_LOG"], "a") as fh:
    fh.write("make_record " + " ".join(sys.argv[1:]) + "\\n")
"""


def _pnr_repo(tmp_path, *, probe_rc=0, fresh_rc=0):
    """A minimal repo around the REAL run.sh, with stub .venv tools.

    Everything run.sh checks for exists; klt, the capability probe and
    check-fresh.sh append to one log, so "the guard runs first" is asserted
    from the log's order, not assumed.
    """
    repo = tmp_path / "repo"
    flow = repo / "flow/pnr/crypto_rot_top"
    flow.mkdir(parents=True)
    shutil.copy2(PNR_RUN, flow / "run.sh")
    (repo / "layout").mkdir(parents=True)
    shutil.copy2(PNR_REQUEST, repo / "layout/place-and-route.json")
    net = repo / PNR_NETLIST
    net.parent.mkdir(parents=True)
    net.write_text("module crypto_rot_top; endmodule\n")
    (net.parent / "synthesize-envelope.json").write_text(json.dumps(
        {"netlist_sha256": "sha256:"
         + hashlib.sha256(net.read_bytes()).hexdigest()}))
    fresh = net.parent / "check-fresh.sh"
    fresh.write_text(_FRESH_STUB % {"log": shlex.quote(str(tmp_path / "calls.log")),
                                    "rc": fresh_rc})
    fresh.chmod(0o755)
    (repo / "spec").mkdir()
    (repo / "spec/target-spec.md").write_text(
        "| Item | Target |\n|---|---|\n"
        "| Area budget | <= 0.50 mm^2 core at 40 % utilization "
        "(placeholder budget, to be re-set from the first SYNTH report; "
        "not a result) | 0.75 mm^2 |\n")
    venv_bin = repo / ".venv/bin"
    venv_bin.mkdir(parents=True)
    # The record generator is always a stand-in that logs its arguments: the
    # record itself is the generator tests' subject, at the end of this module.
    (flow / "make_record.py").write_text(_RECORD_STUB)
    klt = venv_bin / "klt"
    klt.write_text(_KLT_STUB % {"python": sys.executable})
    klt.chmod(0o755)
    py = venv_bin / "python3"
    py.write_text(_PY_PROBE_STUB % {"probe_rc": probe_rc,
                                    "python": sys.executable})
    py.chmod(0o755)
    return repo


def _pnr_run(repo, tmp_path, *args, response_patch=None, python_log=None,
             fleet_external=False, extra_env=None):
    """Run the real run.sh from OUTSIDE the repo root, as an operator would.

    `response_patch` is merged over the klt stub's answer (a refusal case);
    `python_log` names a file that receives one line per real Python
    invocation run.sh makes; `fleet_external` makes a full route answer the
    way a fleet runner does (paths `external`, artifacts under the install
    directory); `extra_env` is added last (the ROUTE_* knobs, the stub's
    job state). The ROUTE_* knobs of the calling shell never leak in.
    """
    env = dict(os.environ, STUB_LOG=str(tmp_path / "calls.log"), STUB_REPO=str(repo))
    for knob in ("ROUTE_JOB_ID", "ROUTE_REQUEST_SHA256", "ROUTE_IMAGE_PROFILE",
                 "ROUTE_JOB_TIMEOUT_S", "CAPACITY_WAIT_S"):
        env.pop(knob, None)
    env.update(extra_env or {})
    if response_patch is not None:
        env["STUB_RESPONSE_PATCH"] = json.dumps(response_patch)
    if python_log is not None:
        env["STUB_PY_LOG"] = str(python_log)
    if fleet_external:
        env["STUB_FLEET_EXTERNAL"] = "1"
    env.pop("KLT_SIM_BACKEND", None)
    return subprocess.run(
        ["bash", str(repo / "flow/pnr/crypto_rot_top/run.sh"), *args],
        capture_output=True, text=True, cwd=tmp_path, env=env, timeout=20)


def _pnr_log(tmp_path):
    log = tmp_path / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


def _pnr_out(repo, name=""):
    out = repo / "flow/build/pnr/crypto_rot_top"
    return out / name if name else out


def _batch_request(repo):
    """The derived batch request: beside the committed netlist, because the
    batch backend uploads the request's own directory and refuses a netlist
    outside it."""
    return repo / "verification/rtl/crypto_rot_top/netlist/route-batch-request.json"


def _batch_manifest(repo):
    return repo / "verification/rtl/crypto_rot_top/netlist/.klt/place-and-route/par-submit.json"


def test_through_cts_bounds_the_stage_and_guards_freshness_first(tmp_path):
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, "--through-cts")
    assert done.returncode == 0, done.stderr
    log = _pnr_log(tmp_path)
    assert log[0] == "freshness-guard-ran", "the stale-netlist guard runs first"
    klt_line = next(line for line in log if line.startswith("klt "))
    assert "--backend local" in klt_line, "the stage-bounded run stays local"
    derived = _pnr_out(repo, "cts-request.json")
    req = json.loads(derived.read_text())
    assert req["target_stage"] == "cts", "the stage bound is the request's own"
    resolved = (derived.parent / req["netlist"]).resolve()
    committed = (repo / PNR_NETLIST).resolve()
    assert resolved == committed, \
        "the derived request still resolves the committed netlist"
    pnr = json.loads(_pnr_out(repo, "pnr.json").read_text())
    assert pnr["stage_reached"] == "cts"


def test_derived_request_checks_copy_bytes_and_uses_the_committed_path(tmp_path):
    repo = _pnr_repo(tmp_path)
    committed = repo / PNR_NETLIST
    request = repo / "layout/place-and-route.json"
    copy = request.parent / "netlist copy.v"
    shutil.copy2(committed, copy)
    doc = json.loads(request.read_text())
    doc["netlist"] = copy.name
    request.write_text(json.dumps(doc))

    done = _pnr_run(repo, tmp_path, "--through-cts")
    assert done.returncode == 0, done.stderr
    derived = _pnr_out(repo, "cts-request.json")
    netlist = json.loads(derived.read_text())["netlist"]
    assert (derived.parent / netlist).resolve() == committed

    with copy.open("r+b") as fh:
        fh.write(b"X")
    shutil.copystat(committed, copy)
    (tmp_path / "calls.log").unlink(missing_ok=True)
    done = _pnr_run(repo, tmp_path, "--through-cts")
    assert done.returncode != 0
    assert "is not the committed" in done.stderr
    assert _pnr_log(tmp_path) == ["freshness-guard-ran"]


def test_cmp_error_stops_dispatch(tmp_path):
    repo = _pnr_repo(tmp_path)
    cmp_stub = repo / ".venv/bin/cmp"
    cmp_stub.write_text("#!/bin/sh\nexit 2\n")
    cmp_stub.chmod(0o755)
    done = _pnr_run(repo, tmp_path, "--record")
    assert done.returncode != 0
    assert "cmp exit 2" in done.stderr
    assert _pnr_log(tmp_path) == ["freshness-guard-ran"]


def test_one_directory_definition_names_the_netlist_for_guard_and_requests(tmp_path):
    """The freshness guard, the hash and the derived requests' byte
    comparison must all name ONE file. The driver builds NETLIST and
    CHECK_FRESH from NETLIST_DIR and hands _derive_request the same
    "${REPO_ROOT}/${NETLIST}", so repointing that one definition (and the
    request) moves everything: both derivations compare against the moved
    netlist -- a path hard-coded a second time inside the derivation would
    name a file that is no longer there (cmp exit 2) and stop both modes --
    and the batch request, the installed artifacts and the staged outputs
    follow the netlist's directory. The directory name carries a space, so
    the one definition is quoted wherever it is passed on."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    old = repo / "verification/rtl/crypto_rot_top/netlist"
    moved = old.with_name("netlist moved")
    shutil.move(str(old), str(moved))
    driver = repo / "flow/pnr/crypto_rot_top/run.sh"
    source = driver.read_text()
    definition = 'NETLIST_DIR="verification/rtl/crypto_rot_top/netlist"'
    assert source.count(definition) == 1, \
        "the driver defines the netlist directory exactly once"
    driver.write_text(source.replace(
        definition, 'NETLIST_DIR="verification/rtl/crypto_rot_top/netlist moved"'))
    request = repo / "layout/place-and-route.json"
    doc = json.loads(request.read_text())
    doc["netlist"] = doc["netlist"].replace("/netlist/", "/netlist moved/")
    request.write_text(json.dumps(doc))
    committed = (moved / "crypto_rot_top_synth.v").resolve()

    done = _pnr_run(repo, tmp_path, "--through-cts")
    assert done.returncode == 0, done.stderr
    cts = _pnr_out(repo, "cts-request.json")
    assert (cts.parent / json.loads(cts.read_text())["netlist"]).resolve() \
        == committed, "the stage bound compares against the moved netlist"

    done = _pnr_run(repo, tmp_path, "--record", fleet_external=True)
    assert done.returncode == 0, done.stderr
    batch = moved / "route-batch-request.json"
    req = json.loads(batch.read_text())
    assert req["netlist"] == "crypto_rot_top_synth.v"
    assert (batch.parent / req["netlist"]).resolve() == committed, \
        "the batch request compares against the moved netlist"
    installed = moved / ".klt/place-and-route"
    assert (repo / "layout/crypto_rot_top.gds").read_text() \
        == (installed / "crypto_rot_top.gds").read_text(), \
        "the job's artifacts install under the moved directory"
    assert not old.exists(), "nothing is left behind under the old directory"


def test_a_stale_netlist_prevents_any_invocation_and_record(tmp_path):
    repo = _pnr_repo(tmp_path, fresh_rc=3)
    done = _pnr_run(repo, tmp_path, "--through-cts", "--record")
    assert done.returncode != 0
    assert "STALE" in done.stderr
    assert not [l for l in _pnr_log(tmp_path) if l.startswith("klt ")], \
        "no klt invocation after a failed guard"
    assert not _pnr_out(repo, "pnr.json").exists()
    assert not (repo / "verification/records").exists(), "no record either"


def test_full_route_refuses_without_single_unit_batch(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=1)
    done = _pnr_run(repo, tmp_path, "--record")
    assert done.returncode != 0
    assert "--local-full-route" in done.stderr, "the refusal names the opt-in"
    assert "0.10.1 or later" in done.stderr, "and the pin that ends it"
    assert "klayout-tools#5799" in done.stderr
    assert "heavylong" in done.stderr, "the profile the probe asked about"
    assert "0.10.16 or later" in done.stderr and "klayout-tools#11988" in done.stderr
    assert not [l for l in _pnr_log(tmp_path) if l.startswith("klt ")], \
        "no local route call, no batch dispatch"
    assert not _pnr_out(repo, "pnr.json").exists(), "no record evidence either"
    assert not (repo / "layout/place-and-route-envelope.json").exists()
    assert not _pnr_log(tmp_path), "a refusal spends nothing, not even the guard"


def test_full_route_batches_once_the_pin_supports_it(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record")
    assert done.returncode == 0, done.stderr
    log = _pnr_log(tmp_path)
    assert log[0] == "freshness-guard-ran", "guard first on the batch path too"
    klt_line = next(l for l in log if l.startswith("klt "))
    assert "--backend batch" in klt_line, "the dispatch is explicit batch"
    assert "--wait-for-capacity 600" in klt_line, \
        "a full fleet is waited for, not reported as a failure"
    req = json.loads(_batch_request(repo).read_text())
    assert req["target_stage"] == "route"
    assert req["batch"] == {"image_profile": "heavylong", "job_timeout_s": 28500}, \
        "the long profile by name (klt's default is the 7200 s heavy one), and a " \
        "timeout under its 28800 s ceiling, so klt's own limit fires first"
    # the batch backend uploads the request's directory and refuses a netlist
    # outside it: the derived request sits beside the committed netlist and
    # names that file
    assert req["netlist"] == "crypto_rot_top_synth.v"
    assert (_batch_request(repo).parent / req["netlist"]).resolve() \
        == (repo / PNR_NETLIST).resolve()
    # the thread count is the committed request's, not the driver's local bound
    assert req["threads"] == json.loads(PNR_REQUEST.read_text())["threads"]
    assert "--threads" not in klt_line
    assert not _pnr_out(repo, "route-batch-request.json").exists(), \
        "nothing batch-shaped is derived under flow/build/"
    # the expensive output is staged out of gitignored scratch
    assert (repo / "layout/crypto_rot_top.gds").exists()
    assert (repo / "layout/place-and-route-envelope.json").exists()


def test_a_fleet_report_with_external_paths_stages_from_the_install_dir(tmp_path):
    """A fleet runner has no git checkout, so klt reports the job's own
    outputs as external even after installing them under the request
    directory's .klt/place-and-route/. The driver stages them from there, by
    the names klt documents, instead of refusing a completed route -- and
    says so on stdout."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", fleet_external=True)
    assert done.returncode == 0, done.stderr
    installed = repo / "verification/rtl/crypto_rot_top/netlist/.klt/place-and-route"
    for staged, name in (("crypto_rot_top.gds", "crypto_rot_top.gds"),
                         ("crypto_rot_top.def", "crypto_rot_top.def"),
                         ("crypto_rot_top_pnr.v", "crypto_rot_top.v")):
        assert (repo / "layout" / staged).read_text() == (installed / name).read_text()
    for field in ("gds_path", "def_path", "verilog_path"):
        assert f"{field}: external in the fleet report" in done.stdout


_BATCH_LAUNCHES = (("--record",), ("--record", "--submit-only"))
_FAR_JOB = {"ROUTE_JOB_ID": "klt-par-far", "ROUTE_REQUEST_SHA256": "cd" * 32}


@pytest.mark.parametrize("mode", _BATCH_LAUNCHES, ids=["blocking", "submit-only"])
def test_concurrent_submit_cannot_race_the_freshness_guard(tmp_path, mode):
    """Pause the first launcher after its manifest check, before klt starts."""
    repo = _pnr_repo(tmp_path)
    resume = tmp_path / "resume"
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(_pnr_run, repo, tmp_path, *mode,
                            extra_env={"STUB_RESUME_GUARD": str(resume)})
        try:
            deadline = time.monotonic() + 10
            while "freshness-guard-ran" not in _pnr_log(tmp_path):
                assert not first.done() and time.monotonic() < deadline
                time.sleep(0.02)
            second = _pnr_run(repo, tmp_path, "--record", "--submit-only")
            assert second.returncode != 0 and "active in this checkout" in second.stderr
            assert _pnr_log(tmp_path) == ["freshness-guard-ran"]
        finally:
            resume.touch()
        done = first.result()
    assert done.returncode == 0, done.stderr
    assert len([line for line in _pnr_log(tmp_path) if line.startswith("klt ")]) == 1
    assert _batch_manifest(repo).exists() == ("--submit-only" in mode)


def test_submit_only_launches_and_attach_collects(tmp_path):
    """The full-route contract split across sessions: --submit-only launches
    the job, records its manifest and stages and records nothing; a second
    launch is refused while that manifest stands (the first job may still
    hold a fleet slot); --attach collects, stages and records exactly as the
    blocking form."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    (repo / "flow/pnr/crypto_rot_top/make_record.py").write_text(_RECORD_STUB)
    done = _pnr_run(repo, tmp_path, "--record", "--submit-only")
    assert done.returncode == 0, done.stderr
    assert "job klt-par-stub" in done.stdout
    assert f"ROUTE_JOB_ID=klt-par-stub ROUTE_REQUEST_SHA256={'ab' * 32}" in done.stdout, \
        "the two values another checkout needs to collect this job"
    klt_line = next(l for l in _pnr_log(tmp_path) if l.startswith("klt "))
    assert "--backend batch --submit-only --wait-for-capacity 600" in klt_line
    assert _batch_manifest(repo).exists()
    assert not (repo / "layout/crypto_rot_top.gds").exists(), "nothing to stage yet"
    assert not _pnr_out(repo, "pnr.json").exists()

    (tmp_path / "calls.log").unlink(missing_ok=True)
    for mode in _BATCH_LAUNCHES:
        done = _pnr_run(repo, tmp_path, *mode)
        assert done.returncode != 0, mode
        assert "already on record" in done.stderr
    assert _pnr_log(tmp_path) == [], "refused before the guard spends any synthesis"

    (tmp_path / "calls.log").unlink(missing_ok=True)
    done = _pnr_run(repo, tmp_path, "--record", "--attach")
    assert done.returncode == 0, done.stderr
    log = _pnr_log(tmp_path)
    klt_line = next(l for l in log if l.startswith("klt "))
    assert f"--backend batch --attach {_batch_manifest(repo)}" in klt_line
    assert "--wait-for-capacity" not in klt_line, "attach launches nothing to wait for"
    assert (repo / "layout/crypto_rot_top.gds").exists()
    reached = [l for l in log if l.startswith("make_record ")]
    pdk_root = os.environ.get("PDK_ROOT") or os.path.join(os.environ["HOME"], ".ciel")
    assert reached == [f"make_record --route --out-dir {_pnr_out(repo)} --pdk-root {pdk_root}"]


def test_attach_without_a_submitted_job_is_a_usage_error(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", "--attach")
    assert done.returncode != 0
    assert "--record --submit-only" in done.stderr
    assert _pnr_log(tmp_path) == [], "refused before the guard runs"


def test_the_batch_profile_and_timeout_are_overridable_together(tmp_path):
    """The shorter profile stays reachable for a run that fits it: both knobs
    are the environment's, and the derived request carries exactly them."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", extra_env={
        "ROUTE_IMAGE_PROFILE": "heavy", "ROUTE_JOB_TIMEOUT_S": "6900"})
    assert done.returncode == 0, done.stderr
    req = json.loads(_batch_request(repo).read_text())
    assert req["batch"] == {"image_profile": "heavy", "job_timeout_s": 6900}


def test_status_reads_the_submitted_job_and_nothing_else(tmp_path):
    """--status is one status read of the job the manifest records: no
    freshness guard (no synthesis), no launch, nothing collected or staged,
    and the fleet's bucket stays out of what it prints."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    assert _pnr_run(repo, tmp_path, "--record", "--submit-only").returncode == 0
    (tmp_path / "calls.log").unlink()
    done = _pnr_run(repo, tmp_path, "--status")
    assert done.returncode == 0, done.stderr
    log = _pnr_log(tmp_path)
    assert len(log) == 1 and "--backend batch --job-status klt-par-stub" in log[0], log
    assert " layout/place-and-route.json " in log[0], "the committed request, no derived one"
    assert "state: running" in done.stdout and "terminal: False" in done.stdout
    assert "Do not submit another" in done.stdout
    assert "stub-bucket" not in done.stdout + done.stderr
    assert not (repo / "layout/crypto_rot_top.gds").exists()
    assert not _pnr_out(repo, "pnr.json").exists()

    done = _pnr_run(repo, tmp_path, "--status", extra_env={"STUB_JOB_STATE": "done"})
    assert done.returncode == 0, done.stderr
    assert "terminal: True" in done.stdout and "--record --attach" in done.stdout


def test_status_takes_a_job_id_when_this_checkout_submitted_none(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--status")
    assert done.returncode != 0
    assert "ROUTE_JOB_ID" in done.stderr and "--record --submit-only" in done.stderr
    assert _pnr_log(tmp_path) == [], "nothing to ask the fleet about"

    done = _pnr_run(repo, tmp_path, "--status", extra_env={"ROUTE_JOB_ID": "klt-par-far"})
    assert done.returncode == 0, done.stderr
    assert "--job-status klt-par-far" in _pnr_log(tmp_path)[0]
    assert not _batch_manifest(repo).exists(), "a status read writes no manifest"


def test_status_combines_with_no_other_mode(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=0)
    for extra in ("--record", "--through-cts", "--attach"):
        done = _pnr_run(repo, tmp_path, "--status", extra)
        assert done.returncode == 2, extra
        assert "--status" in done.stderr
    assert _pnr_log(tmp_path) == []


def test_attach_collects_a_job_submitted_from_another_checkout(tmp_path):
    """The route outlives the session that launched it, and the manifest
    --attach needs is gitignored scratch of that session's checkout. With
    the job id and the request digest the submit printed, a checkout that
    has no manifest rebuilds one -- the bucket, region and jobs prefix from
    the job's own status read, the digest exactly as given -- and then
    collects as usual."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env=_FAR_JOB)
    assert done.returncode == 0, done.stderr
    manifest = json.loads(_batch_manifest(repo).read_text())
    assert manifest == {
        "schema_version": 1, "job_id": "klt-par-far",
        "bucket": "stub-bucket", "region": "stub-region-1", "jobs_prefix": "stub/jobs",
        "request": "route-batch-request.json", "request_sha256": "cd" * 32,
        "image_profile": "heavylong", "job_timeout_s": 28500.0,
        "hdl_toplevel": "crypto_rot_top", "target_stage": "route",
    }
    log = _pnr_log(tmp_path)
    assert "--job-status klt-par-far" in log[0], "the status read comes first"
    assert log[1] == "freshness-guard-ran", "and before any synthesis is spent"
    assert f"--backend batch --attach {_batch_manifest(repo)}." in log[2]
    assert not list(_batch_manifest(repo).parent.glob("par-submit.json.*"))
    assert (repo / "layout/crypto_rot_top.gds").exists()
    assert "stub-bucket" not in done.stdout + done.stderr


def test_attach_can_retry_a_wrong_digest_in_the_same_checkout(tmp_path):
    repo = _pnr_repo(tmp_path)
    handle = dict(_FAR_JOB, STUB_REQUEST_SHA256=_FAR_JOB["ROUTE_REQUEST_SHA256"])
    wrong = dict(handle, ROUTE_REQUEST_SHA256="ef" * 32)
    refused = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env=wrong)
    assert refused.returncode != 0 and "par_manifest_mismatch" in refused.stderr
    assert not _batch_manifest(repo).exists()
    assert not list(_batch_manifest(repo).parent.glob("par-submit.json.*"))
    assert not (repo / "layout/crypto_rot_top.gds").exists()

    done = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env=handle)
    assert done.returncode == 0, done.stderr
    saved = json.loads(_batch_manifest(repo).read_text())
    assert saved["request_sha256"] == handle["ROUTE_REQUEST_SHA256"]
    assert (repo / "layout/crypto_rot_top.gds").exists()


@pytest.mark.parametrize("handle, needle", [
    ({"ROUTE_JOB_ID": "klt-par-far"}, "ROUTE_REQUEST_SHA256"),
    ({"ROUTE_REQUEST_SHA256": "cd" * 32}, "ROUTE_JOB_ID"),
])
def test_attach_needs_both_halves_of_the_handle(tmp_path, handle, needle):
    """Half a handle is a usage error: the digest is what lets klt refuse a
    job that routed another request, so it is never made up here."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env=handle)
    assert done.returncode != 0
    assert needle in done.stderr
    assert _pnr_log(tmp_path) == [], "no status read, no guard"
    assert not _batch_manifest(repo).exists()


def test_attach_refuses_a_malformed_digest_or_an_unknown_job(tmp_path):
    repo = _pnr_repo(tmp_path, probe_rc=0)
    done = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env={
        "ROUTE_JOB_ID": "klt-par-far", "ROUTE_REQUEST_SHA256": "not-a-digest"})
    assert done.returncode != 0 and "64 hex digits" in done.stderr
    assert not _batch_manifest(repo).exists()

    done = _pnr_run(repo, tmp_path, "--record", "--attach", extra_env={
        "ROUTE_JOB_ID": "klt-par-far", "ROUTE_REQUEST_SHA256": "cd" * 32,
        "STUB_JOB_STATE": "pending"})
    assert done.returncode != 0 and "does not know a job klt-par-far" in done.stderr
    assert not _batch_manifest(repo).exists()
    assert "freshness-guard-ran" not in _pnr_log(tmp_path)


@pytest.mark.parametrize("mode", _BATCH_LAUNCHES, ids=["blocking", "submit-only"])
@pytest.mark.parametrize("handle", [{"ROUTE_JOB_ID": "klt-par-far"}, _FAR_JOB],
                         ids=["id-only", "id-and-digest"])
def test_a_named_job_prevents_a_second_batch_launch(tmp_path, mode, handle):
    """Forgetting --attach must never start another job, even in a fresh checkout."""
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, *mode, extra_env=handle)
    assert done.returncode != 0
    assert "ROUTE_JOB_ID" in done.stderr and "--record --attach" in done.stderr
    assert _pnr_log(tmp_path) == [], "no synthesis or fleet dispatch"


def test_a_named_job_is_never_mixed_with_this_checkouts_own(tmp_path):
    """Status and attach refuse a job id that conflicts with the manifest."""
    repo = _pnr_repo(tmp_path)
    assert _pnr_run(repo, tmp_path, "--record", "--submit-only").returncode == 0
    (tmp_path / "calls.log").unlink()
    for mode in (("--status",), ("--record", "--attach")):
        done = _pnr_run(repo, tmp_path, *mode, extra_env=_FAR_JOB)
        assert done.returncode != 0, mode
        assert "klt-par-far" in done.stderr and "klt-par-stub" in done.stderr
    assert _pnr_log(tmp_path) == []
    assert json.loads(_batch_manifest(repo).read_text())["job_id"] == "klt-par-stub"


def test_local_modes_bound_their_threads_and_the_fleet_does_not(tmp_path):
    """The committed request asks for every vCPU ("max"), right for a fleet
    worker and wrong for a shared host: both local modes override it with
    the driver's LOCAL_THREADS (default 2) and can run with a fleet job named."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    for mode in (("--through-cts",), ("--record", "--local-full-route")):
        (tmp_path / "calls.log").unlink(missing_ok=True)
        done = _pnr_run(repo, tmp_path, *mode, extra_env=_FAR_JOB)
        assert done.returncode == 0, done.stderr
        klt_line = next(l for l in _pnr_log(tmp_path) if l.startswith("klt "))
        assert "--backend local --threads 2" in klt_line, mode


def test_local_full_route_opt_in_runs_the_committed_request_unchanged(tmp_path):
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, "--record", "--local-full-route")
    assert done.returncode == 0, done.stderr
    klt_line = next(l for l in _pnr_log(tmp_path) if l.startswith("klt "))
    assert " layout/place-and-route.json" in klt_line, \
        "the committed request itself runs, not a derived copy"
    assert "--backend local" in klt_line
    assert not _pnr_out(repo, "route-batch-request.json").exists()


def test_through_cts_and_local_full_route_cannot_combine(tmp_path):
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, "--through-cts", "--local-full-route")
    assert done.returncode == 2
    assert _pnr_log(tmp_path) == [], "a usage error starts nothing"


def test_no_mode_is_a_usage_error_not_a_full_route(tmp_path):
    """#47's script defaulted to a scratch FULL route; that default must not
    survive -- a bare invocation starting a 6-hour local route is exactly the
    surprise this issue removes."""
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path)
    assert done.returncode == 2
    assert _pnr_log(tmp_path) == []


@pytest.mark.parametrize("mode, flags", [
    (("--through-cts", "--record"), ""),
    (("--through-cts",), None),
    (("--record",), "--route "),
    (("--record", "--local-full-route"), "--route "),
])
def test_only_record_modes_reach_the_record_generator(tmp_path, mode, flags):
    """Every --record mode runs the record generator, on the output
    directory the response was checked in; the full-route modes select the
    route record with --route, and a scratch CTS run ends at the response
    check. The generator is a stand-in that logs its arguments: the record
    itself is the generator tests' subject."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    (repo / "flow/pnr/crypto_rot_top/make_record.py").write_text(_RECORD_STUB)
    done = _pnr_run(repo, tmp_path, *mode)
    assert done.returncode == 0, done.stderr
    pdk_root = os.environ.get("PDK_ROOT") or os.path.join(os.environ["HOME"], ".ciel")
    reached = [l for l in _pnr_log(tmp_path) if l.startswith("make_record ")]
    assert reached == ([] if flags is None else
                       [f"make_record {flags}--out-dir {_pnr_out(repo)} --pdk-root {pdk_root}"])


# --- the response contract: one read, the summary, the three refusals -----

@pytest.mark.parametrize("mode, stage, backend", [
    (("--through-cts",), "cts", "local"),
    (("--record",), "route", "batch"),
    (("--record", "--local-full-route"), "route", "local"),
])
def test_one_python_process_reads_the_response_on_every_path(tmp_path, mode, stage, backend):
    """#372 folded eight shell-quoted status expressions into one
    stdin-heredoc script, the response path and the expected stage its
    arguments; #400 folds in the envelope lookups that stayed beside it --
    the CTS DEF check, and the three routed artifacts the full route
    verifies and stages -- which each re-opened the document through a
    `python3 -c` path reader, one process per artifact. A successful CTS run
    started two processes on the response and each full-route mode four;
    each now starts one. The stub logs one line per invocation, so a reader
    is any line naming the response."""
    repo = _pnr_repo(tmp_path, probe_rc=0)
    python_log = tmp_path / "python-calls.log"
    done = _pnr_run(repo, tmp_path, *mode, python_log=python_log)
    assert done.returncode == 0, done.stderr
    readers = [call for call in python_log.read_text().splitlines()
               if call.startswith("python3 ") and "pnr.json" in call]
    stage_dir = repo / "verification/rtl/crypto_rot_top/netlist/.klt/place-and-route"
    assert readers == [f"python3 - {_pnr_out(repo, 'pnr.json')} {stage} {repo} "
                       f"{backend} {stage_dir} {repo / PNR_NETLIST}"], \
        ("exactly one script-on-stdin Python process is handed the response, "
         f"the expected stage, the repo root, the backend, the batch install "
         f"directory and the committed netlist it compares the response's "
         f"input hash with: {readers}")


@pytest.mark.parametrize("slack, printed", [(None, "None"), (-1.25, "-1.25")])
def test_the_summary_reports_the_measurements_with_slack_labelled_pre_route(
        tmp_path, slack, printed):
    """The summary the operator reads on success: the measurements as the
    response states them, the slack labelled a pre-route estimate whatever
    its value (data only -- STA is #50; no timing claim is graded here), the
    completed power audit."""
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, "--through-cts",
                    response_patch={"worst_slack_ns": slack})
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    start = lines.index("status: ok stage_reached: cts")
    assert lines[start:start + 5] == [
        "status: ok stage_reached: cts",
        "  die 1.25 um2, core 1.0 um2, utilization 41.7 %",
        f"  worst setup slack {printed} ns (pre-route estimate, data only; "
        "STA is #50)",
        "  power delivery: complete (tapcells 40 endcaps 30 special_nets 2 )",
        "  warnings: []",
    ]


@pytest.mark.parametrize("mode, expected_stage", [
    (("--through-cts", "--record"), "cts"),
    (("--record",), "route"),
    (("--record", "--local-full-route"), "route"),
])
@pytest.mark.parametrize("case", ["error-status", "stage-mismatch",
                                  "incomplete-power"])
def test_a_refused_response_exits_one_with_its_diagnostic(
        tmp_path, mode, expected_stage, case):
    """The response contract is refused, not half-trusted, on every path
    that checks it: a non-ok status, a run that reached any stage but
    exactly the requested one, or incomplete power delivery in the audited
    DEF each exit 1 with the one diagnostic and record or stage nothing."""
    stopped = "place" if expected_stage == "cts" else "cts"
    patch, diagnostic = {
        "error-status": (
            {"status": "error"},
            "pnr: place-and-route did not complete (status error)"),
        "stage-mismatch": (
            {"stage_reached": stopped},
            f"pnr: run stopped at stage {stopped}, not {expected_stage}"),
        "incomplete-power": (
            {"power": {"placed": {"status": "partial", "missing": ["tapcells"]}}},
            "pnr: power delivery incomplete in the audited DEF: ['tapcells']"),
    }[case]
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, *mode, response_patch=patch)
    assert done.returncode == 1, done.stderr
    assert done.stderr.splitlines()[-1] == diagnostic
    assert not (repo / "verification/records").exists(), "nothing is recorded"
    assert not (repo / "layout/crypto_rot_top.gds").exists(), "nothing is staged"
    assert not (repo / "layout/place-and-route-envelope.json").exists()


_ROUTED_ARTIFACTS = (  # response field, the diagnostic when its file is not there
    ("gds_path", "pnr: routed GDS missing from the response"),
    ("def_path", "pnr: routed DEF missing from the response"),
    ("verilog_path", "pnr: post-route netlist missing from the response"),
)
_STAGED_OUTPUTS = ("crypto_rot_top.gds", "crypto_rot_top.def", "crypto_rot_top_pnr.v",
                   "place-and-route-envelope.json")


@pytest.mark.parametrize("mode", [("--record",), ("--record", "--local-full-route")])
def test_restaging_full_route_preserves_destination_permissions(tmp_path, mode):
    repo = _pnr_repo(tmp_path)
    source = repo / "read-only.gds"
    outputs = [repo / "layout" / name for name in _STAGED_OUTPUTS]
    for output in outputs:
        output.touch()
        output.chmod(0o600)

    for _ in range(2):
        source.write_bytes(b"routed GDS")
        source.chmod(0o444)
        for output in outputs:
            output.write_bytes(b"previous route")
        done = _pnr_run(repo, tmp_path, *mode, extra_env={"STUB_READ_ONLY_GDS": str(source)})
        assert done.returncode == 0, done.stderr
        for output in outputs:
            assert stat.S_IMODE(output.stat().st_mode) == 0o600, output
            assert output.read_bytes() != b"previous route", output
        assert (repo / "layout/crypto_rot_top.gds").read_bytes() == b"routed GDS"


@pytest.mark.parametrize("mode", ["blocking", "attach", "cross-checkout"])
@pytest.mark.parametrize("ext, diagnostic", [
    ("gds", "routed GDS"), ("def", "routed DEF"), ("v", "post-route netlist"),
])
def test_fleet_collection_cannot_reuse_an_earlier_artifact(tmp_path, mode, ext, diagnostic):
    """klt installs over existing files, even if a successful job omitted one."""
    repo = _pnr_repo(tmp_path)
    manifest = _batch_manifest(repo)
    if mode == "attach":
        assert _pnr_run(repo, tmp_path, "--record", "--submit-only").returncode == 0
        original = manifest.read_bytes()
    manifest.parent.mkdir(parents=True, exist_ok=True)
    (manifest.parent / f"crypto_rot_top.{ext}").write_bytes(b"previous job")
    handle = _FAR_JOB if mode == "cross-checkout" else {}
    args = ("--record",) if mode == "blocking" else ("--record", "--attach")
    done = _pnr_run(repo, tmp_path, *args, fleet_external=True,
                    extra_env=dict(handle, STUB_OMIT_ARTIFACT=ext))
    assert done.returncode == 1 and f"{diagnostic} missing" in done.stderr
    assert not any((repo / "layout" / name).exists() for name in _STAGED_OUTPUTS)
    assert not any(line.startswith("make_record ") for line in _pnr_log(tmp_path))
    saved, = _pnr_out(repo).glob(f"previous-route.*/crypto_rot_top.{ext}")
    assert saved.read_bytes() == b"previous job"
    if mode == "attach":
        assert manifest.read_bytes() == original


def test_batch_repo_path_cannot_substitute_an_old_artifact(tmp_path):
    repo = _pnr_repo(tmp_path)
    (repo / "old.gds").write_bytes(b"previous job")
    done = _pnr_run(repo, tmp_path, "--record", extra_env={"STUB_OMIT_ARTIFACT": "gds"},
                    response_patch={"gds_path": {"scope": "repo", "path": "old.gds"}})
    assert done.returncode == 1 and "routed GDS missing" in done.stderr
    assert not any((repo / "layout" / name).exists() for name in _STAGED_OUTPUTS)


@pytest.mark.parametrize("mode", [("--record",), ("--record", "--local-full-route")])
@pytest.mark.parametrize("field, diagnostic", _ROUTED_ARTIFACTS)
def test_a_missing_routed_artifact_stages_none_of_the_four_outputs(
        tmp_path, mode, field, diagnostic):
    """#400: the full route verifies all three sources before the first copy.
    The stub writes every artifact; the patch points one of them at a file
    that does not exist. For the post-route netlist, the last entry, the GDS
    and the DEF have already passed, so a driver that copied as it checked
    would leave them under layout/. The driver exits 1 with the artifact's
    own diagnostic and none of the four outputs exists."""
    absent = "flow/build/pnr/crypto_rot_top/.klt/absent"
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, *mode,
                    response_patch={field: {"scope": "repo", "path": absent}})
    assert done.returncode == 1, done.stderr
    assert done.stderr.splitlines()[-1] == diagnostic
    staged = [name for name in _STAGED_OUTPUTS if (repo / "layout" / name).exists()]
    assert staged == [], f"a refused route stages nothing, not {staged}"


@pytest.mark.parametrize("mode, handle", [
    (("--record", "--attach"), _FAR_JOB),
    (("--record",), None),
    (("--record", "--local-full-route"), None),
    (("--through-cts", "--record"), None),
], ids=["attach from another checkout", "batch route", "local route", "cts"])
def test_a_run_of_another_netlist_stages_and_records_nothing(tmp_path, mode, handle):
    """klt's --attach compares the request's fields and the Liberty deck,
    never the netlist's bytes, and a job collected by id from another
    checkout routed whatever that checkout had at the same path. The driver
    therefore compares the response's input hash with the committed netlist
    before the first copy: a route of another netlist leaves nothing under
    layout/ and never reaches the record generator."""
    repo = _pnr_repo(tmp_path)
    other = "sha256:" + "9" * 64
    done = _pnr_run(repo, tmp_path, *mode, extra_env=handle,
                    response_patch={"provenance": {"input": {"content_hash": other}}})
    assert done.returncode == 1, done.stderr
    committed = "sha256:" + hashlib.sha256((repo / PNR_NETLIST).read_bytes()).hexdigest()
    assert done.stderr.splitlines()[-1] == (
        f"pnr: the run placed a different netlist ({other}) than the committed "
        f"one ({committed}); nothing is staged or recorded")
    staged = [name for name in _STAGED_OUTPUTS if (repo / "layout" / name).exists()]
    assert staged == [], f"a route of another netlist stages nothing, not {staged}"
    assert not [line for line in _pnr_log(tmp_path) if line.startswith("make_record")]


def test_a_response_without_an_input_hash_is_refused(tmp_path):
    """No input hash is not a pass: a response that does not say which
    netlist it placed is refused like one that names another."""
    repo = _pnr_repo(tmp_path)
    done = _pnr_run(repo, tmp_path, "--record", response_patch={"provenance": {}})
    assert done.returncode == 1, done.stderr
    assert "the run placed a different netlist (None)" in done.stderr.splitlines()[-1]
    assert not (repo / "layout/crypto_rot_top.gds").exists()


@pytest.mark.parametrize("unrouted", [
    None,
    {"path": "flow/build/pnr/crypto_rot_top/.klt/absent.def"},
    {"path": "elsewhere.cts.def", "scope": "scratch"},
    {"path": "flow/build/pnr/crypto_rot_top/.klt/absent.def", "scope": "repo"},
], ids=["null", "unscoped", "not repo-scoped", "missing file"])
def test_a_missing_cts_def_exits_one_before_the_record(tmp_path, unrouted):
    """#400: the CTS DEF check reads the one parsed response. The DEF must be
    a repo-scoped envelope naming an existing file; otherwise the run
    refuses with its diagnostic and never reaches the record generator (which
    reads and validates the same DEF itself, make_record.py _cts_def)."""
    repo = _pnr_repo(tmp_path)
    python_log = tmp_path / "python-calls.log"
    done = _pnr_run(repo, tmp_path, "--through-cts", "--record",
                    response_patch={"unrouted_def_path": unrouted}, python_log=python_log)
    assert done.returncode == 1, done.stderr
    assert done.stderr.splitlines()[-1] == \
        "pnr: the CTS DEF is missing from the response (unrouted_def_path)"
    assert "make_record.py" not in python_log.read_text(), "no record is attempted"
    assert not (repo / "verification/records").exists()


# --- the P&R record generator: refusals and the honest-count/label rules ----

def _pnr_record_module():
    spec = importlib.util.spec_from_file_location(
        "pnr_make_record", REPO / "flow/pnr/crypto_rot_top/make_record.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_count_def_components_reads_the_components_section(tmp_path):
    mod = _pnr_record_module()
    d = tmp_path / "top.cts.def"
    d.write_text("VERSION 5.8 ;\nCOMPONENTS 3 ;\n"
                 "- a sky130_fd_sc_hd__buf_1 + PLACED ( 1 2 ) N ;\n"
                 "- b sky130_fd_sc_hd__buf_2 ;\n"
                 "  - c sky130_fd_sc_hd__dfxtp_1 ;\n"
                 "END COMPONENTS\nEND DESIGN\n")
    assert mod.count_def_components(d) == 3, "continuation lines count once"
    d.write_text("VERSION 5.8 ;\nEND DESIGN\n")
    with pytest.raises(SystemExit, match="COMPONENTS"):
        mod.count_def_components(d)


_PEAK_PROBE = """
import importlib.util, pathlib, sys, tracemalloc
spec = importlib.util.spec_from_file_location("pnr_make_record", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
tracemalloc.start()
tracemalloc.reset_peak()
count = mod.count_def_components(pathlib.Path(sys.argv[2]))
print(count, tracemalloc.get_traced_memory()[1])
"""


def _def_with_components(path, n):
    path.write_text(f"COMPONENTS {n} ;\n" + "".join(
        f"- inst_{i:06d} sky130_fd_sc_hd__buf_1 + PLACED ( "
        f"{1000 + i % 900} {2000 + i // 900} ) N ;\n" for i in range(n))
        + "END COMPONENTS\n" + f"NETS {n} ;\n" + "".join(
        f"- net_{i:06d} ( PIN inst_{i:06d}/A ) ( PIN inst_{(i + 1) % n:06d}/X )\n"
        for i in range(n)) + "END NETS\nEND DESIGN\n")
    return path.stat().st_size


def _counter_peak(path):
    """(count, peak bytes) of one count_def_components call, measured in a
    child process that starts tracing only after the module is loaded: no
    earlier allocation (fixture construction, pytest, an ambient
    PYTHONTRACEMALLOC) reaches the measurement."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONTRACEMALLOC"}
    done = subprocess.run(
        [sys.executable, "-I", "-c", _PEAK_PROBE,
         str(REPO / "flow/pnr/crypto_rot_top/make_record.py"), str(path)],
        capture_output=True, text=True, env=env, check=True)
    count, peak = done.stdout.split()
    return int(count), int(peak)


def test_count_def_components_never_materialises_the_def(tmp_path):
    """#377: the count reads one line at a time, so its peak allocation does
    not grow with the file. The whole-file read it replaces -- one string
    plus a line list -- grew ~2.8x the DEF's growth.

    Two DEFs on the same filesystem are counted; whatever the IO buffer costs
    (it follows the filesystem's block size) is the same for both, so only
    growth with file size is bounded, and a fixed ceiling is not needed."""
    small, large = tmp_path / "small.def", tmp_path / "large.def"
    n_small, n_large = 10_000, 40_000
    growth_bytes = (_def_with_components(large, n_large)
                    - _def_with_components(small, n_small))
    count_small, peak_small = _counter_peak(small)
    count_large, peak_large = _counter_peak(large)
    assert (count_small, count_large) == (n_small, n_large)
    growth = peak_large - peak_small
    assert growth < growth_bytes // 50, (
        f"peak grew {growth} B ({peak_small} -> {peak_large}) "
        f"for {growth_bytes} B more DEF")


def test_count_def_components_stops_at_the_terminator(tmp_path):
    """#377: iteration stops at END COMPONENTS; a tail well past the read-ahead is never decoded.

    The tail is a NETS section whose `- ` entries would count as components
    were the scan to continue, then bytes no UTF-8 reader can decode, well
    past any read-ahead. The control shows the whole-file reader fails on
    them; under a locale that decodes every byte the premise is unavailable.
    """
    mod = _pnr_record_module()
    d = tmp_path / "top.cts.def"
    d.write_bytes(b"COMPONENTS 2 ;\n- a sky130_fd_sc_hd__buf_1 ;\n"
                  b"- b sky130_fd_sc_hd__dfxtp_1 ;\nEND COMPONENTS\n"
                  + b"- net ( PIN a/A ) ( PIN b/D )\n" * 4096 + b"\xff\xfe")
    try:
        d.read_text()
    except UnicodeDecodeError:
        pass
    else:
        pytest.skip("the locale encoding decodes every byte: no undecodable tail")
    assert mod.count_def_components(d) == 2


@pytest.mark.parametrize("text, expected", [
    ("COMPONENTS 0 ;\nEND COMPONENTS\nEND DESIGN\n", 0),
    ("VERSION 5.8 ;\r\nCOMPONENTS 3 ;\r\n"
     "  - a sky130_fd_sc_hd__buf_1 + PLACED ( 1 2 ) N ;\r\n"
     "- b sky130_fd_sc_hd__buf_2\r\n  + PLACED ( 3 4 ) FS ;\r\n"
     "- c sky130_fd_sc_hd__dfxtp_1 ;\r\n"
     "END COMPONENTS\r\n- d not_a_component ;\r\nEND DESIGN\r\n", 3),
], ids=["empty section", "CRLF: indented entry, continuation, entry past the terminator"])
def test_count_def_components_counts_empty_and_crlf_sections(tmp_path, text, expected):
    """#377: an empty section counts zero; CRLF input counts an indented
    entry and a placement continuation once each, and an entry after the
    terminator stays outside the count. Written as bytes so the CRLF
    survives on every platform."""
    mod = _pnr_record_module()
    d = tmp_path / "top.cts.def"
    d.write_bytes(text.encode())
    assert mod.count_def_components(d) == expected


def test_the_record_hashes_and_counts_the_cts_def_once(tmp_path, monkeypatch):
    """#368: the metadata's DEF digest and instance count are the prose's.

    The committed CTS DEF carries 134,465 components. Reading it once per
    representation bought a second whole-file hash and scan, and a second
    chance for klt's scratch file to change between two readings of one
    measurement. Everything but the DEF reading is stubbed: the real digest
    and parser are wrapped, not replaced.
    """
    mod = _pnr_record_module()
    monkeypatch.setattr(mod, "REPO", tmp_path)
    cts_def = tmp_path / "flow/build/pnr/crypto_rot_top/.klt/top.cts.def"
    cts_def.parent.mkdir(parents=True)
    cts_def.write_bytes(b"COMPONENTS 2 ;\n- a sky130_fd_sc_hd__buf_1 ;\n"
                        b"- b sky130_fd_sc_hd__dfxtp_1 ;\nEND COMPONENTS\n"
                        + b"- net ( PIN a/A ) ( PIN b/D )\n" * 4096 + b"\xff\xfe")
    (tmp_path / "layout").mkdir()
    (tmp_path / "layout/place-and-route.json").write_text(json.dumps(
        {"floorplan": {"utilization_pct": 40},
         "constraints": {"clock_period_ns": 20}}))
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec/target-spec.md").write_text("| Area budget | x |\n")
    fixture = tmp_path / "run"
    fixture.mkdir()
    (fixture / "freshness.txt").write_text("check-fresh: fresh (stub)\n")
    (fixture / "pnr.json").write_text(json.dumps({
        "status": "ok", "stage_reached": "cts", "hdl_toplevel": "crypto_rot_top",
        "engine": "openroad", "engine_version": "stub", "seed": 20261123,
        "die_area_um2": 1.25, "core_area_um2": 1.0, "utilization_pct": 41.7,
        "worst_slack_ns": None, "warnings": [],
        "unrouted_def_path": {"scope": "repo",
                              "path": str(cts_def.relative_to(tmp_path))},
        "power": {"placed": {"status": "complete", "tapcells": 40,
                             "endcaps": 30, "special_nets": 2, "missing": []}},
        "provenance": {
            "klt_version": "0.8.0-stub",
            "pdk": {"name": "sky130A", "version": "stub"},
            "deck": {"name": "sky130_fd_sc_hd__tt_025C_1v80",
                     "content_hash": "sha256:" + "0" * 64},
            "input": {"content_hash": "sha256:" + "1" * 64},
        },
    }))

    def spy(seen, real):
        def wrapped(path):
            seen.append(path)
            return real(path)
        return wrapped

    hashed, counted, written = [], [], {}

    def fake_write_record(experiment, rev, inputs, meta_extra, body, generator):
        written.update(meta=meta_extra, body=body)

    monkeypatch.setattr(mod.rc, "sha256", spy(hashed, mod.rc.sha256))
    monkeypatch.setattr(mod, "count_def_components",
                        spy(counted, mod.count_def_components))
    monkeypatch.setattr(mod, "_netlist_meta", lambda pnr: {
        "path": mod.NETLIST, "content_hash": "sha256:" + "1" * 64})
    monkeypatch.setattr(mod.rc, "tool_versions", lambda: {
        "klt_pin": "0.8.0", "yowasp_yosys": "stub", "yosys_wasm": "stub",
        "ciel": "stub", "python": "stub"})
    monkeypatch.setattr(mod.rc, "check_pdk", lambda root: None)
    monkeypatch.setattr(mod.rc, "require_clean_inputs",
                        lambda inputs, generator: "0" * 40)
    monkeypatch.setattr(mod.rc, "write_record", fake_write_record)
    monkeypatch.setattr(sys, "argv", [
        "make_record.py", "--out-dir", str(fixture),
        "--pdk-root", str(tmp_path / "pdk")])

    assert mod.main() == 0
    assert hashed.count(cts_def) == 1, "the DEF is hashed once, not once per representation"
    assert counted == [cts_def], "its components are counted once"
    cts = written["meta"]["cts_def"]
    assert cts == {"path": str(cts_def.relative_to(tmp_path)),
                   "content_hash": "sha256:" + hashlib.sha256(cts_def.read_bytes()).hexdigest(),
                   "placed_instances": 2}
    assert f"(`{cts['path']}`, {cts['content_hash']})" in written["body"], \
        "the prose names the metadata's DEF and digest"
    assert f"{cts['placed_instances']} placed instances" in written["body"], \
        "and reports the metadata's count"
    claim = next(line for line in written["body"].splitlines()
                 if line.startswith("- **Claim**:"))
    assert "verified to name the same committed bytes" in claim, \
        "#390: the Claim describes the runner's byte-for-byte check"
    assert "by hash" not in claim, "and names no comparison algorithm"
    assert f"(`{mod.NETLIST}`, sha256:{'1' * 64})" in claim, \
        "the netlist digest stays beside the path"


@pytest.mark.parametrize("profile", ["heavy", "heavylong", None])
def test_the_route_record_binds_each_staged_artifact_once(tmp_path, monkeypatch,
                                                          capsys, profile):
    """A full route's record hashes each staged artifact once -- metadata
    and prose share the value -- reads the instance count from the routed
    DEF, carries the fleet job's identity, and states that P-12 was not
    re-run on the post-route netlist. Everything but the artifact reading is
    stubbed; the real digest and parser are wrapped, not replaced."""
    mod = _pnr_record_module()
    monkeypatch.setattr(mod, "REPO", tmp_path)
    (tmp_path / "layout").mkdir()
    (tmp_path / "layout/place-and-route.json").write_text(json.dumps(
        {"floorplan": {"utilization_pct": 40},
         "constraints": {"clock_period_ns": 20}}))
    routed_def = tmp_path / "layout/crypto_rot_top.def"
    routed_def.write_bytes(b"COMPONENTS 1 ;\n"
                           b"- a sky130_fd_sc_hd__buf_1 ;\nEND COMPONENTS\n")
    for rel in ("layout/crypto_rot_top.gds", "layout/crypto_rot_top_pnr.v",
                "layout/place-and-route-envelope.json"):
        (tmp_path / rel).write_text("stub " + rel + "\n")
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec/target-spec.md").write_text("| Area budget | x |\n")
    fixture = tmp_path / "run"
    fixture.mkdir()
    (fixture / "freshness.txt").write_text("check-fresh: fresh (stub)\n")
    (fixture / "pnr.json").write_text(json.dumps({
        "status": "ok", "stage_reached": "route", "hdl_toplevel": "crypto_rot_top",
        "engine": "openroad", "engine_version": "stub", "seed": 1,
        "die_area_um2": 1.25, "core_area_um2": 1.0, "utilization_pct": 41.7,
        "worst_slack_ns": -0.5, "spef_sta": {"worst_slack_ns": -0.5},
        "gds_dbu_um": 0.001, "warnings": [],
        "environment": {"backend": "batch", "threads": 16, "remote": {
            "job_id": "klt-par-stub", "instance_type": "m7i.4xlarge",
            **({"image_profile": profile} if profile else {}),
            "runner_klt_version": "0.10.0", "state": "done"}},
        "power": {"placed": {"status": "complete", "tapcells": 40,
                             "endcaps": 30, "special_nets": 2, "missing": []}},
        "provenance": {
            "klt_version": "0.10.9-stub",
            "pdk": {"name": "sky130A", "version": "stub"},
            "deck": {"name": "sky130_fd_sc_hd__tt_025C_1v80",
                     "content_hash": "sha256:" + "0" * 64},
            "input": {"content_hash": "sha256:" + "1" * 64},
        },
    }))

    def spy(seen, real):
        def wrapped(path):
            seen.append(path)
            return real(path)
        return wrapped

    hashed, counted, written = [], [], {}

    def fake_write_record(experiment, rev, inputs, meta_extra, body, generator):
        written.update(meta=meta_extra, body=body)

    monkeypatch.setattr(mod.rc, "sha256", spy(hashed, mod.rc.sha256))
    monkeypatch.setattr(mod, "count_def_components",
                        spy(counted, mod.count_def_components))
    monkeypatch.setattr(mod, "_netlist_meta", lambda pnr: {
        "path": mod.NETLIST, "content_hash": "sha256:" + "1" * 64})
    monkeypatch.setattr(mod.rc, "tool_versions", lambda: {
        "klt_pin": "0.10.9", "yowasp_yosys": "stub", "yosys_wasm": "stub",
        "ciel": "stub", "python": "stub"})
    monkeypatch.setattr(mod.rc, "check_pdk", lambda root: None)
    monkeypatch.setattr(mod.rc, "require_clean_inputs",
                        lambda inputs, generator: "0" * 40)
    monkeypatch.setattr(mod.rc, "write_record", fake_write_record)
    monkeypatch.setattr(sys, "argv", [
        "make_record.py", "--route", "--out-dir", str(fixture),
        "--pdk-root", str(tmp_path / "pdk")])

    assert mod.main() == 0
    for rel, what in mod.ROUTED:
        assert hashed.count(tmp_path / rel) == 1, f"{rel} is hashed once"
        digest = "sha256:" + hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
        assert written["meta"]["routed_artifacts"][rel] == digest
        assert f"`{rel}` ({what}): `{digest}`" in written["body"]
    assert counted == [routed_def], "the routed DEF alone is counted, once"
    assert written["meta"]["routed_def"]["placed_instances"] == 1
    assert written["meta"]["routed_def"]["content_hash"] \
        == written["meta"]["routed_artifacts"]["layout/crypto_rot_top.def"]
    assert written["meta"]["environment"] == {
        "backend": "batch", "threads": 16,
        "remote": {"job_id": "klt-par-stub", "instance_type": "m7i.4xlarge",
                   **({"image_profile": profile} if profile else {}),
                   "runner_klt_version": "0.10.0"}}, \
        "the job's identity is carried, its transient state is not"
    body = written["body"]
    assert re.findall(r"\b(?:heavy|heavylong)\b", body) == ([profile] if profile else [])
    assert "ceiling" not in body and "7200 s" not in body and "28800 s" not in body
    assert "were proven on earlier netlists" not in body
    assert "P-12 (no scan, no key readback) was **not** re-run" in body
    assert "deferred to #49" in body
    assert "no regeneration claim" in body
    assert "This is a **routed** claim and nothing beyond it" in body
    assert "the fleet runner's klt `0.10.0`" in body
    assert "SPEF-extracted: True" in body

    (tmp_path / "layout/crypto_rot_top.gds").unlink()
    with pytest.raises(SystemExit) as refused:
        mod.main()
    assert refused.value.code == 1
    assert "the routed GDS is not staged at layout/crypto_rot_top.gds" \
        in capsys.readouterr().err


def test_the_route_record_refuses_a_run_that_stopped_before_the_route(
        tmp_path, monkeypatch, capsys):
    mod = _pnr_record_module()
    monkeypatch.setattr(mod, "REPO", tmp_path)
    fixture = tmp_path / "run"
    fixture.mkdir()
    (fixture / "freshness.txt").write_text("check-fresh: fresh (stub)\n")
    (fixture / "pnr.json").write_text(json.dumps(
        {"status": "ok", "stage_reached": "cts"}))
    monkeypatch.setattr(sys, "argv", [
        "make_record.py", "--route", "--out-dir", str(fixture),
        "--pdk-root", str(tmp_path / "pdk")])
    with pytest.raises(SystemExit) as refused:
        mod.main()
    assert refused.value.code == 1
    assert "did not complete through route (status 'ok', stage_reached 'cts')" \
        in capsys.readouterr().err


def test_the_record_writer_holds_no_second_file_hasher():
    src = (REPO / "flow/pnr/crypto_rot_top/make_record.py").read_text()
    assert "hashlib" not in src
    assert "rc.sha256(" in src


def test_the_record_refuses_a_run_that_stopped_short_of_cts(tmp_path, capsys):
    mod = _pnr_record_module()
    (tmp_path / "freshness.txt").write_text(
        "check-fresh: fresh (byte-identical to the committed netlist)\n")
    (tmp_path / "pnr.json").write_text(json.dumps(
        {"status": "ok", "stage_reached": "place",
         "power": {"placed": {"status": "complete"}}}))
    with pytest.raises(SystemExit):
        mod._load_run(tmp_path)
    assert "through cts" in capsys.readouterr().err
    (tmp_path / "pnr.json").write_text(json.dumps(
        {"status": "ok", "stage_reached": "cts",
         "power": {"placed": {"status": "partial", "missing": ["tapcells"]}}}))
    with pytest.raises(SystemExit):
        mod._load_run(tmp_path)
    assert "power delivery" in capsys.readouterr().err


def test_the_record_reads_the_out_dir_the_flag_selects(tmp_path, monkeypatch):
    """#308: the generator declared --out-dir and ignored it, silently
    serving the default directory instead. OUT_DIR is left alone here, so
    an implementation that ignores the flag reads the repo's build dir and
    fails rather than passing by coincidence."""
    mod = _pnr_record_module()
    fixture = tmp_path / "selected"
    fixture.mkdir()
    (fixture / "freshness.txt").write_text(
        "check-fresh: fresh (the selected directory's own verdict)\n")
    response = {"status": "ok", "stage_reached": "cts", "seed": 20261123,
                "power": {"placed": {"status": "complete"}}}
    (fixture / "pnr.json").write_text(json.dumps(response))
    captured = {}

    def fake_write_record(args, pnr, freshness):
        captured.update(pnr=pnr, freshness=freshness)
        return 0

    monkeypatch.setattr(mod, "write_record", fake_write_record)
    monkeypatch.setattr(sys, "argv", [
        "make_record.py", "--out-dir", str(fixture),
        "--pdk-root", str(tmp_path / "pdk")])
    assert mod.main() == 0
    assert captured["pnr"] == response, \
        "write_record receives the fixture's CTS response, not the default dir's"
    assert "the selected directory's own verdict" in captured["freshness"]


def test_the_record_names_the_selected_dir_when_an_input_is_missing(
        tmp_path, monkeypatch, capsys):
    mod = _pnr_record_module()
    fixture = tmp_path / "selected"
    fixture.mkdir()
    (fixture / "freshness.txt").write_text("check-fresh: fresh\n")
    monkeypatch.setattr(sys, "argv", [
        "make_record.py", "--out-dir", str(fixture),
        "--pdk-root", str(tmp_path / "pdk")])
    with pytest.raises(SystemExit) as done:
        mod.main()
    assert done.value.code == 1
    assert str(fixture / "pnr.json") in capsys.readouterr().err, \
        "the refusal names the selected directory's file, not the default's"


def test_timing_figures_are_labelled_pre_route_estimates():
    mod = _pnr_record_module()
    absent = mod._timing_note({"worst_slack_ns": None}, 20.0)
    assert "not measured" in absent and "STA is #50" in absent
    estimate = mod._timing_note({"worst_slack_ns": -1.25}, 20.0)
    assert "PRE-ROUTE ESTIMATE" in estimate
    assert "target, unmeasured" in estimate

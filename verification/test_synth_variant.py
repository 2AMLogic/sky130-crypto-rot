"""Tests for flow/common/synth_variant.py, the formal flows' one
"synthesize a variant and stage its netlist" step (issue #404).

The three formal drivers (verification/formal/run.sh, keyladder/run.sh and
crypto_rot_top/run.sh) each used to hand-build the same
`klt.synthesize.request/1`, read `run_id` out of the response and rebuild the
netlist's location as `.klt/synthesize/<run_id>/<top>_synth.v`. The step
replaces the three copies and takes the netlist's location from the
response's `netlist_path` through the shared reader
(flow/common/netlist_path.py), the way every other consumer of a synthesis
response does.

The real step runs here against a scratch repo, with a stub `klt` on PATH
(the shape of verification/test_pnr_flow.py's): the stub writes a decoy at
the conventional path and the netlist where the response's `netlist_path`
says, so a step that rebuilt the path from `run_id` would stage the decoy.
klt 0.10.0+ reports a netlist under a git-ignored directory -- every formal
flow's work dir is one -- as {"path": null, "scope": "external"}
(klayout-tools#9454), which names no file at all: the step then takes the
response's own `run_id` and binds the file in that run's scratch by the
response's `netlist_sha256`, the way the freshness guard does (issue #437).
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
STEP = REPO / "flow/common/synth_variant.py"
READER = REPO / "flow/common/netlist_path.py"
FORMAL_RUN_SH = ("verification/formal/run.sh",
                 "verification/formal/keyladder/run.sh",
                 "verification/formal/crypto_rot_top/run.sh")

_KLT_STUB = """#!%(python)s
# Answers as `klt synthesize` would for the request it was handed, except
# that the netlist is NOT where the three drivers used to assume: the
# conventional `<work>/.klt/synthesize/<run_id>/<top>_synth.v` holds a decoy
# and the response's `netlist_path` names another file, so a step that
# rebuilt the path from `run_id` would stage the decoy. Sources are resolved
# against the request's own directory, as klt does, so a mis-spelt `sources`
# entry fails here, visibly. Refusal cases are one environment variable away:
# STUB_RESPONSE_PATCH (a JSON object) is merged over the answer,
# STUB_RESPONSE_DROP (space-separated keys) removes fields from it,
# STUB_RESPONSE_TEXT replaces the document on stdout, and STUB_KLT_RC exits
# non-zero with klt's JSON error envelope on stderr and nothing on stdout.
import json, os, sys
with open(os.environ["STUB_LOG"], "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd()}) + "\\n")
with open("synth-request.json") as fh:
    req = json.load(fh)
for src in req["sources"]:
    if not os.path.isfile(src):
        sys.exit("stub klt: source not found: " + src)
top = req["hdl_toplevel"]
scratch = os.path.join(".klt", "synthesize", "run-stub")
os.makedirs(os.path.join(scratch, "elsewhere"), exist_ok=True)
with open(os.path.join(scratch, top + "_synth.v"), "w") as fh:
    fh.write("decoy netlist\\n")
real = os.path.join(scratch, "elsewhere", top + "_synth.v")
with open(real, "w") as fh:
    fh.write("real netlist for " + top + "\\n")
if os.environ.get("STUB_KLT_RC"):
    sys.stderr.write(json.dumps({"schema_version": 1,
        "error": {"command": "synthesize", "message": "stub: yosys failed"}}) + "\\n")
    sys.exit(int(os.environ["STUB_KLT_RC"]))
repo = os.environ["STUB_REPO"]
resp = {"schema_version": 2, "engine": "yosys", "hdl_toplevel": top,
        "run_id": "run-stub", "status": "ok", "instance_count": 7,
        "netlist_path": {"path": os.path.relpath(real, repo), "scope": "repo"},
        "netlist_sha256": "0" * 64}
resp.update(json.loads(os.environ.get("STUB_RESPONSE_PATCH", "{}")))
for key in os.environ.get("STUB_RESPONSE_DROP", "").split():
    resp.pop(key, None)
if "STUB_RESPONSE_TEXT" in os.environ:
    sys.stdout.write(os.environ["STUB_RESPONSE_TEXT"])
else:
    json.dump(resp, sys.stdout, indent=2)
"""

# The request skeleton every `klt synthesize` of this tree writes (engine,
# cell library, liberty corner, no clock constraint), without `sources`.
SKELETON = {"schema": "klt.synthesize.request/1", "engine": "yosys",
            "hdl_toplevel": "ctr_drbg",
            "pdk": {"cell_library": "sky130_fd_sc_hd", "corner": "tt_025C_1v80"},
            "constraints": {"clock_period_ns": None}}


def _repo(tmp_path):
    """A scratch repo around the REAL step and its reader, with a stub `klt`.

    The step finds the repo root, the reader and the sources the way it does
    in the tree: from its own location, so both files are copied to theirs.
    """
    repo = tmp_path / "repo"
    common = repo / "flow/common"
    common.mkdir(parents=True)
    shutil.copyfile(STEP, common / STEP.name)
    shutil.copyfile(READER, common / READER.name)
    (repo / "rtl").mkdir()
    (repo / "rtl/ctr_drbg.v").write_text("module ctr_drbg; endmodule\n")
    (repo / "rtl/trng_if.v").write_text("module trng_if; endmodule\n")
    venv_bin = repo / ".venv/bin"
    venv_bin.mkdir(parents=True)
    klt = venv_bin / "klt"
    klt.write_text(_KLT_STUB % {"python": sys.executable})
    klt.chmod(0o755)
    return repo


def _run(tmp_path, repo, *args, patch=None, drop=None, text=None, klt_rc=0, env=None):
    """Run the real step from OUTSIDE the repo, as each driver does from its
    own working directory.

    `patch` is merged over the stub's response, `drop` removes response
    fields, `text` replaces the response document and `klt_rc` makes the stub
    fail; `env` adds to (or, with a None value, removes from) the step's
    environment. PDK_ROOT is a scratch path unless `env` names one, so the
    invocation is asserted against a value nothing else has.
    """
    pdk = tmp_path / "pdk"
    environ = {k: v for k, v in os.environ.items() if not k.startswith(("STUB_", "KLT_"))}
    environ.update(STUB_LOG=str(tmp_path / "calls.log"), STUB_REPO=str(repo), PDK_ROOT=str(pdk),
                   PATH=os.pathsep.join([str(repo / ".venv/bin"), environ.get("PATH", "")]))
    for key, value in (env or {}).items():
        if value is None:
            environ.pop(key, None)
        else:
            environ[key] = value
    if patch is not None:
        environ["STUB_RESPONSE_PATCH"] = json.dumps(patch)
    if drop:
        environ["STUB_RESPONSE_DROP"] = " ".join(drop)
    if text is not None:
        environ["STUB_RESPONSE_TEXT"] = text
    if klt_rc:
        environ["STUB_KLT_RC"] = str(klt_rc)
    return subprocess.run([sys.executable, str(repo / "flow/common" / STEP.name), *map(str, args)],
                          capture_output=True, text=True, cwd=tmp_path, env=environ)


def _calls(tmp_path):
    log = tmp_path / "calls.log"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def _real_netlist(work: Path, top="ctr_drbg") -> Path:
    """Where the stub writes the netlist the response names (see _KLT_STUB)."""
    return work / ".klt/synthesize/run-stub/elsewhere" / f"{top}_synth.v"


def _plain(repo, name="x"):
    """The step's arguments for one plain ctr_drbg variant under flow/build/formal."""
    stage = repo / "flow/build/formal"
    return (stage / f"synth_{name}", stage / f"net_{name}.v", "ctr_drbg", "--", repo / "rtl/ctr_drbg.v")


# --- what the step writes and runs ---------------------------------------------

@pytest.mark.parametrize("options, extra", [
    ([], {}),
    (["--define", "DRBG_NEG_SEEDED"], {"defines": {"DRBG_NEG_SEEDED": None}}),
    (["--param", "RESEED_INTERVAL=1"], {"parameters": {"RESEED_INTERVAL": 1}}),
    (["--define", "DRBG_NEG_INTERVAL", "--param", "RESEED_INTERVAL=1"],
     {"defines": {"DRBG_NEG_INTERVAL": None}, "parameters": {"RESEED_INTERVAL": 1}}),
    (["--define", "KL_NEG_MASK", "--define", "KL_NEG_LOCK"],
     {"defines": {"KL_NEG_MASK": None, "KL_NEG_LOCK": None}}),
], ids=["plain", "define", "param", "define+param", "two-defines"])
def test_the_request_is_the_shared_skeleton_plus_only_the_given_options(tmp_path, options, extra):
    """The document the three drivers wrote by hand, byte for byte: `defines`
    and `parameters` are present only when given, as `null`-valued defines
    and integer parameters -- the shapes `klt synthesize` accepts."""
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    done = _run(tmp_path, repo, work, staged, top, *options, sep, src)
    assert done.returncode == 0, done.stderr
    written = (work / "synth-request.json").read_text()
    assert json.loads(written) == {**SKELETON, "sources": ["../../../../rtl/ctr_drbg.v"], **extra}
    assert written == json.dumps(json.loads(written), indent=2), "indented, no trailing newline"


def test_sources_land_relative_to_the_work_dir_whatever_their_spelling(tmp_path):
    """An absolute source is taken as given and a relative one is joined to the
    repo root first (the spelling crypto_rot_top/run.sh always used); what klt
    reads is each source relative to the request, which sits in the work dir."""
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    work = repo / "flow/build/keyladder/synth_clean"
    done = _run(tmp_path, repo, work, staged, "trng_if", sep, repo / "rtl/trng_if.v", "rtl/ctr_drbg.v")
    assert done.returncode == 0, done.stderr
    assert json.loads((work / "synth-request.json").read_text())["sources"] == [
        os.path.relpath(repo / "rtl/trng_if.v", work), os.path.relpath(repo / "rtl/ctr_drbg.v", work)]


def test_klt_runs_from_the_work_dir_with_the_drivers_invocation(tmp_path):
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    done = _run(tmp_path, repo, work, staged, top, sep, src)
    assert done.returncode == 0, done.stderr
    assert _calls(tmp_path) == [{"argv": ["synthesize", "synth-request.json", "--pdk", "sky130A",
                                          "--pdk-root", str(tmp_path / "pdk"), "--format", "json"],
                                 "cwd": str(work)}], "klt's scratch lands in the work dir"


def test_pdk_root_defaults_to_the_trees_default(tmp_path):
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    home = tmp_path / "home"
    home.mkdir()
    done = _run(tmp_path, repo, work, staged, top, sep, src, env={"PDK_ROOT": None, "HOME": str(home)})
    assert done.returncode == 0, done.stderr
    argv = _calls(tmp_path)[0]["argv"]
    assert argv[argv.index("--pdk-root") + 1] == str(home / ".ciel")


def test_the_staged_netlist_is_the_one_the_response_names_not_the_conventional_one(tmp_path):
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    done = _run(tmp_path, repo, work, staged, top, sep, src)
    assert done.returncode == 0, done.stderr
    assert staged.read_text() == "real netlist for ctr_drbg\n"
    conventional = work / ".klt/synthesize/run-stub/ctr_drbg_synth.v"
    assert conventional.read_text() == "decoy netlist\n", "the decoy is still where it was put"
    assert done.stdout == f"  synth ctr_drbg: run run-stub -> {staged.name}\n"
    assert json.loads((work / "synth.json").read_text())["run_id"] == "run-stub", \
        "the response stays beside the request for diagnosis"


# --- the refusals: each one stages nothing --------------------------------------

def _refuses(tmp_path, repo, *args, **kwargs):
    """Run the step expecting a refusal; returns the process."""
    done = _run(tmp_path, repo, *args, **kwargs)
    assert done.returncode == 1, done.stdout + done.stderr
    assert done.stdout == "", "a refusal prints no success line"
    assert "Traceback" not in done.stderr, done.stderr
    assert done.stderr.startswith("synth_variant: "), done.stderr
    assert not Path(args[1]).exists(), "nothing is staged"
    return done


@pytest.mark.parametrize("drop, seen", [((), "status 'error'"), (("status",), "status None")],
                        ids=["error", "missing"])
def test_a_status_other_than_ok_refuses_before_anything_is_staged(tmp_path, drop, seen):
    """No driver checked `status`; a failed synthesis surfaced as a traceback
    from the `run_id` line. The step says what it saw."""
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo), patch={} if drop else {"status": "error"}, drop=drop)
    assert seen in done.stderr and "not ok" in done.stderr


@pytest.mark.parametrize("bad", [{"path": "x.v", "scope": "other"},
                                 {"path": "", "scope": "repo"},
                                 {"path": "/abs/x.v", "scope": "external"},
                                 {"scope": "repo"}],
                        ids=["other-scope", "empty-path", "external-with-a-path", "no-path"])
def test_an_envelope_the_shared_reader_refuses_refuses_the_step(tmp_path, bad):
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo), patch={"netlist_path": bad})
    assert "not repo-relative" in done.stderr


def test_an_external_netlist_path_resolves_by_this_runs_run_id_and_digest(tmp_path):
    """klt 0.10.0+ reports an output under a git-ignored directory as
    {"path": null, "scope": "external"} (klayout-tools#9454), and every formal
    flow's work dir is under the git-ignored flow/build/, so that is the
    envelope the step gets from the pinned klt. The run's handle is then its
    run_id -- the one directory under <work>/.klt/synthesize/ that run wrote,
    never a newest-first glob -- and the response's netlist_sha256 binds the
    file found there: the stub's conventional-path file, which under this
    envelope is the netlist klt wrote. A digest that does not match, an absent
    digest, a run that wrote nothing, a run_id that could escape the scratch
    and a report with no run_id each refuse before anything is staged."""
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    written = work / ".klt/synthesize/run-stub/ctr_drbg_synth.v"
    external = {"path": None, "scope": "external"}

    def digest(text):
        return hashlib.sha256(text.encode()).hexdigest()

    def answer(**patch):
        return {"netlist_path": external, **patch}

    done = _run(tmp_path, repo, work, staged, top, sep, src,
                patch=answer(netlist_sha256=digest("decoy netlist\n")))
    assert done.returncode == 0, done.stderr
    assert staged.read_text() == "decoy netlist\n"
    assert done.stdout == f"  synth ctr_drbg: run run-stub -> {staged.name}\n"
    staged.unlink()

    done = _refuses(tmp_path, repo, work, staged, top, sep, src,
                    patch=answer(netlist_sha256=digest("another netlist\n")))
    assert "netlist_sha256" in done.stderr and str(written) in done.stderr

    done = _refuses(tmp_path, repo, work, staged, top, sep, src, patch=answer(netlist_sha256=None))
    assert "netlist_sha256" in done.stderr and "absent" in done.stderr

    done = _refuses(tmp_path, repo, work, staged, top, sep, src, patch=answer(run_id="run-gone"))
    assert "run-gone" in done.stderr and "wrote no ctr_drbg_synth.v" in done.stderr

    done = _refuses(tmp_path, repo, work, staged, top, sep, src, patch=answer(run_id="../escape"))
    assert "'../escape'" in done.stderr and "names no run" in done.stderr

    done = _refuses(tmp_path, repo, work, staged, top, sep, src, patch=answer(), drop=("run_id",))
    assert "names no run" in done.stderr
    assert written.read_text() == "decoy netlist\n", "a refusal stages nothing and keeps the run"


def test_a_response_without_a_netlist_path_refuses(tmp_path):
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo), drop=("netlist_path",))
    assert "netlist_path" in done.stderr


@pytest.mark.parametrize("spelling", ["repo-relative", "absolute"])
def test_a_legacy_string_netlist_path_still_resolves(tmp_path, spelling):
    """klt before schema_version 2 spelled the path as a bare string, relative
    to the repo root; the reader hands it back as is and the step resolves it
    against the same root as the object form."""
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    real = _real_netlist(work)
    legacy = real.relative_to(repo).as_posix() if spelling == "repo-relative" else str(real)
    done = _run(tmp_path, repo, work, staged, top, sep, src, patch={"netlist_path": legacy})
    assert done.returncode == 0, done.stderr
    assert staged.read_text() == "real netlist for ctr_drbg\n"


def test_a_netlist_the_response_names_but_does_not_exist_refuses(tmp_path):
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo),
                    patch={"netlist_path": {"path": "flow/build/formal/gone.v", "scope": "repo"}})
    assert str(repo / "flow/build/formal/gone.v") in done.stderr


@pytest.mark.parametrize("rc", [1, 4])
def test_a_failed_klt_run_says_so_instead_of_a_traceback(tmp_path, rc):
    """klt writes its error envelope to stderr and leaves stdout empty, so the
    old `run_id` reader died on an empty file. Exit 4 is klt's own
    `inconclusive` report; any non-zero exit refuses."""
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo), klt_rc=rc)
    assert f"exited {rc}" in done.stderr
    assert "stub: yosys failed" in done.stderr, "klt's own reason is carried through"


@pytest.mark.parametrize("text", ["", "klt: not a report\n"], ids=["empty", "not-json"])
def test_a_response_that_is_not_a_report_refuses(tmp_path, text):
    repo = _repo(tmp_path)
    done = _refuses(tmp_path, repo, *_plain(repo), text=text)
    assert str((_plain(repo)[0]) / "synth.json") in done.stderr


def test_a_missing_source_is_refused_before_klt_runs(tmp_path):
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    done = _refuses(tmp_path, repo, work, staged, top, sep, "rtl/ctr_drbg.v", repo / "rtl/missing.v")
    assert str(repo / "rtl/missing.v") in done.stderr
    assert _calls(tmp_path) == [], "no synthesis is spent on a request that cannot elaborate"


@pytest.mark.parametrize("options, complaint", [
    ((), "error: the following arguments are required: SOURCE"),
    (["--param", "RESEED_INTERVAL"], "argument --param: takes NAME=INT, not 'RESEED_INTERVAL'"),
    (["--param", "RESEED_INTERVAL=one"],
     "argument --param: RESEED_INTERVAL takes a non-negative integer, not 'one'"),
    (["--param", "=1"], "argument --param: takes NAME=INT, not '=1'"),
    (["--param", "N=-1"], "argument --param: N takes a non-negative integer, not '-1'"),
    (["--define", ""], "argument --define: takes a bare name, not ''"),
    (["--define", "N=1"], "argument --define: takes a bare name, not 'N=1'"),
], ids=["no-sources", "param-without-value", "param-not-an-integer", "param-without-name",
        "param-negative", "define-without-name", "define-with-a-value"])
def test_a_malformed_option_is_a_usage_error_and_runs_nothing(tmp_path, options, complaint):
    repo = _repo(tmp_path)
    work, staged, top, sep, src = _plain(repo)
    tail = [sep, src] if options else []
    done = _run(tmp_path, repo, work, staged, top, *options, *tail)
    assert done.returncode == 2, done.stderr
    assert done.stderr.startswith("usage: synth_variant.py") and complaint in done.stderr
    assert _calls(tmp_path) == []
    assert not (work / "synth-request.json").exists()


# --- the three drivers go through the step --------------------------------------

@pytest.mark.parametrize("run_sh", FORMAL_RUN_SH)
def test_each_formal_driver_stages_its_netlists_through_the_shared_step(run_sh):
    """No copy of the request skeleton, no `run_id` read, no hand-built
    `.klt/synthesize/<run_id>/` path and no `REPO_ROOT_FOR_PY` plumbing is
    left in a driver: each hands the step its work dir, staged path, toplevel
    and sources."""
    text = (REPO / run_sh).read_text()
    assert re.search(r'^\s*python3 "\$\{REPO_ROOT\}/flow/common/synth_variant\.py"', text, re.M), \
        f"{run_sh} does not call the shared step"
    for leftover in ("run_id", ".klt/synthesize", "REPO_ROOT_FOR_PY"):
        assert leftover not in text, f"{run_sh} still spells {leftover}"
    assert not re.search(r"^\s*(?:\(cd [^\n]*)?klt synthesize\b", text, re.M), \
        f"{run_sh} still runs klt synthesize itself"

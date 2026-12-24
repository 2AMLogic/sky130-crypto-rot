"""The one "synthesize a variant and stage its netlist" step of the formal flows.

Three formal drivers each carried a copy of this operation: the P-7/P-8/P-9
re-proof (verification/formal/run.sh, six variants), the key-ladder slot
properties (verification/formal/keyladder/run.sh, four) and the top-level
P-12 control (verification/formal/crypto_rot_top/run.sh, one mutant). Every
copy wrote the same `klt.synthesize.request/1`, ran `klt synthesize` the same
way, read `run_id` out of the response and rebuilt the netlist's location as
`.klt/synthesize/<run_id>/<top>_synth.v` -- klt's internal scratch layout,
encoded by hand three times, while every other consumer of a synthesis
response took the path from its `netlist_path` field through the one reader
(issue #337). No copy checked `status`, so a failed synthesis surfaced as a
traceback from the `run_id` line (klt writes its error envelope to stderr and
leaves stdout empty) rather than as a statement that synthesis failed.

    synth_variant.py <work dir> <staged netlist> <toplevel>
        [--define NAME]... [--param NAME=INT]... -- <source>...

1. writes `<work dir>/synth-request.json`: the shared skeleton (engine
   yosys, sky130_fd_sc_hd at tt_025C_1v80, no clock constraint), each source
   relative to the work dir (an absolute source is taken as given, a relative
   one is joined to the repo root first), and `defines` / `parameters` only
   when given -- the document each flow wrote before;
2. runs `klt synthesize synth-request.json --pdk sky130A --pdk-root
   ${PDK_ROOT:-~/.ciel} --format json` from the work dir, so klt's own
   scratch lands there: the response into `<work dir>/synth.json`, its stderr
   into `<work dir>/synth.err`;
3. refuses unless klt exited 0 and the response's `status` is `ok`;
4. resolves the response's `netlist_path` through netlist_path() against the
   repo root and copies that file to the staged path. klt 0.10.0+ reports a
   netlist under a git-ignored directory -- and every formal flow's work dir
   is under the git-ignored flow/build/ -- as {"path": null, "scope":
   "external"} (klayout-tools#9454): then the run's own handle is its
   `run_id`, which names the one directory under <work>/.klt/synthesize/ this
   run wrote (never a newest-first glob, which a previous run could satisfy),
   and the response's `netlist_sha256` binds the file found there -- the same
   resolution as the freshness guard, verification/rtl/crypto_rot_top/
   netlist/check-fresh.sh (issue #437).

On success it passes klt's stderr through, prints one line -- `  synth
<toplevel>: run <run_id> -> <staged name>` -- and exits 0. Every refusal is
one `synth_variant: <toplevel>: ...` line on stderr and exit 1, before
anything is staged; a malformed command line is exit 2. A netlist is staged
only from the path this run's own response names -- or, for an external
envelope, from the run's own scratch directory under the response's digest --
never from a path rebuilt by convention alone.

The repo root is this file's (`flow/common/` sits two levels under it), the
same base every record generator resolves against, so the drivers pass no
root. TMPDIR is inherited: verification/formal/run.sh pins a short one
because yosys's abc pass deadlocks on a long temp path
(2AMLogic/klayout-tools#5780).

Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

from netlist_path import netlist_path  # noqa: E402

REQUEST = "synth-request.json"
RESPONSE = "synth.json"
STDERR = "synth.err"
PDK_ROOT_DEFAULT = "~/.ciel"

_INTEGER = re.compile(r"[0-9]+")
# A klt run id, as check-fresh.sh accepts one: this shape cannot spell a path
# separator, so a run id never leads the external lookup out of the scratch.
_RUN_ID = re.compile(r"[A-Za-z0-9_-]+")
_HASH_CHUNK = 1 << 16


def _define(name: str) -> str:
    """A preprocessor macro name, as `-DNAME`: bare, with no value."""
    if not name or "=" in name:
        raise argparse.ArgumentTypeError(f"takes a bare name, not {name!r}")
    return name


def _parameter(item: str) -> tuple[str, int]:
    """A top-level parameter as `NAME=INT`: klt accepts non-negative integers only."""
    name, sep, value = item.partition("=")
    if not (sep and name):
        raise argparse.ArgumentTypeError(f"takes NAME=INT, not {item!r}")
    if not _INTEGER.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{name} takes a non-negative integer, not {value!r}")
    return name, int(value)


def _parse(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="synth_variant.py",
        description="Synthesize one variant with `klt synthesize` and stage the netlist "
                    "the response names.",
        epilog="sources after `--` are Verilog files: absolute, or relative to the repo root")
    ap.add_argument("work", type=Path, metavar="WORK_DIR",
                    help="holds the request, the response and klt's own scratch")
    ap.add_argument("staged", type=Path, metavar="STAGED_NETLIST",
                    help="where the netlist the response names is copied")
    ap.add_argument("toplevel", metavar="TOPLEVEL", help="hdl_toplevel")
    ap.add_argument("--define", action="append", type=_define, default=[], metavar="NAME",
                    help="a preprocessor define, as -DNAME (repeatable)")
    ap.add_argument("--param", action="append", type=_parameter, default=[], metavar="NAME=INT",
                    help="a non-negative integer top-level parameter (repeatable)")
    ap.add_argument("sources", nargs="+", metavar="SOURCE")
    return ap.parse_args(argv)


def _klt_reason(stderr: str, report: dict) -> str:
    """Why klt failed, in klt's own words: the message of the JSON error envelope
    it writes to stderr under `--format json`, else the status of a report it
    did print (exit 4 is its `inconclusive`), else the last line it wrote."""
    try:
        envelope = json.loads(stderr)
        message = envelope["error"]["message"]
        if isinstance(message, str) and message:
            return message
    except (ValueError, KeyError, TypeError):
        pass
    if report.get("status") is not None:
        return f"status {report['status']!r}"
    lines = [line for line in stderr.splitlines() if line.strip()]
    return lines[-1] if lines else "no output on stderr"


def _sha256(path: Path) -> str:
    """The file's sha256 hex digest, read a chunk at a time (a netlist is tens of MB)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _netlist_file(report: dict, who: str, work: Path, toplevel: str, staged: Path) -> str:
    """The netlist this run's response names, as a path to open.

    A repo-scoped (or legacy string) `netlist_path` goes through netlist_path()
    and resolves against the repo root. klt 0.10.0+ instead reports an output
    under a git-ignored directory as {"path": null, "scope": "external"}
    (klayout-tools#9454), and every formal flow's work dir is under the
    git-ignored flow/build/, so that is the envelope this step gets from the
    pinned klt. The run's own handle is then its `run_id`, which names the one
    directory under <work>/.klt/synthesize/ this run wrote (the step ran klt
    from the work dir, so its scratch lands there) -- never a newest-first
    glob, which a previous run could satisfy -- and the response's
    `netlist_sha256` binds the file found there: without that digest nothing
    but the conventional path would name the file, which is what this step
    exists not to trust. Any other envelope refuses through the shared reader.
    """
    envelope = report["netlist_path"]
    if not (isinstance(envelope, dict) and envelope.get("scope") == "external"
            and envelope.get("path") is None):
        netlist = netlist_path(report, who)
        return netlist if os.path.isabs(netlist) else os.path.join(REPO, netlist)
    run_id = report.get("run_id")
    if not (isinstance(run_id, str) and _RUN_ID.fullmatch(run_id)):
        raise SystemExit(f"{who}: netlist_path {json.dumps(envelope)} names no file and the "
                         f"report's run_id {run_id!r} names no run; refusing to stage {staged}")
    netlist = work / ".klt" / "synthesize" / run_id / f"{toplevel}_synth.v"
    if not netlist.is_file():
        raise SystemExit(f"{who}: run {run_id} wrote no {toplevel}_synth.v under "
                         f"{netlist.parent}; refusing to stage {staged}")
    pinned = str(report.get("netlist_sha256") or "").removeprefix("sha256:")
    if not pinned or _sha256(netlist) != pinned:
        raise SystemExit(f"{who}: {netlist} does not hash to the response's netlist_sha256 "
                         f"({pinned or 'absent'}); refusing to stage {staged}")
    return str(netlist)


def main(argv: list[str] | None = None) -> int:
    args = _parse(sys.argv[1:] if argv is None else argv)
    who = f"synth_variant: {args.toplevel}"
    work, staged = args.work, args.staged

    sources = []
    for source in args.sources:
        path = Path(source)
        path = path if path.is_absolute() else REPO / path
        if not path.is_file():
            raise SystemExit(f"{who}: source {path} does not exist; refusing to synthesize")
        sources.append(path)

    work.mkdir(parents=True, exist_ok=True)
    request = {"schema": "klt.synthesize.request/1", "engine": "yosys",
               "sources": [os.path.relpath(source, work) for source in sources],
               "hdl_toplevel": args.toplevel,
               "pdk": {"cell_library": "sky130_fd_sc_hd", "corner": "tt_025C_1v80"},
               "constraints": {"clock_period_ns": None}}
    if args.define:
        request["defines"] = dict.fromkeys(args.define)
    if args.param:
        request["parameters"] = dict(args.param)
    with open(work / REQUEST, "w") as handle:
        json.dump(request, handle, indent=2)

    with open(work / RESPONSE, "w") as out, open(work / STDERR, "w") as err:
        done = subprocess.run(
            ["klt", "synthesize", REQUEST, "--pdk", "sky130A", "--pdk-root",
             os.path.expanduser(os.environ.get("PDK_ROOT") or PDK_ROOT_DEFAULT), "--format", "json"],
            cwd=work, stdout=out, stderr=err, text=True)
    stderr = (work / STDERR).read_text()
    response = work / RESPONSE
    text = response.read_text()
    report: dict = {}
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        report = parsed
    if done.returncode != 0:
        raise SystemExit(f"{who}: klt synthesize exited {done.returncode}: "
                         f"{_klt_reason(stderr, report)}; see {response} and {work / STDERR}")
    sys.stderr.write(stderr)
    if not isinstance(parsed, dict):
        raise SystemExit(f"{who}: {response} is not a JSON report ({len(text)} bytes written); "
                         f"refusing to stage {staged}")
    status = report.get("status")
    if status != "ok":
        raise SystemExit(f"{who}: synthesis status {status!r}, not ok -- refusing to stage {staged}")
    if "netlist_path" not in report:
        raise SystemExit(f"{who}: the report carries no netlist_path; refusing to stage {staged}")
    netlist = _netlist_file(report, who, work, args.toplevel, staged)
    if not os.path.isfile(netlist):
        raise SystemExit(f"{who}: the report names {netlist}, which is not a file")
    staged.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(netlist, staged)
    print(f"  synth {args.toplevel}: run {report.get('run_id')} -> {staged.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

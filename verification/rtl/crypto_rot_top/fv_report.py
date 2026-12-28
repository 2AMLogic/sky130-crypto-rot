#!/usr/bin/env python3
"""The committed functional-verification report for the crypto_rot_top bench,
and the envelope that keeps it fresh (issue #296).

The pinned `klt functional-verification` reports test outcomes and artifact
paths. The companion envelope binds that report to the inputs used by the
bench, including the Python test module and its golden models and vectors.

  snapshot  capture the input hashes before running the simulator.
  sync   save a passing simulation and its captured input hashes. Older klt
         reports carry absolute artifact paths, which are made repo-relative.
         Repeated runs with matching inputs, verdict and engine versions
         preserve the committed bytes.
  check  the CI half, no simulator and no PDK: recompute every envelope
         hash and the report's own. Exit 0 fresh, 3 stale, 1 hard error --
         the `klt netlist --check` convention check-fresh.sh follows too.

Uses the pinned klt for native report provenance checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from importlib import metadata
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DIR = HERE.relative_to(REPO).as_posix()

REQUEST = "sim-request.json"
REPORT = HERE / "functional-verification-report.json"
ENVELOPE = HERE / "functional-verification-envelope.json"
SCHEMA = "sky130-crypto-rot.fv-report-envelope/1"

#: The environment.* fields klt can emit as absolute producer paths.
ABS_FIELDS = ("results_xml", "test_log", "build_log")

#: What two runs of the same request can differ in without the inputs
#: differing: everything here is compared, real_time_s/sim_time_ns are not.
VERDICT_FIELDS = ("status", "test_count", "passed_count", "failed_count",
                  "skipped_count")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def repo_rel(path: Path) -> str:
    real = path.resolve()
    if not real.is_relative_to(REPO):
        raise SystemExit(f"fv-report: {path} resolves outside {REPO}; "
                         "the committed report must stay checkout-free")
    return real.relative_to(REPO).as_posix()


def pin(name: str) -> str:
    if str(REPO / "flow/common") not in sys.path:
        sys.path.insert(0, str(REPO / "flow/common"))
    import record_lib  # noqa: E402
    return record_lib.pin(name)


def freshness_inputs() -> list[str]:
    """Repo-relative paths whose bytes determine the report's verdict.

    Include the request, its HDL sources and cocotb module, and the golden
    models and vectors from make_record.BENCH_INPUTS. Keep paths repo-relative.
    """
    req = json.loads((HERE / REQUEST).read_text())
    paths = {f"{DIR}/{REQUEST}"}
    for src in req["sources"]:
        paths.add(repo_rel(HERE / src))
    paths.add(f"{DIR}/{req['testbench']['module']}.py")
    import make_record  # noqa: E402
    paths.update(make_record.BENCH_INPUTS)
    return sorted(paths)


def _strings(doc) -> list[str]:
    out: list[str] = []
    def walk(node):
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                out.append(k)
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(doc)
    return out


def normalize(doc: dict) -> list[str]:
    """Rewrite klt's absolute artifact paths repo-relative, in place.

    Returns the dotted fields rewritten. Refuses (not silently drops) a path
    that does not live under the repo, and refuses any other absolute path
    left anywhere in the document, so a future klt field of the same defect
    class cannot slip into committed evidence unremarked.
    """
    env = doc.setdefault("environment", {})
    rewritten = []
    for field in ABS_FIELDS:
        raw = env.get(field)
        if not isinstance(raw, str) or not raw:
            continue
        if Path(raw).is_absolute():
            env[field] = repo_rel(Path(raw))
            rewritten.append(f"environment.{field}")
    leaked = sorted(s for s in _strings(doc) if s.startswith("/"))
    if leaked:
        raise SystemExit("fv-report: report still carries absolute path(s) "
                         f"after normalization: {leaked}; file the klt gap "
                         "generically (2AMLogic/klayout-tools#5784 class) "
                         "and extend ABS_FIELDS")
    return rewritten


def _verdict(doc: dict) -> dict:
    env = doc.get("environment", {})
    return {**{f: doc.get(f) for f in VERDICT_FIELDS},
            "tests": sorted((t.get("name"), t.get("status")) for t in doc.get("tests", [])),
            "engine_version": env.get("engine_version"),
            "cocotb_version": env.get("cocotb_version")}


def _tree_diffs(entries: list[dict]) -> list[str]:
    expected = set(freshness_inputs())
    recorded = {entry["path"]: entry["content_hash"] for entry in entries}
    diffs = [f"{path}: missing from input list" for path in sorted(expected - recorded.keys())]
    diffs.extend(f"{path}: unexpected input" for path in sorted(recorded.keys() - expected))
    if len(recorded) != len(entries):
        diffs.append("duplicate paths in input list")
    for rel in sorted(expected & recorded.keys()):
        path = REPO / rel
        if not path.is_file():
            diffs.append(f"{rel}: missing from the tree")
            continue
        actual = sha256(path)
        if actual != recorded[rel]:
            diffs.append(f"{rel}: recorded {recorded[rel]}, tree {actual}")
    return diffs


def snapshot() -> list[dict]:
    return [{"path": p, "content_hash": sha256(REPO / p)} for p in freshness_inputs()]


def _check_report(path: Path, doc: dict) -> tuple[int, str]:
    """Check producer pins and klt's own request and HDL provenance."""
    expected_klt = pin("KLT_VERSION")
    expected_cocotb = pin("COCOTB_VERSION")
    producer = doc.get("provenance", {}).get("klt_version")
    cocotb = doc.get("environment", {}).get("cocotb_version")
    if producer != expected_klt or cocotb != expected_cocotb:
        return 3, (f"{path.name} reports klt {producer} and cocotb {cocotb}; "
                   f"repo pins klt {expected_klt} and cocotb {expected_cocotb}")
    if doc.get("status") != "pass" or doc.get("passed_count") != doc.get("test_count"):
        return 3, (f"{path.name} is {doc.get('status')} "
                   f"({doc.get('passed_count')}/{doc.get('test_count')}); "
                   "committed evidence must be a passing run")
    try:
        installed = metadata.version("klayout-tools")
    except metadata.PackageNotFoundError:
        installed = "unavailable"
    if installed != expected_klt:
        return 1, f"this Python has klayout-tools {installed}; install {expected_klt}"
    result = subprocess.run(
        [sys.executable, "-m", "klayout_tools.cli", "functional-verification",
         str(HERE / REQUEST), "--check", str(path.resolve())],
        cwd=REPO, text=True, capture_output=True, check=False,
    )
    if result.returncode == 0:
        return 0, ""
    detail = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
    return (3 if result.returncode == 3 else 1), f"klt provenance check failed:\n{detail}"


def _load_pair():
    if not REPORT.exists() or not ENVELOPE.exists():
        return None, None, (f"committed {REPORT.name}/{ENVELOPE.name} pair "
                            "missing; run ./verification/rtl/crypto_rot_top/"
                            "run.sh --sim-only to write them")
    env = json.loads(ENVELOPE.read_text())
    if env.get("schema") != SCHEMA:
        return None, None, f"{ENVELOPE.name} carries schema {env.get('schema')!r}, not {SCHEMA!r}"
    doc = json.loads(REPORT.read_text())
    return env, doc, None


def _check_core() -> tuple[int, str, dict, dict]:
    """The simulator-free freshness verdict on the committed pair."""
    env, doc, err = _load_pair()
    if err:
        return 1, err, None, None
    regen = ("regenerate: ./verification/rtl/crypto_rot_top/run.sh --sim-only, "
             "then commit both files")
    for field, reported in (
        ("klt_version", doc.get("provenance", {}).get("klt_version")),
        ("cocotb_version", doc.get("environment", {}).get("cocotb_version")),
        ("engine_version", doc.get("environment", {}).get("engine_version")),
    ):
        if env.get(field) != reported:
            return 3, f"STALE -- {field} differs between report and envelope. {regen}", env, doc
    diffs = _tree_diffs(env.get("inputs", []))
    if diffs:
        return 3, ("STALE -- committed report's inputs drifted:\n  "
                   + "\n  ".join(diffs) + f"\n{regen}"), env, doc
    if sha256(REPORT) != env.get("report_sha256"):
        return 3, (f"STALE -- {REPORT.name} does not hash to the envelope's "
                   f"report_sha256 (the pair disagrees). {regen}"), env, doc
    code, message = _check_report(REPORT, doc)
    if code:
        return code, f"{message}. {regen}" if code == 3 else message, env, doc
    n = len(env.get("inputs", []))
    return 0, (f"fresh ({REPORT.name} pass {doc.get('passed_count')}/"
               f"{doc.get('test_count')}, {n} input hashes match)"), env, doc


def verify_run(out_dir: Path) -> tuple[bool, str, dict]:
    """_check_core() plus: the committed report describes THIS run.

    What record_lib.main() calls for its verdict (and so for every record):
    input hashes alone cannot say the committed report is the suite that just
    passed -- the verdict, per-test statuses and engine/cocotb versions of
    the committed report must equal the fresh sim.json's, or the record would
    hash one run's evidence under another run's name.
    """
    code, msg, env, doc = _check_core()
    data = {}
    if code == 0:
        sim = json.loads((out_dir / "sim.json").read_text())
        if _verdict(doc) != _verdict(sim):
            code, msg = 3, ("STALE -- committed report's verdict differs from "
                            "this run's sim.json (tests, counts or engine "
                            "versions); regenerate and commit it")
    if code == 0:
        data = {"report": repo_rel(REPORT), "report_sha256": sha256(REPORT),
                "inputs": len(env.get("inputs", [])),
                "normalized_fields": env.get("normalized_fields", [])}
    text = " fv-report=fresh" if code == 0 else f" fv-report=stale ({msg})"
    return code == 0, text, data


def sync(sim_json: Path, inputs: list[dict] | None = None) -> int:
    """Commit evidence only when native provenance and the run snapshot agree."""
    raw = sim_json.read_bytes()
    doc = json.loads(raw)
    code, message = _check_report(sim_json, doc)
    if code:
        print(f"fv-report: {message}", file=sys.stderr)
        return code
    if inputs is None:
        print("fv-report: input snapshot missing; run run.sh --sim-only", file=sys.stderr)
        return 1
    diffs = _tree_diffs(inputs)
    if diffs:
        print("fv-report: inputs changed during simulation:\n  " + "\n  ".join(diffs),
              file=sys.stderr)
        return 3

    code, msg, _, committed = _check_core()
    if code == 0 and _verdict(committed) == _verdict(doc):
        print(f"fv-report: committed report already {msg}; left untouched")
        return 0
    fields = normalize(doc)
    text = json.dumps(doc, indent=2) + "\n"
    envelope = json.dumps({
        "schema": SCHEMA,
        "report": REPORT.name,
        "report_sha256": sha256_bytes(text.encode()),
        "raw_report_sha256": sha256_bytes(raw),
        "normalized_fields": fields,
        "klt_version": doc["provenance"]["klt_version"],
        "engine_version": doc["environment"]["engine_version"],
        "cocotb_version": doc["environment"]["cocotb_version"],
        "inputs": inputs,
    }, indent=2) + "\n"
    REPORT.write_text(text)
    ENVELOPE.write_text(envelope)
    print(f"fv-report: wrote {repo_rel(REPORT)} and {repo_rel(ENVELOPE)} "
          f"({len(fields)} artifact path field(s) normalized, {len(inputs)} inputs hashed)")
    return 0


def check() -> int:
    code, msg, _, _ = _check_core()
    print("fv-report-fresh: " + msg,
          file=sys.stdout if code == 0 else sys.stderr)
    return code


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="refresh the committed report+envelope "
                          "from a run's sim.json (what run.sh calls)")
    s.add_argument("sim_json", type=Path)
    s.add_argument("--inputs", type=json.loads, help="input hashes captured before simulation")
    sub.add_parser("snapshot", help="capture the hashes of the simulation inputs")
    sub.add_parser("check", help="freshness check, no simulator: 0 fresh, "
                     "3 stale, 1 hard error (what CI runs)")
    args = ap.parse_args(argv)
    if args.cmd == "snapshot":
        print(json.dumps(snapshot()))
        return 0
    if args.cmd == "sync":
        return sync(args.sim_json, args.inputs)
    return check()


if __name__ == "__main__":
    sys.exit(main())

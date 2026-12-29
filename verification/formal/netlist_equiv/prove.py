#!/usr/bin/env python3
"""P-13: `klt equiv` (yosys-sequential), RTL as gold, committed netlist as gate.

One proof per invocation:  prove.py <proof> [--control] [--timeout-s N]
                                          [--induction-depth K]

  proof     sha256_core | aes_core | keyladder | bus_logic
  --control run the negative control instead: the same proof on a copy of the
            same netlist with one gate of the judged module changed
  --out F   write the result summary (JSON) to F

Request documents and derived files are written under <proof>/ beside this
script, so two proofs never share klt's output directory; a second run of the
same proof waits on a lock until the first has collected its result.

Exit 0 whenever a verdict was obtained (any verdict); the verdict is data, not
an exit status. A cut klt refuses as unsupported is the verdict
`inconclusive`, with klt's error kept in `diagnostics`. Any other run without
a report (invalid request, unexpected failure) is `error` and exits 1.

The input hashes in the result are the ones klt reports for the bytes it read.
A run that ends without a report records the inputs as captured before launch.
`input_hash_source` says which.
`PDK_ROOT` must name the pinned sky130 install. `KLT` overrides the klt
command (default: the released klayout-tools==0.10.15 through uvx); `YOSYS`
the yosys that names the drbg_top specialization (default: `yosys`).
"""

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NETLIST = ROOT / "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
KLT = os.environ.get("KLT", "uvx --from klayout-tools==0.10.15 klt")

# The paramod name synthesis gave drbg_top; the parameters are read from the
# RTL instance and checked against that name.
DRBG_PARAMOD = re.compile(r"\\\$paramod\$[0-9a-f]+\\drbg_top ")
DRBG_RTL = "rtl/drbg/drbg_top.v"
CUT = {"u_aes": "aes_core", "u_hmac": "hmac_sha256",
       "u_kdf": "keyladder", "u_drbg": "drbg_top"}

PROOFS = {
    "sha256_core": {
        "top": "sha256_core",
        "rtl": ["rtl/sha256/sha256_core.v"],
        "fsm": "sha256_core.fsm",
        "reset": True,
    },
    "aes_core": {
        "top": "aes_core",
        "rtl": ["rtl/aes/aes_core.v"],
    },
    "keyladder": {
        "top": "keyladder",
        "rtl": ["rtl/keyladder/keyladder.v", "rtl/hmac/hmac_sha256.v",
                "rtl/sha256/sha256_core.v"],
        "fsm": "keyladder.fsm",
        "reset": True,
    },
    "bus_logic": {
        "top": "crypto_rot_top",
        "rtl": ["rtl/crypto_rot_top.v"],
        "reset": True,
        "cut": True,
    },
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def module_span(text, name):
    start = re.search(r"^module %s\(" % re.escape(name), text, re.M).start()
    end = re.compile(r"^endmodule\n", re.M).search(text, start).end()
    return start, end


def drbg_params(rtl_text):
    """The literal parameter list of the RTL's `u_drbg` instance."""
    found = re.findall(
        r"^\s*drbg_top\s*#\s*\(((?:\s*\.\w+\s*\(\s*\d+\s*\)\s*,?)+)\s*\)\s*u_drbg\s*\(",
        rtl_text, re.M)
    if len(found) != 1:
        sys.exit("expected one `drbg_top #(.NAME(<integer>), ...) u_drbg` in the RTL")
    return re.findall(r"\.(\w+)\s*\(\s*(\d+)\s*\)", found[0])


def instance_params(params):
    return "#(%s)" % ", ".join(".%s(%s)" % p for p in params)


def drbg_paramod(params, work):
    """The name yosys gives drbg_top specialized with `params`."""
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        wrapper = Path(tmp) / "wrapper.v"
        wrapper.write_text("module wrapper; drbg_top %s u(); endmodule\n"
                           % instance_params(params))
        script = 'read_verilog "%s"; read_verilog "%s"; hierarchy -top wrapper; ls' % (
            ROOT / DRBG_RTL, wrapper)
        run = subprocess.run([os.environ.get("YOSYS", "yosys"), "-Q", "-T", "-p", script],
                             check=True, capture_output=True, text=True)
    names = set(re.findall(r"\$paramod\$[0-9a-f]+\\drbg_top\b", run.stdout))
    if len(names) != 1:
        sys.exit("yosys did not name one drbg_top specialization")
    return "\\%s " % names.pop()


def check_drbg_specialization(text, expected):
    """Reject a netlist whose drbg_top is not the gold specialization."""
    start, end = module_span(text, "crypto_rot_top")
    found = DRBG_PARAMOD.findall(text[start:end])
    if found != [expected]:
        sys.exit("netlist drbg_top instance(s) %s do not match the RTL parameters (%s)"
                 % (found, expected.strip()))
    if not re.search("^module %s\\(" % re.escape(expected), text, re.M):
        sys.exit("netlist does not define %s" % expected.strip())


def stubs(text, params):
    """Blackbox declarations of the four cut modules, ports from the netlist."""
    out = []
    for name in CUT.values():
        pattern = (r"^module \\\$paramod\$[0-9a-f]+\\drbg_top \("
                   if name == "drbg_top" else r"^module %s\(" % name)
        start = re.search(pattern, text, re.M).start()
        body = text[start:text.index("\nendmodule", start)]
        header = body[:body.index(");") + 2]
        header = DRBG_PARAMOD.sub("drbg_top", header)
        if name == "drbg_top":
            header = header.replace(
                "drbg_top(", "drbg_top #(%s) (" % ", ".join(
                    "parameter %s = %s" % p for p in params), 1)
        decls = re.findall(r"^  (?:input|output) .*;$", body, re.M)
        out.append("(* blackbox *)\n%s\n%s\nendmodule\n" % (header, "\n".join(decls)))
    return "\n".join(out)


def bus_logic_gate(text, params):
    """The crypto_rot_top module alone, drbg_top instance respelled as the RTL's."""
    start, end = module_span(text, "crypto_rot_top")
    body, count = DRBG_PARAMOD.subn("drbg_top %s " % instance_params(params),
                                    text[start:end])
    if count != 1:
        sys.exit("expected one drbg_top instance in crypto_rot_top, found %d" % count)
    return body


def mutate(text, module):
    """Turn one NAND2 that drives a flip-flop D pin of `module` into a NOR2."""
    start, end = module_span(text, module)
    body = text[start:end]
    d_nets = {n.strip() for n in re.findall(r"^    \.D\(([^()]*)\),?$", body, re.M)}
    cell = re.compile(r"^  sky130_fd_sc_hd__nand2_1 (\S+) \(\n(.*?)\n  \);$",
                      re.M | re.S)
    for match in cell.finditer(body):
        out = re.search(r"\.Y\(([^()]*)\)", match.group(2))
        if out and out.group(1).strip() in d_nets:
            old = match.group(0)
            new = old.replace("__nand2_1 ", "__nor2_1 ", 1)
            mutated = text[:start] + body[:match.start()] + new + body[match.end():] + text[end:]
            return mutated, {
                "module": module, "instance": match.group(1),
                "from": "sky130_fd_sc_hd__nand2_1", "to": "sky130_fd_sc_hd__nor2_1",
                "drives": out.group(1).strip(),
            }
    sys.exit("no NAND2 driving a D pin in %s" % module)


def unsupported_cut(stderr):
    """Whether klt's error is its refusal of a construct at an opaque cut."""
    try:
        message = json.loads(stderr[stderr.index("{"):])["error"]["message"]
    except (ValueError, KeyError, TypeError):
        return False
    return (message.startswith("request.opaque_cut ")
            and "the two-state proof cannot" in message)


def klt_input_hashes(report, spec):
    """(gold {path: sha256}, gate sha256) as klt hashed them, or exit."""
    try:
        sides = report["provenance"]["input"]["source_hashes"]
        gold = [entry["sha256"] for entry in sides["gold"]]
        (gate,) = [entry["sha256"] for entry in sides["gate"]]
    except (KeyError, TypeError, ValueError):
        sys.exit("klt report carries no usable provenance.input.source_hashes")
    if len(gold) != len(spec["rtl"]) or not all(gold + [gate]):
        sys.exit("klt report source_hashes do not cover the request's sources")
    return dict(zip(spec["rtl"], gold)), gate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("proof", choices=PROOFS)
    parser.add_argument("--control", action="store_true")
    parser.add_argument("--timeout-s", type=int, default=900)
    parser.add_argument("--induction-depth", type=int, default=4)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    spec = PROOFS[args.proof]

    work = HERE / args.proof / ("control" if args.control else "proof")
    work.mkdir(parents=True, exist_ok=True)

    # One run at a time per request directory: held until the process exits,
    # so no other run rewrites the inputs or the report before collection.
    lock = os.open(work, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("waiting for another run of this proof", file=sys.stderr, flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        return prove(args, spec, work)
    finally:
        os.close(lock)


def prove(args, spec, work):
    def rel(path):
        return os.path.relpath(path, work)

    netlist = NETLIST.read_bytes()
    text = netlist.decode()
    rtl = {s: (ROOT / s).read_bytes() for s in spec["rtl"]}
    change = None
    gate = NETLIST
    if args.control:
        text, change = mutate(text, spec["top"])
        gate = work / "netlist_mutant.v"
        gate.write_text(text)
    if spec.get("cut"):
        params = drbg_params(rtl["rtl/crypto_rot_top.v"].decode())
        check_drbg_specialization(text, drbg_paramod(params, work))
        gate = work / "netlist_bus_logic.v"
        gate.write_text(bus_logic_gate(text, params))
        (work / "stubs.v").write_text(stubs(text, params))
    gate_sha256 = digest(gate.read_bytes())

    request = {
        "gold": {"sources": [rel(ROOT / s) for s in spec["rtl"]], "top": spec["top"]},
        "gate": {"sources": [rel(gate)], "top": spec["top"]},
        "pdk": {"cell_library": "sky130_fd_sc_hd", "corner": "tt_025C_1v80"},
        "engine": "yosys-sequential",
        "timeout_s": args.timeout_s,
        "induction_depth": args.induction_depth,
    }
    if spec.get("reset"):
        request["reset"] = {"input": "rst_n", "active_level": 0}
    if spec.get("fsm"):
        request["fsm_encoding"] = rel(HERE / spec["fsm"])
    if spec.get("cut"):
        for side in ("gold", "gate"):
            request[side]["blackbox_verilog"] = ["stubs.v"]
        request["opaque_cut"] = sorted(CUT)
    (work / "request.json").write_text(json.dumps(request, indent=2) + "\n")

    revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
                              capture_output=True, text=True).stdout.strip()
    klt_version = subprocess.run(shlex.split(KLT) + ["--version"], check=True,
                                 capture_output=True, text=True).stdout.strip()
    began = time.monotonic()
    run = subprocess.run(
        shlex.split(KLT) + ["equiv", str(work / "request.json"), "--format", "json"],
        capture_output=True, text=True)
    wall_s = round(time.monotonic() - began, 1)
    (work / "report.json").write_text(run.stdout)
    try:
        report = json.loads(run.stdout)
    except ValueError:
        report = {}

    status = report.get("status")
    if status in ("equivalent", "counterexample", "inconclusive"):
        source = "klt_report"
        rtl_sha256, klt_gate_sha256 = klt_input_hashes(report, spec)
        # A derived gate file was made from the RTL parameters and netlist
        # captured above; it says nothing if klt then read something else.
        if spec.get("cut") and (
                klt_gate_sha256 != gate_sha256
                or rtl_sha256 != {s: digest(b) for s, b in rtl.items()}):
            sys.exit("an input changed after the bus proof was prepared")
        gate_sha256 = klt_gate_sha256
        verdict, reason = status, None
    else:
        source = "captured_before_launch"
        rtl_sha256 = {s: digest(b) for s, b in rtl.items()}
        if (spec.get("cut") and not report and run.returncode == 1
                and unsupported_cut(run.stderr)):
            verdict, reason = "inconclusive", "unsupported_opaque_cut"
        else:
            verdict, reason = "error", "unknown_status" if report else "no_report"
    netlist_sha256 = gate_sha256 if gate == NETLIST else digest(netlist)

    coverage = report.get("coverage") or {}
    summary = {
        "proof": args.proof,
        "control": change,
        "verdict": verdict,
        "reason": reason,
        "exit_code": run.returncode,
        "diagnostics": [
            {k: d.get(k) for k in ("severity", "code", "message")}
            for d in report.get("diagnostics", [])
        ] if report else [{"severity": "error", "code": "no_report",
                           "message": run.stderr.replace(str(ROOT) + "/", "")[-2000:]}],
        "netlist": {"path": str(NETLIST.relative_to(ROOT)), "sha256": netlist_sha256},
        "gate_file_sha256": gate_sha256,
        "rtl_revision": revision,
        "rtl": rtl_sha256,
        "input_hash_source": source,
        "klt_version": klt_version,
        "yosys_version": report.get("engine_version"),
        "elapsed_s": report.get("elapsed_s"),
        "wall_s": wall_s,
        "timeout_s": args.timeout_s,
        "induction_depth": args.induction_depth,
        "register_match": coverage.get("registers"),
        "equiv_cells": coverage.get("equiv_cells"),
        "transition_check": {
            k: (report.get("transition_check") or {}).get(k)
            for k in ("status", "registers", "compared", "reason")
        },
        "reset_check": (report.get("reset_check") or {}).get("status"),
        "opaque_cut": request.get("opaque_cut"),
    }
    output = json.dumps(summary, indent=2) + "\n"
    if args.out:
        args.out.write_text(output)
    print(output)
    return 1 if verdict == "error" else 0


if __name__ == "__main__":
    sys.exit(main())

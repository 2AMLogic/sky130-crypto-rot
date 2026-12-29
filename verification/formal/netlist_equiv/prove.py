#!/usr/bin/env python3
"""P-13: `klt equiv` (yosys-sequential), RTL as gold, committed netlist as gate.

One proof per invocation:  prove.py <proof> [--control] [--timeout-s N]
                                          [--induction-depth K]

  proof     sha256_core | aes_core | keyladder | bus_logic
  --control run the negative control instead: the same proof on a copy of the
            same netlist with one gate of the judged module changed
  --out F   write the result summary (JSON) to F

Request documents and derived files are written under <proof>/ beside this
script, so two proofs never share klt's output directory. Exit 0 whenever a
verdict was obtained (any verdict); the verdict is data, not an exit status.
`PDK_ROOT` must name the pinned sky130 install. `KLT` overrides the klt
command (default: the released klayout-tools==0.10.15 through uvx).
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NETLIST = ROOT / "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
KLT = os.environ.get("KLT", "uvx --from klayout-tools==0.10.15 klt")

# The paramod name synthesis gave drbg_top, and the parameters the RTL sets.
DRBG_PARAMOD = re.compile(r"\\\$paramod\$[0-9a-f]+\\drbg_top ")
DRBG_PARAMS = "#(.INST_WORDS(16), .RESEED_WORDS(8), .RESEED_INTERVAL(65536))"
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


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def module_span(text, name):
    start = re.search(r"^module %s\(" % re.escape(name), text, re.M).start()
    end = re.compile(r"^endmodule\n", re.M).search(text, start).end()
    return start, end


def stubs(text):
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
                "drbg_top(", "drbg_top #(parameter INST_WORDS = 16, "
                "parameter RESEED_WORDS = 8, parameter RESEED_INTERVAL = 65536) (", 1)
        decls = re.findall(r"^  (?:input|output) .*;$", body, re.M)
        out.append("(* blackbox *)\n%s\n%s\nendmodule\n" % (header, "\n".join(decls)))
    return "\n".join(out)


def bus_logic_gate(text):
    """The crypto_rot_top module alone, drbg_top instance respelled as the RTL's."""
    start, end = module_span(text, "crypto_rot_top")
    body, count = DRBG_PARAMOD.subn("drbg_top %s " % DRBG_PARAMS, text[start:end])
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

    def rel(path):
        return os.path.relpath(path, work)

    text = NETLIST.read_text()
    change = None
    gate = NETLIST
    if args.control:
        text, change = mutate(text, spec["top"])
        gate = work / "netlist_mutant.v"
        gate.write_text(text)
    if spec.get("cut"):
        gate = work / "netlist_bus_logic.v"
        gate.write_text(bus_logic_gate(text))
        (work / "stubs.v").write_text(stubs(text))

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

    coverage = report.get("coverage") or {}
    summary = {
        "proof": args.proof,
        "control": change,
        "verdict": report.get("status", "error"),
        "exit_code": run.returncode,
        "diagnostics": [
            {k: d.get(k) for k in ("severity", "code", "message")}
            for d in report.get("diagnostics", [])
        ] or [{"severity": "error", "code": "no_report", "message": run.stderr.replace(str(ROOT) + "/", "")[-2000:]}],
        "netlist": {"path": str(NETLIST.relative_to(ROOT)), "sha256": sha256(NETLIST)},
        "gate_file_sha256": sha256(gate),
        "rtl_revision": revision,
        "rtl": {s: sha256(ROOT / s) for s in spec["rtl"]},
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


if __name__ == "__main__":
    main()

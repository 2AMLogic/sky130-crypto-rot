#!/usr/bin/env python3
"""Report (and with --record, record) the run.sh multi-corner pre-layout STA.

Reads flow/build/crypto_rot_top_sta/: sta.json (the `klt sta` response) and,
per corner, paths.json / unconstrained.txt / openroad.log from paths.tcl.
Refuses unless both sessions analysed the committed netlist with the same
liberty, engine and worst slack. Invoke through run.sh, which clears the build
directory first. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "flow/common"))
import record_lib as rc  # noqa: E402

EXPERIMENT = "crypto-rot-top-pre-layout-sta"
NETLIST = "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
ENVELOPE = "verification/rtl/crypto_rot_top/netlist/synthesize-envelope.json"
INPUTS = [NETLIST, ENVELOPE]
BUILD = rc.REPO / "flow/build/crypto_rot_top_sta"
REQUEST = Path(__file__).resolve().parent / "sta-request.json"

REQUIRED = ("tt_025C_1v80", "ss_100C_1v60", "ss_n40C_1v60", "ff_n40C_1v95", "ff_100C_1v95")
OPTIONAL = ("tt_100C_1v80", "ss_025C_1v80")

#: Instance path -> RTL module, for the paths' module grouping.
MODULES = {
    "(top)": "crypto_rot_top", "u_aes": "aes_core", "u_drbg": "drbg_top",
    "u_drbg/u_aes": "aes_core", "u_drbg/u_drbg": "ctr_drbg", "u_drbg/u_if": "trng_if",
    "u_hmac": "hmac_sha256", "u_hmac/core": "sha256_core", "u_kdf": "keyladder",
}


def module_of(pin: str) -> str:
    """Instance path of the module holding `pin` (`a/b/_1_/Q` -> `a/b`)."""
    path = "/".join(pin.split("/")[:-2]) or "(top)"
    if path not in MODULES:
        raise SystemExit(f"pin {pin}: unknown module instance {path!r}")
    return path


def modules_crossed(path: dict) -> list[str]:
    """Module instances along one report_checks path, consecutive repeats merged."""
    out: list[str] = []
    for point in path["source_path"]:
        name = module_of(point["pin"])
        if not out or out[-1] != name:
            out.append(name)
    return out


#: D nets of the flops expected to be unconstrained with no input delay: first
#: synchronizer stages of sibling pins, and the DRBG's capture of a bus field.
EXPECTED_OPEN_D = re.compile(r"^(trng_alarm|trng_gated|trng_clk|gen_bits\[\d+\])$")


def flop_nets(netlist: str, pin: str) -> tuple[str, str]:
    """(D net, Q net) of the flop whose `.../D` endpoint is `pin`."""
    name, inst = MODULES[module_of(pin)], pin.split("/")[-2]
    blocks = [b for b in netlist.split("\nendmodule")
              if re.search(r"^module (?:\S*\\)?%s *\(" % name, b, re.M)]
    cell = re.search(r"^ *sky130_fd_sc_hd__\w+ %s \((.*?)\);" % re.escape(inst),
                     blocks[0] if len(blocks) == 1 else "", re.M | re.S)
    if not cell:
        raise SystemExit(f"{pin}: cell not found in {NETLIST}")
    nets = dict(re.findall(r"\.(\w+)\(([^()]*)\)", cell.group(1)))
    return nets["D"].strip(), nets["Q"].strip()


def unconstrained(text: str) -> list[str]:
    head = re.search(r"There (?:are|is) (\d+) unconstrained endpoints?\.", text)
    pins = [line.strip() for line in text.splitlines() if line.startswith("  ")]
    if (int(head.group(1)) if head else 0) != len(pins):
        raise SystemExit("unconstrained.txt: count and list disagree")
    return pins


def load(pdk_root: Path) -> tuple[dict, list[dict]]:
    sta = json.loads((BUILD / "sta.json").read_text())
    wanted = json.loads(REQUEST.read_text())["pdk"]["corners"]
    if sta["status"] != "ok" or [c["corner"] for c in sta["corners"]] != wanted:
        raise SystemExit("sta.json is not a complete run of sta-request.json")
    netlist = rc.sha256(rc.REPO / NETLIST)
    envelope = json.loads((rc.REPO / ENVELOPE).read_text())["netlist_sha256"]
    if sta["provenance"]["input"]["content_hash"] != netlist or netlist != "sha256:" + envelope.removeprefix("sha256:"):
        raise SystemExit("netlist hash of sta.json, the committed file and its envelope disagree")
    rows = []
    for c in sta["corners"]:
        name = c["corner"]
        deck = c["deck"]
        lib = pdk_root / "sky130A/libs.ref/sky130_fd_sc_hd/lib" / f"sky130_fd_sc_hd__{name}.lib"
        if rc.sha256(lib) != deck["content_hash"]:
            raise SystemExit(f"{name}: liberty on disk is not the one klt loaded")
        if c["timing_status"] != "constrained":
            raise SystemExit(f"{name}: timing_status {c['timing_status']!r}")
        engine = f"OpenROAD {sta['engine_version']}"
        if engine not in (BUILD / name / "openroad.log").read_text():
            raise SystemExit(f"{name}: paths.tcl ran a different engine than klt ({engine})")
        checks = json.loads((BUILD / name / "paths.json").read_text())["checks"]
        paths = sorted(checks, key=lambda p: p["slack"])[:10]  # report_checks is per path group
        # JSON numbers are seconds with four significant digits.
        if not paths or abs(paths[0]["slack"] * 1e9 - c["worst_slack_ns"]) > 0.006:
            raise SystemExit(f"{name}: paths.tcl worst slack disagrees with klt sta")
        open_ends = unconstrained((BUILD / name / "unconstrained.txt").read_text())
        counted = c["constraint_completeness"]["unconstrained_endpoints"]["count"]
        if len(open_ends) != counted:
            raise SystemExit(f"{name}: {len(open_ends)} unconstrained endpoints listed, klt counts {counted}")
        for check in ("max_transition", "max_capacitance"):
            if c["electrical_checks"][check]["coverage"] != "checked":
                raise SystemExit(f"{name}: {check} was not checked")
        rows.append({"c": c, "deck": deck, "paths": paths, "open": open_ends})
    return sta, rows


def omissions(pdk_root: Path, measured: list[str]) -> list[str]:
    """One line per optional corner not measured; refuse to omit an available one."""
    missing = [c for c in REQUIRED if c not in measured]
    if missing:
        raise SystemExit(f"required corners not measured: {missing}")
    out = []
    for corner in OPTIONAL:
        if corner in measured:
            continue
        name = f"sky130_fd_sc_hd__{corner}.lib"
        if (pdk_root / "sky130A/libs.ref/sky130_fd_sc_hd/lib" / name).exists():
            raise SystemExit(f"{name} is available but {corner} is not in {REQUEST.name}")
        out.append(f"`{corner}` omitted: the pinned PDK install provides no `{name}`")
    return out


def summary_table(rows: list[dict]) -> str:
    out = ["| corner | setup WNS (ns) | setup TNS (ns) | hold WNS (ns) | setup viol. | hold viol. "
           "| max slew viol. (pins / nets) | max cap viol. (pins / nets) | unconstrained endpoints |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        c = r["c"]
        slew, cap = c["electrical_checks"]["max_transition"], c["electrical_checks"]["max_capacitance"]
        out.append(f"| `{c['corner']}` | {c['worst_slack_ns']} | {c['total_negative_slack_ns']} | "
                   f"{c['worst_hold_slack_ns']} | {c['setup_violation_count']} | {c['hold_violation_count']} | "
                   f"{slew['violation_count']} / {slew['net_count']} | "
                   f"{cap['violation_count']} / {cap['net_count']} | {len(r['open'])} |")
    return "\n".join(out)


def path_table(paths: list[dict]) -> str:
    out = ["| # | slack (ns) | startpoint [module] | endpoint [module] | modules along the path | crosses a boundary |",
           "|---|---|---|---|---|---|"]
    for i, p in enumerate(paths, 1):
        chain = modules_crossed(p)
        start, end = module_of(p["startpoint"]), module_of(p["endpoint"])
        out.append(f"| {i} | {p['slack'] * 1e9:.3f} | `{p['startpoint']}` [`{start}`] | "
                   f"`{p['endpoint']}` [`{end}`] | {' -> '.join(f'`{m}`' for m in chain)} | "
                   f"{'yes' if len(set(chain) | {start, end}) > 1 else 'no'} |")
    return "\n".join(out)


def body(sta: dict, rows: list[dict], omitted: list[str], versions: dict) -> str:
    prov = sta["provenance"]
    if any(r["open"] != rows[0]["open"] for r in rows):
        raise SystemExit("unconstrained endpoint lists differ between corners")
    ends = rows[0]["open"]
    outputs = [p for p in ends if "/" not in p]
    flops = [p for p in ends if "/" in p]
    netlist = (rc.REPO / NETLIST).read_text()
    nets = {p: flop_nets(netlist, p) for p in flops}
    described = ", ".join(f"`{p}` (D `{d}`, Q `{q}`)" for p, (d, q) in nets.items())
    unexpected = [f"`{p}`" for p, (d, _) in nets.items() if not EXPECTED_OPEN_D.match(d)]
    unclocked = max(r["c"]["constraint_completeness"]["unclocked_registers"]["count"] for r in rows)
    gaps = (f"**Unexpected coverage gaps**: {', '.join(unexpected) or 'no flop pin'} outside the expected set "
            f"(sibling-pin synchronizer inputs, DRBG `gen_bits` capture); {unclocked} unclocked registers.")
    misses = [f"`{r['c']['corner']}` ({r['c']['worst_slack_ns']} ns, {r['c']['setup_violation_count']} endpoints)"
              for r in rows if r["c"]["setup_violation_count"]]
    if misses:
        result = f"setup misses 20 ns at {', '.join(misses)}."
    else:
        worst = min((r["c"] for r in rows), key=lambda c: c["worst_slack_ns"])
        result = (f"all measured corners meet 20 ns with zero setup violations. "
                  f"The smallest setup margin is {worst['worst_slack_ns']:+.5f} ns "
                  f"at `{worst['corner']}`.")
    wire = sorted({json.dumps(r["c"]["wire_load"], sort_keys=True) for r in rows})
    libs = "\n".join(f"  - `{r['c']['corner']}`: `{r['deck']['name']}` {r['deck']['content_hash']}" for r in rows)
    paths = "\n\n".join(f"### Ten worst setup paths, `{r['c']['corner']}`\n\n{path_table(r['paths'])}" for r in rows)
    legend = ", ".join(f"`{k}` = `{v}`" for k, v in MODULES.items())
    return f"""- **Claim**: a measurement, not a pass/fail: setup/hold slack, violation and coverage counts of the committed `crypto_rot_top` netlist at every corner below with a 20 ns ideal clock on `clk`. **Pre-layout estimates without extracted parasitics.** It meets no `spec/target-spec.md` section 7 row and no T1 item 5 verdict (those need post-route STA, #50).
- **Result**: {result}
- **Netlist**: `{NETLIST}`, {prov['input']['content_hash']} (matches `synthesize-envelope.json`); mapped at `tt_025C_1v80`. Measured revision: `git_revision` in the record-meta above. Not re-synthesized here.
- **Run configuration**: `./scripts/setup-env.sh`, then `./verification/sta/crypto_rot_top/run.sh --record`. `klt sta` (request `verification/sta/crypto_rot_top/sta-request.json`, DEF-free `verilog` mode) gives the summary table; `paths.tcl` (plain openroad, same netlist, liberty and clock) gives the paths, and the record is refused if its worst slack differs from `klt sta`'s.
- **Constraints**: one `create_clock` of 20 ns on `clk`. **No input delay and no output delay on any port**, so no path from an input port or to an output port is timed, including input-to-output combinational paths. Affected inputs: `rst_n`, `cyc_i`, `stb_i`, `we_i`, `adr_i`, `dat_i`, `root_key`, `root_key_valid`, `trng_clk`, `trng_out_data`, `trng_out_valid`, `trng_gated`, `trng_startup_done`, `trng_alarm`. Affected outputs: `dat_o`, `ack_o`, `err_o`, `irq_o`, `trng_rst_n`, `trng_out_ready`, `trng_bus_addr`, `trng_bus_we`, `trng_bus_re`, `trng_bus_wdata`. No false paths, multicycle paths, uncertainty or derate.
- **TRNG clock interface**: `trng_clk` is not declared as a clock. The RTL samples it as data through flops clocked by `clk` (`trng_if`), so the only timed clock domain is `clk`; the input-to-first-synchronizer-flop arcs are unconstrained, as asynchronous inputs, and nothing here checks the crossing.
- **Reset**: recovery/removal from the `rst_n` port is untimed (no input delay).
- **Wire model**: ideal wires. No wire-load model was requested and the session reports `{wire[0] if len(wire) == 1 else wire}`: zero wire capacitance and delay. The clock is ideal (no tree, zero skew). Max slew and max capacitance use the liberty's own limits on pin loads alone, so routed numbers will differ.
- **Unconstrained endpoints** (same {len(ends)} at every corner): {len(outputs)} output ports (no output delay) and {len(flops)} flop data pins fed by input ports alone (no input delay). Output ports: {', '.join(f'`{p}`' for p in outputs)}. Flop pins, with the nets they connect in their module: {described}. These are the first `trng_alarm`/`trng_gated`/`trng_clk` synchronizer stages and the DRBG's `gen_bits` capture from the bus; all follow from the omitted I/O delays. {gaps} Output ports not listed are tied constants. A constrained endpoint may also have an input-port leg, and that leg is not timed.
- **Omitted optional corners**: {'; '.join(omitted) or 'none'}.

## Summary

{summary_table(rows)}

Hold violation and slew/capacitance counts are as `klt sta` reports them. Every number is pre-layout.

## Paths

One worst path per endpoint. Module labels are instance paths: {legend}. "Crosses a boundary" means the path's cells or ends lie in more than one module instance.

{paths}

## Provenance

- **Tool versions**: klt `{prov['klt_version']}` (pin `{versions['klt_pin']}`), STA engine {sta['engine']} {sta['engine_version']}, Python {versions['python']}.
- **PDK**: `{prov['pdk']['name']}` {prov['pdk']['version']}.
- **Liberty per corner**:
{libs}
- **Links**: `verification/sta/crypto_rot_top/`, `spec/target-spec.md` section 7, #489, #492 (the slow-corner fix), #50 (routed verification).
- **Timestamp / author**: {{timestamp}}, Loom builder agent.
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pdk-root", type=Path, required=True)
    ap.add_argument("--record", action="store_true")
    args = ap.parse_args()

    rc.check_pdk(args.pdk_root)
    sta, rows = load(args.pdk_root)
    omitted = omissions(args.pdk_root, [r["c"]["corner"] for r in rows])
    print(summary_table(rows))
    if not args.record:
        return 0
    if sta["provenance"]["klt_version"] != rc.pin("KLT_VERSION"):
        raise SystemExit("sta.json was not produced by the pinned klt")
    rev = rc.require_clean_inputs(INPUTS, generator=__file__)
    versions = {"klt_pin": rc.pin("KLT_VERSION"), "ciel": rc.pin("CIEL_VERSION"),
                "sta_engine": f"{sta['engine']} {sta['engine_version']}",
                "python": sys.version.split()[0]}
    prov = sta["provenance"]
    rc.write_record(EXPERIMENT, rev, INPUTS, {
        "klt_version": prov["klt_version"],
        "pdk": {"name": prov["pdk"]["name"], "version": prov["pdk"]["version"]},
        "decks": {r["c"]["corner"]: {"name": r["deck"]["name"], "content_hash": r["deck"]["content_hash"]}
                  for r in rows},
        "tool_versions": versions,
    }, body(sta, rows, omitted, versions), generator=__file__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

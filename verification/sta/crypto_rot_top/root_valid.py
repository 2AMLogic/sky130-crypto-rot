#!/usr/bin/env python3
"""Setup and hold limits of `root_key_valid` at 50 MHz, pre-layout (issue #501).

`run` analyses the committed netlist with root_valid.tcl at every corner and
input-drive condition and writes summary.json. It needs only `openroad` on
PATH and the sky130A PDK under $PDK_ROOT. `record SUMMARY` checks that summary
against this checkout and the pinned PDK and appends the record. Standard
library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "flow/common"))
import record_lib as rc  # noqa: E402

EXPERIMENT = "crypto-rot-top-pre-layout-sta"
NETLIST = "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
ENVELOPE = "verification/rtl/crypto_rot_top/netlist/synthesize-envelope.json"
HERE = Path(__file__).resolve().parent
TCL = HERE / "root_valid.tcl"

REQUIRED = ("tt_025C_1v80", "ss_100C_1v60", "ss_n40C_1v60", "ff_n40C_1v95", "ff_100C_1v95")
OPTIONAL = ("tt_100C_1v80", "ss_025C_1v80")
DRIVES = ("ideal", "sky130_fd_sc_hd__buf_2")
#: Endpoint groups of the issue, then everything else the port reaches.
GROUPS = {"ladder": "key ladder (`u_kdf`)", "hmac": "KDF HMAC (`u_kdf/prf`)",
          "core": "KDF SHA-256 core (`u_kdf/prf/core`)", "other": "outside the three groups"}


def lib_dir(pdk_root: Path) -> Path:
    return pdk_root / "sky130A/libs.ref/sky130_fd_sc_hd"


def liberty(pdk_root: Path, corner: str) -> Path:
    return lib_dir(pdk_root) / "lib" / f"sky130_fd_sc_hd__{corner}.lib"


def limiting(report: str) -> dict:
    """Endpoint pin, signed slack and text of the one path in a full report."""
    end = re.findall(r"^Endpoint: (\S+)", report, re.M)
    slack = re.findall(r"^\s*(-?[\d.]+)\s+slack \((?:MET|VIOLATED)\)", report, re.M)
    if len(end) != 1 or len(slack) != 1:
        raise SystemExit(f"expected one constrained path:\n{report[:2000]}")
    # The data path ends at "data arrival time"; the capture clock pin follows.
    pins = re.findall(r"[\^v] (\S+/\S+) \(", report.split("data arrival time")[0])
    return {"slack": float(slack[0]), "endpoint": pins[-1], "report": report}


def analyse(pdk_root: Path, corner: str, drive: str, work: Path) -> dict:
    out = work / corner / drive
    out.mkdir(parents=True)
    lib = lib_dir(pdk_root)
    env = dict(os.environ,
               OPENROAD_RV_LIB=str(liberty(pdk_root, corner)),
               OPENROAD_RV_TLEF=str(lib / "techlef/sky130_fd_sc_hd__nom.tlef"),
               OPENROAD_RV_LEF=str(lib / "lef/sky130_fd_sc_hd.lef"),
               OPENROAD_RV_NETLIST=str(rc.REPO / NETLIST),
               OPENROAD_RV_DRIVE=drive, OPENROAD_RV_OUT=str(out))
    proc = subprocess.run(["openroad", "-no_init", "-exit", str(TCL)], env=env,
                          capture_output=True, text=True)
    log = proc.stdout + proc.stderr
    if proc.returncode != 0 or re.search(r"^(Error|\[ERROR)", log, re.M):
        raise SystemExit(f"{corner}/{drive}: openroad failed\n{log[-4000:]}")
    ends = (out / "fanout.txt").read_text().split()
    groups = {}
    for group in GROUPS:
        if not (out / f"{group}.max.json").exists():
            continue
        row = {}
        for delay, kind in (("max", "setup"), ("min", "hold")):
            checks = json.loads((out / f"{group}.{delay}.json").read_text())["checks"]
            if any(c["startpoint"] != "root_key_valid" for c in checks):
                raise SystemExit(f"{corner}/{drive}/{group}: path from another startpoint")
            row[kind] = limiting((out / f"{group}.{delay}.txt").read_text())
            row[kind]["timed"] = sorted({c["source_path"][-1]["pin"] for c in checks})
        groups[group] = row
    print(f"== {corner} {drive}: " + ", ".join(
        f"{g} setup {r['setup']['slack']} hold {r['hold']['slack']}" for g, r in groups.items()), flush=True)
    return {"fanout": sorted(ends), "groups": groups,
            "warnings": sorted(set(re.findall(r"^(?:Warning|\[WARNING).*", log, re.M)))[:20]}


def run(out: Path) -> None:
    pdk_root = Path(os.environ.get("PDK_ROOT") or Path.home() / ".ciel")
    netlist = rc.sha256(rc.REPO / NETLIST)
    envelope = json.loads((rc.REPO / ENVELOPE).read_text())["netlist_sha256"]
    if netlist != "sha256:" + envelope.removeprefix("sha256:"):
        raise SystemExit("netlist and synthesize envelope disagree")
    corners = [c for c in REQUIRED + OPTIONAL if liberty(pdk_root, c).exists()]
    if not set(REQUIRED) <= set(corners):
        raise SystemExit(f"required corner liberty missing: {sorted(set(REQUIRED) - set(corners))}")
    with tempfile.TemporaryDirectory() as tmp:
        results = {c: {d: analyse(pdk_root, c, d, Path(tmp)) for d in DRIVES} for c in corners}
    sources = pdk_root / "sky130A/SOURCES"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "netlist": netlist, "tcl": rc.sha256(TCL), "script": rc.sha256(Path(__file__)),
        "openroad": rc.run("openroad", "-version"),
        "source_commit": os.environ.get("RS_SOURCE_COMMIT", ""),
        "pdk_sources": sources.read_text() if sources.exists() else "",
        "liberty": {c: rc.sha256(liberty(pdk_root, c)) for c in corners},
        "lef": {p: rc.sha256(lib_dir(pdk_root) / p)
                for p in ("techlef/sky130_fd_sc_hd__nom.tlef", "lef/sky130_fd_sc_hd.lef")},
        "results": results}, indent=1) + "\n")


def untimed(res: dict) -> dict:
    """Instance endpoints in the fanout lacking a setup or a hold path."""
    pins = {p for p in res["fanout"] if "/" in p}
    return {kind: sorted(pins - {p for g in res["groups"].values() for p in g[kind]["timed"]})
            for kind in ("setup", "hold")}


def window(results: dict, drive: str) -> tuple[tuple, tuple]:
    """((earliest, corner, group, pin), (latest, corner, group, pin))."""
    rows = [(c, g, r) for c, d in results.items() for g, r in d[drive]["groups"].items()]
    early = max((-r["hold"]["slack"], c, g, r["hold"]["endpoint"]) for c, g, r in rows)
    late = min((r["setup"]["slack"], c, g, r["setup"]["endpoint"]) for c, g, r in rows)
    return early, late


def body(data: dict, versions: dict) -> str:
    results = data["results"]
    first = next(iter(results.values()))[DRIVES[0]]
    ports = [p for p in first["fanout"] if "/" not in p]
    pins = [p for p in first["fanout"] if "/" in p]
    for corner, drives in results.items():
        for drive, res in drives.items():
            if res["fanout"] != first["fanout"]:
                raise SystemExit(f"{corner}/{drive}: fanout differs")
    gaps = {(c, d): untimed(r) for c, ds in results.items() for d, r in ds.items()}
    gap_text = "; ".join(f"`{c}`/{d}: setup {g['setup']}, hold {g['hold']}"
                         for (c, d), g in gaps.items() if g["setup"] or g["hold"])
    counts = []
    for group, label in GROUPS.items():
        timed = first["groups"].get(group)
        counts.append(f"{label}: {len(timed['setup']['timed']) if timed else 0} setup / "
                      f"{len(timed['hold']['timed']) if timed else 0} hold endpoints")

    tables, windows, verdicts = [], [], []
    for drive in DRIVES:
        name = "ideal driver (zero input slew)" if drive == "ideal" else f"driven by `{drive}`"
        rows = ["| corner | endpoint group | setup slack (ns) | limiting setup endpoint pin "
                "| hold slack (ns) | limiting hold endpoint pin |", "|---|---|---|---|---|---|"]
        for corner, drives in results.items():
            for group, r in drives[drive]["groups"].items():
                rows.append(f"| `{corner}` | {GROUPS[group]} | {r['setup']['slack']:.3f} | "
                            f"`{r['setup']['endpoint']}` | {r['hold']['slack']:.3f} | "
                            f"`{r['hold']['endpoint']}` |")
        tables.append(f"### Port {name}\n\n" + "\n".join(rows))
        per = ["| corner | earliest arrival, hold (ns) | latest arrival, setup (ns) | window |",
               "|---|---|---|---|"]
        for corner, drives in results.items():
            early, late = window({corner: drives}, drive)
            per.append(f"| `{corner}` | {early[0]:.3f} | {late[0]:.3f} | "
                       f"{'nonempty' if late[0] >= early[0] else 'EMPTY'} |")
        early, late = window(results, drive)
        state = "nonempty" if late[0] >= early[0] else "empty"
        verdicts.append(f"{name}: earliest {early[0]:.3f} ns, latest {late[0]:.3f} ns, window {state}")
        windows.append(f"### Port {name}\n\nAll corners: earliest **{early[0]:.3f} ns** (`{early[1]}`, "
                       f"`{early[3]}`), latest **{late[0]:.3f} ns** (`{late[1]}`, `{late[3]}`); the window is "
                       f"**{state}**.\n\n" + "\n".join(per))

    _, late = window(results, DRIVES[-1])
    worst = results[late[1]][DRIVES[-1]]["groups"][late[2]]["setup"]["report"].rstrip()
    missing = [c for c in OPTIONAL if c not in results]
    omitted = "; ".join(f"`{c}` omitted: the PDK install provides no `sky130_fd_sc_hd__{c}.lib`"
                        for c in missing) or "none"
    libs = "\n".join(f"  - `{c}`: {h}" for c, h in data["liberty"].items())
    lefs = ", ".join(f"`{p}` {h}" for p, h in data["lef"].items())
    violated = sorted({f"`{c}`" for c, ds in results.items() for d in ds.values()
                       for r in d["groups"].values() if r["setup"]["slack"] < 0})
    return f"""- **Claim**: a measurement, not a pass/fail: setup and hold limits of the paths that start at the `root_key_valid` port of the mapped `crypto_rot_top`, 20 ns clock. **Pre-layout estimates without extracted parasitics.** It meets no `spec/target-spec.md` section 7 row (routed verification is #50) and adds to, not replaces, the whole-top records of #489.
- **Result**: arrival after the rising edge of `clk`, across all corners and endpoint groups. {'; '.join(verdicts)}. Negative setup slack at 0 ns arrival at: {', '.join(violated) or 'no corner'}.
- **Netlist**: `{NETLIST}`, {data['netlist']} (matches `synthesize-envelope.json`). Measured revision: `git_revision` above, which includes the decision 0015 withdrawal logic. Not re-synthesized.
- **Commands**: the analysis ran on the Spot batch fleet, from a `git archive` of that revision's netlist, `flow/common/record_lib.py` and `verification/sta/crypto_rot_top/`: `repo-script-submit.py --script verification/sta/crypto_rot_top/root_valid.sh --needs pdk:sky130A --needs tool:openroad --output out --wait-for-capacity 600`. Locally the same analysis is `python3 verification/sta/crypto_rot_top/root_valid.py run out/summary.json`; this record is `... root_valid.py record out/summary.json`. One `openroad` session per corner and drive runs `root_valid.tcl`.
- **Constraints and arrival assumptions**: `create_clock -period 20` on `clk`, rising edge at 0, ideal (no skew, uncertainty, latency, jitter or derate). `set_input_delay -clock clk 0` on `root_key_valid` only, used as a probe: minimum = maximum = 0 ns. No integrator budget exists (decision 0015 asks only that setup and hold be met), so the limits are derived: latest arrival = setup slack, earliest = minus hold slack. A negative time is before the edge. Two input conditions: an ideal driver with zero input slew, and `set_driving_cell -lib_cell {DRIVES[1]} -pin X`, where the port's slew and load-dependent delay come from that cell charging the port's pin capacitance, and arrival is counted at the driver before that added delay. No false paths, multicycle paths or output delays. `rst_n` and other inputs carry no delay; only paths from this port are reported.
- **Coverage**: `get_fanout` from the port gives {len(pins)} instance endpoints and {len(ports)} output ports. Timed: {'; '.join(counts)}. Endpoints in the fanout with no setup or hold path: {gap_text or 'none, at any corner or drive'}. Output ports reached and untimed because no output delay is set (expected, `STATUS[9]` reads the pin combinationally): {', '.join(f'`{p}`' for p in ports) or 'none'}. The withdrawal reaches the SHA-256 core through `clear` into its synchronous reset and scrub, so all of these are data-pin setup/hold checks; no recovery/removal arc is involved in the timed set.
- **Modeling limits**: ideal wires (zero wire capacitance and delay), ideal clock, no placement, buffering, sizing repair or CTS. The netlist is the synthesis output as is, so routed and repaired timing will differ in either direction. Liberty values are extrapolated where a slew or load leaves the characterized table. `root_key[255:0]` is not measured.
- **Omitted optional corners**: {omitted}.

## Arrival window

{chr(10).join([w + chr(10) for w in windows])}
## Limiting endpoints by group, input arrival 0 ns

{(chr(10) * 2).join(tables)}

## Worst setup path (`{late[1]}`, port driven by `{DRIVES[-1]}`)

```
{worst}
```

## Provenance

- **Tool versions**: OpenROAD `{data['openroad']}` (fleet image), Python {versions['python']} (record). No `klt` in the analysis.
- **Liberty** (`sky130_fd_sc_hd__<corner>.lib`, identical to the pinned open_pdks `{versions['open_pdks']}` install):
{libs}
- **LEF**: {lefs}.
- **Links**: `verification/sta/crypto_rot_top/root_valid.{{py,tcl,sh}}`, `spec/decision-records/0015-root-port-timing.md`, #501, #492 (DRBG path), #50 (routed verification).
- **Timestamp / author**: {{timestamp}}, Loom builder agent (issue #501).
"""


def record(summary: Path) -> None:
    data = json.loads(summary.read_text())
    pdk_root = Path(os.environ.get("PDK_ROOT") or Path.home() / ".ciel")
    rc.check_pdk(pdk_root)
    for key, path in (("netlist", rc.REPO / NETLIST), ("tcl", TCL), ("script", Path(__file__))):
        if data[key] != rc.sha256(path):
            raise SystemExit(f"summary was not produced from this checkout's {key}")
    for corner, digest in data["liberty"].items():
        if rc.sha256(liberty(pdk_root, corner)) != digest:
            raise SystemExit(f"{corner}: liberty differs from the pinned PDK")
    for path, digest in data["lef"].items():
        if rc.sha256(lib_dir(pdk_root) / path) != digest:
            raise SystemExit(f"{path}: LEF differs from the pinned PDK")
    omitted = [c for c in OPTIONAL if c not in data["results"] and liberty(pdk_root, c).exists()]
    if not set(REQUIRED) <= set(data["results"]) or omitted:
        raise SystemExit(f"summary lacks a required or available corner: {omitted}")
    inputs = [NETLIST, ENVELOPE]
    rev = rc.require_clean_inputs(inputs, generator=__file__)
    if data["source_commit"] not in ("", rev):
        raise SystemExit(f"summary is from {data['source_commit']}, HEAD is {rev}")
    versions = {"openroad": data["openroad"], "python": sys.version.split()[0],
                "open_pdks": rc.pin("CIEL_SKY130_VERSION")}
    rc.write_record(EXPERIMENT, rev, inputs, {
        "pdk": {"name": "sky130A", "version": versions["open_pdks"]},
        "decks": {c: {"name": f"sky130_fd_sc_hd__{c}.lib", "content_hash": h}
                  for c, h in data["liberty"].items()},
        "tool_versions": versions,
    }, body(data, versions), generator=__file__)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("run", "record"))
    ap.add_argument("summary", type=Path)
    args = ap.parse_args()
    (run if args.mode == "run" else record)(args.summary)


if __name__ == "__main__":
    main()

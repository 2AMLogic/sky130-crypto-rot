"""Shared scaffolding for the per-core verification record makers.

Each verification/rtl/<core>/make_record.py supplies only its own data (name,
experiment, its own INPUTS -- the files OUTSIDE its directory; the files beside
it and the shared flow helpers are added by shared_inputs() from `generator`,
not listed per core -- the claim/result prose as a body callback, and an
optional extra check such as a SHA-256 million-`a` result) and calls main(). The
verdict (sim passed, synthesis ok, no latches / comb loops / multi-driven nets),
the PDK-pin and dirty-input guards, the tool-version collection, the shared
klt-provenance bullet and the record-meta and record-id emission live here so
every core records the same way. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import platform
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]

# The shared flow helpers every record implicitly depends on. No generator lists
# them in its own INPUTS: shared_inputs() adds them by name, so which files a
# record hashes and dirty-checks cannot drift between cores. SETUP_ENV is the
# one exception to "hashed and guarded": every record hashes it and reports its
# tool pins, but require_clean_inputs() exempts it from the dirty-input guard.
# The files in a generator's OWN directory are derived the same way, by
# own_inputs() -- see its docstring.
RECORD_LIB = "flow/common/record_lib.py"
CORE_FLOW = "flow/common/core_flow.sh"
NETLIST_PATH = "flow/common/netlist_path.py"  # core_flow.sh, check-fresh.sh and synth_variant.py import it (issue #337)
CHECK_FRESH = "verification/rtl/crypto_rot_top/netlist/check-fresh.sh"
# The formal flows' one synthesize-and-stage step: verification/formal/run.sh,
# keyladder/run.sh and crypto_rot_top/run.sh hand it every netlist they prove
# (issue #404). Added to a record's inputs when the flow's own run.sh runs it.
SYNTH_VARIANT = "flow/common/synth_variant.py"
# The one reader of the pinned yosys.wasm digest: scripts/setup-env.sh runs it
# against the pin, wasm_hash() runs it into every record (issue #356).
YOWASP_DIGEST = "flow/common/yowasp_digest.py"
SETUP_ENV = "scripts/setup-env.sh"

# What the digest reader prints on success, and nothing else.
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

_SOURCES_CORE_FLOW = re.compile(r"^[ \t]*(?:source|\.)[ \t]+\S*" + re.escape(CORE_FLOW), re.M)
# A driver running the synthesize-and-stage step: any line that is not a comment
# and names it, whatever arguments it passes.
_CALLS_SYNTH_VARIANT = re.compile(r"^[ \t]*(?!#)[^\n]*" + re.escape(SYNTH_VARIANT), re.M)

# A generated record filename: <YYYYMMDD>-<HHMMSS>-<7-hex> as write_record() builds
# it. The three hand-written independent-rerun records use a shorter shape and are
# deliberately not matched: only records this module wrote take part in the chain.
_RECORD_FILE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{7}\.md$")


_HASH_CHUNK = 1 << 16


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_HASH_CHUNK), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


# The pin-block assignment form of scripts/setup-env.sh: plain NAME="value",
# kept parseable by the block's own comment. Only used inside the block.
_ASSIGN = re.compile(r'^([A-Z][A-Z0-9_]*)="([^"]*)"\s*$')


def parse_pins(script_text: str) -> dict | None:
    """{NAME: value} for the pin block of `script_text`, or None if absent.

    The block is what lies between setup-env.sh's `# --- pinned versions`
    opening rule and its closing `# ----` one, and those delimiters are the
    only definition of a pin: an assignment of the same NAME elsewhere in the
    script -- a fallback, a re-export, a --force branch -- is not a pin, and
    neither is a name that only ever appears outside the block. This is the
    one parser of that block: pin() resolves through it, and so does
    verification/check_pins.py, so the two readers cannot disagree (issue
    #189; before this, pin() scanned the whole script and took the first
    NAME=" match in file order).
    """
    pins: dict = {}
    in_block = False
    for line in script_text.splitlines():
        if line.startswith("# --- pinned versions"):
            in_block = True
        elif in_block and line.startswith("# ----"):
            return pins
        elif in_block:
            m = _ASSIGN.match(line)
            if m:
                pins[m.group(1)] = m.group(2)
    return None


def pin(name: str) -> str:
    pins = parse_pins((REPO / SETUP_ENV).read_text())
    if not pins:
        raise SystemExit(f"no pin block in {SETUP_ENV}")
    if name not in pins:
        raise SystemExit(f"pin {name} not found in the pin block of {SETUP_ENV}")
    return pins[name]


def run(*cmd: str) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError:
        return "unavailable"
    text = (out.stdout + out.stderr).strip()
    return text.splitlines()[0] if text else "unknown"


def wasm_hash() -> str:
    """`sha256:<hex>` of the pinned yosys.wasm, through the one reader; or SystemExit.

    flow/common/yowasp_digest.py, run under the venv's interpreter -- the wheel
    is installed only there -- is the same read scripts/setup-env.sh compares
    against YOWASP_YOSYS_WASM_SHA256, so a record's `yosys_wasm` is the digest
    the provisioner verified, not a second measurement of it. Unlike run(),
    this accepts nothing but a measured digest: a non-zero exit, a missing
    interpreter, or output of any other shape (issue #356: run() returned the
    first line of a traceback as the mapper identity) refuses here, and every
    generator reaches this before write_record().
    """
    try:
        proc = subprocess.run([str(REPO / ".venv/bin/python3"), str(REPO / YOWASP_DIGEST)],
                              capture_output=True, text=True, check=False)
    except OSError as exc:
        raise SystemExit(f"cannot run {REPO / '.venv/bin/python3'} to read the yosys.wasm digest, "
                         f"refusing to record: {exc.strerror or exc}. Run scripts/setup-env.sh.")
    digest = proc.stdout.strip()
    if proc.returncode != 0 or not _DIGEST.match(digest):
        raise SystemExit(f"cannot measure the pinned yosys.wasm identity, refusing to record: "
                         f"{proc.stderr.strip() or digest or 'no output'}")
    return digest


def check_pdk(pdk_root: Path) -> None:
    sources = (pdk_root / "sky130A/SOURCES").read_text()
    if pin("CIEL_SKY130_VERSION") not in sources:
        raise SystemExit("PDK tree does not name the pinned open_pdks commit; refusing to record")


def _runs_core_flow(path: str) -> bool:
    """True if `path` is a flow's run.sh that sources flow/common/core_flow.sh."""
    return path.endswith("/run.sh") and bool(_SOURCES_CORE_FLOW.search((REPO / path).read_text()))


def _calls_synth_variant(path: str) -> bool:
    """True if `path` is a flow's run.sh that runs flow/common/synth_variant.py."""
    return path.endswith("/run.sh") and bool(_CALLS_SYNTH_VARIANT.search((REPO / path).read_text()))


def _git_lines(*args: str) -> list[str]:
    """NUL-separated output of a git command that must succeed, as a list.

    subprocess directly rather than run(), which swallows errors: a lookup that
    decides which files a record hashes must refuse when it cannot be answered,
    not quietly report an empty list and write a record over a short input set.
    """
    try:
        out = subprocess.run(["git", "-C", str(REPO), *args],
                             capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"cannot run `git {' '.join(args)}`, refusing to record: {exc}")
    return [entry for entry in out.stdout.split("\0") if entry]


def generator_dir(generator) -> str:
    """Repo-relative directory holding `generator` (a make_record.py path)."""
    here = Path(generator).resolve().parent
    try:
        return here.relative_to(REPO).as_posix()
    except ValueError:
        raise SystemExit(f"{generator} is outside {REPO}; refusing to record")


def own_inputs(generator) -> list[str]:
    """The tracked files sitting directly beside `generator`, sorted.

    In every flow directory each tracked file is one of that flow's record
    inputs -- the bench, its Verilog wrappers, every klt request, run.sh, the
    helper scripts, the generator itself -- so the rule is uniform and the list
    carries no information. It is therefore derived rather than hand-copied into
    each INPUTS, for the same reason shared_inputs() derives the shared helpers:
    a hand-copied list drifts (issue #146 found the hmac scrub negative-control
    request run by the bench but absent from its generator's INPUTS, so the next
    hmac record would have neither hashed nor dirty-checked it).

    Non-recursive: verification/formal/keyladder/ is a separate experiment with
    its own generator, and must not fold into verification/formal/'s inputs. The
    files a run generates (the trng_if klt requests, the klt scratch directory,
    the cocotb build) are gitignored, so they are untracked and stay out by
    construction; require_clean_inputs() refuses on any that is not.
    """
    here = generator_dir(generator)
    return sorted(path for path in _git_lines("ls-files", "-z", "--", here)
                  if path.rsplit("/", 1)[0] == here)


def _untracked_in(directory: str) -> list[str]:
    """Untracked, non-ignored entries directly inside `directory`, sorted.

    own_inputs() names only TRACKED files, so an uncommitted new file beside a
    generator would no longer trip the dirty guard the way a hand-listed one did.
    This closes that gap, and closes it wider: a stray file refuses the record
    whether or not anyone would have remembered to list it.
    """
    entries = _git_lines("ls-files", "--others", "--exclude-standard", "--directory",
                         "-z", "--", directory)
    return sorted(e for e in entries if e.rstrip("/").rsplit("/", 1)[0] == directory)


def shared_inputs(inputs, generator=None) -> list:
    """`inputs`, plus what no generator lists by hand: its own directory and the
    shared flow helpers.

    `generator` is the calling make_record.py (its `__file__`); when given, every
    tracked file beside it is added by own_inputs(), so `inputs` carries only the
    files OUTSIDE its directory -- the RTL sources, verification/model/*,
    verification/vectors/*, spec/*. record_lib.py and setup-env.sh are always
    added by name -- every generator imports the first, and tool_versions() reads
    every pin it reports out of the second. core_flow.sh is added when the flow's own run.sh (one of the derived
    own-directory files) sources it, and synth_variant.py when a run.sh runs
    it (the formal flows' synthesize-and-stage step), so the record follows
    what the flow actually runs rather than a hand-copied line. netlist_path.py
    is added when either is, and also when the check-fresh.sh freshness script
    is an input, since all three import it. yowasp_digest.py, which every
    record's `yosys_wasm` field is read through, is always added. Entries
    already present are not duplicated, so the result is idempotent, and
    setup-env.sh lands last, after the derived own-directory files and the other
    shared helpers.
    """
    out = list(inputs)
    own = own_inputs(generator) if generator is not None else []
    effective = out + own
    extra = [CORE_FLOW] if any(_runs_core_flow(p) for p in effective) else []
    if any(_calls_synth_variant(p) for p in effective):
        extra.append(SYNTH_VARIANT)
    # The reader is imported by core_flow.sh, by the freshness script and by the
    # synthesize-and-stage step, so it is an input whenever any of them is (a
    # netlist's location can change with it).
    if extra or CHECK_FRESH in effective:
        extra.append(NETLIST_PATH)
    for path in own + extra + [RECORD_LIB, YOWASP_DIGEST, SETUP_ENV]:
        if path not in out:
            out.append(path)
    return out


def require_clean_inputs(inputs, generator=None) -> str:
    """HEAD revision, after refusing if any input is modified or untracked.

    The shared flow helpers are guarded too, whether or not `inputs` names them,
    and when `generator` is given its whole directory is guarded: the derived
    own-directory inputs cover every tracked file there, and _untracked_in()
    covers the rest, so an uncommitted bench file refuses the record. One
    exemption: scripts/setup-env.sh is hashed into every record but is not
    guarded. The exemption is applied here, by name, so it reads the same way for
    every generator instead of each caller slicing a positional entry off.
    """
    guarded = [p for p in shared_inputs(inputs, generator) if p != SETUP_ENV]
    rev = run("git", "-C", str(REPO), "rev-parse", "HEAD")
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--"] + guarded,
                           capture_output=True, text=True).stdout.strip()
    stray = _untracked_in(generator_dir(generator)) if generator is not None else []
    if stray:
        dirty = "\n".join(([dirty] if dirty else []) + ["?? " + e for e in stray])
    if dirty:
        raise SystemExit("an input is modified or untracked relative to HEAD; commit it before recording:\n" + dirty)
    return rev


def tool_versions() -> dict:
    """Pinned tool versions common to every flow; callers add what they measured."""
    return {
        "klt_pin": pin("KLT_VERSION"),
        "yowasp_yosys": pin("YOWASP_YOSYS_VERSION"),
        "yosys_wasm": wasm_hash(),
        "icarus": run("iverilog", "-V"),
        "cocotb": pin("COCOTB_VERSION"),
        "ciel": pin("CIEL_VERSION"),
        "python": platform.python_version(),
    }


def klt_provenance_bullet(prov: dict, versions: dict) -> str:
    """The record's `klt provenance` bullet, built once for every sim+synth core.

    Five generators carried a byte-identical (drbg's: near-identical) copy of this
    f-string, so a change to what the records say about their tools had to be made
    five times. main() exposes the result as ctx.klt_provenance; no generator
    writes the bullet itself. No trailing newline: a body interpolates it as a line.
    """
    return (
        f"- **klt provenance**: klt `{prov['klt_version']}` pinned at `{versions['klt_pin']}`; "
        f"pdk `{prov['pdk']['name']}` {prov['pdk']['version']}; "
        f"liberty `{prov['deck']['name']}` {prov['deck']['content_hash']}; "
        f"synthesis input {prov['input']['content_hash']}. "
        f"Tool versions: Yosys {versions['yosys']} (yowasp-yosys {versions['yowasp_yosys']}, "
        f"`yosys.wasm` {versions['yosys_wasm']}), Icarus Verilog {versions['icarus']}, "
        f"cocotb {versions['cocotb']}, ciel {versions['ciel']}, Python {versions['python']}."
    )


def open_pdks_revision(pdk_root: Path) -> str:
    """The open_pdks revision the installed sky130A tree names in its SOURCES.

    check_pdk() already refuses a tree whose SOURCES does not name the pinned
    commit, so by the time a record is written this is that commit -- it is read
    back rather than printed from the pin so the record states what was on disk.
    """
    for line in (pdk_root / "sky130A/SOURCES").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "open_pdks":
            return parts[1]
    raise SystemExit(f"{pdk_root}/sky130A/SOURCES names no open_pdks revision")


#: Upstream issue for chaining synthesis and functional verification.
_KLT_CHAIN_GAP = "#5684"

#: The Design-provenance text every sim+synth record shared verbatim before
#: issue #179, and still the whole of it when no gate-level run happened.
_RTL_PROVENANCE = ("RTL, pre-synthesis simulation (Icarus); the synthesis figure is "
                   "the `klt synthesize` output for the same source.")


def gate_level_bullets(gate: dict | None, pdk_root: Path, name: str) -> tuple[str, str]:
    """``(provenance text, gate-level bullet)`` for one core's record.

    Both cores say exactly the same things about a gate-level run -- what it
    simulated, which cell models, which delay model, that it is pre-layout with
    no SDF -- so the text lives here for the same reason
    klt_provenance_bullet() does: five near-identical copies of a claim about
    the tools is five places to update when the claim changes.

    ``gate`` is flow/build/<core>/gate.json, written by core_flow_gate(), or
    None when no gate-level run happened. In that case the provenance text is
    byte-for-byte the one the records carried before issue #179, ending "No
    gate-level simulation was run.", and the bullet is the empty string: a
    record never implies a netlist simulation it does not have.

    The cell-model hashes are computed here, at record time, from the paths the
    request actually named. They are NOT copied from any pin or prose: the
    models are outside the repo, so they are not in the record's dirty-checked
    `inputs` list, and the hash is the only thing that identifies which models
    the simulation elaborated.
    """
    if gate is None:
        return f"{_RTL_PROVENANCE} No gate-level simulation was run.", ""
    models = ", ".join(f"`{Path(p).name}` {sha256(Path(p))}" for p in gate["cell_models"])
    # `tc`, not `name`: `name` is the core, and a genexp variable that shadowed
    # it would read as though the negative-control command below named a testcase.
    ran = ", ".join(
        f"`{tc}` ({run['passed_count']}/{run['test_count']} passed, "
        f"{run['tests'][0]['sim_time_ns'] / 1000:.1f} us simulated)"
        for tc, run in sorted(gate["testcases"].items()))
    skipped = ("; **not run at gate level**: " +
               ", ".join(f"`{k}` ({v})" for k, v in sorted(gate["excluded"].items()))
               if gate["excluded"] else
               "; no testcase of this bench was left out of the gate-level run")
    defines = ", ".join(f"`{k}`" if v is None else f"`{k}` = `{v}`"
                        for k, v in gate["defines"].items())
    return (
        f"{_RTL_PROVENANCE} The same bench was then re-run against that netlist "
        "(see Gate-level simulation below), so the vectors are claimed on the "
        "mapped gates and not only on the RTL.",
        f"- **Gate-level simulation**: the same cocotb bench, unmodified, against "
        f"the synthesized netlist -- `{gate['netlist_path']}`, "
        f"sha256:{gate['netlist_sha256']}, {gate['instance_count']} "
        f"`sky130_fd_sc_hd` instances -- read back from this run's own `klt "
        f"synthesize` report and re-hashed before the request was built, so a "
        f"stale netlist left by an earlier run cannot be simulated in its "
        f"place. That "
        f"path is per-run scratch (`klt synthesize` claims a fresh "
        f"`.klt/synthesize/run-<uuid>/` each time) and is gitignored, so the "
        f"sha256 above, not the path, is the netlist's identity. Cell "
        f"models: {models}, from the `sky130A` install at open_pdks "
        f"`{open_pdks_revision(pdk_root)}`; the "
        f"pinned klt forwards `options.defines` itself, so no `+define+` source "
        f"file is used. "
        f"Delay model: {defines} -- the PDK's zero-delay behavioural models "
        f"(Icarus implements neither `$setuphold` nor `$recrem`'s "
        f"delayed-signal outputs, so the `specify` timing models simulate as "
        f"all-`x`), with each flop's output one `#1` = 1 ns off the clock edge "
        f"that produced it, against this bench's 20 ns clock. **Pre-layout, no "
        f"SDF back-annotation**: `options.sdf` is "
        f"`{json.dumps(gate['sdf'])}`, so this is a "
        f"functional check of the mapped gates and makes NO timing claim; the "
        f"SDF-annotated post-route run is issue #82. Status "
        f"`{gate['status']}` -- ran {ran}{skipped}. Gate-level negative "
        f"control: `./verification/rtl/{name}/run.sh --gate-level "
        f"--negative-control` synthesizes the corrupted build and runs the "
        f"bench on THAT netlist, and exits 0 only because the bench caught it "
        f"-- `klt` exited non-zero AND the cocotb results XML named the first "
        f"failing vector, the two-part test of issue #151. The flow passes the "
        f"fault macro through the native `defines` field of `klt synthesize` "
        f"when reading the original RTL. It then builds a "
        f"`klt functional-verification` request from the per-run netlist path "
        f"and checks its hash (`2AMLogic/klayout-tools` {_KLT_CHAIN_GAP}).\n")


# The sections inside which sby's parse_config() strips a trailing `#` comment
# before testing for a section header (yowasp-yosys wheel, sby_core.py:333).
# [script] sets mode "script", which is absent from that list, so a commented
# header there is NOT a header to sby — mirroring the list is what keeps this
# reader from misreading one (issue #194).
SBY_STRIP_SECTIONS = ("options", "engines", "files", "autotune", "setup", "stage")


def sby_option(d: Path, name: str) -> str | None:
    """The last `name <value>` assignment in [options], from the task's work directory.

    sby writes the resolved per-task configuration it executed to `<d>/config.sby`,
    with the `[tasks]` prefixes already applied, next to the `status` and
    `logfile.txt` the formal generators already read. Taking an option from there
    is what makes a record's column the configuration that ran (issue #165).
    Both record families -- verification/formal/make_record.py and
    verification/formal/keyladder/make_record.py -- read depth and mode through
    the sby_depth()/sby_mode() callers of this one walk, so neither can state a
    different value for the same contract (issues #211, #224, #259).

    Parsed the way sby's own parse_config() parses a line (yowasp-yosys wheel,
    sby_core.py:333-342): only while inside a section sby itself comment-strips —
    options, engines, files, autotune, setup, stage ([script] is deliberately
    absent) — is a trailing `#` comment stripped and a blank/comment line skipped,
    and only then is the line tested for a section header; everywhere else the
    line is only rstripped, so a commented header outside those sections is not
    a header to sby and not one here either. sby's `[options]` reader is a dict
    assignment, so the last matching line wins.

    Returns None when the file or the option is absent. Judging that None (a
    broken run vs. a legitimately absent value) is the caller's job.
    """
    cfg = d / "config.sby"
    if not cfg.exists():
        return None
    value, section = None, None
    for raw in cfg.read_text().splitlines():
        if section in SBY_STRIP_SECTIONS:
            line = re.sub(r"\s*(\s#.*)?$", "", raw)
            if not line or line.startswith("#"):
                continue
        else:
            line = raw.rstrip()
        m = re.match(r"^\s*\[(.*)\]\s*$", line)
        if m:
            head = m.group(1).strip().split()
            section = head[0] if head else None
            continue
        if section != "options":
            continue
        entries = line.split(maxsplit=1)
        if len(entries) == 2 and entries[0] == name:
            value = entries[1]
    return value


def sby_depth(d: Path) -> int | None:
    """The depth SymbiYosys actually ran a task at, from its own work directory.

    The `depth` option of the resolved config.sby, through the one shared
    sby_option() walk. The last `depth` assignment in [options] wins, and a
    value that is not all digits is no depth -- never a crash (sby reads depth
    as an int, so only a hand-mangled config can carry one). A trailing
    non-digit assignment wins too, so it is no depth even over an earlier
    valid one (`depth 7` then `depth 4x` records no depth): sby's [options]
    reader is a dict assignment, so this is what sby itself read, and the
    generators must refuse rather than record a depth sby did not run at.

    Returns None when the file or the option is absent. sby's own default depth (20)
    is deliberately NOT assumed: a record must state the depth that ran, and no run
    in either flow is configured at that default. This function still returns None
    for a missing value -- judging that None is the generators' job. The DRBG/TRNG
    generator applies the mode-aware rule (issue #224): a bounded task (`mode bmc`
    or `mode cover`) must name a depth or the run refuses to record; a depth-less
    `mode prove` task is the unbounded proof and records as `unbounded`; a run
    whose work directory has no config.sby at all states neither fact and also
    refuses. The keyladder judge refuses any non-MISSING run whose config.sby
    names no depth, whatever its mode.
    """
    value = sby_option(d, "depth")
    return int(value) if value is not None and value.isdigit() else None


def sby_mode(d: Path) -> str | None:
    """The mode SymbiYosys ran this task in, from its own work directory.

    The `mode` option of the resolved config.sby, through the one shared
    sby_option() walk (issue #259). Returns None with two meanings the caller
    must tell apart (issue #243): the run directory has no readable config.sby
    at all -- sby never wrote one, a broken run, not an unbounded one
    (issue #224) -- or a config.sby is present whose `[options]` block carries
    no `mode` line (reachable only on a malformed config; sby always writes
    one). Either way the mode of what ran is unstated and the run refuses: a
    depth-less `mode prove` config is the unbounded proof and records, a config
    that states no mode states neither fact. The caller separates the two by
    testing `config.sby`'s existence -- the DRBG/TRNG generator's judge does,
    and says which occurred in its refusal.
    """
    return sby_option(d, "mode")


def sby_steps_checked(log_text: str) -> int | None:
    """The last step the engine checked, from a task's logfile.txt text.

    The one scrape of sby's `Checking ... in step N` lines (issues #211, #259):
    the assertion-checking line a bounded run emits and the cover-reachability
    line a `mode cover` run emits, the maximum over all of them, so the two
    record families cannot state different reached depths for the same run. A
    log with no checking line says nothing -- None, not zero (sby died before
    any step). Whether the logfile exists is the caller's concern.
    """
    steps = [int(m) for m in re.findall(
        r"Checking (?:assertions|assumptions and assertions) in step (\d+)", log_text)]
    steps += [int(m) for m in re.findall(r"Checking cover reachability in step (\d+)", log_text)]
    return max(steps) if steps else None


def sby_result(d: Path, task: str, *, cover_site: str = r"\w+: (\w+)",
               trace_globs: tuple[str, ...] = ("trace*.vcd",)) -> tuple[dict, str | None]:
    """Read a task row and its log. A missing status leaves only config evidence.

    cover_site matches the text after "at " and captures the cover name. Each
    name maps to its last reported step, so len(row["reached"]) counts distinct covers.
    The log is returned for generators that extract additional evidence.
    """
    row = {"task": task, "status": "MISSING", "depth": sby_depth(d), "mode": sby_mode(d),
           "failed": [], "trace": False, "reached": {}}
    status = d / "status"
    if not status.exists():
        return row, None

    row["status"] = status.read_text().split()[0]
    log = (d / "logfile.txt").read_text()
    row["failed"] = sorted(set(re.findall(r"Assert failed in \w+: (\w+)", log)))
    covers = re.findall(r"Reached cover statement in step (\d+) at " + cover_site, log)
    row["reached"] = {name: int(step) for step, name in covers}
    engine = d / "engine_0"
    row["trace"] = any(any(engine.glob(pattern)) for pattern in trace_globs)
    return row, log


def sby_expected_fail(row: dict, other: list[str], expected: str) -> str | None:
    """Check a must-fail control against the caller's disallowed names and wording."""
    if not row["trace"] or not row["failed"]:
        return "no counterexample trace"
    if other:
        return f"failed on {other}, not {expected}"
    return None


def previous_record(experiment: str) -> str | None:
    """Id of the newest record git already tracks for `experiment`, else None.

    This is the value of the record's `supersedes` field. Supersession here is
    positional -- "the record this one follows" -- not a claim that the new
    record repeats or widens the old one's coverage; see verification/README.md.

    Only tracked (committed or staged) files count, so an untracked leftover from
    an aborted run is never named. Ids sort chronologically by construction, so
    the newest is the lexically greatest. subprocess is used directly rather than
    run(), which swallows errors: a lookup that cannot be answered must refuse,
    not quietly report "no predecessor" and write a false claim into the trail.
    """
    rel = f"verification/records/{experiment}/records"
    try:
        out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", rel],
                             capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"cannot list tracked records under {rel}, refusing to record: {exc}")
    ids = sorted(name[:-3] for name in
                 (entry.rsplit("/", 1)[-1] for entry in out.stdout.split("\0") if entry)
                 if _RECORD_FILE.match(name))
    return ids[-1] if ids else None


def write_record(experiment: str, rev: str, inputs, meta_extra: dict, body: str,
                 generator=None) -> Path:
    """Append-only record: record-meta comment, then `body` (bullets from Claim on).

    The shared flow helpers are hashed in too, whether or not `inputs` names them,
    and `generator`'s own directory is hashed in by shared_inputs().
    `{rid}` and `{timestamp}` in body are substituted.
    """
    supersedes = previous_record(experiment)
    inputs = shared_inputs(inputs, generator)
    now = datetime.datetime.now(datetime.timezone.utc)
    rid = f"{now:%Y%m%d-%H%M%S}-{rev[:7]}"
    meta = {
        "record_id": rid,
        "experiment": experiment,
        "supersedes": supersedes,
        "git_revision": rev,
        "provenance": {**meta_extra,
                       "inputs": [{"path": p, "content_hash": sha256(REPO / p)} for p in inputs]},
    }
    text = f"<!-- record-meta\n{json.dumps(meta, indent=2)}\n-->\n\n# Record {rid}\n\n- **Record ID**: {rid}\n" + \
        body.replace("{rid}", rid).replace("{timestamp}", f"{now:%Y-%m-%dT%H:%M:%SZ}")
    # Appended after substitution and from the same value as the meta field, so no
    # body text can collide with it and the two can never disagree.
    text = (text if text.endswith("\n") else text + "\n") + \
        f"- **Supersedes**: {supersedes or 'none'}\n"
    out = REPO / "verification/records" / experiment / "records" / f"{rid}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(f"wrote {out.relative_to(REPO)}")
    return out


def main(*, name, experiment, inputs, generator, author, body, extra_check=None, argv=None) -> int:
    """Verdict, and unless --check-only an append-only record, for one core.

    name:        core directory under verification/rtl/ (also the verdict label)
    inputs:      repo-relative paths OUTSIDE this core's own directory, hashed
                 into the record. The files beside the generator and the shared
                 flow helpers are added by shared_inputs() and must not be
                 listed here; of those, scripts/setup-env.sh is hashed but
                 exempt from the dirty-input guard
    generator:   the calling make_record.py (pass `__file__`); the tracked files
                 in its directory are the derived part of the input list
    author:      text after the timestamp in the record
    body:        callable(ctx) -> the record's bullets from Claim through Links.
                 ctx carries args, sim, syn, prov, versions, summary, the
                 extra_check data as ctx.extra, and the ready-made
                 ctx.klt_provenance bullet, which no body rebuilds. For the
                 gate-level mode (issue #179) it also carries ctx.gate (the
                 parsed flow/build/<core>/gate.json, or None), and two
                 ready-made pieces of text no body rebuilds either:
                 ctx.gate_provenance, the Design-provenance sentence, which
                 still reads "No gate-level simulation was run." when there
                 was none; and ctx.gate_level, the Gate-level-simulation
                 bullet, which is the empty string when there was none. For
                 the power-up mode (issue #187) it carries ctx.power_up (the
                 parsed flow/build/<core>/power-up.json) and
                 ctx.power_up_control (the paired control's verdict file);
                 both None on an ordinary run, and a body must say nothing
                 about seeded power-up states when they are
    extra_check: optional callable(out_dir) -> (ok, verdict_text, data); the
                 verdict text is appended to the PASS/FAIL line and data is
                 exposed to body as ctx.extra
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--pdk-root", type=Path, required=True)
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args(argv)

    sim = json.loads((args.out_dir / "sim.json").read_text())
    syn = json.loads((args.out_dir / "synth.json").read_text())
    st = syn["structural"]
    clean = st["latches"] == 0 and st["comb_loops"] == 0 and st["multi_driven"] == 0
    ok = sim["status"] == "pass" and syn["status"] == "ok" and clean
    # gate.json exists only when run.sh --gate-level ran; core_flow_finish
    # removes it first, so it is always this run's. A gate-level failure fails
    # the verdict: a netlist that does not compute the vectors is not a PASS
    # whatever the RTL did.
    gate_path = args.out_dir / "gate.json"
    gate = json.loads(gate_path.read_text()) if gate_path.exists() else None
    gate_txt = "" if gate is None else f" gate-level={gate['status']}"
    ok = ok and (gate is None or gate["status"] == "pass")
    # power-up.json exists only when run.sh --power-up ran; core_flow_finish
    # removes it (and the control's verdict) first, so both are always this
    # run's. A seeded run that failed on any seed fails the verdict, and so
    # does a missing or missed paired control: the startup check's evidence is
    # the control, and a power-up record without it would claim an untested
    # check. An ordinary run has neither file and is judged as before.
    power_path = args.out_dir / "power-up.json"
    power = json.loads(power_path.read_text()) if power_path.exists() else None
    ctrl_path = args.out_dir / "powerup-negctl-verdict.json"
    power_ctrl = json.loads(ctrl_path.read_text()) if ctrl_path.exists() else None
    if power is not None:
        power_ok = power["status"] == "pass" and power_ctrl is not None and power_ctrl["status"] == "caught"
        power_txt = (f" power-up={power['status']}"
                     + (f" control={power_ctrl['status']}" if power_ctrl is not None else " control=missing"))
        ok = ok and power_ok
    else:
        power_txt = ""
    extra_ok, extra_txt, extra = extra_check(args.out_dir) if extra_check else (True, "", None)
    ok = ok and extra_ok
    print(f"{name}: simulation={sim['status']}{extra_txt}{gate_txt}{power_txt} synthesis={syn['status']} "
          f"latches={st['latches']} -> {'PASS' if ok else 'FAIL'}")
    if not ok:
        return 1
    if args.check_only:
        return 0

    check_pdk(args.pdk_root)
    rev = require_clean_inputs(inputs, generator)
    prov = syn["provenance"]
    versions = tool_versions()
    versions = {
        "klt": prov["klt_version"],
        "klt_pin": versions.pop("klt_pin"),
        "yosys": syn["engine_version"],
        **versions,
        "icarus": sim["environment"]["engine_version"],
        "cocotb": sim["environment"]["cocotb_version"],
    }
    meta_extra = {
        "klt_version": prov["klt_version"],
        "pdk": {"name": prov["pdk"]["name"], "version": prov["pdk"]["version"]},
        "deck": {"name": prov["deck"]["name"], "content_hash": prov["deck"]["content_hash"]},
        "tool_versions": versions,
    }
    if gate is not None:
        # The cell models are outside the repo, so they cannot ride in the
        # record's `inputs` list (repo-relative, dirty-checked). They go in the
        # provenance block instead, hashed here at record time.
        meta_extra["gate_level"] = {
            "netlist_path": gate["netlist_path"],
            "netlist_sha256": gate["netlist_sha256"],
            "instance_count": gate["instance_count"],
            "cell_models": [{"path": p, "content_hash": sha256(Path(p))}
                            for p in gate["cell_models"]],
            "open_pdks": open_pdks_revision(args.pdk_root),
            "defines": gate["defines"],
            "sdf": gate["sdf"],
            "status": gate["status"],
            "testcases_run": sorted(gate["testcases"]),
            "testcases_not_run": gate["excluded"],
        }
    if power is not None:
        meta_extra["power_up"] = {
            "mode": power["mode"],
            "seeds": power["seeds"],
            "clock": power["clock"],
            "state_elements": power["state_elements"],
            "d_nets": power["d_nets"],
            "netlist_sha256": power["netlist_sha256"],
            "sdf": power["sdf"],
            "status": power["status"],
            "runs": [{"testcase": tc, "seed": run["seed"], "status": run["status"],
                      "results_xml": run["results_xml"]}
                     for tc, case in sorted(power["testcases"].items()) for run in case["runs"]],
            "negative_control": power_ctrl,
        }
    log = REPO / f"verification/rtl/{name}/.klt/functional-verification/test_icarus.log"
    m = re.search(r"SUMMARY (.*)", log.read_text()) if log.exists() else None
    gate_provenance, gate_bullet = gate_level_bullets(gate, args.pdk_root, name)
    ctx = SimpleNamespace(args=args, sim=sim, syn=syn, prov=prov, versions=versions,
                          klt_provenance=klt_provenance_bullet(prov, versions), extra=extra,
                          gate=gate, gate_provenance=gate_provenance, gate_level=gate_bullet,
                          power_up=power, power_up_control=power_ctrl,
                          summary=m.group(1).strip() if m else "see sim.json")
    tail = f"- **Timestamp / author**: {{timestamp}}, {author}.\n"
    write_record(experiment, rev, inputs, meta_extra, body(ctx) + tail, generator)
    return 0

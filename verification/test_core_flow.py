"""Tests for the shared gate-level driver steps in flow/common/core_flow.sh.

The gate-level mode (issue #179) puts three refusals in the flow, and each one
exists because the failure it prevents would otherwise read as a PASS:

  * a netlist left behind by an earlier run would be simulated in place of this
    run's, so the record's netlist hash would name gates nobody ran;
  * a testcase in neither GATE_TESTCASES nor GATE_EXCLUDED would silently skip
    the gate-level run, which is exactly what AC5 forbids -- a check that reads
    an internal RTL signal name must either run at gate level or be named in
    the record as not run there;
  * --sim-only --gate-level cannot mean anything, since --sim-only is CI's path
    and never synthesizes the netlist --gate-level simulates.

They are tested here rather than left to the real runs because the real runs
take half an hour and are off CI's path, so nothing else would notice if a
refusal stopped refusing. The coverage snippet is extracted from the shell file
by name and run as Python; the renderer is called through its shell entry point
so Bash handles the embedded program exactly as a real run does -- extracting
that one hid a quoting bug the shell hit on every failed synthesis (issue #362).
Either way the test cannot drift from the code: a renamed or removed snippet
fails the test rather than silently testing nothing. Standard library plus
pytest only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CORE_FLOW = REPO / "flow/common/core_flow.sh"
TEXT = CORE_FLOW.read_text()

GATE_REQUESTS = sorted(
    p.parent / "sim-request.json"
    for p in (REPO / "verification/rtl").glob("*/run.sh")
    if re.search(r"^GATE_TESTCASES=", p.read_text(), re.M)
)
assert {p.parent.name for p in GATE_REQUESTS} >= {"aes", "sha256"}


def snippet(name: str) -> str:
    """The body of the single-quoted `<name>='...'` Python block in core_flow.sh."""
    m = re.search(rf"^{re.escape(name)}='\n(.*?)\n'\n", TEXT, re.S | re.M)
    assert m, f"{name} is not a single-quoted Python block in {CORE_FLOW}"
    return m.group(1)


def run_snippet(name: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", snippet(name), *args],
                          capture_output=True, text=True)


def core_config(core: str) -> tuple[str, str]:
    """(GATE_TESTCASES, GATE_EXCLUDED) exactly as that core's run.sh declares them."""
    text = (REPO / "verification/rtl" / core / "run.sh").read_text()
    def one(name: str) -> str:
        m = re.search(rf'^{name}="(.*)"$', text, re.M)
        return m.group(1) if m else ""
    return one("GATE_TESTCASES"), one("GATE_EXCLUDED")


# --- testcase coverage: AC5 as a gate ---------------------------------------

@pytest.mark.parametrize("core", ["aes", "sha256"])
def test_each_core_s_own_declaration_covers_its_whole_bench(core):
    """The shipped GATE_TESTCASES/GATE_EXCLUDED must already satisfy the check."""
    run, excluded = core_config(core)
    bench = REPO / "verification/rtl" / core / f"test_{core}_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), run, excluded)
    assert out.returncode == 0, out.stderr
    assert "gate-level testcase coverage: run" in out.stdout


def test_a_testcase_in_neither_list_refuses_the_run():
    bench = REPO / "verification/rtl/sha256/test_sha256_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_scrub", "")
    assert out.returncode != 0
    assert "test_sha256_core" in out.stderr and "test_million_a" in out.stderr
    assert "AC5" in out.stderr


def test_an_exclusion_without_a_reason_refuses_the_run():
    """"Not run at gate level" is only honest in the record if it says why."""
    bench = REPO / "verification/rtl/sha256/test_sha256_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench),
                      "test_scrub test_sha256_core", "test_million_a=")
    assert out.returncode != 0 and "no reason" in out.stderr
    out = run_snippet("_GATE_COVERAGE_PY", str(bench),
                      "test_scrub test_sha256_core", "test_million_a")
    assert out.returncode != 0 and "<name>=<reason>" in out.stderr


def test_a_name_that_is_not_a_testcase_refuses_the_run():
    """A renamed testcase must not leave a declaration silently matching nothing."""
    bench = REPO / "verification/rtl/aes/test_aes_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_aes_core test_typo", "")
    assert out.returncode != 0 and "no testcase" in out.stderr and "test_typo" in out.stderr


def test_a_name_both_run_and_excluded_refuses_the_run():
    bench = REPO / "verification/rtl/aes/test_aes_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_aes_core",
                      "test_aes_core=cannot be both")
    assert out.returncode != 0 and "both run and excluded" in out.stderr


# Every spelling of the decorator cocotb accepts (2.1.0: test(obj=None, *,
# timeout_time=..., ...), so bare, called and parameterized are alike valid, on
# an async def or a plain one). Discovery reads the bench with ast, so the
# spelling cannot decide whether a testcase is checked: the regex it replaced
# saw only the called form, and a testcase in any other spelling was in neither
# list and reached no record, under a coverage line that said "none excluded"
# (issue #191).
DECORATOR_FORMS = [
    pytest.param("@cocotb.test()", "async def", id="called"),
    pytest.param("@cocotb.test", "async def", id="bare"),
    pytest.param('@cocotb.test(timeout_time=100, timeout_unit="us")', "async def", id="timeout"),
    pytest.param("@cocotb.test(expect_error=(ValueError, TypeError))", "async def",
                 id="expect-error"),
    pytest.param("@cocotb.test(skip=True)", "async def", id="skip"),
    pytest.param('@cocotb.test(\n    timeout_time=100,\n    timeout_unit="us",\n)',
                 "async def", id="multiline"),
    pytest.param("@cocotb.test()  # gate-level run takes ~28 min", "async def", id="commented"),
    pytest.param("@cocotb.test()", "def", id="plain-def"),
]


def _two_testcase_bench(tmp_path, decorator: str, kind: str) -> Path:
    """A bench whose control `test_known` is bare-decorated and whose
    `test_extra` wears `decorator` on a `kind` def. `helper` carries a decorator
    that is not cocotb's, so it is in the bench but is not a testcase."""
    bench = tmp_path / "test_bench_core.py"
    bench.write_text(
        "import cocotb\n"
        "import pytest\n"
        "\n"
        "@cocotb.test()\n"
        "async def test_known(dut):\n"
        "    pass\n"
        "\n"
        f"{decorator}\n"
        f"{kind} test_extra(dut):\n"
        "    pass\n"
        "\n"
        "@pytest.mark.slow\n"
        "async def helper(dut):\n"
        "    pass\n")
    return bench


@pytest.mark.parametrize("decorator, kind", DECORATOR_FORMS)
def test_an_undeclared_testcase_is_refused_in_every_decorator_form(tmp_path, decorator, kind):
    """The control is declared, so the refusal is the missing-name one: the
    gate exits non-zero naming the testcase and writes no coverage line."""
    bench = _two_testcase_bench(tmp_path, decorator, kind)
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_known", "")
    assert out.returncode != 0, out.stdout
    assert "neither in" in out.stderr and "test_extra" in out.stderr
    assert "test_known" not in out.stderr and "helper" not in out.stderr
    assert "AC5" in out.stderr
    assert "gate-level testcase coverage" not in out.stdout


@pytest.mark.parametrize("decorator, kind", DECORATOR_FORMS)
def test_a_testcase_in_any_decorator_form_can_be_run(tmp_path, decorator, kind):
    bench = _two_testcase_bench(tmp_path, decorator, kind)
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_known test_extra", "")
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "gate-level testcase coverage: run test_extra test_known; none excluded"


@pytest.mark.parametrize("decorator, kind", DECORATOR_FORMS)
def test_a_testcase_in_any_decorator_form_can_be_excluded(tmp_path, decorator, kind):
    bench = _two_testcase_bench(tmp_path, decorator, kind)
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "test_known",
                       "test_extra=reads an RTL-only signal")
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == ("gate-level testcase coverage: run test_known; "
                                  "not run at gate level test_extra (reads an RTL-only signal)")


def test_the_gate_refuses_an_undeclared_parameterized_testcase(tmp_path):
    """Driven through core_flow_gate, so Bash hands the snippet to python3 as a
    real --gate-level run does: its Python sits in a single-quoted shell string,
    and a stray quote there is invisible to the extracted snippet above."""
    bench = _two_testcase_bench(tmp_path, '@cocotb.test(timeout_time=100, timeout_unit="us")',
                                "async def")
    (tmp_path / "sim-request.json").write_text(
        json.dumps({"testbench": {"module": bench.stem}}))
    script = tmp_path / "drive.sh"
    script.write_text(
        "set -euo pipefail\n"
        f'HERE="{tmp_path}"\nNAME=core\nGATE_TESTCASES="test_known"\n'
        f'source "{CORE_FLOW}"\nOUT="{tmp_path}/out"\ncore_flow_gate\n')
    done = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    assert done.returncode != 0, done.stdout
    assert "neither in" in done.stderr and "test_extra" in done.stderr
    assert "gate-level testcase coverage" not in done.stdout


# --- request rendering: the netlist is read, and verified ---------------------

def _synth_report(tmp_path, netlist: Path, sha: str | None = None) -> Path:
    report = tmp_path / "synth.json"
    report.write_text(json.dumps({
        "status": "ok",
        "instance_count": 7,
        "netlist_path": {"path": str(netlist), "scope": "repo"},
        "netlist_sha256": sha or hashlib.sha256(netlist.read_bytes()).hexdigest(),
    }))
    return report


def _render(tmp_path, report: Path, base_request: Path, testcase="test_aes_core",
            *, models: Path | None = None, seeds: str = "", clock: str = ""):
    if models is None:
        models = tmp_path / "models"
        models.mkdir(exist_ok=True)
        for name in ("primitives.v", "sky130_fd_sc_hd.v"):
            (models / name).write_text("// model\n")
    out = tmp_path / "gate" / "request.json"
    done = subprocess.run(
        ["bash", "-eu", "-c",
         'NAME=aes; source "$1"; HERE="$2"; CELL_MODEL_DIR="$3"; '
         'core_flow_gate_render "$4" "$5" "$6" "$7" "$8" "$9"',
         "bash", str(CORE_FLOW), str(tmp_path), str(models),
         str(base_request), str(report), str(out), testcase, seeds, clock],
        capture_output=True, text=True)
    return done, out


@pytest.mark.parametrize("base_request", GATE_REQUESTS, ids=lambda p: p.parent.name)
def test_render_derives_gate_request_from_rtl_request(tmp_path, base_request):
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    rtl = json.loads(base_request.read_text())
    testcase = "test_gate_override"
    assert testcase != rtl["testbench"]["testcase"]
    done, out = _render(tmp_path, _synth_report(tmp_path, netlist), base_request, testcase)
    assert done.returncode == 0, done.stderr
    models = tmp_path / "models"
    expected = {
        "schema": rtl["schema"],
        "engine": rtl["engine"],
        "sources": [
            str(models / "primitives.v"),
            str(models / "sky130_fd_sc_hd.v"),
            str(netlist),
        ],
        "hdl_toplevel": rtl["hdl_toplevel"],
        "testbench": {
            "module": rtl["testbench"]["module"],
            "testcase": testcase,
            "search_path": str(tmp_path),
        },
        "options": {
            "coverage": rtl["options"]["coverage"],
            "timescale": rtl["options"]["timescale"],
            "random_seed": rtl["options"]["random_seed"],
            "defines": {"FUNCTIONAL": None, "UNIT_DELAY": "#1"},
        },
    }
    req = json.loads(out.read_text())
    assert req == expected
    assert "sdf" not in req["options"], "pre-layout: there is nothing to annotate"
    assert "verified" in done.stdout


def test_render_drops_sdf_from_base_request(tmp_path):
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    base = json.loads(GATE_REQUESTS[0].read_text())
    base["options"]["sdf"] = {"file": "stale.sdf", "corner": "max"}
    base_path = tmp_path / "sim-request.json"
    base_path.write_text(json.dumps(base))
    done, out = _render(tmp_path, _synth_report(tmp_path, netlist), base_path, "test_gate_override")
    assert done.returncode == 0, done.stderr
    req = json.loads(out.read_text())
    assert "sdf" not in req["options"]
    assert req["options"]["defines"] == {"FUNCTIONAL": None, "UNIT_DELAY": "#1"}


def test_render_refuses_a_netlist_that_is_not_the_one_the_report_names(tmp_path):
    """A re-run in a dirty flow/build/<core>/ must not simulate a stale netlist."""
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    report = _synth_report(tmp_path, netlist, sha="0" * 64)
    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode != 0
    assert "stale netlist" in done.stderr
    assert not out.exists(), "no request is written when the netlist is not believed"


def test_render_refuses_a_synthesis_that_did_not_succeed(tmp_path):
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    report = _synth_report(tmp_path, netlist)
    report.write_text(json.dumps({**json.loads(report.read_text()), "status": "error"}))
    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode != 0
    assert "reports status 'error', not ok" in done.stderr
    assert "Traceback" not in done.stderr
    assert not out.exists()


def test_render_refuses_a_source_that_does_not_exist(tmp_path):
    missing = tmp_path / "gone_synth.v"
    missing.write_text("module m; endmodule\n")
    report = _synth_report(tmp_path, missing)
    missing.unlink()
    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode != 0
    assert not out.exists()


def test_render_refuses_a_missing_cell_model_even_when_netlist_hash_matches(tmp_path):
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    report = _synth_report(tmp_path, netlist)
    models = tmp_path / "partial_models"
    models.mkdir()
    (models / "primitives.v").write_text("// primitives only\n")
    done, out = _render(tmp_path, report, GATE_REQUESTS[0], models=models)
    assert done.returncode != 0
    assert "do not exist" in done.stderr and "sky130_fd_sc_hd.v" in done.stderr
    assert not out.exists()


def _gate_summary(tmp_path, netlist_path):
    """Run just the writer, with the files left by one passing gate testcase."""
    (tmp_path / "gate-testcases.txt").write_text("test_aes_core\n")
    (tmp_path / "gate-test_aes_core.json").write_text(json.dumps({
        "status": "pass", "passed_count": 1, "test_count": 1}))
    case_dir = tmp_path / "gate-test_aes_core"
    case_dir.mkdir()
    (case_dir / "request.json").write_text(json.dumps({
        "sources": ["primitives.v", "cells.v", "core.v"],
        "options": {"defines": {"UNIT_DELAY": "#1"}},
    }))
    (tmp_path / "synth.json").write_text(json.dumps({
        "netlist_path": netlist_path, "netlist_sha256": "a" * 64, "instance_count": 7,
    }))
    return subprocess.run(
        ["bash", "-eu", "-c",
         'NAME=aes; source "$1"; OUT="$PWD"; '
         'GATE_EXCLUDED="test_scrub=uses an RTL signal"; core_flow_gate_summary',
         "bash", str(CORE_FLOW)], cwd=tmp_path, capture_output=True, text=True)


@pytest.mark.parametrize("netlist_path", [
    {"scope": "repo", "path": "./build/core.v"}, "./build/core.v",
], ids=["repo-envelope", "legacy-string"])
def test_gate_summary_preserves_path_spelling_and_record_fields(tmp_path, netlist_path):
    done = _gate_summary(tmp_path, netlist_path)
    assert done.returncode == 0, done.stderr
    assert json.loads((tmp_path / "gate.json").read_text()) == {
        "netlist_path": "./build/core.v",
        "netlist_sha256": "a" * 64,
        "instance_count": 7,
        "cell_models": ["primitives.v", "cells.v"],
        "defines": {"UNIT_DELAY": "#1"},
        "sdf": None,
        "status": "pass",
        "testcases": {"test_aes_core": {"status": "pass", "passed_count": 1, "test_count": 1}},
        "excluded": {"test_scrub": "uses an RTL signal"},
    }


@pytest.mark.parametrize("bad", [
    {"scope": "other", "path": "core.v"}, {"scope": "repo"}, {"scope": "repo", "path": ""},
], ids=["other-scope", "missing-path", "empty-path"])
def test_gate_summary_rejects_bad_envelope_before_writing(tmp_path, bad):
    done = _gate_summary(tmp_path, bad)
    assert done.returncode != 0
    assert "gate-summary: synthesis netlist_path is not repo-relative" in done.stderr
    assert not (tmp_path / "gate.json").exists()


# --- option pairs that cannot mean anything ----------------------------------

@pytest.mark.parametrize("core, args", [("aes", ["--sim-only", "--gate-level"]),
                                        ("aes", ["--sim-only", "--record"]),
                                        ("sha256", ["--sim-only", "--gate-level"]),
                                        ("sha256", ["--sim-only", "--record"]),
                                        ("crypto_rot_top", ["--sim-only", "--record"])])
def test_run_sh_rejects_the_impossible_option_pairs(core, args):
    """Rejected before a bench runs, so it reads as a usage error, not a flow bug."""
    done = subprocess.run([str(REPO / "verification/rtl" / core / "run.sh"), *args],
                          capture_output=True, text=True)
    assert done.returncode == 2, done.stdout
    assert "mutually exclusive" in done.stderr


def test_gate_level_is_not_on_ci_s_path():
    """CI asks each core for --sim-only and --negative-control; neither is --gate-level,
    and --sim-only --gate-level is refused outright by the test above."""
    ci = (REPO / "scripts/ci-verify.sh").read_text()
    assert "--gate-level" not in ci
    assert "--sim-only" in ci and "--negative-control" in ci


@pytest.mark.parametrize("overrides, expected", [
    ({}, {"TEST_NEG_CTRL": None}),
    ({"defines": None}, {"TEST_NEG_CTRL": None}),
    ({"defines": {"WIDTH": "8"}}, {"WIDTH": "8", "TEST_NEG_CTRL": None}),
], ids=["omitted", "null", "existing-macro"])
def test_gate_negctl_synthesizes_original_sources_with_native_define(tmp_path, overrides, expected):
    base = json.loads((GATE_REQUESTS[0].parent / "synth-request.json").read_text())
    sources = [tmp_path / "part.v", tmp_path / "core.v"]
    for source in sources:
        source.touch()
    base.update(sources=["part.v", str(sources[1])], **overrides)
    (tmp_path / "synth-request.json").write_text(json.dumps(base))
    out = tmp_path / "build"
    out.mkdir()
    # Stop at the synthesis call so the request can be checked without a PDK.
    done = subprocess.run(["bash", "-ec", '''
        NAME=core
        source "$1"
        HERE="$2"
        OUT="$3"
        klt() {
            [[ "$1" == synthesize && "$2" == "$OUT/gate-negctl/synth-request.json" ]]
            exit 0
        }
        core_flow_gate_negctl TEST_NEG_CTRL testcase corrupt vector
    ''', "bash", str(CORE_FLOW), str(tmp_path), str(out)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    request = json.loads((out / "gate-negctl/synth-request.json").read_text())
    assert request == {**base, "sources": [str(s) for s in sources], "defines": expected}
    assert not list((out / "gate-negctl").glob("*.v"))


def test_gate_negctl_judges_where_klt_anchors_its_artifacts():
    """A stdin request makes klt anchor its artifacts to the working directory
    (verified on klt 0.8.0), so the gate-level control must run from
    ${OUT}/<where> and judge the helper's CWD-default evidence path. A
    carried-over absolute path greps a file klt never wrote, the control fails
    closed, and AC3 cannot pass -- which is exactly what carrying the pre-#175
    evidence argument across the #175 merge did."""
    body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    cd = re.search(r'^\s*cd "\$\{OUT\}/\$\{where\}"$', body, re.M)
    call = re.search(r"core_flow_negctl_one (.*?)(?=\n\s*fi)", body, re.S)
    assert cd and call, "the control must judge via core_flow_negctl_one from ${OUT}/<where>"
    assert cd.start() < call.start(), "the cd comes before the helper call"
    assert "results_icarus.xml" not in call.group(1), \
        "no evidence argument: the helper's CWD default names where klt writes"
    assert "request.json" in call.group(1), "a relative base request, resolved by the cd"
    seeded = re.search(r"^\s*core_flow_negctl_seeded request\.json", body, re.M)
    assert seeded and cd.start() < seeded.start(), \
        "the seeded judge reads the per-seed XMLs klt wrote where the cd put it"


def test_gate_and_gate_negctl_derive_requests_from_sim_request():
    """Both gate-level paths derive from sim-request.json into their per-run destinations."""
    gate_body = re.search(r"^core_flow_gate\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    negctl_body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    power_body = re.search(r"^core_flow_powerup\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    assert "sim-gate-request.json.in" not in TEXT
    assert re.search(
        r'core_flow_gate_render "\$\{HERE\}/sim-request\.json" "\$\{OUT\}/synth\.json"\s*\\\s*"\$\{req\}" "\$\{tc\}"',
        gate_body,
    )
    assert 'req="${OUT}/gate-${tc}/request.json"' in gate_body
    assert re.search(
        r'core_flow_gate_render "\$\{HERE\}/sim-request\.json"\s*\\\s*"\$\{OUT\}/\$\{where\}-synth\.json" "\$\{OUT\}/\$\{where\}/request\.json" "\$\{2\}"',
        negctl_body,
    )
    assert re.search(
        r'core_flow_gate_render "\$\{HERE\}/sim-request\.json" "\$\{OUT\}/synth\.json"\s*\\\s*"\$\{req\}" "\$\{tc\}" "\$\{POWER_UP_SEEDS\}" "\$\{POWER_UP_CLOCK\}"',
        power_body,
    )


def test_an_empty_run_list_refuses_the_run():
    """Everything excluded would pass a naive coverage check and run nothing."""
    bench = REPO / "verification/rtl/aes/test_aes_core.py"
    out = run_snippet("_GATE_COVERAGE_PY", str(bench), "", "test_aes_core=all of it")
    assert out.returncode != 0 and "proves nothing" in out.stderr


def test_gate_level_without_a_testcase_list_names_the_contract(tmp_path):
    """GATE_LEVEL=1 with no GATE_TESTCASES must explain itself, not die on set -u."""
    script = tmp_path / "drive.sh"
    script.write_text(
        "set -euo pipefail\n"
        'HERE="%s/verification/rtl/aes"\nNAME=aes\nGATE_LEVEL=1\n'
        'source "%s/flow/common/core_flow.sh"\ncore_flow_gate\n' % (REPO, REPO))
    done = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    assert done.returncode == 2
    assert "GATE_TESTCASES names no testcase" in done.stderr


# --- one reader of the synthesis response's netlist_path (issue #337) --------
#
# The gate renderer, the timing request writer and the freshness check all
# decode `netlist_path`; flow/common/netlist_path.py is the one place the
# `{path, scope}` envelope is validated, so a scope the timing path refuses
# cannot be accepted by the other two.

FRESH = REPO / "verification/rtl/crypto_rot_top/netlist/check-fresh.sh"


def _sta_request(tmp_path, report: Path):
    template = tmp_path / "sta-request.json"
    template.write_text(json.dumps({"constraints": {"clock_period_ns": 20}}))
    dest = tmp_path / "sta" / "out.json"
    dest.parent.mkdir(exist_ok=True)
    script = tmp_path / "sta.sh"
    script.write_text(
        "set -euo pipefail\n"
        f'HERE="{REPO}/verification/rtl/aes"\nNAME=aes\nREPO_ROOT="{REPO}"\nsource "{CORE_FLOW}"\n'
        f'core_flow_sta_request "{report}" "{template}" "{dest}"\n')
    return subprocess.run(["bash", str(script)], capture_output=True, text=True), dest


def _fresh_resolve(report: Path):
    """The netlist-path resolver heredoc of check-fresh.sh, run on `report`."""
    m = re.search(r"python3 - \"\$\{STAGE\}/synth.json\" \"\$\{REPO_ROOT\}\" <<'PY'\n(.*?)\nPY\n",
                  FRESH.read_text(), re.S)
    assert m, "check-fresh.sh no longer resolves the fresh netlist in a python heredoc"
    return subprocess.run([sys.executable, "-c", m.group(1), str(report), str(REPO)],
                          capture_output=True, text=True)


def _envelope_report(tmp_path, netlist_path, name="synth.json"):
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    report = tmp_path / name
    report.write_text(json.dumps({
        "status": "ok", "netlist_path": netlist_path,
        "netlist_sha256": hashlib.sha256(netlist.read_bytes()).hexdigest()}))
    return report, netlist


def test_all_three_readers_resolve_a_repo_scoped_path_to_the_same_file(tmp_path):
    rel = "verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v"
    report, _ = _envelope_report(tmp_path, {"path": rel, "scope": "repo"})
    want = str(REPO / rel)

    done, dest = _sta_request(tmp_path, report)
    assert done.returncode == 0, done.stderr
    assert json.loads(dest.read_text())["verilog"] == want

    fresh = _fresh_resolve(report)
    assert fresh.returncode == 0, fresh.stderr
    assert fresh.stdout.strip() == want

    # the renderer additionally hashes the file, so give it the real netlist's digest
    real = REPO / rel
    sha = hashlib.sha256(real.read_bytes()).hexdigest()
    report.write_text(json.dumps({"status": "ok", "netlist_sha256": sha,
                                  "netlist_path": {"path": rel, "scope": "repo"}}))
    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode == 0, done.stderr
    assert json.loads(out.read_text())["sources"][-1] == want


@pytest.mark.parametrize("bad", [{"path": "x.v", "scope": "other"},
                                 {"path": "", "scope": "repo"},
                                 {"scope": "repo"}],
                         ids=["other-scope", "empty-path", "no-path"])
def test_all_three_readers_refuse_an_unsupported_envelope_before_use(tmp_path, bad):
    report, _ = _envelope_report(tmp_path, bad)

    done, dest = _sta_request(tmp_path, report)
    assert done.returncode != 0 and "not repo-relative" in done.stderr
    assert not dest.exists()

    fresh = _fresh_resolve(report)
    assert fresh.returncode != 0 and "not repo-relative" in fresh.stderr
    assert fresh.stdout == ""

    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode != 0 and "not repo-relative" in done.stderr
    assert not out.exists(), "an envelope the timing path refuses must not render a request"


def test_the_freshness_guard_resolves_an_external_netlist_by_run_id(tmp_path):
    """klt 0.10.0+ reports an output under a git-ignored directory as
    {"path": null, "scope": "external"} (klayout-tools#9454), and the
    freshness stage under flow/build/ is git-ignored. The gate and timing
    readers still refuse that envelope; the guard instead takes the
    response's run_id -- the one directory under .klt/synthesize/ that run
    wrote, never a newest-first glob -- and binds the file found there by
    the response's own netlist_sha256."""
    run_dir = tmp_path / ".klt/synthesize/run-abc123"
    run_dir.mkdir(parents=True)
    netlist = run_dir / "crypto_rot_top_synth.v"
    netlist.write_text("module m; endmodule\n")
    report = tmp_path / "synth.json"
    external = {"path": None, "scope": "external"}
    report.write_text(json.dumps({
        "status": "ok", "run_id": "run-abc123", "netlist_path": external,
        "netlist_sha256": hashlib.sha256(netlist.read_bytes()).hexdigest()}))

    fresh = _fresh_resolve(report)
    assert fresh.returncode == 0, fresh.stderr
    assert fresh.stdout.strip() == str(netlist)

    done, dest = _sta_request(tmp_path, report)
    assert done.returncode != 0 and "not repo-relative" in done.stderr
    assert not dest.exists()

    report.write_text(json.dumps({"status": "ok", "netlist_path": external}))
    fresh = _fresh_resolve(report)
    assert fresh.returncode != 0 and "not repo-relative" in fresh.stderr
    assert fresh.stdout == "", "external without a run_id names no file"

    report.write_text(json.dumps({
        "status": "ok", "run_id": "run-abc123", "netlist_path": external,
        "netlist_sha256": "0" * 64}))
    fresh = _fresh_resolve(report)
    assert fresh.returncode != 0 and "netlist_sha256" in fresh.stderr
    assert fresh.stdout == ""

    report.write_text(json.dumps({
        "status": "ok", "run_id": "../escape", "netlist_path": external}))
    fresh = _fresh_resolve(report)
    assert fresh.returncode != 0 and "not repo-relative" in fresh.stderr


def test_a_legacy_string_netlist_path_still_resolves_in_every_reader(tmp_path):
    report, netlist = _envelope_report(tmp_path, "placeholder")
    report.write_text(json.dumps({**json.loads(report.read_text()),
                                  "netlist_path": str(netlist)}))

    done, dest = _sta_request(tmp_path, report)
    assert done.returncode == 0, done.stderr
    assert json.loads(dest.read_text())["verilog"] == str(netlist)

    fresh = _fresh_resolve(report)
    assert fresh.returncode == 0 and fresh.stdout.strip() == str(netlist)

    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode == 0, done.stderr
    assert json.loads(out.read_text())["sources"][-1] == str(netlist)


# --- one reader of the committed netlist's digest (issue #408) ----------------
#
# check-fresh.sh pinned the committed netlist with a digest of its own --
# `hashlib.sha256(open(net, "rb").read())`, the whole 7.8 MB netlist in one
# bytes object -- while flow/pnr/crypto_rot_top/make_record.py read the same
# file through record_lib.sha256(), the streaming reader the record writers
# hash with (64 KiB at a time). The guard now imports that reader, so the
# committed netlist's sha256 has one implementation. What must not move is the
# verdict contract, so the guard runs for real here against a stub klt on the
# five fixture cases -- a bare pin, a prefixed pin, an absent pin, a changed
# tail byte in the committed netlist and a changed tail byte in the
# synthesized one -- each compared on exit status, stdout, stderr and dispatch
# (whether synthesis was reached at all). The fixture netlist spans several
# reader chunks, so each tail case is a tail a chunked reader must keep
# reading to.

# Several 64 KiB reader chunks, so "the tail byte" lies beyond the first one.
_FRESH_NETLIST = "module crypto_rot_top(); endmodule\n" + "  wire w;\n" * 20000
_FRESH_REL = "verification/rtl/crypto_rot_top/netlist/check-fresh.sh"

# Answers `klt synthesize` with a netlist copied from $STUB_FRESH_SRC beside
# the request it was handed (the guard runs it in the stage directory) and the
# legacy string form of netlist_path pointing at that copy; the log line is
# what tells a test whether synthesis was dispatched.
_KLT_SYNTH_STUB = """#!/usr/bin/env bash
echo "klt $*" >> "${STUB_LOG}"
cp "${STUB_FRESH_SRC}" fresh.v
printf '{"status": "ok", "netlist_path": "%s"}\\n' "$PWD/fresh.v"
"""

_FRESH_OK = "check-fresh: fresh (byte-identical to the committed netlist)\n"
# The guard's fail() helper echoes "$*", so its exit-code argument ends the
# diagnostic too: that trailing " 3" is the guard's real stderr, pinned as is.
_PIN_MISMATCH = ("check-fresh: committed netlist hash differs from "
                 "synthesize-envelope.json's netlist_sha256 "
                 "(envelope and netlist disagree) 3\n")


def _fresh_repo(tmp_path):
    """A minimal repo around the REAL check-fresh.sh, with a stub .venv/bin/klt.

    The guard derives REPO_ROOT from its own location, so its netlist
    directory sits four levels down; the two shared readers it imports are the
    real files, copied to where it looks. Returns (repo, netlist, envelope).
    """
    repo = tmp_path / "repo"
    netdir = repo / "verification/rtl/crypto_rot_top/netlist"
    netdir.mkdir(parents=True)
    shutil.copy2(FRESH, netdir / "check-fresh.sh")
    (netdir.parent / "synth-request.json").write_text(json.dumps(
        {"sources": ["../../../rtl/crypto_rot_top.v"]}))
    common = repo / "flow/common"
    common.mkdir(parents=True)
    for reader in ("record_lib.py", "netlist_path.py"):
        shutil.copy2(REPO / "flow/common" / reader, common / reader)
    venv_bin = repo / ".venv/bin"
    venv_bin.mkdir(parents=True)
    klt = venv_bin / "klt"
    klt.write_text(_KLT_SYNTH_STUB)
    klt.chmod(0o755)
    lib = tmp_path / "pdk/sky130A/libs.ref/sky130_fd_sc_hd/lib"
    lib.mkdir(parents=True)
    (lib / "sky130_fd_sc_hd__tt_025C_1v80.lib").write_text("stub liberty\n")
    netlist = netdir / "crypto_rot_top_synth.v"
    netlist.write_text(_FRESH_NETLIST)
    return repo, netlist, netdir / "synthesize-envelope.json"


def _fresh_pin(netlist: Path, envelope: Path, prefix: str = "") -> None:
    """Pin `netlist`'s digest in `envelope`: bare, as the response records it, or `prefix`ed."""
    envelope.write_text(json.dumps(
        {"netlist_sha256": prefix + hashlib.sha256(netlist.read_bytes()).hexdigest()}))


def _fresh_run(repo: Path, tmp_path, fresh_src: Path):
    """(completed process, stub log lines) of the real check-fresh.sh, run from
    OUTSIDE the repo as CI runs it, synthesizing a copy of `fresh_src`."""
    env = dict(os.environ, PDK_ROOT=str(tmp_path / "pdk"),
               STUB_LOG=str(tmp_path / "calls.log"), STUB_FRESH_SRC=str(fresh_src))
    done = subprocess.run(["bash", str(repo / _FRESH_REL)],
                          capture_output=True, text=True, cwd=tmp_path, env=env)
    log = tmp_path / "calls.log"
    return done, (log.read_text().splitlines() if log.exists() else [])


def _fresh_synthesized(calls) -> bool:
    return len(calls) == 1 and calls[0].startswith("klt synthesize synth-request.json ")


def test_the_freshness_guard_holds_no_second_file_hasher():
    src = FRESH.read_text()
    assert "hashlib" not in src
    assert "record_lib.sha256(" in src


@pytest.mark.parametrize("prefix", ["", "sha256:"], ids=["bare-pin", "prefixed-pin"])
def test_freshness_guard_accepts_either_pin_format(tmp_path, prefix):
    repo, netlist, envelope = _fresh_repo(tmp_path)
    _fresh_pin(netlist, envelope, prefix)

    done, calls = _fresh_run(repo, tmp_path, netlist)
    assert (done.returncode, done.stdout, done.stderr) == (0, _FRESH_OK, "")
    assert _fresh_synthesized(calls), calls


@pytest.mark.parametrize("absent", [True, False], ids=["absent-pin", "committed-tail-byte"])
def test_freshness_guard_refuses_a_bad_pin_before_any_synthesis(tmp_path, absent):
    repo, netlist, envelope = _fresh_repo(tmp_path)
    if absent:
        envelope.write_text(json.dumps({"instance_count": 7}))
    else:
        _fresh_pin(netlist, envelope)
        netlist.write_bytes(netlist.read_bytes()[:-1] + b"x")

    done, calls = _fresh_run(repo, tmp_path, netlist)
    assert (done.returncode, done.stdout, done.stderr) == (3, "", _PIN_MISMATCH)
    assert calls == [], "no synthesis is spent on a netlist its envelope does not pin"


def test_freshness_guard_reports_a_synthesized_tail_byte_change_as_stale(tmp_path):
    repo, netlist, envelope = _fresh_repo(tmp_path)
    _fresh_pin(netlist, envelope)
    fresh = tmp_path / "fresh.v"
    fresh.write_bytes(netlist.read_bytes()[:-1] + b"x")

    done, calls = _fresh_run(repo, tmp_path, fresh)
    stage = repo / "flow/build/freshness/crypto_rot_top"
    pdk = tmp_path / "pdk"
    assert (done.returncode, done.stdout, done.stderr) == (3, "", (
        "check-fresh: STALE -- the committed netlist is not what klt synthesize "
        "produces from the current RTL\n"
        f"  regenerate: (cd {stage} && klt synthesize synth-request.json "
        f"--pdk sky130A --pdk-root {pdk})\n"
        f"  then copy the fresh crypto_rot_top_synth.v over {netlist} "
        "and refresh synthesize-envelope.json\n"))
    assert _fresh_synthesized(calls), calls


# --- the power-up mode (issue #187) -------------------------------------------
#
# The seeded gate-level run is judged by what klt reports about the seeding and
# by each seed's OWN results XML, never by a file an earlier run left behind.
# The three refusals below exist because each one would otherwise read as a
# PASS (or as a caught fault) while proving nothing:
#
#   * an ordinary render carrying options.initial_state would seed a run nobody
#     asked for, and a seeded control judged on the ordinary "first failing
#     vector" pattern would pass on a scrub check that trips over the omitted
#     clear later in the bench;
#   * a control whose failing seed's XML is missing, stale, or names no startup
#     assertion has not shown that the STARTUP check bites;
#   * a summary that copies the requested seeds instead of reading klt's run
#     entries would record a seed nobody ran.

AES_RUN = REPO / "verification/rtl/aes/run.sh"
STARTUP = "startup zeroize: "
VECTORS = "first failing vector: "


def _netlist(tmp_path) -> Path:
    netlist = tmp_path / "core_synth.v"
    netlist.write_text("module m; endmodule\n")
    return netlist


def test_render_adds_initial_state_only_for_the_power_up_mode(tmp_path):
    """AC1: the same hash-checked netlist is both a source and the shim's input."""
    netlist = _netlist(tmp_path)
    report = _synth_report(tmp_path, netlist)
    done, out = _render(tmp_path, report, GATE_REQUESTS[0])
    assert done.returncode == 0, done.stderr
    assert "initial_state" not in json.loads(out.read_text())["options"]
    done, out = _render(tmp_path, report, GATE_REQUESTS[0], seeds="1 2 3 4", clock="clk")
    assert done.returncode == 0, done.stderr
    req = json.loads(out.read_text())
    assert req["options"]["initial_state"] == {
        "mode": "random", "seeds": [1, 2, 3, 4], "netlist": str(netlist), "clock": "clk"}
    assert req["sources"][-1] == str(netlist), "the shim derives flops from the simulated file"
    assert req["options"]["defines"] == {"FUNCTIONAL": None, "UNIT_DELAY": "#1"}
    assert "sdf" not in req["options"]
    assert "seeds [1, 2, 3, 4]" in done.stdout


def test_render_strips_a_seeded_base_request_outside_the_power_up_mode(tmp_path):
    """An ordinary run can never inherit seeded evidence, not even by a base request."""
    netlist = _netlist(tmp_path)
    base = json.loads(GATE_REQUESTS[0].read_text())
    base["options"]["initial_state"] = {"mode": "random", "seeds": [7], "netlist": "x.v", "clock": "clk"}
    base_path = tmp_path / "sim-request.json"
    base_path.write_text(json.dumps(base))
    done, out = _render(tmp_path, _synth_report(tmp_path, netlist), base_path)
    assert done.returncode == 0, done.stderr
    assert "initial_state" not in json.loads(out.read_text())["options"]


@pytest.mark.parametrize("seeds, clock, reason", [
    ("1 2 1", "clk", "repeats a seed"),
    ("1 two", "clk", "not a list of integers"),
    ("1 2", "", "needs at least one seed and a clock net"),
], ids=["repeated", "non-integer", "no-clock"])
def test_render_refuses_a_seed_list_klt_would_refuse(tmp_path, seeds, clock, reason):
    netlist = _netlist(tmp_path)
    done, out = _render(tmp_path, _synth_report(tmp_path, netlist), GATE_REQUESTS[0],
                        seeds=seeds, clock=clock)
    assert done.returncode != 0
    assert reason in done.stderr and "Traceback" not in done.stderr
    assert not out.exists()


@pytest.mark.parametrize("args, complaint", [
    (["--sim-only", "--power-up"], "--sim-only and --gate-level are mutually exclusive"),
    (["--timing", "--power-up"], "--timing runs neither the simulations"),
], ids=["sim-only", "timing"])
def test_run_sh_rejects_power_up_alongside_modes_that_never_synthesize(args, complaint):
    """--power-up seeds the netlist's flops, so it needs the synthesis --sim-only
    skips and conflicts with --timing; both are refused before a bench runs, and
    the --sim-only message names --gate-level because the mode implies it."""
    done = subprocess.run([str(AES_RUN), *args], capture_output=True, text=True)
    assert done.returncode == 2, done.stdout
    assert complaint in done.stderr


def test_run_sh_declares_the_control_against_the_rtl_it_mutates():
    """AC3: the paired control names a define that really guards a zeroize assignment."""
    text = AES_RUN.read_text()
    define, testcase, what, _ = shlex.split(
        re.search(r"^POWER_UP_NEGCTL=\((.*)\)$", text, re.M).group(1))
    assert testcase in core_config("aes")[0].split()
    rtl = (REPO / "rtl/aes/aes_core.v").read_text()
    guarded = re.search(rf"`ifndef {define}\n\s+(\w+)\s+<= [^;]+;\n`endif", rtl)
    assert guarded, f"{define} must guard exactly one assignment"
    register = guarded.group(1)
    zeroize_branch = rtl[rtl.index("if (zeroize) begin"):rtl.index("end else begin", rtl.index("if (zeroize) begin"))]
    assert guarded.group(0) in zeroize_branch, "the guarded assignment is a zeroize clear"
    assert register in what, "the control's description names the register"
    seeds = re.search(r'^POWER_UP_SEEDS="(.*)"$', text, re.M).group(1).split()
    assert seeds and all(s.isdigit() for s in seeds) and len(set(seeds)) == len(seeds)
    assert re.search(r'^POWER_UP_CLOCK="clk"$', text, re.M), "aes_core has one clock, clk"


def test_bench_seeds_only_when_klt_passes_a_seed_and_asserts_the_control_s_pattern():
    """The bench's power-up path keys on klt's own plusarg; its assertion prefix is
    the one string the control's judge accepts as startup evidence."""
    bench = (REPO / "verification/rtl/aes/test_aes_core.py").read_text()
    assert 'SEED_PLUSARG = "klt_init_seed"' in bench and "cocotb.plusargs.get(SEED_PLUSARG)" in bench
    assert f'STARTUP_ASSERT = "{STARTUP.strip()}"' in bench
    body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    assert "'startup zeroize: [^&]*'" in body, "the control's evidence grep is the bench's assertion prefix"
    seeded = body.split("core_flow_negctl_seeded")[1].split("else")[0]
    assert "first failing vector" not in seeded, \
        "the seeded judge must not accept the ordinary vector-failure pattern"


def test_the_ordinary_idle_sequence_is_untouched_by_the_power_up_path():
    """The RTL, plain gate-level and their controls keep the bench they were recorded with."""
    bench = (REPO / "verification/rtl/aes/test_aes_core.py").read_text()
    idle = re.search(r"async def idle\(self\):(.*?)\n    async def power_up", bench, re.S).group(1)
    assert "await FallingEdge(d.clk)\n        d.zeroize.value = 1\n        await RisingEdge(d.clk)" in idle
    test = re.search(r"async def test_aes_core\(dut\):(.*?)\n    first_fail", bench, re.S).group(1)
    assert "if seed is None:\n        await bench.idle()\n    else:\n        await bench.power_up(seed)" in test


# --- the seeded control's judge -----------------------------------------------

def _digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _with_netlist_path_reader(tmp_path):
    """A copy of netlist_path.py in the scratch repo root, where the judge imports
    the shared reader from the way a real run imports it from REPO_ROOT."""
    (tmp_path / "flow" / "common").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(CORE_FLOW.parent / "netlist_path.py",
                    tmp_path / "flow" / "common" / "netlist_path.py")


def _seeded_control(tmp_path, outcomes, *, ran=None, listed=None, synth_netlist=True):
    """What klt leaves for a seeded control: `outcomes` is {seed: (status, text)}
    for each seed's results XML; `ran` overrides the seeds the report echoes and
    `listed` the run entries it carries. Returns the judge's completed process."""
    _with_netlist_path_reader(tmp_path)
    out = tmp_path / "build"
    (out / "gate-negctl").mkdir(parents=True)
    runs = []
    for seed, (status, text) in outcomes.items():
        xml = out / "gate-negctl" / f"results_icarus_init_seed{seed}.xml"
        xml.write_text(f'<testcase><failure message="{text}&#10;assert ..." '
                       f'type="AssertionError">Traceback</failure></testcase>' if status == "fail"
                       else '<testcase/>')
        runs.append({"seed": seed, "status": status,
                     "results_xml": {"path": str(xml.relative_to(tmp_path)), "scope": "repo",
                                     "sha256": _digest(xml)}})
    env = {"mode": "random", "seeds": ran or sorted(outcomes), "clock": "clk",
           "state_elements": 559, "d_nets": 559, "runs": listed if listed is not None else runs}
    report = out / "powerup-negctl.json"
    report.write_text(json.dumps({"status": "fail", "environment": {"initial_state": env}}))
    if synth_netlist:
        (tmp_path / "nl.v").write_text(
            "  sky130_fd_sc_hd__dfxtp_1 _1_ (\n    .CLK(clk)\n  );\n"
            "  sky130_fd_sc_hd__edfxtp_1 _2_ (\n    .CLK(clk)\n  );\n" * 2)
    (out / "synth.json").write_text(json.dumps({
        "netlist_sha256": "b" * 64,
        "netlist_path": {"path": "nl.v" if synth_netlist else "gone.v", "scope": "repo"}}))
    verdict = out / "verdict.json"
    done = subprocess.run(
        ["bash", "-eu", "-c", 'NAME=aes; source "$1"; REPO_ROOT="$2"; '
         'POWER_UP_SEEDS="$3"; python3 -c "${_POWER_UP_NEGCTL_PY}" "$4" "$5" "$3" '
         '"startup zeroize: [^&]*" "$6" "omits the rk_q zeroize assignment" '
         '"AES_NEG_PWRUP" "$2"',
         "bash", str(CORE_FLOW), str(tmp_path), " ".join(str(s) for s in sorted(outcomes)),
         str(report), str(out / "synth.json"), str(verdict)],
        capture_output=True, text=True)
    return done, verdict, out / "gate-negctl"


def test_judge_counts_a_failing_seed_whose_own_xml_names_the_startup_assertion(tmp_path):
    done, verdict, _ = _seeded_control(tmp_path, {
        1: ("fail", STARTUP + "rk_q=0x3f (expected 0)"),
        2: ("fail", STARTUP + "rk_q = 128 unknown bits (expected 0)"),
        3: ("fail", STARTUP + "state_q=0x11 (expected 0); rk_q=0x22 (expected 0)"),
    })
    assert done.returncode == 0, done.stderr
    assert json.loads(verdict.read_text()) == {
        "define": "AES_NEG_PWRUP", "mutation": "omits the rk_q zeroize assignment",
        "mode": "random", "seeds": [1, 2, 3], "clock": "clk",
        "state_elements": 559, "d_nets": 559, "netlist_sha256": "b" * 64,
        "detecting": [{"seed": 1, "assertion": STARTUP + "rk_q=0x3f (expected 0)"},
                      {"seed": 2, "assertion": STARTUP + "rk_q = 128 unknown bits (expected 0)"},
                      {"seed": 3, "assertion": STARTUP + "state_q=0x11 (expected 0); rk_q=0x22 (expected 0)"}],
        "not_detecting": [], "failed_elsewhere": [],
        "enable_flops": 2, "plain_flops": 2, "status": "caught"}
    assert "caught: seed 1: " + STARTUP + "rk_q=0x3f (expected 0)" in done.stdout


def test_judge_reports_seeds_that_pass_or_fail_later_without_counting_them(tmp_path):
    """AC3 asks for at least one seed; the record still has to name the others."""
    done, verdict, _ = _seeded_control(tmp_path, {
        1: ("fail", STARTUP + "rk_q=0x3f (expected 0)"),
        2: ("fail", VECTORS + "zeroize mid-block (decrypt=False): registers (0, 5, 0)"),
        3: ("pass", ""),
    })
    assert done.returncode == 0, done.stderr
    v = json.loads(verdict.read_text())
    assert [h["seed"] for h in v["detecting"]] == [1]
    assert v["not_detecting"] == [3] and v["failed_elsewhere"] == [2]


def test_judge_refuses_a_later_vector_failure_alone(tmp_path):
    """The mid-block scrub check trips over an omitted clear too; that is not the startup check."""
    done, verdict, _ = _seeded_control(tmp_path, {
        1: ("fail", VECTORS + "zeroize mid-block (decrypt=False): registers (0, 5, 0)"),
        2: ("pass", ""),
    })
    assert done.returncode != 0
    assert "seed(s) [1] failed but named no" in done.stderr
    assert "a later vector failure is not the startup check" in done.stderr
    assert json.loads(verdict.read_text())["status"] == "missed"


def test_judge_refuses_when_no_seed_fails(tmp_path):
    done, _, _ = _seeded_control(tmp_path, {1: ("pass", ""), 2: ("pass", "")})
    assert done.returncode != 0 and "every seed passed the startup check" in done.stderr


def test_judge_refuses_a_missing_results_xml(tmp_path):
    """A leftover file must never stand in for a seed this run never produced."""
    outcomes = {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)"), 2: ("fail", STARTUP + "rk_q=0x1 (expected 0)")}
    _, _, negctl = _seeded_control(tmp_path, outcomes)
    (negctl / "results_icarus_init_seed2.xml").unlink()
    done, _, _ = _rerun_judge(tmp_path, outcomes)
    assert done.returncode != 0 and "seed 2: results XML" in done.stderr and "is missing" in done.stderr


def test_judge_refuses_a_results_xml_that_is_not_the_one_klt_hashed(tmp_path):
    """Stale or edited evidence: the hash in the report is klt's, taken after that seed's run."""
    outcomes = {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)")}
    _seeded_control(tmp_path, outcomes)
    stale = tmp_path / "build" / "gate-negctl" / "results_icarus_init_seed1.xml"
    stale.write_text('<testcase><failure message="startup zeroize: rk_q=0x9 (expected 0)"/></testcase>')
    done, _, _ = _rerun_judge(tmp_path, outcomes)
    assert done.returncode != 0
    assert "hashes sha256:" in done.stderr and "not this run's evidence" in done.stderr


def _rerun_judge(tmp_path, outcomes):
    _with_netlist_path_reader(tmp_path)
    out = tmp_path / "build"
    return (subprocess.run(
        ["bash", "-eu", "-c", 'NAME=aes; source "$1"; REPO_ROOT="$2"; '
         'python3 -c "${_POWER_UP_NEGCTL_PY}" "$4" "$5" "$3" "startup zeroize: [^&]*" "$6" '
         '"omits the rk_q zeroize assignment" "AES_NEG_PWRUP" "$2"',
         "bash", str(CORE_FLOW), str(tmp_path), " ".join(str(s) for s in sorted(outcomes)),
         str(out / "powerup-negctl.json"), str(out / "synth.json"), str(out / "verdict.json")],
        capture_output=True, text=True), None, None)


def test_judge_refuses_a_report_that_was_never_seeded(tmp_path):
    """An elaboration error leaves no seeded run; klt's non-zero exit alone is not evidence."""
    _with_netlist_path_reader(tmp_path)
    out = tmp_path / "build"
    out.mkdir()
    (out / "report.json").write_text(json.dumps({"status": "error"}))
    (out / "synth.json").write_text(json.dumps({"netlist_sha256": "b" * 64, "netlist_path": "nl.v"}))
    (tmp_path / "nl.v").write_text("module m; endmodule\n")
    done = subprocess.run(
        ["bash", "-eu", "-c", 'NAME=aes; source "$1"; python3 -c "${_POWER_UP_NEGCTL_PY}" '
         '"$2" "$3" "1 2" "startup zeroize: [^&]*" "$4" "a corrupted clear" "AES_NEG_PWRUP" "$5"',
         "bash", str(CORE_FLOW), str(out / "report.json"), str(out / "synth.json"),
         str(out / "verdict.json"), str(tmp_path)], capture_output=True, text=True)
    assert done.returncode != 0
    assert "carries no environment.initial_state -- the seeded control never ran" in done.stderr
    assert not (out / "verdict.json").exists()


@pytest.mark.parametrize("kwargs, complaint", [
    ({"ran": [1, 2, 9]}, "ran seeds [1, 2, 9] with run entries [1, 2], not the requested [1, 2]"),
    ({"listed": [{"seed": 1, "status": "fail", "results_xml": {}}]}, "run entries [1], not the requested [1, 2]"),
], ids=["other-seeds", "truncated-runs"])
def test_judge_refuses_a_run_that_did_not_execute_the_requested_seeds(tmp_path, kwargs, complaint):
    outcomes = {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)"), 2: ("fail", STARTUP + "rk_q=0x1 (expected 0)")}
    done, _, _ = _seeded_control(tmp_path, outcomes, **kwargs)
    assert done.returncode != 0 and complaint in done.stderr


def test_judge_refuses_a_results_xml_outside_the_repo(tmp_path):
    outcomes = {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)")}
    _seeded_control(tmp_path, outcomes)
    report = tmp_path / "build" / "powerup-negctl.json"
    doc = json.loads(report.read_text())
    doc["environment"]["initial_state"]["runs"][0]["results_xml"] = {"path": None, "scope": "external"}
    report.write_text(json.dumps(doc))
    done, _, _ = _rerun_judge(tmp_path, outcomes)
    assert done.returncode != 0 and "is not inside the repo" in done.stderr


def test_judge_refuses_when_the_control_netlist_is_gone(tmp_path):
    done, _, _ = _seeded_control(tmp_path, {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)")},
                                 synth_netlist=False)
    assert done.returncode != 0 and "is not a repo-relative file" in done.stderr


@pytest.mark.parametrize("bad", [{"path": "nl.v", "scope": "other"},
                                 {"path": "", "scope": "repo"},
                                 {"scope": "repo"}],
                         ids=["other-scope", "empty-path", "no-path"])
def test_judge_refuses_an_envelope_the_shared_reader_refuses(tmp_path, bad):
    """Issue #398: the judge reads the control's netlist path through
    flow/common/netlist_path.py like every other reader, so it refuses the
    envelopes they refuse, in the reader's words behind its own prefix."""
    outcomes = {1: ("fail", STARTUP + "rk_q=0x3f (expected 0)")}
    _, verdict, _ = _seeded_control(tmp_path, outcomes)
    verdict.unlink()
    (tmp_path / "build" / "synth.json").write_text(
        json.dumps({"netlist_sha256": "b" * 64, "netlist_path": bad}))
    done, _, _ = _rerun_judge(tmp_path, outcomes)
    assert done.returncode != 0
    assert ("gate-level negative control: a netlist that omits the rk_q zeroize assignment: "
            "synthesis netlist_path is not repo-relative: " + json.dumps(bad)) in done.stderr
    assert not verdict.exists(), "an envelope the reader refuses must leave no verdict"


# --- the seeded positive run's summary ----------------------------------------

def _powerup(tmp_path, seeds=(1, 2), *, ran=None, listed=None, statuses=None, xml=True):
    """What klt leaves for a seeded positive run, under a scratch repo that holds
    a copy of netlist_path.py so the summary can be run against it."""
    (tmp_path / "flow" / "common").mkdir(parents=True)
    shutil.copyfile(CORE_FLOW.parent / "netlist_path.py", tmp_path / "flow" / "common" / "netlist_path.py")
    out = tmp_path / "build"
    klt_dir = out / "power-up-test_aes_core" / ".klt" / "functional-verification"
    klt_dir.mkdir(parents=True)
    (out / "power-up-testcases.txt").write_text("test_aes_core\n")
    runs, tests = [], []
    for seed in seeds:
        status = (statuses or {}).get(seed, "pass")
        log = klt_dir / f"test_icarus_init_seed{seed}.log"
        log.write_text(f"… POWER-UP seed={seed} zeroize_at=50.0ns checked_at=70.0ns "
                       f"state_q=0x{seed:02x} rk_q=0X{'f' * 32} rnd_q=0x1 phase_q=0x2 done_q=0x1\n")
        envelope = {"path": None, "scope": "external", "sha256": None}
        if xml:
            results = klt_dir / f"results_icarus_init_seed{seed}.xml"
            results.write_text('<testcase name="test_aes_core"/>')
            envelope = {"path": str(results.relative_to(tmp_path)), "scope": "repo", "sha256": _digest(results)}
        runs.append({"seed": seed, "status": status, "results_xml": envelope})
        tests.append({"name": "test_aes_core", "status": status, "sim_time_ns": 74850.0 * seed,
                      "initial_state_seed": seed})
    (out / "power-up-test_aes_core.json").write_text(json.dumps({
        "status": "pass" if all(t["status"] == "pass" for t in tests) else "fail",
        "passed_count": len(tests), "failed_count": 0, "test_count": len(tests), "tests": tests,
        "environment": {"initial_state": {
            "mode": "random", "seeds": ran or list(seeds), "clock": "clk",
            "state_elements": 559, "d_nets": 559, "runs": listed if listed is not None else runs}}}))
    (out / "power-up-test_aes_core" / "request.json").write_text(json.dumps({
        "sources": ["a/primitives.v", "a/sky130_fd_sc_hd.v", str(tmp_path / "nl.v")],
        "options": {"defines": {"FUNCTIONAL": None, "UNIT_DELAY": "#1"},
                    "initial_state": {"mode": "random", "seeds": list(seeds), "clock": "clk",
                                      "netlist": str(tmp_path / "nl.v")}}}))
    (out / "synth.json").write_text(json.dumps({
        "netlist_path": "nl.v", "netlist_sha256": "f" * 64, "instance_count": 30204}))
    done = subprocess.run(
        ["bash", "-eu", "-c",
         'NAME=aes; source "$1"; REPO_ROOT="$2"; OUT="$2/build"; POWER_UP_SEEDS="$3"; '
         'GATE_EXCLUDED=""; core_flow_powerup_summary',
         "bash", str(CORE_FLOW), str(tmp_path), " ".join(str(s) for s in seeds)], capture_output=True, text=True)
    return done, out / "power-up.json"


def test_summary_reads_the_seeds_and_the_power_up_states_back_from_klt(tmp_path):
    done, summary = _powerup(tmp_path)
    assert done.returncode == 0, done.stderr
    doc = json.loads(summary.read_text())
    assert (doc["mode"], doc["seeds"], doc["clock"]) == ("random", [1, 2], "clk")
    assert (doc["state_elements"], doc["d_nets"], doc["status"]) == (559, 559, "pass")
    assert (doc["netlist_sha256"], doc["sdf"], doc["defines"]) == ("f" * 64, None, {"FUNCTIONAL": None, "UNIT_DELAY": "#1"})
    assert doc["cell_models"] == ["a/primitives.v", "a/sky130_fd_sc_hd.v"]
    case = doc["testcases"]["test_aes_core"]
    assert [t["initial_state_seed"] for t in case["tests"]] == [1, 2]
    assert [r["seed"] for r in case["runs"]] == [1, 2]
    assert case["runs"][0]["power_up"] == (
        "zeroize_at=50.0ns checked_at=70.0ns state_q=0x01 rk_q=0Xffffffffffffffffffffffffffffffff rnd_q=0x1 phase_q=0x2 done_q=0x1")
    assert case["runs"][1]["results_xml"]["sha256"] == _digest(
        tmp_path / case["runs"][1]["results_xml"]["path"])
    assert "seeds [1, 2], clock clk, 559 state elements, 559 independent D nets" in done.stdout


def test_summary_marks_a_failed_seed_and_fails_the_run(tmp_path):
    _, summary = _powerup(tmp_path, statuses={2: "fail"})
    doc = json.loads(summary.read_text())
    assert doc["status"] == "fail"
    assert [r["status"] for r in doc["testcases"]["test_aes_core"]["runs"]] == ["pass", "fail"]


@pytest.mark.parametrize("kwargs, complaint", [
    ({"ran": [1, 2, 3]}, "ran seeds [1, 2, 3] with run entries [1, 2], not the requested [1, 2]"),
    ({"listed": [{"seed": 1, "status": "pass", "results_xml": {}}]}, "run entries [1], not the requested [1, 2]"),
], ids=["other-seeds", "truncated-runs"])
def test_summary_refuses_a_run_that_did_not_execute_the_requested_seeds(tmp_path, kwargs, complaint):
    done, summary = _powerup(tmp_path, **kwargs)
    assert done.returncode != 0 and complaint in done.stderr
    assert not summary.exists()


def test_summary_refuses_a_testcase_klt_did_not_seed(tmp_path):
    _, _ = _powerup(tmp_path)
    report = tmp_path / "build" / "power-up-test_aes_core.json"
    doc = json.loads(report.read_text())
    del doc["environment"]["initial_state"]
    report.write_text(json.dumps(doc))
    done, _ = _powerup_rerun(tmp_path)
    assert done.returncode != 0
    assert "carries no environment.initial_state -- that testcase was not seeded" in done.stderr


def _powerup_rerun(tmp_path):
    out = tmp_path / "build"
    done = subprocess.run(
        ["bash", "-eu", "-c",
         'NAME=aes; source "$1"; REPO_ROOT="$2"; OUT="$2/build"; POWER_UP_SEEDS="1 2"; '
         'GATE_EXCLUDED=""; core_flow_powerup_summary',
         "bash", str(CORE_FLOW), str(tmp_path)], capture_output=True, text=True)
    return done, out / "power-up.json"


def test_summary_refuses_a_results_xml_outside_the_repo(tmp_path):
    done, _ = _powerup(tmp_path, xml=False)
    assert done.returncode != 0 and "is not inside the repo" in done.stderr


def test_seeded_evidence_is_cleared_before_any_run_and_the_control_precedes_the_verdict():
    """Ordinary runs must not inherit a seeded run's files; a power-up record must
    carry its own control's verdict, so the control runs before the verdict."""
    body = re.search(r"^core_flow_finish\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    cleared = ('rm -f "${OUT}/gate.json" "${OUT}/power-up.json" \\\n'
               '    "${OUT}/powerup-negctl-verdict.json"\n')
    assert cleared in body, "power-up.json and the control's verdict are cleared with gate.json"
    clear = body.index(cleared)
    assert clear < body.index("core_flow_synth"), "cleared before anything is synthesized"
    order = re.search(r"core_flow_gate\n\s*fi\n\s*if \[ \"\$\{POWER_UP:-0\}\" = 1 \]; then\n\s*core_flow_powerup\n"
                      r"(?:.*\n)*?\s*core_flow_powerup_negctl \"\$\{POWER_UP_NEGCTL\[@\]\}\"\n\s*fi\n"
                      r"\s*core_flow_verdict", body)
    assert order, "seeded runs, then the paired control, then the verdict"
    assert 'if [ "${#POWER_UP_NEGCTL[@]}" -ne 4 ]' in body


def test_power_up_without_a_declared_control_refuses_before_klt_runs(tmp_path):
    """A power-up flow whose core declared no control must say so, not run uncontrolled."""
    out = tmp_path / "build"
    out.mkdir()
    done = subprocess.run(
        ["bash", "-ec", 'NAME=aes; source "$1"; OUT="$2"; GATE_LEVEL=0; POWER_UP=1; klt() { exit 99; }; '
         'core_flow_synth() { :; }; core_flow_verdict() { exit 98; }; core_flow_powerup() { :; }; '
         'core_flow_finish 0 0', "bash", str(CORE_FLOW), str(out)], capture_output=True, text=True)
    assert done.returncode == 2, done.stdout
    assert "POWER_UP_NEGCTL is not <define> <testcase> <what is omitted> <noun>" in done.stderr


def test_paired_control_runs_in_a_subshell_so_the_flow_continues():
    body = re.search(r"^core_flow_powerup_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    assert re.search(r"^\s*\( core_flow_gate_negctl \"\$\{1\}\" \"\$\{2\}\" \"\$\{3\}\" \"\$\{4\}\" powerup-negctl \)$", body, re.M)


def test_the_control_verdict_is_not_written_over_the_control_report():
    """The judge hashes each seed's XML against the control's klt report; a verdict
    file written onto that report would destroy the evidence it was judged on."""
    body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    seeded = body.split("core_flow_negctl_seeded")[1].split("else")[0]
    assert seeded.startswith(' request.json "${OUT}/${where}.json" "${OUT}/${where}-synth.json"'), \
        "the klt report is ${OUT}/<where>.json"
    assert '"${OUT}/powerup-negctl-verdict.json"' in seeded, "the verdict is a different file"


# --- review of #371: control selection, per-seed evidence, register aliases ---

def _gate_negctl_driver(tmp_path, *, where=None, seeds="1 2"):
    """Run core_flow_gate_negctl with POWER_UP_SEEDS exported the way aes's run.sh
    always does, the renderer and judges stubbed to print what they were given."""
    (tmp_path / "synth-request.json").write_text(json.dumps({"sources": ["part.v"]}))
    (tmp_path / "part.v").touch()
    out = tmp_path / "build"
    out.mkdir(exist_ok=True)
    done = subprocess.run(["bash", "-ec", '''
        NAME=core; source "$1"; HERE="$2"; OUT="$3"
        POWER_UP_SEEDS="$4"; POWER_UP_CLOCK=clk
        klt() { :; }
        _json_line() { :; }
        core_flow_gate_render() { echo "render seeds=[${5:-}] clock=[${6:-}]"; }
        core_flow_negctl_one() { echo "judge ordinary"; }
        core_flow_negctl_seeded() { echo "judge seeded"; }
        core_flow_gate_negctl DEFN testcase corrupt vector "${@:5}"
    ''', "bash", str(CORE_FLOW), str(tmp_path), str(out), seeds, *([where] if where else [])],
        capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_the_s_box_control_stays_unseeded_although_the_driver_declares_seeds(tmp_path):
    """--gate-level --negative-control takes the default scratch; POWER_UP_SEEDS is
    set on every run.sh invocation and must not turn it into the seeded control."""
    out = _gate_negctl_driver(tmp_path)
    assert "render seeds=[] clock=[]" in out and "judge ordinary" in out
    assert "judge seeded" not in out


def test_the_power_up_control_is_seeded(tmp_path):
    out = _gate_negctl_driver(tmp_path, where="powerup-negctl")
    assert "render seeds=[1 2] clock=[clk]" in out and "judge seeded" in out
    assert "judge ordinary" not in out


@pytest.mark.parametrize("breakage", ["no-log", "no-line"])
def test_summary_refuses_a_seed_whose_sampled_state_was_not_logged(tmp_path, breakage):
    _powerup(tmp_path)
    log = tmp_path / "build/power-up-test_aes_core/.klt/functional-verification/test_icarus_init_seed2.log"
    if breakage == "no-log":
        log.unlink()
    else:
        log.write_text("no sampled state here\n")
    done, _ = _powerup_rerun(tmp_path)
    assert done.returncode != 0
    assert "seed 2" in done.stderr and "was not read" in done.stderr


def _aes_maker():
    import importlib.util
    spec = importlib.util.spec_from_file_location("aes_make_record", REPO / "verification/rtl/aes/make_record.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _powerup_doc(power_up_by_seed):
    runs = [{"seed": s, "status": "pass", "power_up": line} for s, line in power_up_by_seed.items()]
    return {"testcases": {"test_aes_core": {"runs": runs, "passed_count": 1, "test_count": 1}},
            "netlist_sha256": "f" * 64, "mode": "random", "seeds": list(power_up_by_seed), "clock": "clk",
            "state_elements": 559, "d_nets": 559, "sdf": None}


_CONTROL = {"detecting": [], "not_detecting": [], "failed_elsewhere": [], "netlist_sha256": "e" * 64,
            "define": "AES_NEG_PWRUP", "mutation": "omits rk_q", "seeds": [1], "state_elements": 559,
            "d_nets": 559, "enable_flops": 1, "plain_flops": 1}


def test_record_writer_reads_the_netlist_alias_fields_the_bench_emits(tmp_path):
    """A netlist that drops phase_q/done_q makes the bench log the busy/done aliases;
    its field names must survive the record writer's whitespace parse."""
    sys.path.insert(0, str(REPO / "verification/rtl/aes"))
    bench_src = (REPO / "verification/rtl/aes/test_aes_core.py").read_text()
    assert 'f"{name}_as_{alias}"' in bench_src
    line = ("zeroize_at=50.0ns checked_at=70.0ns state_q=0x0 rk_q=0x0 rnd_q=0x0 "
            "phase_q_as_busy=0x0 done_q_as_done=0x0")
    text = _aes_maker().powerup_bullets(_powerup_doc({1: line}), _CONTROL)
    assert "phase_q_as_busy=0x0" in text and "done_q_as_done=0x0" in text


@pytest.mark.parametrize("line, complaint", [
    ("", "no zeroize_at, checked_at"),
    ("zeroize_at=50.0ns state_q=0x0", "no checked_at"),
    ("zeroize_at=50.0ns checked_at=70.0ns phase_q (as busy)=0x0", "unparseable"),
])
def test_record_writer_refuses_a_seed_without_its_zeroize_edge(line, complaint):
    with pytest.raises(SystemExit, match=complaint) as err:
        _aes_maker().powerup_bullets(_powerup_doc({1: line}), _CONTROL)
    assert "seed 1" in str(err.value)

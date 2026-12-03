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
import re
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
            *, models: Path | None = None):
    if models is None:
        models = tmp_path / "models"
        models.mkdir(exist_ok=True)
        for name in ("primitives.v", "sky130_fd_sc_hd.v"):
            (models / name).write_text("// model\n")
    out = tmp_path / "gate" / "request.json"
    done = subprocess.run(
        ["bash", "-eu", "-c",
         'NAME=aes; source "$1"; HERE="$2"; CELL_MODEL_DIR="$3"; '
         'core_flow_gate_render "$4" "$5" "$6" "$7"',
         "bash", str(CORE_FLOW), str(tmp_path), str(models),
         str(base_request), str(report), str(out), testcase],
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

@pytest.mark.parametrize("core", ["aes", "sha256"])
@pytest.mark.parametrize("args", [["--sim-only", "--gate-level"],
                                  ["--sim-only", "--record"]])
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
    (pinned 0.8.0), so the gate-level control must run from ${OUT}/gate-negctl
    and judge the helper's CWD-default evidence path. A carried-over absolute
    path greps a file klt never wrote, the control fails closed, and AC3 cannot
    pass -- which is exactly what carrying the pre-#175 evidence argument across
    the #175 merge did."""
    body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    cd = re.search(r'^\s*cd "\$\{OUT\}/gate-negctl"$', body, re.M)
    call = re.search(r"core_flow_negctl_one (.*?)(?=\n\s*exit 0)", body, re.S)
    assert cd and call, "the control must judge via core_flow_negctl_one from ${OUT}/gate-negctl"
    assert cd.start() < call.start(), "the cd comes before the helper call"
    assert "results_icarus.xml" not in call.group(1), \
        "no evidence argument: the helper's CWD default names where klt writes"
    assert "request.json" in call.group(1), "a relative base request, resolved by the cd"


def test_gate_and_gate_negctl_derive_requests_from_sim_request():
    """Both gate-level paths derive from sim-request.json into their per-run destinations."""
    gate_body = re.search(r"^core_flow_gate\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    negctl_body = re.search(r"^core_flow_gate_negctl\(\) \{.*?^\}", TEXT, re.S | re.M).group(0)
    assert "sim-gate-request.json.in" not in TEXT
    assert re.search(
        r'core_flow_gate_render "\$\{HERE\}/sim-request\.json" "\$\{OUT\}/synth\.json"\s*\\\s*"\$\{req\}" "\$\{tc\}"',
        gate_body,
    )
    assert 'req="${OUT}/gate-${tc}/request.json"' in gate_body
    assert re.search(
        r'core_flow_gate_render "\$\{HERE\}/sim-request\.json"\s*\\\s*"\$\{OUT\}/gate-negctl-synth\.json" "\$\{OUT\}/gate-negctl/request\.json" "\$\{2\}"',
        negctl_body,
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

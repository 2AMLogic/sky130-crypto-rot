"""The bus-level P-1 record's EXPECT judge and setup pins (issue #488).

verification/formal/bus_isolation is local-only (pinned sby and z3), so CI
exercises what it can without a solver: the verdict rule, the task list, the
two-copy setup's one data assumption and exception, and the latest record.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
HERE = REPO / "verification/formal/bus_isolation"


@pytest.fixture(scope="module")
def gen():
    spec = importlib.util.spec_from_file_location("bus_isolation_make_record", HERE / "make_record.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _row(task, status, mode, failed=(), trace=False, reached=0):
    return {"task": task, "status": status, "mode": mode, "depth": 10, "failed": list(failed),
            "trace": trace, "reached": {f"c{i}": 1 for i in range(reached)}}


def test_sby_task_list_is_the_expect_table(gen):
    text = (HERE / "p1.sby").read_text()
    tasks = [ln.split()[0] for ln in
             text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    assert sorted(tasks) == sorted(gen.EXPECT)


def test_runner_isolates_tasks_and_reports_a_crash(tmp_path):
    # Run the real script in a scratch tree, stubbing staging and the solvers.
    runner = tmp_path / "verification/formal/bus_isolation/run.sh"
    runner.parent.mkdir(parents=True)
    shutil.copy2(HERE / "run.sh", runner)
    tools = tmp_path / ".venv/bin"
    tools.mkdir(parents=True)
    for name in ("yosys", "yosys-smtbmc", "z3"):
        (tools / name).symlink_to("/bin/true")
    (tools / "python3").write_text("""#!/bin/sh
if [ "$2" = --stage ]; then mkdir -p "$3"; fi
""")
    (tools / "sby").write_text("""#!/bin/sh
if [ "$3" = --dumptasks ]; then
    echo read_only
    echo cover
    exit 0
fi
if [ "$2" != -d ] || [ "$3" != "p1_$5" ]; then exit 1; fi
if [ "$5" = cover ]; then
    echo "disk I/O error" >&2
    exit 1
fi
echo "DONE (FAIL, rc=2)"
exit 2
""")
    for name in ("python3", "sby"):
        (tools / name).chmod(0o755)

    result = subprocess.run([runner], capture_output=True, text=True)
    assert result.returncode == 1
    assert "DONE (FAIL, rc=2)" in result.stdout
    assert "cover: sby did not finish (exit 1)" in result.stderr
    assert "read_only: sby did not finish" not in result.stderr
    log = tmp_path / "flow/build/formal/bus_isolation/cover.out"
    assert str(log) in result.stderr
    assert "disk I/O error" in log.read_text()


def test_the_verdict_refuses_weaker_runs(gen):
    assert gen.judge(_row("p1", "PASS", "prove"), 0) is None
    assert "mode prove" in gen.judge(_row("p1", "PASS", "bmc"), 0)
    assert "expected PASS" in gen.judge(_row("p1", "UNKNOWN", "prove"), 0)
    assert gen.judge(_row("cover", "PASS", "cover", reached=7), 7) is None
    assert "reached 6 of 7" in gen.judge(_row("cover", "PASS", "cover", reached=6), 7)


def test_every_cover_statement_belongs_to_a_cover_task(gen):
    total = len(re.findall(r"\bcov_\w+:\s*cover", (HERE / "miter.v").read_text()))
    assert gen.covers("cover") > 0 and gen.covers("cover_root") > 0
    assert gen.covers("cover") + gen.covers("cover_root") == total


def test_a_planted_leak_must_fail_on_the_bus_assertion(gen):
    assert gen.judge(_row("neg_leak_status", "FAIL", "bmc", ["p1_dat"], True), 0) is None
    assert "expected FAIL" in gen.judge(_row("neg_leak_status", "PASS", "bmc"), 0)
    for name in ("p1_state", "p1_dat_extra"):
        wrong = _row("neg_leak_status", "FAIL", "bmc", [name], True)
        assert gen.judge(wrong, 0) == f"failed on {[name]}, not only on p1_dat"
    assert "no counterexample" in gen.judge(_row("neg_leak_status", "FAIL", "bmc"), 0)


def test_only_key_load_data_may_differ(gen):
    miter = (HERE / "miter.v").read_text()
    assert "(adr_i == 16'h004c) & a_ack" in miter
    assert "assume (f_key_word || dat_i_a == dat_i_b)" in miter
    # the only other assumptions outside the directed witness are the reset and
    # the handshake ties
    assert miter.split("`ifndef P1_WITNESS")[0].count("assume (") == 4


def test_drbg_err_is_equal_only_with_done(gen):
    miter = (HERE / "miter.v").read_text()
    assert "assume (!a_drbg[2] || a_drbg[1:0] == b_drbg[1:0])" in miter
    assert "u_drbg.err" not in gen.ties()


def test_the_read_only_requirement_stays_executable(gen):
    miter = (HERE / "miter.v").read_text()
    assert "p1_dat:   assert (f_win_read || a_dat == b_dat);" in miter
    assert gen.EXPECT["read_only"][:3] == ("FAIL", "bmc", ("p1_dat",))


def test_the_load_cover_needs_a_committed_valid_slot(gen):
    miter = (HERE / "miter.v").read_text()
    assert "if (f_commit) begin f_load[f_dst] <= 1'b1;" in miter
    assert "cover (|(f_load & f_valid & f_diff));" in miter


def test_the_exception_is_dat_o_only(gen):
    miter = (HERE / "miter.v").read_text()
    assert "p1_dat:   assert (f_win_read || f_win_idle || a_dat == b_dat);" in miter
    for name in ("ack", "err", "irq"):
        assert f"p1_{name}:   assert (a_{name} == b_{name});" in miter


def test_latest_record_reports_every_task_and_no_netlist_claim(gen):
    records = REPO / "verification/records" / gen.EXPERIMENT / "records"
    latest = max(records.glob("*.md")).read_text()
    assert sorted(re.findall(r"^\| `(\w+)` \|", latest, re.M)) == sorted(gen.EXPECT)
    assert "not a netlist proof" in latest
    for name in gen.ties():
        assert f"`{name}`" in latest


def _stage_gen():
    spec = importlib.util.spec_from_file_location("bus_isolation_gen", HERE / "gen.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_engine_controls_are_read_from_the_instance_connections(tmp_path):
    g = _stage_gen()
    g.stage(tmp_path)
    pin = "drbg_ctrl_wr & (drbg_cmd == 2'd3) & ~drbg_reject"
    assert f"wire [0:0] f_u_drbg_req_gen = {pin};" in (tmp_path / "top_f.v").read_text()
    # a rewired pin changes what is compared, with no second copy to edit
    assert (f"wire [0:0] f_u_drbg_req_gen = {pin} | f_slots[0];"
            in (tmp_path / "top_drbgpin.v").read_text())
    top = (REPO / "rtl/crypto_rot_top.v").read_text()
    with pytest.raises(SystemExit, match="unclassified"):
        g.top_copy(top.replace(".gen_bits(drbg_genb),", ""))


def test_ties_are_assumed_only_over_the_proven_interval():
    miter, tie = (HERE / "miter.v").read_text(), (HERE / "tie.v").read_text()
    assert "connect -set" not in (HERE / "p1.sby").read_text()
    assert "always @* if (f_on) assume (a_hs == b_hs);" in miter
    assert tie.count("always @* if (f_on) assume (hs_a == hs_b);") == 2
    assert "p1_reset: assert (&a_rst && &b_rst);" in miter

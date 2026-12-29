"""The bus-level P-1 record's EXPECT judge and setup pins (issue #488).

verification/formal/bus_isolation is local-only (pinned sby and z3), so CI
exercises what it can without a solver: the verdict rule, the task list, the
two-copy setup's one data assumption and exception, and the latest record.
"""

from __future__ import annotations

import importlib.util
import re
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
    assert "p1_state" in gen.judge(_row("neg_leak_status", "FAIL", "bmc", ["p1_state"], True), 0)
    assert "no counterexample" in gen.judge(_row("neg_leak_status", "FAIL", "bmc"), 0)


def test_only_key_load_data_may_differ(gen):
    miter = (HERE / "miter.v").read_text()
    assert "(adr_i == 16'h004c) & a_ack" in miter
    assert "assume (f_key_word || dat_i_a == dat_i_b)" in miter
    # the only other assumption outside the directed witness is the reset
    assert miter.split("`ifndef P1_WITNESS")[0].count("assume (") == 3


def test_drbg_err_is_equal_only_with_done(gen):
    miter = (HERE / "miter.v").read_text()
    assert "assume (!a_drbg[2] || a_drbg[1:0] == b_drbg[1:0])" in miter
    assert "u_drbg.a_err" not in gen.ties()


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

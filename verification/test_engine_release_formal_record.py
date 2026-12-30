"""The P-4 record's EXPECT judge (issue #445): what the verdict refuses.

verification/formal/engine_release is local-only (pinned sby and z3, about four
minutes; see verification/README.md), so `run.sh`'s verdict rule is the part CI
can exercise. The rule is the generator's EXPECT table, read against each task's
own work directory: a proof must have run in `mode prove`, a must-fail control
must fail on the property it is the control for (a control that trips some
other assertion does not count), and a cover task must reach every cover
statement of its block in props.vh. The task list, EXPECT and the cover blocks
are pinned to each other here so one cannot drift from the others. The START
binding is pinned to carry no decision-cycle exception (#462).
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
GENERATOR = "verification/formal/engine_release/make_record.py"
HERE = REPO / "verification/formal/engine_release"


@pytest.fixture(scope="module")
def gen():
    spec = importlib.util.spec_from_file_location("engine_release_make_record", REPO / GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _row(task, status, mode, depth, failed, trace, reached=0):
    return {"task": task, "status": status, "mode": mode, "depth": depth,
            "failed": failed, "trace": trace, "reached": reached}


def test_generator_uses_the_shared_readers(gen, tmp_path, monkeypatch):
    shared = sys.modules["record_lib"]
    assert gen.sby_result is shared.sby_result
    # The shared result reader still gets both options from the canonical readers.
    monkeypatch.setattr(shared, "sby_depth", lambda d: 17)
    monkeypatch.setattr(shared, "sby_mode", lambda d: "cover")
    row = gen.collect(tmp_path, "cover_win")
    assert (row["depth"], row["mode"]) == (17, "cover")


def test_sby_task_list_is_the_expect_table(gen):
    text = (HERE / "p4.sby").read_text()
    tasks = [ln.split()[0] for ln in
             text.split("[tasks]\n")[1].split("\n[options]")[0].splitlines() if ln.strip()]
    assert sorted(tasks) == sorted(gen.EXPECT)
    assert len(tasks) == len(set(tasks))


def test_every_cover_row_states_what_props_vh_holds(gen):
    for task, define in gen.COVER_BLOCKS.items():
        assert gen.EXPECT[task][3] == gen.covers_in(define) > 0, task
    others = [t for t in gen.EXPECT if t.startswith("cover") and t not in gen.COVER_BLOCKS]
    assert others == []


@pytest.mark.parametrize("task", ["p1", "p1_drbg", "p2", "p3", "p3_flag", "p4"])
def test_a_proof_passes_only_as_an_unbounded_run(gen, task):
    assert gen.judge(_row(task, "PASS", "prove", 12, [], False), 0) is None
    why = gen.judge(_row(task, "PASS", "bmc", 12, [], False), 0)
    assert why and "mode prove" in why
    why = gen.judge(_row(task, "PASS", "prove", None, [], False), 0)
    assert why and "no depth or mode" in why
    why = gen.judge(_row(task, "UNKNOWN", "prove", 12, [], False), 0)
    assert why and "expected PASS" in why


def test_a_control_must_fail_on_the_property_it_guards(gen):
    want, prefix, _ = gen.EXPECT["neg_p2_status"][:3]
    assert want == "FAIL" and prefix == "p4_2_"
    ok = _row("neg_p2_status", "FAIL", "bmc", 30, ["p4_2_dat"], True)
    assert gen.judge(ok, 0) is None
    why = gen.judge(_row("neg_p2_status", "PASS", "bmc", 30, [], False), 0)
    assert why and "expected FAIL" in why
    why = gen.judge(_row("neg_p2_status", "UNKNOWN", "bmc", 30, [], False), 0)
    assert why and "expected FAIL" in why
    why = gen.judge(_row("neg_p2_status", "FAIL", "bmc", 30, [], False), 0)
    assert why and "no counterexample" in why
    # tripping another property is not the control
    why = gen.judge(_row("neg_p2_status", "FAIL", "bmc", 30, ["p4_2_dat", "p4_1_aes_zero_while_busy"], True), 0)
    assert why and "not on p4_2_*" in why
    for task, (want, prefix, *_) in gen.EXPECT.items():
        if task.startswith("neg_"):
            assert want == "FAIL" and prefix


def test_a_cover_must_reach_every_statement_of_its_block(gen):
    n = gen.EXPECT["cover_win"][3]
    assert gen.judge(_row("cover_win", "PASS", "cover", 40, [], False, n), n) is None
    why = gen.judge(_row("cover_win", "PASS", "cover", 40, [], False, n - 1), n)
    assert why and f"reached {n - 1} of {n}" in why
    why = gen.judge(_row("cover_win", "PASS", "bmc", 40, [], False, n), n)
    assert why and "ran bmc" in why


def test_collect_reads_a_finished_run_and_names_a_missing_one(gen, tmp_path):
    d = tmp_path / "p4_p1"
    d.mkdir()
    (d / "config.sby").write_text("[options]\nmode prove\ndepth 12\n")
    (d / "status").write_text("PASS 0 1\n")
    (d / "logfile.txt").write_text(
        "Assert failed in crypto_rot_top: p4_1_aes_zero_while_busy\n"
        "Reached cover statement in step 6 at crypto_rot_top: cov_aes_result\n")
    r = gen.collect(tmp_path, "p1")
    assert (r["status"], r["mode"], r["depth"], r["failed"], r["reached"]) == (
        "PASS", "prove", 12, ["p4_1_aes_zero_while_busy"], 1)
    assert gen.collect(tmp_path, "p4")["status"] == "MISSING"
    why = gen.judge(gen.collect(tmp_path, "p4"), 0)
    assert why and "MISSING" in why


def test_the_record_claims_no_netlist_proof(gen):
    """Keep the RTL scope and the address exceptions explicit."""
    src = (REPO / GENERATOR).read_text()
    assert "Not a netlist proof" in src
    assert "0x16-0x19, 0x28-0x2F, 0x62-0x65" in src


def test_the_start_binding_carries_no_exception(gen):
    """#462: the binding is proven with consecutive START writes allowed.

    The finding task and the guards that skipped the decision cycle are gone
    from the sources and from the record text, the claim says so, and the
    gate that makes it so has a control per guarded property."""
    props = (HERE / "props.vh").read_text()
    sby = (HERE / "p4.sby").read_text()
    src = (REPO / GENERATOR).read_text()
    for gone in ("P4_3B", "p4_3f_", "finding_p3_b2b", "!$past(ref_aes_start_wr)",
                 "!$past(ref_hmac_start_wr)", "if (!ref_aes_start_wr)", "if (!ref_hmac_start_wr)"):
        assert gone not in props and gone not in sby and gone not in src, gone
    assert "carries no exception" in src
    for task in ("neg_p3_b2b_bind", "neg_p3_b2b_deny"):
        assert f"-DP4_3{'S' if task.endswith('bind') else ''} top_b2b.v" in sby, task
    for block in ("P4_3", "P4_3S"):
        text = props.split(f"`ifdef {block}\n")[1].split("\n`endif")[0]
        assert "!ref_aes_start_wr" not in text and "!ref_hmac_start_wr" not in text, block
    assert "ref_aes_start_try && err_o" in props and "ref_hmac_start_try && err_o" in props


@pytest.mark.parametrize("task, clause, sibling", [
    ("neg_p3_b2b_bind", "start_bound", "p4_3_aes_start_pending"),
    ("neg_p3_b2b_deny", "deny_set", "p4_3_hmac_no_start"),
])
def test_back_to_back_control_requires_its_own_assertion(gen, task, clause, sibling):
    aes = f"p4_3_aes_{clause}"
    hmac = f"p4_3_hmac_{clause}"
    for failed in ([aes], [hmac], [aes, hmac]):
        assert gen.judge(_row(task, "FAIL", "bmc", 30, failed, True), 0) is None
    for failed in ([sibling], [aes, sibling], [aes + "_extra"], ["p4_1_aes_zero_while_busy"]):
        why = gen.judge(_row(task, "FAIL", "bmc", 30, failed, True), 0)
        assert why and aes in why and hmac in why
    why = gen.judge(_row(task, "PASS", "bmc", 30, [], False), 0)
    assert why and "expected FAIL" in why


def test_record_renders_the_back_to_back_control(gen, tmp_path):
    task = "neg_p3_b2b_bind"
    assertion = "p4_3_aes_start_bound"
    d = tmp_path / f"p4_{task}"
    d.mkdir()
    (d / "config.sby").write_text("[options]\nmode bmc\ndepth 30\n")
    (d / "status").write_text("FAIL 0 1\n")
    (d / "logfile.txt").write_text(
        f"Assert failed in crypto_rot_top: {assertion}\n"
        f"summary: failed assertion crypto_rot_top.{assertion} at props.vh:156 in step 16\n"
    )
    row = gen.result_rows([gen.collect(tmp_path, task)])
    assert row.startswith(f"| `{task}` |")
    assert f"| FAIL | FAIL | bmc, depth 30 | `{assertion}` (step 16) |" in row


def test_latest_record_reports_every_judged_task(gen):
    records = REPO / "verification/records" / gen.EXPERIMENT / "records"
    latest = max(records.glob("*.md")).read_text()
    tasks = re.findall(r"^\| `(\w+)` \|", latest, re.M)
    assert sorted(tasks) == sorted(gen.EXPECT)

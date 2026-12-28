"""P-10 flow (issue #443): the two harnesses share one f_key layout, and a
netlist counterexample or unidentified control failure is never a pass."""

import importlib.util
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "formal" / "zeroize"))
sys.path.insert(0, str(HERE / "formal"))
sys.path.insert(0, str(HERE.parent / "flow" / "common"))

import gen  # noqa: E402
import key_regs  # noqa: E402

# verification/formal/ has a make_record.py of its own: load this one by path
_spec = importlib.util.spec_from_file_location(
    "zeroize_make_record", HERE / "formal" / "zeroize" / "make_record.py")
make_record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(make_record)


def flat_netlist(tmp_path: Path) -> Path:
    regs = key_regs.regs_of(key_regs.KEY) + key_regs.regs_of(key_regs.SCRATCH) + [("zr", 1)]
    decls = "".join(f"  wire {f'[{w - 1}:0] ' if w > 1 else ''}"
                    f"{chr(92) + n + ' ' if '.' in n else n};\n" for n, w in regs)
    path = tmp_path / "flat.v"
    path.write_text(f"module crypto_rot_top(clk);\n  input clk;\n{decls}endmodule\n")
    return path


def test_netlist_f_key_matches_staged_rtl(tmp_path):
    gen.write_variant(tmp_path, gen.check_sources(), "_f", abstract=False)
    rtl = gen.rtl_layout(tmp_path)
    gen.check_layout(rtl, gen.offsets(), "offsets()")
    out = tmp_path / "net.v"
    gen.splice_netlist(flat_netlist(tmp_path), out)
    names = re.search(r"assign f_key = \{([^}]*)\};", out.read_text()).group(1)
    widths = {n: w for n, _, w in rtl}
    net = gen.layout_of([(n, widths[n]) for n in
                         (i.strip().lstrip("\\") for i in names.split(","))])
    assert net == rtl


def test_check_layout_refuses_table_order():
    table = key_regs.regs_of(key_regs.KEY) + key_regs.regs_of(key_regs.SCRATCH)
    with pytest.raises(SystemExit, match="layout differs"):
        gen.check_layout(gen.offsets(), gen.layout_of(table), "netlist")


@pytest.mark.parametrize("failed, only_target, ok", [
    ([], False, False),
    ([], True, True),
    (["p10_direct_early"], False, True),
    (["p10_reg"], True, False),
])
def test_netlist_control_needs_an_identified_target(failed, only_target, ok):
    row = {"task": "net_neg_early", "status": "FAIL", "trace": True,
           "failed": failed, "only_target": only_target}
    assert (make_record.judge_net(row) is None) is ok


@pytest.mark.parametrize("permit", ["record", ""])
def test_check_only_fails_on_netlist_counterexample(tmp_path, monkeypatch, capsys, permit):
    layout = gen.offsets()
    covers = "".join(f"p10_cov_{i}: cover (1);\n" for i in range(len(gen.COVERS_REAL)))
    (tmp_path / "p10_covers.v").write_text(covers)
    (tmp_path / "state.txt").write_text("register list complete")
    (tmp_path / "vacuity.txt").write_text(
        f"VACUITY-SIM: all {len(layout)} P-10 registers were nonzero in operation")
    (tmp_path / "netlist").mkdir()
    (tmp_path / "netlist" / "bind.txt").write_text("bound")

    def collect(d, task):
        want = make_record.EXPECT.get(task, ("FAIL",))[0]
        prefix = make_record.EXPECT.get(task, (None, "p10_direct_early"))[1]
        return {"task": task, "status": want, "depth": 12,
                "mode": "cover" if task.startswith("cover") else "prove",
                "failed": [prefix] if prefix else [], "trace": True,
                "reached": len(gen.COVERS_REAL), "steps": 4, "induction": False,
                "only_target": True, "secs": 1}

    monkeypatch.setattr(make_record, "collect", collect)
    monkeypatch.setenv("NETLIST_FINDING", permit)
    monkeypatch.setattr(sys, "argv", ["x", "--stage", str(tmp_path), "--check-only"])
    assert make_record.main() == 1
    assert "RESULT: FAIL" in capsys.readouterr().out


@pytest.mark.parametrize(("task", "mode", "expected"), [
    ("net_bmc", "bmc", "`abc bmc3` | PASS through depth 12"),
    ("net_prove", "prove", "`abc pdr` | PASS, unbounded"),
])
def test_record_distinguishes_netlist_proof_from_bounded_check(task, mode, expected):
    row = {"task": task, "mode": mode, "depth": 12, "status": "PASS", "failed": []}
    assert expected in make_record.netrow(row)


def test_record_identifies_netlist_negative_control():
    row = {"task": "net_neg_early", "mode": "bmc", "depth": 12, "status": "FAIL",
           "steps": 4, "trace": True, "failed": [], "only_target": True}
    result = make_record.netrow(row)
    assert "FAIL in frame 4 (AIGER witness)" in result
    assert "`p10_direct_early` (only enabled assertion)" in result


def test_pdr_timeout_records_search_progress_without_claiming_a_proof(tmp_path):
    (tmp_path / "status").write_text("TIMEOUT")
    (tmp_path / "logfile.txt").write_text("Reached TIMEOUT (900 seconds)")
    (tmp_path / "config.sby").write_text("[options]\nmode prove\ndepth 12\n")
    engine = tmp_path / "engine_0"
    engine.mkdir()
    log = engine / "logfile.txt"
    log.write_text("3 : 0 1 0 0 ~352    0 183 5.24 sec  T/O = 2  PRV = 0\n"
                   "1 : 0 198 ~352      1 198 3.24 sec  T/O = 0  PRV = 0\n")
    row = make_record.collect(tmp_path, "net_prove")
    assert make_record.judge_net(row) is None
    assert "TIMEOUT, unbounded proof incomplete (highest PDR frame visited: 3)" in make_record.netrow(row)

    log.write_text("")
    assert make_record.judge_net(make_record.collect(tmp_path, "net_prove"))

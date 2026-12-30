import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "flow/common"))
import record_lib  # noqa: E402

# Every record generator in the tree; the shared-helper tests below are
# parametrized over all of them so a new core cannot be added without one.
MAKERS = sorted(p.relative_to(REPO).as_posix()
                for p in (REPO / "verification").rglob("make_record.py"))

# Every name the pin block assigns, derived rather than hand-copied (issue
# #189): a new pin, a rename or a dropped one moves this test with it, so
# nothing pin() can resolve goes untested. The hand-copied tuple this replaces
# had already lost Z3_BIN_SHA256, which make_record.py resolves only at
# key-ladder record time -- the first signal a rename broke it was the end of
# a full formal run, not this suite.
_BLOCK = record_lib.parse_pins((REPO / record_lib.SETUP_ENV).read_text())
assert _BLOCK is not None, "no pin block in scripts/setup-env.sh"
PINS = tuple(sorted(_BLOCK))


@pytest.mark.parametrize("name", PINS)
def test_pin_resolves_against_setup_env(name):
    assert record_lib.pin(name)


def test_missing_pin_refuses():
    with pytest.raises(SystemExit):
        record_lib.pin("KLT_REV")


def test_pin_does_not_resolve_outside_the_block(tmp_path, monkeypatch):
    """The delimiters are the only definition of a pin (issue #189).

    A later assignment of a pin name -- a fallback, a re-export, a --force
    branch -- is not a pin and must not change what pin() resolves, and a
    name assigned only outside the block is a hard error rather than a silent
    match: the value lands in the tool_versions block of append-only records.
    Before this, pin() scanned the whole script and took the first NAME="
    match in file order.
    """
    (tmp_path / "scripts").mkdir()
    (tmp_path / record_lib.SETUP_ENV).write_text(
        "# --- pinned versions -- keep in sync with docs/environment.md ----\n"
        'KLT_VERSION="1.0"\n'
        "# ------------------------------------------------------------------\n"
        "\n"
        'PDK_ROOT="${PDK_ROOT:-${HOME}/.ciel}"\n'
        'KLT_VERSION="2.0"\n'
    )
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    assert record_lib.pin("KLT_VERSION") == "1.0"
    with pytest.raises(SystemExit):
        record_lib.pin("PDK_ROOT")


def test_parse_pins_returns_none_when_the_block_is_absent():
    assert record_lib.parse_pins('KLT_VERSION="1.0"\n') is None


def test_pdk_pin_guard_refuses_mismatch(tmp_path):
    (tmp_path / "sky130A").mkdir()
    (tmp_path / "sky130A/SOURCES").write_text("open_pdks 0000000\n")
    with pytest.raises(SystemExit, match="pinned open_pdks"):
        record_lib.check_pdk(tmp_path)
    (tmp_path / "sky130A/SOURCES").write_text("open_pdks " + record_lib.pin("CIEL_SKY130_VERSION") + "\n")
    record_lib.check_pdk(tmp_path)


def test_dirty_input_guard_refuses_untracked(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t",
                    "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    assert record_lib.require_clean_inputs(["a.txt"])
    (tmp_path / "a.txt").write_text("x")
    with pytest.raises(SystemExit, match="commit it before recording"):
        record_lib.require_clean_inputs(["a.txt"])


def test_dirty_input_guard_exempts_setup_env_by_name(tmp_path, monkeypatch):
    """setup-env.sh is hashed into every record but never blocks a run (issue #138)."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t",
                    "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    (tmp_path / "scripts").mkdir()
    (tmp_path / record_lib.SETUP_ENV).write_text("x")
    # Named by the caller or added by shared_inputs(), it is exempt either way.
    assert record_lib.require_clean_inputs([])
    assert record_lib.require_clean_inputs([record_lib.SETUP_ENV])
    # Any other untracked input still refuses, so the exemption is not a blanket one.
    (tmp_path / "a.txt").write_text("x")
    with pytest.raises(SystemExit, match="commit it before recording"):
        record_lib.require_clean_inputs(["a.txt"])


def test_dirty_input_guard_guards_the_digest_reader(tmp_path, monkeypatch):
    """The reader decides every record's `yosys_wasm` (issue #356), so an uncommitted
    edit to it refuses the record; only setup-env.sh is exempt, by name."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t",
                    "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    (tmp_path / "flow/common").mkdir(parents=True)
    (tmp_path / record_lib.YOWASP_DIGEST).write_text("x")
    with pytest.raises(SystemExit, match="yowasp_digest.py"):
        record_lib.require_clean_inputs([])


_HASH_PROBE = """
import pathlib, sys, tracemalloc
sys.path.insert(0, sys.argv[1])
import record_lib
tracemalloc.start()
tracemalloc.reset_peak()
digest = record_lib.sha256(pathlib.Path(sys.argv[2]))
print(digest, tracemalloc.get_traced_memory()[1])
"""

_CHUNK = record_lib._HASH_CHUNK
_ALL_BYTES = bytes(range(256))


def _sha256_peak(path: Path) -> tuple[str, int]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONTRACEMALLOC"}
    done = subprocess.run(
        [sys.executable, "-I", "-c", _HASH_PROBE,
         str(REPO / "flow/common"), str(path)],
        capture_output=True, text=True, env=env, check=True)
    digest, peak = done.stdout.split()
    return digest, int(peak)


@pytest.mark.parametrize("size", [0, 1, _CHUNK - 1, _CHUNK, _CHUNK + 1, 3 * _CHUNK + 1],
                         ids=["empty", "one byte", "chunk-1", "chunk", "chunk+1", "3 chunks+1"])
def test_sha256_is_the_digest_of_every_byte_through_eof(tmp_path, size):
    path = tmp_path / "input.bin"
    path.write_bytes((_ALL_BYTES * (size // 256 + 1))[:size])
    assert record_lib.sha256(path) == \
        "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def test_sha256_peak_does_not_grow_with_the_file(tmp_path):
    small, large = tmp_path / "small.bin", tmp_path / "large.bin"
    small.write_bytes(b"\x00" * _CHUNK)
    large.write_bytes(b"\x00" * (64 * _CHUNK))
    growth_bytes = large.stat().st_size - small.stat().st_size
    digest_small, peak_small = _sha256_peak(small)
    digest_large, peak_large = _sha256_peak(large)
    assert digest_small == record_lib.sha256(small)
    assert digest_large == record_lib.sha256(large)
    growth = peak_large - peak_small
    assert growth < growth_bytes // 50, (
        f"peak grew {growth} B ({peak_small} -> {peak_large}) "
        f"for {growth_bytes} B more input")


def test_sha256_of_a_missing_file_raises_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        record_lib.sha256(tmp_path / "gone.bin")


def _load(maker: str):
    """The make_record.py at repo-relative `maker`, imported under a unique name."""
    spec = importlib.util.spec_from_file_location(maker.replace("/", "_")[:-3], REPO / maker)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_core_has_a_record_generator():
    assert len(MAKERS) >= 8, MAKERS


def _effective(maker) -> list:
    """The inputs a record for `maker` hashes: its INPUTS plus everything derived."""
    return record_lib.shared_inputs(_load(maker).INPUTS, REPO / maker)


@pytest.mark.parametrize("maker", MAKERS)
def test_every_tracked_file_beside_the_generator_is_an_effective_input(maker):
    """The rule is uniform, so own_inputs() derives it (issue #146).

    This is what the hand-written lists were for and what one of them had already
    lost: verification/rtl/hmac/sim-scrub-negctl-request.json was run by the bench
    and was absent from that generator's INPUTS, so the next hmac record would
    have neither hashed nor dirty-checked the request defining its scrub
    negative control. That file is gone as of issue #161 -- the control is now
    derived from sim-request.json -- but the rule it motivated still holds for
    every tracked file beside a generator.
    """
    directory = Path(maker).parent.as_posix()
    tracked = [p for p in subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "-z", "--", directory],
        capture_output=True, text=True, check=True).stdout.split("\0")
        if p and p.rsplit("/", 1)[0] == directory]
    assert str(Path(maker).parent / "run.sh") in tracked
    assert maker in tracked
    effective = _effective(maker)
    assert set(tracked) <= set(effective), sorted(set(tracked) - set(effective))


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_does_not_hand_list_its_own_directory(maker):
    """They come from own_inputs(); a hand-copied line is what drifted before."""
    directory = Path(maker).parent.as_posix() + "/"
    assert [p for p in _load(maker).INPUTS if p.startswith(directory)] == []


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_passes_itself_to_record_lib(maker):
    """Nothing is derived for a call that forgets `generator=__file__`."""
    calls = [n for n in ast.walk(ast.parse((REPO / maker).read_text()))
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr in ("main", "require_clean_inputs", "write_record")]
    assert calls, maker
    for call in calls:
        kw = {k.arg: k.value for k in call.keywords}
        assert isinstance(kw.get("generator"), ast.Name) and kw["generator"].id == "__file__", \
            f"{maker}:{call.lineno} {call.func.attr}() without generator=__file__"


@pytest.mark.parametrize("maker", MAKERS)
def test_shared_flow_helpers_are_effective_inputs(maker):
    """record_lib.py and setup-env.sh always, core_flow.sh iff run.sh sources it.

    Issue #124 for the first two helpers, #138 for setup-env.sh: every generator
    reports tool pins read out of that file, so every record must hash it.
    Issue #356 for the digest reader: every record's `yosys_wasm` is read through it.
    """
    effective = _effective(maker)
    assert record_lib.RECORD_LIB in effective
    assert record_lib.YOWASP_DIGEST in effective
    assert record_lib.SETUP_ENV in effective
    sources = "flow/common/core_flow.sh" in (REPO / Path(maker).parent / "run.sh").read_text()
    assert (record_lib.CORE_FLOW in effective) is sources
    # The synthesize-and-stage step follows the same rule (issue #404), read from
    # the run.sh's code: a comment naming it is not a call.
    run_sh = (REPO / Path(maker).parent / "run.sh").read_text()
    calls = any(record_lib.SYNTH_VARIANT in line for line in run_sh.splitlines()
                if not line.lstrip().startswith("#"))
    assert (record_lib.SYNTH_VARIANT in effective) is calls
    # The reader follows core_flow.sh, the step, and the freshness script (all three import it).
    assert (record_lib.NETLIST_PATH in effective) is (
        sources or calls or record_lib.CHECK_FRESH in effective)


FORMAL_MAKERS = ("verification/formal/make_record.py",
                 "verification/formal/keyladder/make_record.py",
                 "verification/formal/crypto_rot_top/make_record.py")


@pytest.mark.parametrize("maker", FORMAL_MAKERS)
def test_synth_variant_step_and_its_reader_are_inputs_of_every_formal_generator(maker):
    """Issue #404: each formal run.sh stages its netlists through
    flow/common/synth_variant.py, which locates them through netlist_path.py;
    a record written without hashing and guarding both would be the gap #124
    closed, reopened for the three formal flows."""
    effective = _effective(maker)
    assert record_lib.SYNTH_VARIANT in effective
    assert record_lib.NETLIST_PATH in effective
    assert record_lib.NETLIST_PATH not in _load(maker).INPUTS, "derived, never hand-listed"


@pytest.mark.parametrize("maker", ["flow/pnr/crypto_rot_top/make_record.py",
                                   "verification/formal/crypto_rot_top/make_record.py"])
def test_netlist_reader_is_an_input_wherever_check_fresh_is(maker):
    """Issue #337: check-fresh.sh imports netlist_path.py, so a record whose inputs
    include the freshness script must hash and dirty-check the reader too."""
    effective = _effective(maker)
    assert record_lib.CHECK_FRESH in effective
    assert record_lib.NETLIST_PATH in effective


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_does_not_hand_list_the_shared_helpers(maker):
    """They come from shared_inputs(); a hand-copied line is what drifted before."""
    inputs = _load(maker).INPUTS
    assert record_lib.RECORD_LIB not in inputs
    assert record_lib.CORE_FLOW not in inputs
    assert record_lib.NETLIST_PATH not in inputs
    assert record_lib.SYNTH_VARIANT not in inputs
    assert record_lib.YOWASP_DIGEST not in inputs
    assert record_lib.SETUP_ENV not in inputs


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_does_not_slice_its_inputs(maker):
    """The setup-env exemption is applied by name in require_clean_inputs().

    A positional `INPUTS[:-1]` is what made the same tuple mean three different
    things across the generators (issue #138).
    """
    assert "[:-1]" not in (REPO / maker).read_text()


def test_shared_inputs_appends_the_helpers_and_is_idempotent():
    out = record_lib.shared_inputs(["verification/rtl/aes/run.sh"])
    assert out == ["verification/rtl/aes/run.sh", record_lib.CORE_FLOW,
                   record_lib.NETLIST_PATH, record_lib.RECORD_LIB,
                   record_lib.YOWASP_DIGEST, record_lib.SETUP_ENV]
    assert record_lib.shared_inputs(out) == out


def test_shared_inputs_omits_core_flow_when_the_flow_does_not_source_it():
    out = record_lib.shared_inputs(["flow/pnr/crypto_rot_top/run.sh"])
    assert out == ["flow/pnr/crypto_rot_top/run.sh", record_lib.RECORD_LIB,
                   record_lib.YOWASP_DIGEST, record_lib.SETUP_ENV]


def test_shared_inputs_adds_the_synth_variant_step_to_a_run_sh_that_runs_it():
    """Issue #404: a flow whose run.sh stages netlists through
    flow/common/synth_variant.py hashes and guards the step, and with it the
    reader the step locates every netlist through."""
    out = record_lib.shared_inputs(["verification/formal/run.sh"])
    assert out == ["verification/formal/run.sh", record_lib.SYNTH_VARIANT,
                   record_lib.NETLIST_PATH, record_lib.RECORD_LIB,
                   record_lib.YOWASP_DIGEST, record_lib.SETUP_ENV]
    assert record_lib.shared_inputs(out) == out


def test_a_comment_naming_the_synth_variant_step_is_not_a_call(tmp_path, monkeypatch):
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    run_sh = tmp_path / "verification/x/run.sh"
    run_sh.parent.mkdir(parents=True)
    helpers = [record_lib.RECORD_LIB, record_lib.YOWASP_DIGEST, record_lib.SETUP_ENV]
    run_sh.write_text("# flow/common/synth_variant.py would stage the netlists\n")
    assert record_lib.shared_inputs(["verification/x/run.sh"]) == ["verification/x/run.sh", *helpers]
    run_sh.write_text('python3 "${REPO_ROOT}/flow/common/synth_variant.py" "$@"  # the step\n')
    assert record_lib.shared_inputs(["verification/x/run.sh"]) == [
        "verification/x/run.sh", record_lib.SYNTH_VARIANT, record_lib.NETLIST_PATH, *helpers]


def test_shared_inputs_derives_core_flow_from_the_derived_run_sh():
    """The flow's run.sh is no longer hand-listed, so the core_flow.sh rule now
    reads it out of own_inputs() rather than out of INPUTS (issue #124's rule,
    issue #146's list)."""
    out = record_lib.shared_inputs(["rtl/aes/aes_core.v"],
                                   REPO / "verification/rtl/aes/make_record.py")
    assert out[0] == "rtl/aes/aes_core.v"
    assert out[-1] == record_lib.SETUP_ENV
    assert "verification/rtl/aes/run.sh" in out
    assert record_lib.CORE_FLOW in out
    assert record_lib.shared_inputs(out, REPO / "verification/rtl/aes/make_record.py") == out


# --- own_inputs: the derived own-directory list (issue #146) -----------------


def test_own_inputs_is_tracked_files_only_and_non_recursive(tmp_path, monkeypatch):
    """A gitignored or untracked neighbour is not an input, and a subdirectory is
    a separate experiment: verification/formal/keyladder/ must not fold into
    verification/formal/."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    d = tmp_path / "verification/formal"
    (d / "sub").mkdir(parents=True)
    for rel in ("make_record.py", "run.sh", "p9.sby", "sub/make_record.py", "scratch.log"):
        (d / rel).write_text("x\n")
    (tmp_path / ".gitignore").write_text("*.log\n")
    (d / "leftover.v").write_text("x\n")  # untracked, not ignored
    subprocess.run(["git", "-C", str(tmp_path), "add", ".gitignore", "verification"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "rm", "-q", "--cached", "verification/formal/leftover.v"],
                   check=True)
    monkeypatch.setattr(record_lib, "REPO", tmp_path)

    assert record_lib.own_inputs(d / "make_record.py") == [
        "verification/formal/make_record.py",
        "verification/formal/p9.sby",
        "verification/formal/run.sh",
    ]
    assert record_lib.own_inputs(d / "sub/make_record.py") == ["verification/formal/sub/make_record.py"]


def test_own_inputs_refuses_when_git_cannot_answer(tmp_path, monkeypatch):
    """Fail closed: an unanswerable lookup must not report a short input set."""
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    monkeypatch.setattr(record_lib, "REPO", tmp_path)  # not a git repository
    (tmp_path / "verification").mkdir()
    with pytest.raises(SystemExit, match="refusing to record"):
        record_lib.own_inputs(tmp_path / "verification/make_record.py")


def test_own_inputs_refuses_a_generator_outside_the_repo(tmp_path, monkeypatch):
    monkeypatch.setattr(record_lib, "REPO", tmp_path / "repo")
    with pytest.raises(SystemExit, match="outside"):
        record_lib.own_inputs(tmp_path / "elsewhere/make_record.py")


def test_dirty_input_guard_refuses_an_untracked_file_beside_the_generator(tmp_path, monkeypatch):
    """own_inputs() names only tracked files, so the guard checks the directory too:
    a new bench file nobody committed refuses the record instead of being skipped."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    d = tmp_path / "verification/rtl/aes"
    d.mkdir(parents=True)
    (d / "make_record.py").write_text("x\n")
    _git(tmp_path, "add", "verification")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x")
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    assert record_lib.require_clean_inputs([], d / "make_record.py")

    (d / "sim-new-request.json").write_text("{}\n")
    with pytest.raises(SystemExit, match="sim-new-request.json"):
        record_lib.require_clean_inputs([], d / "make_record.py")


def test_dirty_input_guard_guards_the_synth_variant_step_for_a_flow_that_runs_it(tmp_path, monkeypatch):
    """The step decides where every netlist of a flow that runs it comes from
    (issue #404), so an uncommitted edit to it refuses that flow's record --
    and only that flow's: a flow whose run.sh does not run it does not hash it."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    helpers = {record_lib.RECORD_LIB: "record_lib\n", record_lib.YOWASP_DIGEST: "reader\n",
               record_lib.SETUP_ENV: "setup\n", record_lib.NETLIST_PATH: "reader\n"}
    for rel, text in helpers.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    formal = tmp_path / "verification/formal"
    (formal / "keyladder").mkdir(parents=True)
    (formal / "make_record.py").write_text("x\n")
    (formal / "run.sh").write_text('python3 "${REPO_ROOT}/flow/common/synth_variant.py" "$@"\n')
    (formal / "keyladder/make_record.py").write_text("x\n")
    (formal / "keyladder/run.sh").write_text("sby p5.sby\n")
    step = tmp_path / record_lib.SYNTH_VARIANT
    step.write_text("step\n")  # untracked on purpose
    _git(tmp_path, "add", ".")
    _git(tmp_path, "reset", "-q", "--", record_lib.SYNTH_VARIANT)
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x")
    monkeypatch.setattr(record_lib, "REPO", tmp_path)

    with pytest.raises(SystemExit, match="synth_variant.py"):
        record_lib.require_clean_inputs([], formal / "make_record.py")
    assert record_lib.require_clean_inputs([], formal / "keyladder/make_record.py")

    _git(tmp_path, "add", record_lib.SYNTH_VARIANT)
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "step")
    assert record_lib.require_clean_inputs([], formal / "make_record.py")


# --- supersedes: the predecessor lookup (issue #137) -------------------------
#
# write_record() derives `supersedes` from the tree rather than taking it from a
# caller, so these drive write_record() against a throwaway git repository.
# Predecessors are seeded as files, not by calling write_record() twice: two
# calls in the same second produce the same record id and the second overwrites
# the first.


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _meta(text: str) -> dict:
    return json.loads(text.split("<!-- record-meta\n", 1)[1].split("\n-->", 1)[0])


@pytest.fixture
def temp_repo(tmp_path, monkeypatch):
    """A throwaway REPO holding the shared inputs shared_inputs() always adds."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for rel, text in ((record_lib.RECORD_LIB, "# stand-in for the real record_lib.py\n"),
                      (record_lib.YOWASP_DIGEST, "# stand-in for the real yowasp_digest.py\n"),
                      (record_lib.SETUP_ENV, "# stand-in for the real setup-env.sh\n")):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
        _git(tmp_path, "add", rel)
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    return tmp_path


def _seed(repo: Path, experiment: str, *names: str) -> Path:
    d = repo / "verification/records" / experiment / "records"
    d.mkdir(parents=True, exist_ok=True)
    for name in names:
        (d / name).write_text("seed\n")
    return d


def test_first_record_of_an_experiment_supersedes_nothing(temp_repo):
    text = record_lib.write_record("exp", "0" * 40, [], {}, "- **Claim**: x\n").read_text()
    assert _meta(text)["supersedes"] is None
    assert text.splitlines()[-1] == "- **Supersedes**: none"
    assert text.count("**Supersedes**") == 1


def test_record_supersedes_the_newest_tracked_record_of_the_same_experiment(temp_repo):
    """Newest tracked generated record only: not the hand-written id shape, not a
    non-record file, not an untracked leftover, not another experiment's records."""
    _seed(temp_repo, "exp", "20260101-000000-aaaaaaa.md", "20260102-000000-bbbbbbb.md",
          "20260103-ccccccc.md", "README.md")
    _seed(temp_repo, "other", "20260105-000000-eeeeeee.md")
    _git(temp_repo, "add", "verification/records")
    _seed(temp_repo, "exp", "20260104-000000-ddddddd.md")  # untracked, after the add

    text = record_lib.write_record("exp", "0" * 40, [], {}, "- **Claim**: x\n").read_text()
    assert _meta(text)["supersedes"] == "20260102-000000-bbbbbbb"
    assert text.splitlines()[-1] == "- **Supersedes**: 20260102-000000-bbbbbbb"
    assert text.count("**Supersedes**") == 1


def test_failed_predecessor_lookup_refuses_to_write(tmp_path, monkeypatch):
    """Fail closed: an unanswerable lookup must not fall back to `none`."""
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    monkeypatch.setattr(record_lib, "REPO", tmp_path)  # not a git repository
    with pytest.raises(SystemExit, match="refusing to record"):
        record_lib.write_record("exp", "0" * 40, [], {}, "- **Claim**: x\n")
    assert not (tmp_path / "verification").exists()


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_does_not_hand_write_the_supersedes_bullet(maker):
    """One source for the value; six hand-copied literals is what issue #137 found."""
    assert "Supersedes" not in (REPO / maker).read_text()


# --- the shared klt-provenance bullet (issue #141) ---------------------------


def _prov_and_versions():
    prov = {"klt_version": "1.2.3",
            "pdk": {"name": "sky130A", "version": "pdkver"},
            "deck": {"name": "tt_025C_1v80", "content_hash": "sha256:deck"},
            "input": {"content_hash": "sha256:in"}}
    versions = {"klt_pin": "1.2.3", "yosys": "0.57", "yowasp_yosys": "0.57.0.dev",
                "yosys_wasm": "sha256:wasm", "icarus": "13.0", "cocotb": "1.9.2",
                "ciel": "2.0.0", "python": "3.12.3"}
    return prov, versions


def test_klt_provenance_bullet_is_one_line_naming_every_tool():
    bullet = record_lib.klt_provenance_bullet(*_prov_and_versions())
    assert bullet == (
        "- **klt provenance**: klt `1.2.3` pinned at `1.2.3`; pdk `sky130A` pdkver; "
        "liberty `tt_025C_1v80` sha256:deck; synthesis input sha256:in. "
        "Tool versions: Yosys 0.57 (yowasp-yosys 0.57.0.dev, `yosys.wasm` sha256:wasm), "
        "Icarus Verilog 13.0, cocotb 1.9.2, ciel 2.0.0, Python 3.12.3.")
    assert "\n" not in bullet  # a body interpolates it as a single line


@pytest.mark.parametrize("maker", MAKERS)
def test_generator_does_not_hand_write_the_klt_provenance_bullet(maker):
    """Five byte-identical copies is what issue #141 found; main() builds it once."""
    text = (REPO / maker).read_text()
    assert "- **klt provenance**: klt `{prov[" not in text


# --- the yosys.wasm digest reader (issue #356) -------------------------------
#
# flow/common/yowasp_digest.py is exercised as both of its callers run it: as a
# script, under an interpreter, against a yowasp_yosys package on PYTHONPATH --
# never imported, because the one-line-plus-exit-status contract is what
# setup-env.sh and wasm_hash() consume. The interpreter is this test's own run
# with -S, so whatever the host has installed can stand in neither for the
# fixture package nor for its absence. The fixture bytes are the ones
# verification/test_setup_env.py seeds the provisioner's pin with.

READER = REPO / record_lib.YOWASP_DIGEST
WASM_BYTES = bytes(range(256)) * 6000  # larger than the reader's 1 MiB chunk
WASM_DIGEST = "sha256:" + hashlib.sha256(WASM_BYTES).hexdigest()


def test_record_lib_holds_no_second_wasm_probe():
    """The embedded command string is gone; the reader is the only measurement."""
    src = (REPO / record_lib.RECORD_LIB).read_text()
    assert "import yowasp_yosys" not in src
    assert record_lib.YOWASP_DIGEST in src


def _site(tmp_path: Path, wasm: bytes | None) -> Path:
    """A PYTHONPATH directory holding a yowasp_yosys package whose module is
    `wasm`, or one that ships no module when `wasm` is None."""
    site = tmp_path / "site"
    (site / "yowasp_yosys").mkdir(parents=True)
    (site / "yowasp_yosys" / "__init__.py").write_text("")
    if wasm is not None:
        (site / "yowasp_yosys" / "yosys.wasm").write_bytes(wasm)
    return site


def _reader(monkeypatch, site: Path, *args: str) -> subprocess.CompletedProcess:
    monkeypatch.setenv("PYTHONPATH", str(site))
    return subprocess.run([sys.executable, "-S", str(READER), *args],
                          capture_output=True, text=True)


def test_reader_prints_the_digest_of_the_installed_module(tmp_path, monkeypatch):
    """Fixture bytes through the real reader: one line, `sha256:<hex>`, exit 0."""
    proc = _reader(monkeypatch, _site(tmp_path, WASM_BYTES))
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, WASM_DIGEST + "\n", "")


def test_reader_refuses_a_package_without_its_module(tmp_path, monkeypatch):
    """The committed record's failure mode: the module file is gone. One line on
    stderr naming the path, exit 1, and nothing on stdout to pass for a digest."""
    site = _site(tmp_path, None)
    proc = _reader(monkeypatch, site)
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert proc.stderr.strip() == (
        f"no yosys.wasm at {site / 'yowasp_yosys/yosys.wasm'}; the yowasp_yosys install"
        " is incomplete -- remove .venv and re-run scripts/setup-env.sh")


def test_reader_refuses_when_the_wheel_is_not_installed_for_the_interpreter(tmp_path, monkeypatch):
    """The compatibility risk issue #356 names: the wheel is installed only in the
    project venv, so a host Python cannot see it. The reason names that interpreter."""
    (tmp_path / "empty").mkdir()
    proc = _reader(monkeypatch, tmp_path / "empty")
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert len(proc.stderr.strip().splitlines()) == 1
    assert proc.stderr.strip().startswith(f"yowasp_yosys is not installed for {sys.executable};")


def test_reader_takes_no_arguments(tmp_path, monkeypatch):
    proc = _reader(monkeypatch, _site(tmp_path, WASM_BYTES), "--path")
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert proc.stderr.startswith("usage: yowasp_digest.py")


def _fake_venv(tmp_path: Path, monkeypatch, wasm: bytes | None) -> Path:
    """A REPO whose `.venv/bin/python3` runs the real digest reader.

    That interpreter is this test's own with -S, and logs its argv so a test
    can pin what wasm_hash() ran. Returns the REPO."""
    repo = tmp_path / "repo"
    reader = repo / record_lib.YOWASP_DIGEST
    reader.parent.mkdir(parents=True)
    shutil.copyfile(READER, reader)
    python = repo / ".venv/bin/python3"
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\necho "$@" >> "{tmp_path}/argv.log"\n'
                      f'exec "{sys.executable}" -S "$@"\n')
    python.chmod(0o755)
    monkeypatch.setenv("PYTHONPATH", str(_site(tmp_path, wasm)))
    monkeypatch.setattr(record_lib, "REPO", repo)
    return repo


def test_wasm_hash_is_the_readers_digest_under_the_venv_interpreter(tmp_path, monkeypatch):
    repo = _fake_venv(tmp_path, monkeypatch, WASM_BYTES)
    assert record_lib.wasm_hash() == WASM_DIGEST
    assert (tmp_path / "argv.log").read_text().splitlines() == [str(repo / record_lib.YOWASP_DIGEST)]


def test_wasm_hash_refuses_a_module_that_cannot_be_measured(tmp_path, monkeypatch):
    _fake_venv(tmp_path, monkeypatch, None)
    with pytest.raises(SystemExit, match=r"refusing to record: no yosys\.wasm at .*/yosys\.wasm"):
        record_lib.wasm_hash()


def test_wasm_hash_refuses_without_a_venv_interpreter(tmp_path, monkeypatch):
    monkeypatch.setattr(record_lib, "REPO", tmp_path)
    with pytest.raises(SystemExit, match=r"cannot run .* to read the yosys\.wasm digest, refusing to record"):
        record_lib.wasm_hash()


def test_wasm_hash_refuses_anything_but_a_measured_digest(tmp_path, monkeypatch):
    """The committed record's exact symptom: the child's first output line was
    taken as the identity whatever its exit status. Now a non-zero exit refuses
    even when the output looks like a digest, and a zero exit refuses unless the
    output is exactly one `sha256:<hex>` line."""
    reader = _fake_venv(tmp_path, monkeypatch, WASM_BYTES) / record_lib.YOWASP_DIGEST
    for script in (
        'import sys; print("Traceback (most recent call last):"); sys.exit(1)\n',
        'print("Traceback (most recent call last):")\n',
        'print("sha256:" + "0" * 64); print("sha256:" + "1" * 64)\n',
    ):
        reader.write_text(script)
        with pytest.raises(SystemExit, match="cannot measure the pinned yosys.wasm identity, refusing to record"):
            record_lib.wasm_hash()


def _copy_setup_env(repo: Path) -> None:
    (repo / "scripts").mkdir()
    shutil.copyfile(REPO / record_lib.SETUP_ENV, repo / record_lib.SETUP_ENV)


def _record(tmp_path: Path, monkeypatch, wasm: bytes | None, files=(), contexts=None) -> list:
    """record_lib.main() for a passing sim+synth run of `aes`, against the fake
    venv; returns what write_record() was given -- nothing, when the run
    refused before it. require_clean_inputs() alone is stubbed: the scratch
    REPO is not a git checkout, and the guard is not what is under test.
    `files` are extra JSON documents written into the run's out directory first
    (a gate.json, a power-up.json, ...); `contexts`, when a list, collects the
    ctx each body call received."""
    repo = _fake_venv(tmp_path, monkeypatch, wasm)
    _copy_setup_env(repo)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "sim.json").write_text(json.dumps({
        "status": "pass", "environment": {"engine_version": "13.0", "cocotb_version": "2.1.0"}}))
    (out_dir / "synth.json").write_text(json.dumps({
        "status": "ok", "engine_version": "0.68",
        "structural": {"latches": 0, "comb_loops": 0, "multi_driven": 0},
        "provenance": {"klt_version": "1.2.3", "pdk": {"name": "sky130A", "version": "v"},
                       "deck": {"name": "tt", "content_hash": "sha256:d"},
                       "input": {"content_hash": "sha256:i"}}}))
    for name, doc in files:
        (out_dir / name).write_text(json.dumps(doc))
    pdk_root = tmp_path / "pdk"
    (pdk_root / "sky130A").mkdir(parents=True)
    (pdk_root / "sky130A/SOURCES").write_text("open_pdks " + record_lib.pin("CIEL_SKY130_VERSION") + "\n")
    writes = []
    monkeypatch.setattr(record_lib, "require_clean_inputs", lambda *_a, **_k: "0" * 40)
    monkeypatch.setattr(record_lib, "write_record", lambda *a, **_k: writes.append(a))

    def body(ctx):
        if contexts is not None:
            contexts.append(ctx)
        return "- **Claim**: x\n"

    record_lib.main(name="aes", experiment="exp", inputs=[],
                    generator=REPO / "verification/rtl/aes/make_record.py", author="test", body=body,
                    argv=["--out-dir", str(out_dir), "--pdk-root", str(pdk_root)])
    return writes


def test_record_carries_the_digest_the_reader_measured(tmp_path, monkeypatch):
    writes = _record(tmp_path, monkeypatch, WASM_BYTES)
    assert len(writes) == 1
    assert writes[0][3]["tool_versions"]["yosys_wasm"] == WASM_DIGEST


def test_failed_digest_measurement_stops_the_record_before_the_write(tmp_path, monkeypatch):
    """Issue #356's acceptance: an unmeasurable module refuses before write_record(),
    with the reader's reason -- never a placeholder standing in for the identity."""
    with pytest.raises(SystemExit, match=r"refusing to record: no yosys\.wasm at"):
        _record(tmp_path, monkeypatch, None)
    assert not (tmp_path / "repo/verification").exists()


# ---------------------------------------------------------------------------
# Gate-level mode (issue #179). The cores that have one are derived from which
# run.sh declares GATE_TESTCASES, not hand-listed, so adding the mode to a
# third core brings it under these tests without anyone remembering to.
GATE_CORES = sorted(
    p.parent.relative_to(REPO).as_posix()
    for p in (REPO / "verification/rtl").glob("*/run.sh")
    if re.search(r"^GATE_TESTCASES=", p.read_text(), re.M))

GATE_JSON = {
    "netlist_path": "verification/rtl/aes/.klt/synthesize/run-abc/aes_core_synth.v",
    "netlist_sha256": "f8e48e9b",
    "instance_count": 30204,
    "cell_models": [],  # filled per test with real paths, which get hashed
    "defines": {"FUNCTIONAL": None, "UNIT_DELAY": "#1"},
    "sdf": None,
    "status": "pass",
    "testcases": {"test_aes_core": {"passed_count": 1, "test_count": 1,
                                    "tests": [{"sim_time_ns": 74810.0}]}},
    "excluded": {},
}


def _gate(tmp_path, **over):
    """A gate.json dict whose cell_models are real files, so sha256() can run."""
    gate = {**GATE_JSON, **over}
    if not gate["cell_models"]:
        model = tmp_path / "primitives.v"
        model.write_text("// cell models\n")
        gate["cell_models"] = [str(model)]
    (tmp_path / "sky130A").mkdir(exist_ok=True)
    (tmp_path / "sky130A/SOURCES").write_text("open_pdks f6eeac7dad08\n")
    return gate


def test_open_pdks_revision_reads_the_installed_tree(tmp_path):
    (tmp_path / "sky130A").mkdir()
    (tmp_path / "sky130A/SOURCES").write_text("sky130_fd_sc_hd xyz\nopen_pdks f6eeac7\n")
    assert record_lib.open_pdks_revision(tmp_path) == "f6eeac7"


def test_open_pdks_revision_refuses_a_tree_that_names_none(tmp_path):
    (tmp_path / "sky130A").mkdir()
    (tmp_path / "sky130A/SOURCES").write_text("sky130_fd_sc_hd xyz\n")
    with pytest.raises(SystemExit, match="no open_pdks revision"):
        record_lib.open_pdks_revision(tmp_path)


def test_no_gate_run_keeps_the_pre_179_sentence_and_adds_no_bullet(tmp_path):
    """A record must never imply a netlist simulation it does not have."""
    provenance, bullet = record_lib.gate_level_bullets(None, tmp_path, "aes")
    assert provenance.endswith("No gate-level simulation was run.")
    assert provenance.startswith("RTL, pre-synthesis simulation (Icarus);")
    assert bullet == ""


def test_gate_bullet_states_netlist_models_delay_model_and_no_sdf(tmp_path):
    """AC4: netlist hash, cell-model source and hash, delay model, pre-layout/no SDF."""
    gate = _gate(tmp_path)
    provenance, bullet = record_lib.gate_level_bullets(gate, tmp_path, "aes")
    assert "the same bench was then re-run against that netlist" in provenance.lower()
    assert "sha256:f8e48e9b" in bullet                      # netlist hash
    assert "30204 `sky130_fd_sc_hd` instances" in bullet
    assert "`primitives.v` " + record_lib.sha256(Path(gate["cell_models"][0])) in bullet
    assert "open_pdks `f6eeac7dad08`" in bullet              # the installed revision
    assert "`FUNCTIONAL`" in bullet and "`UNIT_DELAY` = `#1`" in bullet
    assert "**Pre-layout, no SDF back-annotation**" in bullet
    assert "`options.sdf` is `null`" in bullet, "a JSON field reads as JSON, not Python None"
    assert "None" not in bullet
    assert "makes NO timing claim" in bullet
    assert "the sha256 above, not the path, is the netlist's identity" in bullet
    assert bullet.startswith("- **Gate-level simulation**:")
    assert bullet.endswith("\n")


def test_gate_bullet_names_native_options_defines_not_a_defines_file(tmp_path):
    """#134: options.defines is native at the pin; no defines source file exists."""
    _, bullet = record_lib.gate_level_bullets(_gate(tmp_path), tmp_path, "aes")
    assert "forwards `options.defines` itself" in bullet
    assert "no `+define+` source file is used" in bullet


def test_gate_bullet_names_every_excluded_testcase_with_its_reason(tmp_path):
    """AC5/AC2: a check not run at gate level is named in the record, not omitted."""
    gate = _gate(tmp_path, excluded={"test_million_a": "about 2M cycles"})
    _, bullet = record_lib.gate_level_bullets(gate, tmp_path, "sha256")
    assert "**not run at gate level**: `test_million_a` (about 2M cycles)" in bullet
    _, none = record_lib.gate_level_bullets(_gate(tmp_path), tmp_path, "aes")
    assert "no testcase of this bench was left out" in none


def test_gate_bullet_names_the_core_s_own_negative_control_command(tmp_path):
    for core in ("aes", "sha256"):
        _, bullet = record_lib.gate_level_bullets(_gate(tmp_path), tmp_path, core)
        assert f"./verification/rtl/{core}/run.sh --gate-level --negative-control" in bullet


def test_gate_bullet_links_the_klayout_tools_tool_gap(tmp_path):
    """The friction protocol: the gap is linked from the record (AC6)."""
    _, bullet = record_lib.gate_level_bullets(_gate(tmp_path), tmp_path, "aes")
    assert "2AMLogic/klayout-tools" in bullet
    assert "native `defines` field" in bullet
    assert "#4196" not in bullet
    assert record_lib._KLT_CHAIN_GAP in bullet


# --- the power-up mode (issue #187) -------------------------------------------

POWER_JSON = {
    "netlist_path": "verification/rtl/aes/.klt/synthesize/run-abc/aes_core_synth.v",
    "netlist_sha256": "f8e48e9b", "instance_count": 30204,
    "cell_models": [], "defines": {"FUNCTIONAL": None, "UNIT_DELAY": "#1"}, "sdf": None,
    "mode": "random", "seeds": [1, 2], "clock": "clk", "state_elements": 559, "d_nets": 559,
    "status": "pass",
    "testcases": {"test_aes_core": {
        "status": "pass", "passed_count": 2, "failed_count": 0, "test_count": 2,
        "tests": [{"name": "test_aes_core", "status": "pass", "sim_time_ns": 74850.0, "initial_state_seed": s}
                  for s in (1, 2)],
        "runs": [{"seed": s, "status": "pass",
                  "results_xml": {"path": f"flow/build/aes/power-up-test_aes_core/.klt/x{s}.xml",
                                  "scope": "repo", "sha256": f"sha256:{s}"},
                  "power_up": f"zeroize_at=50.0ns checked_at=70.0ns rk_q=0x{s}"}
                 for s in (1, 2)]}},
    "excluded": {},
}
CONTROL_JSON = {
    "define": "AES_NEG_PWRUP", "mutation": "omits the rk_q zeroize assignment",
    "mode": "random", "seeds": [1, 2], "clock": "clk", "state_elements": 559, "d_nets": 559,
    "netlist_sha256": "b" * 64,
    "detecting": [{"seed": 1, "assertion": "startup zeroize: rk_q=0x3f (expected 0)"}],
    "not_detecting": [2], "failed_elsewhere": [], "enable_flops": 128, "plain_flops": 431,
    "status": "caught",
}


def _power(tmp_path, **over):
    power = {**POWER_JSON, **over}
    if not power["cell_models"]:
        power["cell_models"] = _gate(tmp_path)["cell_models"]
    return power


def test_an_ordinary_record_carries_no_power_up_section(tmp_path, monkeypatch):
    """A plain or gate-level run must never imply seeded power-up states."""
    contexts = []
    writes = _record(tmp_path, monkeypatch, WASM_BYTES,
                     files=[("gate.json", _gate(tmp_path))], contexts=contexts)
    assert len(writes) == 1 and contexts[0].power_up is None and contexts[0].power_up_control is None
    assert "power_up" not in writes[0][3]


def test_power_up_record_carries_the_seeds_klt_ran_and_the_control_that_bit(tmp_path, monkeypatch):
    """AC4: mode, seeds, per-seed verdicts, netlist hash, no SDF, and the paired control."""
    contexts = []
    writes = _record(tmp_path, monkeypatch, WASM_BYTES,
                     files=[("gate.json", _gate(tmp_path)), ("power-up.json", _power(tmp_path)),
                            ("powerup-negctl-verdict.json", CONTROL_JSON)], contexts=contexts)
    assert len(writes) == 1
    assert contexts[0].power_up == _power(tmp_path) and contexts[0].power_up_control == CONTROL_JSON
    meta = writes[0][3]["power_up"]
    assert (meta["mode"], meta["seeds"], meta["clock"]) == ("random", [1, 2], "clk")
    assert (meta["state_elements"], meta["d_nets"], meta["netlist_sha256"], meta["sdf"]) == (
        559, 559, "f8e48e9b", None)
    assert [(r["seed"], r["status"], r["results_xml"]["sha256"]) for r in meta["runs"]] == [
        (1, "pass", "sha256:1"), (2, "pass", "sha256:2")]
    assert meta["negative_control"] == CONTROL_JSON


@pytest.mark.parametrize("power_over, control, verdict", [
    ({"status": "fail"}, CONTROL_JSON, "power-up=fail control=caught"),
    ({}, None, "power-up=pass control=missing"),
    ({}, {**CONTROL_JSON, "status": "missed", "detecting": []}, "power-up=pass control=missed"),
], ids=["seed-failed", "no-control", "control-missed"])
def test_power_up_record_refuses_without_passing_seeds_and_a_caught_control(
        tmp_path, monkeypatch, capsys, power_over, control, verdict):
    """A startup check whose control did not bite is not evidence; neither is a
    seeded run that failed on a seed."""
    files = [("power-up.json", _power(tmp_path, **power_over))]
    if control is not None:
        files.append(("powerup-negctl-verdict.json", control))
    assert _record(tmp_path, monkeypatch, WASM_BYTES, files=files) == []
    assert f"simulation=pass {verdict} synthesis=ok latches=0 -> FAIL" in capsys.readouterr().out


def _aes_maker():
    import importlib.util
    spec = importlib.util.spec_from_file_location("aes_make_record", REPO / "verification/rtl/aes/make_record.py")
    maker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(maker)
    return maker


def test_aes_power_up_bullets_state_what_was_seeded_checked_and_caught(tmp_path):
    """The AES record's power-up bullets, read from the two documents above."""
    maker = _aes_maker()
    assert maker.powerup_bullets(None, None) == "", "no power-up run, no power-up text"
    text = maker.powerup_bullets(_power(tmp_path), CONTROL_JSON)
    assert text.startswith("- **Power-up zeroize (seeded gate-level, issue #187)**:")
    assert "mode `random`, seeds [1, 2], capture clock `clk`" in text
    assert "`state_elements` 559 and `d_nets` 559, so every flop drew its own bit" in text
    assert "296 of the 559 are flops Yosys derived" in text and "263 architectural register bits" in text
    assert "`zeroize` asserted at t = 50.0ns" in text and "read at the settled falling edge t = 70.0ns" in text
    assert "seed 1 PASS (at the zeroize edge: rk_q=0x1); seed 2 PASS (at the zeroize edge: rk_q=0x2)" in text
    assert "passed on every seed (test_aes_core: 2/2 passed)" in text
    assert "`options.sdf` is `null`" in text and "NO timing claim" in text
    assert "- **Power-up negative control**:" in text and "built with `AES_NEG_PWRUP`" in text
    assert "names the fault: 1; the first of them read `rk_q=0x3f` in `rk_q`" in text
    assert "the register held a seeded value that zeroize did not clear" in text
    assert "Seeds not detecting it: 2" in text
    assert "a later vector failure is not accepted as this evidence" in text
    assert "- **Why AES alone**:" in text and "`rst_n`" in text
    assert "None" not in text


def test_power_up_bullet_explains_an_unknown_control_register_from_the_netlist(tmp_path):
    """The control build maps the omitted register to enable flops; the record says so."""
    control = {**CONTROL_JSON,
               "detecting": [{"seed": 1, "assertion": "startup zeroize: rk_q=" + "X" * 128 + " (expected 0)"}]}
    text = _aes_maker().powerup_bullets(_power(tmp_path), control)
    assert "read `rk_q = 128 unknown bits` in `rk_q` -- the register powered up unknown, not seeded" in text
    assert "128 of its flops are enable flops (`edfxtp`" in text and "the other 431 are plain `dfxtp`" in text
    assert "the shim forces only D" in text


def test_at_least_two_cores_have_a_gate_level_mode():
    """Issue #179 delivers it for aes and sha256; guards the derivation above."""
    assert {"verification/rtl/aes", "verification/rtl/sha256"} <= set(GATE_CORES)


@pytest.mark.parametrize("core", GATE_CORES)
def test_gate_core_derives_from_rtl_request_with_no_static_or_template_gate_request(core):
    """The netlist path is per-run and derived from sim-request.json at run time."""
    assert (REPO / core / "sim-request.json").is_file()
    assert not (REPO / core / "sim-gate-request.json").exists()
    assert not (REPO / core / "sim-gate-request.json.in").exists()


@pytest.mark.parametrize("core", GATE_CORES)
def test_gate_core_generator_does_not_hand_write_the_gate_level_text(core):
    """Both cores say the same things about a netlist run; main() builds them once."""
    text = (REPO / core / "make_record.py").read_text()
    assert "{ctx.gate_provenance}" in text
    assert "{ctx.gate_level}" in text
    assert "No gate-level simulation was run" not in text
    assert "- **Gate-level simulation**" not in text

# --- the config.sby readers: one contract, pinned here (issues #165, #194, ----
# --- #221, #259; consolidated by operator ruling 2026-11-17, issue #263) ------
#
# The whole depth/mode reader contract lives in this file, run against
# record_lib directly. It used to be re-asserted through every generator's
# import of these readers in test_keyladder_formal_record.py; that 3-handle
# parametrization was reversed by the operator ruling (round 20261116-r15,
# slate s3) and the guard against a re-introduced generator-local copy is now
# that file's identity assertions (test_both_generators_use_the_shared_readers).

# A real config.sby, byte-for-byte as the pinned yowasp-yosys wheel
# (YOWASP_YOSYS_VERSION in scripts/setup-env.sh) wrote it for a two-task file whose
# `[options]` read `mode bmc` / `a: depth 5` / `b: depth 7`. Captured from the tool
# rather than hand-written, so a format change in a re-pinned sby breaks these rows
# instead of silently changing a record's Depth column.
REAL_CONFIG_SBY = """[options]
mode bmc
depth 5

[engines]
smtbmc z3

[script]
read_verilog -formal tiny.v
prep -flatten -top tiny

[files]
tiny.v
"""


def _sby_workdir(tmp_path, config):
    d = tmp_path / "task"
    d.mkdir()
    if config is not None:
        (d / "config.sby").write_text(config)
    return d


@pytest.mark.parametrize("config,expected", [
    # the reader parses the resolved config exactly as sby wrote it (and the
    # drbg-trng file's plain multi-section read: options, engines, script, files)
    (REAL_CONFIG_SBY, 5),
    # sby writes the depth of THIS task, `[tasks]` prefixes already resolved;
    # the reader never resolves `net:` itself
    ("[options]\nmode prove\ndepth 2\n", 2),
    # sby strips a trailing ` #...` from an [options] line; so does the reader
    ("[options]\nmode bmc\ndepth 24  # bounded\n", 24),
    # comment and blank lines inside [options] are skipped
    ("[options]\n# the knob below is p6.sby's own\n\nmode prove\ndepth 16\n", 16),
    # only [options] configures the run: a `depth` word in [script] (e.g. a
    # define) is not the run's depth, even over a depth that is stated
    ("[options]\nmode bmc\ndepth 32\n\n[script]\n"
     "read_verilog -formal -Ddepth 99 dut.v\nprep -top keyladder\n", 32),
    # ...and with no depth in [options] at all, a script `depth` word still
    # reads None -- never the script's 99
    ("[options]\nmode bmc\n\n[script]\nread_verilog -Ddepth 99 dut.v\n", None),
    # sby tests for a header on the comment-stripped line inside its strip
    # sections, so `[script]  # a ] b` still ends [options] mode and a later
    # bare `depth` is not read (issue #194) -- the case the pre-#259
    # raw-line header match got wrong
    ("[options]\ndepth 4\n\n[script]  # a ] b\ndepth 99\n", 4),
    # sby does NOT strip comments inside [script], so `[options]  # trick` there
    # is not a header to sby and must not re-open options mode here either
    ("[options]\nmode bmc\ndepth 4\n\n[script]\nread_verilog tiny.v\n"
     "[options]  # trick\ndepth 99\n", 4),
    # sby does not strip before the first section either, so a commented
    # `[options]` at the very top opens no section and reads no depth
    ("[options]  # not really\nmode bmc\ndepth 4\n", None),
    # sby's [options] reader is a dict assignment: a later line overrides
    ("[options]\ndepth 8\ndepth 16\n", 16),
    # [options] re-entered after [script]: last assignment wins
    ("[options]\ndepth 4\n\n[script]\nx\n\n[options]\ndepth 6\n", 6),
    # no config.sby: sby never wrote one, so no depth
    (None, None),
    # sby defaults depth to 20. A record must state what ran, so None, never 20
    ("[options]\nmode bmc\ntimeout 1500\n", None),
    # a depth that is not all digits is no depth, never a crash: the last
    # assignment in [options] wins whatever it holds, so a trailing non-digit
    # erases an earlier valid depth (sby's [options] reader is a dict
    # assignment) and an earlier non-digit is simply overwritten by a valid one
    ("[options]\ndepth abc\n", None),
    ("[options]\ndepth 7\ndepth 4x\n", None),
    ("[options]\ndepth 4x\ndepth 7\n", 7),
])
def test_sby_depth(tmp_path, config, expected):
    """The one shared config.sby depth reader, pinned once against record_lib."""
    assert record_lib.sby_depth(_sby_workdir(tmp_path, config)) == expected


@pytest.mark.parametrize("config,expected", [
    (REAL_CONFIG_SBY, "bmc"),
    # no config.sby means sby never wrote one: None, and the caller must
    # refuse -- this is the one None that is a broken run, not an unbounded
    # one (issue #224)
    (None, None),
    # only `[options]` configures the run; a `mode` word elsewhere is not one.
    # The `[script]` body carries a literal `mode prove` line, so this fails if
    # `[options]` tracking is removed and every line is scanned (issue #243)
    ("[options]\nmode bmc\n\n[script]\n"
     "mode prove\nread_verilog -formal dut.v\nprep -top top\n", "bmc"),
    # sby strips a trailing ` #...` from an [options] line; so does the reader
    ("[options]\nmode prove  # unbounded\n", "prove"),
    # sby's [options] reader is a dict assignment: a later line overrides
    ("[options]\nmode bmc\nmode prove\n", "prove"),
    # sby does NOT strip comments inside [script], so a commented `[options]`
    # there opens no options block and a later bare `mode` line is not one
    # either. This pins correct behaviour, not a regression fix: the DRBG/TRNG
    # generator-local copy the #259 consolidation replaced matched the header
    # on the raw line before any strip
    ("[options]\nmode bmc\n\n[script]\n# [options]\nmode prove\nprep -top top\n",
     "bmc"),
    # the case the pre-#259 generator-local copy actually got wrong: `[script]`
    # carries a trailing comment, inside a section sby itself comment-strips,
    # so sby -- and the shared reader -- see the header on the stripped line.
    # The old copy matched the header on the raw line, the commented header
    # never matched, `[options]` never closed, and it misread the script's
    # `mode prove` as this task's mode. Fails against the pre-consolidation copy
    ("[options]\nmode bmc\n\n[script]  # a ] b\nmode prove\nprep -top top\n", "bmc"),
])
def test_sby_mode(tmp_path, config, expected):
    """The one shared config.sby mode reader, pinned once against record_lib."""
    assert record_lib.sby_mode(_sby_workdir(tmp_path, config)) == expected


@pytest.mark.parametrize("log,expected", [
    # all three lines, the maximum on the assertion line
    ("##   Checking assumptions and assertions in step 0..\n"
     "##   Checking cover reachability in step 9..\n"
     "##   Checking assertions in step 14..\n", 14),
    # the maximum on the assumptions-and-assertions line, which a scrape
    # that knows only the plain assertion line misses
    ("##   Checking assertions in step 14..\n"
     "##   Checking assumptions and assertions in step 22..\n", 22),
    # a `mode cover` run emits only the cover-reachability line; the mixed
    # log above cannot catch its loss, its maximum being on an assertion line
    ("##   Checking cover reachability in step 12..\n", 12),
    # no checking line: sby died before any step -- None, not zero
    ("engine killed before any step\n", None),
])
def test_sby_steps_checked(log, expected):
    """The one scrape behind both record families' steps_checked (issue #259):
    the assertion-checking line a bounded run emits, its assumptions variant
    and the cover-reachability line a `mode cover` run emits, the maximum over
    all of them; a log with no checking line says nothing. Run once against
    record_lib itself: the per-handle copies in test_keyladder_formal_record.py
    were folded in here by the operator ruling of 2026-11-23 (issue #307), and
    that file's identity assertions still guard the generators' wiring."""
    assert record_lib.sby_steps_checked(log) == expected


@pytest.mark.parametrize("flow,task_dir,reached,trace", [
    ("bus_fault", "p11_cover", 2, False),
    ("engine_release", "p4_cover_win", 2, False),
    ("bus_isolation", "p1_cover", {"p10_cov_a": 8, "cov_other": 5}, False),
    ("zeroize", ".", 3, True),
])
def test_sby_cover_and_trace_formats(tmp_path, flow, task_dir, reached, trace):
    gen = _load(f"verification/formal/{flow}/make_record.py")
    task = "cover_win" if flow == "engine_release" else "cover"
    d = tmp_path / task_dir
    (d / "engine_0").mkdir(parents=True)
    (d / "config.sby").write_text("[options]\nmode cover\ndepth 12\n")
    (d / "engine_0/trace0.aiw").touch()
    (d / "logfile.txt").write_text(
        "Reached cover statement in step 3 at top: p10_cov_a\n"
        "Reached cover statement in step 5 at top: cov_other\n"
        "Reached cover statement in step 8 at top: p10_cov_a\n"
        "Reached cover statement in step 9 at top.sub: p10_cov_b\n"
        "Reached cover statement in step 10 at top.sub: p10_cov_c\n")

    missing = gen.collect(tmp_path, task)
    assert (missing["status"], missing["depth"], missing["mode"]) == ("MISSING", 12, "cover")
    assert not missing["trace"] and not missing["reached"]

    (d / "status").write_text("PASS 0 1\n")
    row = gen.collect(tmp_path, task)
    assert row["status"] == "PASS"
    assert row["reached"] == reached
    assert row["trace"] is trace


def test_bus_fault_negative_control(tmp_path):
    gen = _load("verification/formal/bus_fault/make_record.py")
    task = "neg_p2_cmdpath"
    d = tmp_path / f"p11_{task}"
    (d / "engine_0").mkdir(parents=True)
    (d / "config.sby").write_text("[options]\nmode bmc\ndepth 12\n")
    (d / "status").write_text("FAIL 0 1\n")
    log = d / "logfile.txt"
    expected = "Assert failed in top: p11_2_state\n"
    log.write_text(expected + "Assert failed in top: other\n" + expected)
    assert gen.judge(gen.collect(tmp_path, task), 0) == "no counterexample trace"

    (d / "engine_0/trace.vcd").touch()
    row = gen.collect(tmp_path, task)
    assert row["failed"] == ["other", "p11_2_state"]
    assert gen.judge(row, 0) == "failed on ['other'], not on p11_2_*"

    log.write_text("")
    assert gen.judge(gen.collect(tmp_path, task), 0) == "no counterexample trace"
    log.write_text(expected)
    assert gen.judge(gen.collect(tmp_path, task), 0) is None

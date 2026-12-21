import json
import subprocess
import sys

from verification import check_script_docs

LINT = (
    "python3 -m compileall -q verification flow"
    " && python3 verification/check_pins.py"
    " && python3 verification/check_script_docs.py"
)
# What `npm run test` picks up, as `test_files()` reports it from the directory.
TEST_INVENTORY = ["test_check_pins.py", "test_check_script_docs.py"]

README_OK = """\
## What CI runs vs. what stays local

| Where | What |
|---|---|
| CI `lint` | `compileall`; `check_pins.py` (pins agree); `check_script_docs.py` (this table's inventory) |
| CI `model` | the pytest run: `test_check_pins.py` (pin resolution), `test_check_script_docs.py` (this table's inventory) |
| CI `reuse` | `check_reuse.py` re-hashes each `reuse.lock.json` file |
| CI `verify` | the benches |
"""


def _rows(readme=README_OK):
    text = readme
    return (
        check_script_docs.find_row(text, check_script_docs.LINT_ROW_LABEL),
        check_script_docs.find_row(text, check_script_docs.MODEL_ROW_LABEL),
    )


def test_matching_inventory_passes():
    lint_row, model_row = _rows()
    assert check_script_docs.check(LINT, TEST_INVENTORY, lint_row, model_row) == []


def test_missing_lint_row_entry_fails():
    """A checker added to `lint` but not to the row is named by the error."""
    lint_row, model_row = _rows()
    errors = check_script_docs.check(
        LINT + " && python3 verification/check_roadmap.py",
        TEST_INVENTORY,
        lint_row,
        model_row,
    )
    assert len(errors) == 1
    assert "check_roadmap.py" in errors[0]
    assert "CI `lint`" in errors[0]


def test_missing_model_row_entry_fails():
    """The #229 drift: a self-test in the inventory but absent from the model row."""
    lint_row, model_row = _rows()
    errors = check_script_docs.check(
        LINT,
        TEST_INVENTORY + ["test_trng_if_record.py"],
        lint_row,
        model_row,
    )
    assert len(errors) == 1
    assert "test_trng_if_record.py" in errors[0]
    assert "CI `model`" in errors[0]


def test_on_disk_module_missing_from_row_is_named(tmp_path):
    """The #122 gap: a self-test on disk that the row never names is demanded."""
    (tmp_path / "test_check_pins.py").write_text("")
    (tmp_path / "test_unlisted.py").write_text("")
    lint_row, model_row = _rows()
    errors = check_script_docs.check(
        LINT, check_script_docs.test_files(tmp_path), lint_row, model_row
    )
    assert len(errors) == 1
    assert "test_unlisted.py" in errors[0]
    assert "CI `model`" in errors[0]


def test_files_reads_the_directory_glob(tmp_path):
    """The inventory is what the `test` glob matches: test_*.py directly under it."""
    (tmp_path / "test_b.py").write_text("")
    (tmp_path / "test_a.py").write_text("")
    (tmp_path / "check_pins.py").write_text("")
    (tmp_path / "testify.py").write_text("")
    nested = tmp_path / "rtl"
    nested.mkdir()
    (nested / "test_nested.py").write_text("")
    assert check_script_docs.test_files(tmp_path) == ["test_a.py", "test_b.py"]


def test_files_default_directory_is_the_one_npm_test_globs():
    """With no argument the inventory is <repo>/verification's, and never empty.

    Pins the fail-open path: a wrong default directory would read as an empty
    inventory, which `check()` passes vacuously by design."""
    on_disk = sorted(
        p.name
        for p in (check_script_docs.REPO_ROOT / "verification").iterdir()
        if p.name.startswith("test_") and p.name.endswith(".py")
    )
    assert on_disk
    assert check_script_docs.test_files() == on_disk


def test_absent_row_fails():
    """A moved or deleted row must fail loudly, never pass vacuously."""
    lint_row, model_row = _rows()
    errors = check_script_docs.check(LINT, TEST_INVENTORY, None, model_row)
    assert len(errors) == 1 and "no 'CI `lint`' row" in errors[0]
    errors = check_script_docs.check(LINT, TEST_INVENTORY, lint_row, None)
    assert len(errors) == 1 and "no 'CI `model`' row" in errors[0]


def test_lint_row_without_checker_filename_fails():
    """A reworded row that names no checker at all trips the guard."""
    lint_row, model_row = _rows()
    reworded = lint_row.replace(
        "`check_pins.py` (pins agree); `check_script_docs.py` (this table's inventory)",
        "the pin check and the script-docs check",
    )
    errors = check_script_docs.check(LINT, TEST_INVENTORY, reworded, model_row)
    assert len(errors) == 3
    assert any("names no checker filename" in e for e in errors)
    assert any("check_pins.py" in e for e in errors)
    assert any("check_script_docs.py" in e for e in errors)


def test_model_row_without_selftest_filename_fails():
    lint_row, model_row = _rows()
    reworded = model_row.replace(
        "`test_check_pins.py` (pin resolution), `test_check_script_docs.py`"
        " (this table's inventory)",
        "the pin and script-docs self-tests",
    )
    errors = check_script_docs.check(LINT, TEST_INVENTORY, lint_row, reworded)
    assert len(errors) == 3
    assert any("names no self-test filename" in e for e in errors)
    assert any("test_check_pins.py" in e for e in errors)
    assert any("test_check_script_docs.py" in e for e in errors)


def test_checker_invoked_with_arguments_still_demanded():
    lint_row, model_row = _rows()
    lint = LINT + " && python3 verification/check_roadmap.py --strict"
    errors = check_script_docs.check(lint, TEST_INVENTORY, lint_row, model_row)
    assert len(errors) == 1 and "check_roadmap.py" in errors[0]


def test_check_star_script_outside_lint_is_not_demanded():
    """check_reuse.py lives in check:reuse, not lint: never demanded here."""
    lint_row, model_row = _rows()
    assert "check_reuse.py" not in lint_row
    assert check_script_docs.check(LINT, TEST_INVENTORY, lint_row, model_row) == []


def test_rows_found_by_label_cell_after_a_rewrite():
    """Rows above shift and wording changes: the label cell is the anchor."""
    readme = README_OK.replace(
        "## What CI runs vs. what stays local",
        "## What CI runs vs. what stays local\n\n| Where | What |\n|---|---|\n"
        "| CI `verify` | moved above the lint row on a rewrite |",
    )
    readme = readme.replace("(this table's inventory)", "(the script inventory)")
    lint_row, model_row = _rows(readme)
    assert check_script_docs.check(LINT, TEST_INVENTORY, lint_row, model_row) == []


def test_name_inside_a_longer_name_is_not_a_match():
    """check_pins.py must not be satisfied by a row naming test_check_pins.py."""
    assert check_script_docs._name_in_text("test_check_pins.py", "check_pins.py") is False
    assert check_script_docs._name_in_text("`check_pins.py`", "check_pins.py") is True
    lint_row, model_row = _rows()
    # the model row names test_check_pins.py, which must not vouch for a
    # lint-row demand of check_pins.py on the lint row itself:
    assert check_script_docs._name_in_text(model_row, "check_pins.py") is False
    assert check_script_docs.check(LINT, TEST_INVENTORY, lint_row, model_row) == []


def test_repo_inventory_agrees():
    """The real surfaces: package.json and verification/ vs verification/README.md."""
    assert check_script_docs.main([]) == 0


def test_cli_uses_the_selected_packages_test_inventory(tmp_path):
    repo = check_script_docs.REPO_ROOT
    package = tmp_path / "project" / "package.json"
    verification = package.parent / "verification"
    verification.mkdir(parents=True)
    package.write_text((repo / "package.json").read_text())
    test_name = "test_cli_inventory_probe.py"
    (verification / test_name).write_text("")

    readme = tmp_path / "README.md"
    readme_text = (repo / "verification/README.md").read_text()
    readme.write_text(readme_text)
    command = [
        sys.executable,
        str(repo / "verification/check_script_docs.py"),
        "project/package.json",
        "README.md",
    ]

    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"the 'CI `model`' row does not name {test_name}" in result.stdout

    readme.write_text(
        readme_text.replace("| CI `model` |", f"| CI `model` | `{test_name}`,", 1)
    )
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_scripts_missing_in_package_json_demand_nothing():
    """A missing `lint` script still guards the row, but demands no names."""
    lint_row, model_row = _rows()
    assert check_script_docs.check("", TEST_INVENTORY, lint_row, model_row) == []

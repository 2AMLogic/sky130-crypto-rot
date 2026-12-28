import json
import subprocess
import sys

from verification import check_script_docs

LINT = (
    "python3 -m compileall -q verification flow"
    " && python3 verification/check_pins.py"
    " && python3 verification/check_script_docs.py"
)
README_OK = """\
## What CI runs vs. what stays local

| Where | What |
|---|---|
| CI `lint` | `compileall`; `check_pins.py` (pins agree); `check_script_docs.py` (this table's inventory) |
| CI `model` | the pytest run, including `test_check_pins.py` |
| CI `reuse` | `check_reuse.py` re-hashes each `reuse.lock.json` file |
| CI `verify` | the benches |
"""


def _lint_row(readme=README_OK):
    return check_script_docs.find_row(readme, check_script_docs.LINT_ROW_LABEL)


def test_matching_inventory_passes():
    lint_row = _lint_row()
    assert check_script_docs.check(LINT, lint_row) == []


def test_missing_lint_row_entry_fails():
    """A checker added to `lint` but not to the row is named by the error."""
    lint_row = _lint_row()
    errors = check_script_docs.check(
        LINT + " && python3 verification/check_roadmap.py", lint_row
    )
    assert len(errors) == 1
    assert "check_roadmap.py" in errors[0]
    assert "CI `lint`" in errors[0]


def test_absent_row_fails():
    """A moved or deleted row must fail loudly, never pass vacuously."""
    errors = check_script_docs.check(LINT, None)
    assert len(errors) == 1 and "no 'CI `lint`' row" in errors[0]


def test_lint_row_without_checker_filename_fails():
    """A reworded row that names no checker at all trips the guard."""
    lint_row = _lint_row()
    reworded = lint_row.replace(
        "`check_pins.py` (pins agree); `check_script_docs.py` (this table's inventory)",
        "the pin check and the script-docs check",
    )
    errors = check_script_docs.check(LINT, reworded)
    assert len(errors) == 3
    assert any("names no checker filename" in e for e in errors)
    assert any("check_pins.py" in e for e in errors)
    assert any("check_script_docs.py" in e for e in errors)


def test_checker_invoked_with_arguments_still_demanded():
    lint_row = _lint_row()
    lint = LINT + " && python3 verification/check_roadmap.py --strict"
    errors = check_script_docs.check(lint, lint_row)
    assert len(errors) == 1 and "check_roadmap.py" in errors[0]


def test_check_star_script_outside_lint_is_not_demanded():
    """check_reuse.py lives in check:reuse, not lint: never demanded here."""
    lint_row = _lint_row()
    assert "check_reuse.py" not in lint_row
    assert check_script_docs.check(LINT, lint_row) == []


def test_rows_found_by_label_cell_after_a_rewrite():
    """Rows above shift and wording changes: the label cell is the anchor."""
    readme = README_OK.replace(
        "## What CI runs vs. what stays local",
        "## What CI runs vs. what stays local\n\n| Where | What |\n|---|---|\n"
        "| CI `verify` | moved above the lint row on a rewrite |",
    )
    readme = readme.replace("(this table's inventory)", "(the script inventory)")
    lint_row = _lint_row(readme)
    assert check_script_docs.check(LINT, lint_row) == []


def test_name_inside_a_longer_name_is_not_a_match():
    """check_pins.py must not be satisfied by a row naming test_check_pins.py."""
    assert check_script_docs._name_in_text("test_check_pins.py", "check_pins.py") is False
    assert check_script_docs._name_in_text("`check_pins.py`", "check_pins.py") is True


def test_repo_inventory_agrees():
    """The real surfaces: package.json vs verification/README.md."""
    assert check_script_docs.main([]) == 0


def test_cli_uses_the_selected_package_and_readme(tmp_path):
    repo = check_script_docs.REPO_ROOT
    checker_name = "check_cli_inventory_probe.py"
    package = tmp_path / "project" / "package.json"
    package.parent.mkdir()
    scripts = json.loads((repo / "package.json").read_text())["scripts"]
    scripts["lint"] += f" && python3 verification/{checker_name}"
    package.write_text(json.dumps({"scripts": scripts}))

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
    assert f"the 'CI `lint`' row does not name {checker_name}" in result.stdout

    readme.write_text(
        readme_text.replace("| CI `lint` |", f"| CI `lint` | `{checker_name}`,", 1)
    )
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_scripts_missing_in_package_json_demand_nothing():
    """A missing `lint` script still guards the row, but demands no names."""
    lint_row = _lint_row()
    assert check_script_docs.check("", lint_row) == []

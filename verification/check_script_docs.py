"""Check that verification/README.md's CI rows name what package.json runs.

`package.json`'s `lint` script, the `test_*.py` files under verification/
and the CI table in verification/README.md each enumerate the repo's
checkers and self-tests, and nothing linked them: two consecutive checker
additions (#198 by hand, #227 not at all) drifted the table before this
check existed (issue #229). This checker derives the expected sets at
runtime -- the checkers from the `lint` string, the self-tests from the
directory its sibling `test` glob reads -- and asserts them against the
table, so a PR that adds a checker or a self-test without adding it to
the table fails lint.

Two checked pairs:

* **`scripts.lint` -> the `CI lint` row** -- every `verification/check_*.py`
  invoked in the `lint` string must be named in the row. Scoped to the
  `lint` string only: `check_reuse.py` lives in the separate `check:reuse`
  script and belongs to the `CI reuse` row, so it is deliberately not
  demanded here. A checker invoked with trailing arguments still counts:
  the match binds to the path token, not the whole command.
* **`verification/test_*.py` -> the `CI model` row** -- every self-test the
  selected package's `verification/` directory holds must be named in the
  row. `scripts.test` names no file:
  it runs the shell glob `verification/test_*.py`, so the expected set is
  read from the directory with the same pattern rather than parsed from
  the string (issue #405). What the glob matches and what the row must
  name therefore derive from one source and cannot drift. This also
  closes the gap #122 recorded, in which a committed self-test nobody
  listed ran in no job and was demanded by nothing: on disk, it now runs
  in CI and is demanded of the row.

The check is deliberately one-directional: containment only, in the
what-runs -> table direction (the `lint` string for checkers, the
directory for self-tests). A filename left behind in a row after
its checker is deleted or renamed is NOT flagged -- a stale name in a
doc table is the milder failure; the harmful direction (a checker or
self-test that runs but the table omits, the drift #229 recorded) is
the one asserted. The reverse assertion (table -> what runs) is not
safe to add: a row's gloss is free prose, so it would assert against
text whose vocabulary nobody controls -- a future gloss mentioning a
`check_*.py` or `test_*.py` name it does not invoke would fail the build
for a documentation choice, not for drift. No such hit exists in the
tree today (both checked rows name exactly the checkers and self-tests
that run), so this is a forward-looking risk, not a
present-tree one.

Containment also means an expected set that comes out empty passes
vacuously: if `scripts.lint` ever stops naming files individually (a
directory glob, say), nothing is demanded of its row. The row-filename
guard below still requires the row to name at least one filename of its
kind, so a reworded row fails -- but an emptied expected set does not,
by design (`test_scripts_missing_in_package_json_demand_nothing` pins
this for `lint`). The self-test half has no equivalent case: its
expected set is the directory, empty only when no self-test exists to
be demanded, and `npm run test` itself fails closed on an unmatched
glob (pytest exits 4 on the literal pattern).

`README.md`'s Reproduce block is deliberately NOT checked: its glosses are
prose ("pin check", not `check_pins.py`), and it now points at the table
instead of enumerating (issue #229). This table is the one surface where a
filename-containment assertion can be made without destroying what the
line is for.

Anti-silent-match guard (carried over from check_pins.py): a row that
cannot be located, or that is located but names no filename of its kind,
fails -- a checker that silently matches nothing after a rename is the
drift this guards against. Rows are located by their `| CI lint |` /
`| CI model |` label cell, not by line number, so edits elsewhere in the
table cannot misalign the check. A name counts as present only when it is
not the tail of a longer one (`check_pins.py` does not match inside
`test_check_pins.py`).

    python3 verification/check_script_docs.py [package.json [verification/README.md]]

Stdlib only. Checks that the two surfaces agree; it does not run anything
they name.
"""
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

LINT_ROW_LABEL = "CI `lint`"
MODEL_ROW_LABEL = "CI `model`"

# The invocation form the `lint` script uses. A checker invoked with
# trailing arguments still matches: the regex binds to the path token,
# not the command.
CHECK_INVOCATION = re.compile(r"verification/check_[A-Za-z0-9_]+\.py")

# The `test` script names no file: it runs `verification/test_*.py` as a
# shell glob, so the inventory is read from the directory with the same
# pattern -- files directly under verification/, no recursion.
TEST_GLOB = "test_*.py"
TEST_DIR = REPO_ROOT / "verification"

# What "carries a filename" means for each row kind; the lookbehind keeps a
# `test_*.py` name from counting as a `check_*.py` hit and vice versa. A row
# that names none of its kind fails even when the expected set is empty: the
# guard exists to catch renames, not just omissions.
LINT_ROW_FILENAME = re.compile(r"(?<![\w])check_[A-Za-z0-9_]+\.py")
MODEL_ROW_FILENAME = re.compile(r"(?<![\w])test_[A-Za-z0-9_]+\.py")


def lint_checkers(lint_script):
    """Basenames of the check_*.py files the `lint` string invokes, sorted."""
    return sorted(
        {m.group().rsplit("/", 1)[-1] for m in CHECK_INVOCATION.finditer(lint_script)}
    )


def test_files(directory=None):
    """Basenames of the test_*.py files the `test` glob runs, sorted.

    `directory` defaults to the repo's verification/, the directory
    `scripts.test` globs; only files directly under it match.
    """
    directory = TEST_DIR if directory is None else Path(directory)
    return sorted(p.name for p in directory.glob(TEST_GLOB))


def _name_in_text(text, basename):
    """True when basename appears in text not as the tail of a longer name."""
    return re.search(r"(?<![\w])" + re.escape(basename), text) is not None


def find_row(readme_text, label):
    """Return the table row line whose first cell is label, or None."""
    pattern = re.compile(r"\|\s*" + re.escape(label) + r"\s*\|")
    for line in readme_text.splitlines():
        if pattern.match(line):
            return line
    return None


def check(lint_script, test_inventory, lint_row, model_row):
    """Return a list of error strings (empty when the rows agree).

    `test_inventory` is what `npm run test` runs, as `test_files()` reports
    it from the directory; it is passed in rather than re-read so the
    demand can be exercised against any inventory.
    """
    errors = []
    for label, row, expected, kind_re, kind, runs in (
        (
            LINT_ROW_LABEL,
            lint_row,
            lint_checkers(lint_script),
            LINT_ROW_FILENAME,
            "checker",
            "`npm run lint` runs",
        ),
        (
            MODEL_ROW_LABEL,
            model_row,
            test_inventory,
            MODEL_ROW_FILENAME,
            "self-test",
            "`npm run test` runs",
        ),
    ):
        if row is None:
            errors.append(
                f"verification/README.md: no '{label}' row found, so the "
                f"npm-script inventory cannot be checked against it"
            )
            continue
        if not kind_re.search(row):
            errors.append(
                f"verification/README.md: the '{label}' row names no {kind} "
                f"filename; has the table been reworded? (a row that matches "
                f"nothing is the drift this checker guards against)"
            )
        for name in expected:
            if not _name_in_text(row, name):
                errors.append(
                    f"verification/README.md: the '{label}' row does not name "
                    f"{name}, which {runs}"
                )
    return errors


def main(argv):
    package_json = Path(argv[1]) if len(argv) > 1 else REPO_ROOT / "package.json"
    readme = (
        Path(argv[2]) if len(argv) > 2
        else REPO_ROOT / "verification/README.md"
    )
    scripts = json.loads(package_json.read_text()).get("scripts", {})
    text = readme.read_text()
    errors = check(
        scripts.get("lint", ""),
        test_files(package_json.parent / "verification"),
        find_row(text, LINT_ROW_LABEL),
        find_row(text, MODEL_ROW_LABEL),
    )
    for e in errors:
        print(f"FAIL {e}")
    if errors:
        return 1
    print(
        "script docs OK: package.json lint inventory and "
        f"verification/{TEST_GLOB} vs verification/README.md CI lint/model rows"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

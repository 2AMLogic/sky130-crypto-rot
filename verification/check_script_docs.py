"""Check that verification/README.md's CI lint row names what `npm run lint` runs.

`package.json`'s `lint` script and the CI table in verification/README.md each
enumerate the repo's checkers, and nothing linked them: two consecutive checker
additions (#198 by hand, #227 not at all) drifted the table before this check
existed (issue #229). This checker derives the expected set at runtime from the
`lint` string and asserts it against the table, so a PR that adds a checker
without adding it to the table fails lint.

The checked pair is **`scripts.lint` -> the `CI lint` row**: every
`verification/check_*.py` invoked in the `lint` string must be named in the row.
Scoped to the `lint` string only: `check_reuse.py` lives in the separate
`check:reuse` script and belongs to the `CI reuse` row, so it is deliberately
not demanded here. A checker invoked with trailing arguments still counts: the
match binds to the path token, not the whole command.

Self-tests are deliberately not listed anywhere (issue #432): `scripts.test`
runs the glob `verification/test_*.py`, so a committed self-test runs in CI
whether or not any document names it.

The check is deliberately one-directional: containment only, in the
what-runs -> table direction. A filename left behind in the row after its
checker is deleted or renamed is NOT flagged -- a stale name in a doc table is
the milder failure; the harmful direction (a checker that runs but the table
omits, the drift #229 recorded) is the one asserted. The reverse assertion
(table -> what runs) is not safe to add: the row's gloss is free prose, so it
would assert against text whose vocabulary nobody controls -- a future gloss
mentioning a `check_*.py` name it does not invoke would fail the build for a
documentation choice, not for drift.

Containment also means an expected set that comes out empty passes vacuously:
if `scripts.lint` ever stops naming files individually (a directory glob, say),
nothing is demanded of its row. The row-filename guard below still requires the
row to name at least one checker filename, so a reworded row fails -- but an
emptied expected set does not, by design
(`test_scripts_missing_in_package_json_demand_nothing` pins this).

`README.md`'s Reproduce block is deliberately NOT checked: its glosses are
prose ("pin check", not `check_pins.py`), and it now points at the table
instead of enumerating (issue #229). This table is the one surface where a
filename-containment assertion can be made without destroying what the
line is for.

Anti-silent-match guard (carried over from check_pins.py): a row that
cannot be located, or that is located but names no checker filename,
fails -- a checker that silently matches nothing after a rename is the
drift this guards against. The row is located by its `| CI lint |` label
cell, not by line number, so edits elsewhere in the table cannot misalign
the check. A name counts as present only when it is not the tail of a
longer one (`check_pins.py` does not match inside `test_check_pins.py`).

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

# The invocation form the `lint` script uses. A checker invoked with
# trailing arguments still matches: the regex binds to the path token,
# not the command.
CHECK_INVOCATION = re.compile(r"verification/check_[A-Za-z0-9_]+\.py")

# What "carries a filename" means for the row; the lookbehind keeps a
# `test_*.py` name from counting as a `check_*.py` hit. A row that names none
# fails even when the expected set is empty: the guard exists to catch renames,
# not just omissions.
LINT_ROW_FILENAME = re.compile(r"(?<![\w])check_[A-Za-z0-9_]+\.py")


def lint_checkers(lint_script):
    """Basenames of the check_*.py files the `lint` string invokes, sorted."""
    return sorted(
        {m.group().rsplit("/", 1)[-1] for m in CHECK_INVOCATION.finditer(lint_script)}
    )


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


def check(lint_script, lint_row):
    """Return a list of error strings (empty when the row agrees)."""
    if lint_row is None:
        return [
            f"verification/README.md: no '{LINT_ROW_LABEL}' row found, so the "
            f"npm-script inventory cannot be checked against it"
        ]
    errors = []
    if not LINT_ROW_FILENAME.search(lint_row):
        errors.append(
            f"verification/README.md: the '{LINT_ROW_LABEL}' row names no checker "
            f"filename; has the table been reworded? (a row that matches "
            f"nothing is the drift this checker guards against)"
        )
    for name in lint_checkers(lint_script):
        if not _name_in_text(lint_row, name):
            errors.append(
                f"verification/README.md: the '{LINT_ROW_LABEL}' row does not name "
                f"{name}, which `npm run lint` runs"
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
        find_row(text, LINT_ROW_LABEL),
    )
    for e in errors:
        print(f"FAIL {e}")
    if errors:
        return 1
    print(
        "script docs OK: package.json lint inventory vs "
        "verification/README.md CI lint row"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

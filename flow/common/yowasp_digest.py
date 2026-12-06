"""The one reader of the pinned Yosys build's identity: the `yosys.wasm` digest.

Yosys and the `abc` mapper compiled into it are pinned as the YoWASP wheel
(`yowasp-yosys`, scripts/setup-env.sh), a `py3-none-any` wheel whose single
WebAssembly module, `yowasp_yosys/yosys.wasm`, two hosts on the same pin
execute byte-identically. `yosys -V` names the Yosys version and nothing about
that mapper, so the mapper's identity is the sha256 of those bytes, and this
module is the only place that computes it. Two callers read it:
scripts/setup-env.sh compares it to YOWASP_YOSYS_WASM_SHA256 and refuses to
provision on a mismatch, and flow/common/record_lib.py writes it into every
record's `yosys_wasm` field. They disagreed only when the read failed: each
carried its own probe until issue #356, and the record side took the first line
of the child's output whatever its exit status, so a committed record names
its mapper as "Traceback (most recent call last):".

Run as a script under the interpreter the wheel is installed for -- the
project venv's `.venv/bin/python3`; the host Python cannot see the package --
it prints exactly one line, `sha256:<hex>`, and exits 0. A module it cannot
measure is a one-line reason on stderr and exit 1, so a caller that branches
on the exit status cannot take the reason for a digest; record_lib checks the
line's shape as well. The package is located with find_spec(), never imported:
no code of the wheel's own runs to identify it.

Standard library only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

PACKAGE = "yowasp_yosys"
MODULE = "yosys.wasm"
_CHUNK = 1 << 20


def wasm_path() -> Path:
    """The installed wheel's `yosys.wasm`; SystemExit, one line, if there is none."""
    spec = importlib.util.find_spec(PACKAGE)
    if spec is None:
        raise SystemExit(
            f"{PACKAGE} is not installed for {sys.executable}; the wheel lives only in the"
            " project venv -- run scripts/setup-env.sh, or this reader under .venv/bin/python3")
    directory = next(iter(spec.submodule_search_locations or ()), None)
    if directory is None:
        raise SystemExit(f"{PACKAGE} is installed for {sys.executable} but is not a package;"
                         " remove .venv and re-run scripts/setup-env.sh")
    path = Path(directory) / MODULE
    if not path.is_file():
        raise SystemExit(f"no {MODULE} at {path}; the {PACKAGE} install is incomplete --"
                         " remove .venv and re-run scripts/setup-env.sh")
    return path


def yowasp_digest() -> str:
    """`sha256:<hex>` of the installed wheel's `yosys.wasm`; SystemExit if unmeasurable."""
    path = wasm_path()
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                digest.update(chunk)
    except OSError as exc:
        raise SystemExit(f"cannot read {path}: {exc.strerror or exc}")
    return "sha256:" + digest.hexdigest()


def main() -> int:
    if sys.argv[1:]:
        print(f"usage: {Path(sys.argv[0]).name}   # prints sha256:<hex> of yosys.wasm",
              file=sys.stderr)
        return 2
    print(yowasp_digest())
    return 0


if __name__ == "__main__":
    sys.exit(main())

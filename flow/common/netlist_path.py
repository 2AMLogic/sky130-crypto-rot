"""The one reader of a `klt synthesize` response's `netlist_path` envelope.

`netlist_path` is either a bare string (legacy) or a `{path, scope}` object
(klayout-tools schema_version 2). Three consumers decode it -- the gate-level
request renderer and the timing request writer in flow/common/core_flow.sh, and
the committed-netlist freshness check -- and they must not disagree about which
envelopes they accept. This module decodes the object form; the string form is
returned unchanged, because each caller anchors a bare string against its own
base (the renderer joins it to the repo root only when it is relative, the
other two use it as written).

An object is accepted only when `scope` is "repo" and `path` is a nonempty
string; anything else raises SystemExit naming `who`, before any caller reads
the path. Callers keep their own independent checks (the gate digest match, the
freshness byte comparison).
"""
import json


def netlist_path(synth: dict, who: str):
    """The response's netlist path: a str, or for an object the repo-scoped path."""
    np = synth["netlist_path"]
    if not isinstance(np, dict):
        return np
    path = np.get("path")
    if np.get("scope") != "repo" or not isinstance(path, str) or not path:
        raise SystemExit(f"{who}: synthesis netlist_path is not repo-relative: "
                         + json.dumps(np))
    return path

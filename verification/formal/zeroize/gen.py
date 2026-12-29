#!/usr/bin/env python3
"""Stage the P-10 formal sources (issue #443). Standard library only.

Writes into --stage one scratch copy of every RTL module of crypto_rot_top
with observation ports spliced in, the wrapper fv_p10.v, the generated
per-register cover statements, the width definitions and p10.sby. No file
under rtl/ is edited; every splice replaces exactly one anchor and is
refused if the anchor is not found exactly once.

Observation ports (widths and members come from verification/formal/
key_regs.py, the one register list, shared with the structural check
cone_p12.py):

  f_key   the registers P-10 asserts zero after a zeroize event: the KEY
          registers (P-9's set) and the SCRATCH registers, in the table's
          order. In the top the registered-cleared group (everything below
          u_drbg, which clears from trng_if's registered zr_q) is the low
          part of the concatenation and the direct-cleared group the high
          part, so the wrapper can split it by one offset.
  f_rest  every other register (CONTROL, and EXCLUDED with its reason in
          the table), observed only: the completeness check accounts for
          every flip-flop of the flattened block through f_key + f_rest.
  f_ev    (top only) {zr, viol, sw_zeroize_wr, escalate_now, alarm_s2}.

With --abstract, the AES and SHA-256 round functions of the copies are
replaced by unconstrained values (anyseq): every register, every control
path and every clear branch stays the real RTL, only the VALUE a data
register loads when it is not clearing is freed. That is an
over-approximation for a "cleared after the event" property: it adds
states (any load value), it removes none, and the clear path does not read
the datapath. The key_in/block_in load of the AES state and the message
intake (sha256_core's block-buffer fill) stay real.

`--check-regs design.json` reads the flattened DUT (prep -flatten -top
crypto_rot_top on the staged sources, no wrapper) and refuses if any
flip-flop output bit is in neither port; it also lists f_key bits that are
not flip-flop outputs (constant after optimization; the assertion on them
is vacuous and the record says so).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]          # verification/formal/zeroize -> repo root
sys.path.insert(0, str(HERE.parent))

import key_regs  # noqa: E402



def once(text: str, old: str, new: str, what: str) -> str:
    if text.count(old) != 1:
        sys.exit(f"gen.py: {what}: expected exactly one {old!r}, found {text.count(old)}: "
                 "the RTL changed")
    return text.replace(old, new)


# ---- source census: every `reg` of every module is classified -------------
# `reg [..] name, name;`, and `output reg [..] name` on a port line (ending
# in a comma, or in nothing when it is the last port)
REG_RE = re.compile(r"^\s*(?:output\s+)?reg\s+(?:signed\s+)?(\[(\d+):(\d+)\]|\[[^\]]*\])?\s*"
                    r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?:=[^;]*)?(?:[;,]|\s*$)")
NUM_RANGE = re.compile(r"^\[(\d+):(\d+)\]$")


def module_text(text: str, module: str) -> str:
    m = re.search(rf"^module {re.escape(module)}\b", text, re.M)
    if not m:
        sys.exit(f"gen.py: module {module} not found")
    return text[m.start():text.index("\nendmodule", m.end())]


def elaborated_lines(text: str) -> list[str]:
    """The lines a module elaborates without -DFORMAL: outside functions and
    outside `ifdef FORMAL regions (the flow reads no -DFORMAL)."""
    out: list[str] = []
    in_function = False
    formal: list[bool] = []    # per nested conditional: is this the FORMAL branch?
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("`ifdef", "`ifndef")):
            formal.append(s.startswith("`ifdef FORMAL"))
        elif s.startswith("`endif"):
            formal.pop()
        elif s.startswith("`else") and formal:
            formal[-1] = False
        if in_function:
            if s.startswith("endfunction"):
                in_function = False
            continue
        if s.startswith("function"):
            in_function = True
            continue
        if not any(formal):
            out.append(line)
    return out


def declared_regs(lines: list[str]) -> dict[str, int]:
    """{name: width} of the module's `reg` declarations."""
    out: dict[str, int] = {}
    for line in lines:
        m = REG_RE.match(line)
        if m:
            rng = NUM_RANGE.match(m.group(1) or "")
            width = int(rng.group(1)) - int(rng.group(2)) + 1 if rng else (None if m.group(1) else 1)
            for name in m.group(4).split(","):
                out[name.strip()] = width
    return out


def check_sources() -> dict[str, str]:
    """Every classified register is a declared `reg` of its module with the
    declared width (the observation splice binds to it by name). Whether
    every flip-flop of the design IS classified is decided on the flattened
    design by --check-regs, which reads the real cells; this census cannot
    tell a flip-flop from a combinational `reg` by text alone."""
    texts = {m: (REPO / p).read_text() for m, p in key_regs.RTL_SOURCES.items()}
    for module, table in key_regs.REGISTERS.items():
        declared = declared_regs(elaborated_lines(module_text(texts[module], module)))
        absent = sorted(set(table) - set(declared))
        if absent:
            sys.exit(f"gen.py: {module}: classified but not a declared reg: {absent}")
        # a parameterized declaration has no numeric width to compare
        wrong = {r: (declared[r], spec[0]) for r, spec in table.items()
                 if declared[r] is not None and declared[r] != spec[0]}
        if wrong:
            sys.exit(f"gen.py: {module}: key_regs.py width differs from the RTL declaration "
                     f"(rtl, table): {wrong}")
        print(f"  {module}: {len(table)} registers classified, {sum(s[0] for s in table.values())} bits")
    return texts


# ---- observation splice ------------------------------------------------------
def members(module: str, kinds: tuple[str, ...]) -> list[tuple[str, int]]:
    return [(r, s[0]) for r, s in key_regs.REGISTERS[module].items() if s[1] in kinds]


def concat(names: list[str]) -> str:
    return ", ".join(names)


def widths(module: str) -> tuple[int, int]:
    """(f_key width, f_rest width) of a module and everything below it, from
    the table alone."""
    own_key = sum(w for _, w in members(module, (key_regs.KEY, key_regs.SCRATCH)))
    own_rest = sum(w for _, w in members(module, (key_regs.CONTROL, "excluded")))
    ch = key_regs.CHILDREN.get(module, ())
    return (own_key + sum(widths(m)[0] for _, m in ch),
            own_rest + sum(widths(m)[1] for _, m in ch))


def splice_module(src: str, module: str, last_port: str, inst_anchors: dict[str, str]) -> tuple[str, int, int]:
    """Add f_key/f_rest ports to `module` and connect every child's.

    inst_anchors: child instance name -> the text ending that instantiation's
    port list (ANCHORS), extended with the child's f_key/f_rest connections.
    """
    own_key = members(module, (key_regs.KEY, key_regs.SCRATCH))
    own_rest = members(module, (key_regs.CONTROL, "excluded"))
    children = key_regs.CHILDREN.get(module, ())
    mods = dict(children)
    key_w, rest_w = widths(module)
    key_names = [f"{r}" for r, _ in own_key] + [f"f_{c}_key" for c, _ in children]
    rest_names = [r for r, _ in own_rest] + [f"f_{c}_rest" for c, _ in children]
    wires = "".join(f"    wire [{widths(mods[c])[0] - 1}:0] f_{c}_key;\n"
                    f"    wire [{widths(mods[c])[1] - 1}:0] f_{c}_rest;\n" for c, _ in children)
    # the child observation wires are declared with the ports, before any
    # instantiation uses them (a use before the declaration would make an
    # implicit net of it)
    ports = (f"{last_port},\n    output wire [{key_w - 1}:0] f_key,\n"
             f"    output wire [{rest_w - 1}:0] f_rest\n);\n{wires.rstrip()}")
    src = once(src, f"{last_port}\n);", ports, f"{module} ports")
    for child, _ in children:
        anchor = inst_anchors[child]
        src = once(src, anchor,
                   f"{anchor[:-2].rstrip()},\n        .f_key(f_{child}_key), .f_rest(f_{child}_rest));",
                   f"{module} instance {child}")
    tail = (f"\n    assign f_key = {{{concat(key_names)}}};\n"
            f"    assign f_rest = {{{concat(rest_names)}}};\n")
    src = once(src, "\nendmodule", tail + "endmodule", f"{module} tail")
    return src, key_w, rest_w


# (module, child instance) -> the text ending that instantiation's port list,
# closing ");" included; the splice extends it with the child's f_key/f_rest
ANCHORS = {
    ("hmac_sha256", "core"): ".digest(c_digest), .digest_valid(c_dvalid)\n    );",
    ("keyladder", "prf"): ".mac(mac), .mac_valid(mac_valid), .busy(h_busy)\n    );",
    ("drbg_top", "u_drbg"): ".aes_busy(aes_busy), .aes_done(aes_done), .aes_out(aes_out));",
    ("drbg_top", "u_aes"): ".busy(aes_busy), .done(aes_done), .block_out(aes_out));",
    ("drbg_top", "u_if"): (".seed_ready(seed_ready), .seed(seed), .zeroize(zeroize), "
                           ".alarm_zeroized(alarm_zeroized));"),
    ("crypto_rot_top", "u_kdf"): ".rel_deny(rel_deny));",
    ("crypto_rot_top", "u_hmac"): ".mac(mac), .mac_valid(mac_valid), .busy(hmac_busy));",
    ("crypto_rot_top", "u_aes"): ".busy(aes_busy), .done(aes_done), .block_out(aes_blk));",
    ("crypto_rot_top", "u_drbg"): ".trng_bus_re(trng_bus_re), .trng_bus_wdata(trng_bus_wdata));",
}
LAST_PORT = {
    "sha256_core": "    output wire         digest_valid",
    "hmac_sha256": "    output wire         busy",
    "keyladder": "    output reg          rel_deny",
    "aes_core": "    output wire [127:0] block_out",
    "ctr_drbg": "    input  wire [127:0] aes_out",
    "trng_if": "    output wire         alarm_zeroized",
    "drbg_top": "    output wire [31:0]  trng_bus_wdata",
    "crypto_rot_top": "    output wire [31:0]  trng_bus_wdata",
}
ORDER = ("sha256_core", "aes_core", "hmac_sha256", "keyladder", "ctr_drbg",
         "trng_if", "drbg_top", "crypto_rot_top")

# ---- round-function abstraction ----------------------------------------------
ABSTRACT = {
    "sha256_core": [
        ("    wire [31:0] w_new = sg1 + w9 + sg0 + w0;\n",
         "    (* anyseq *) wire [31:0] w_new;\n"),
        ("    wire [31:0] a_new = ksadd(rb[63:32], rb[31:0]);\n",
         "    (* anyseq *) wire [31:0] a_new;\n"),
        ("    wire [31:0] e_new = ksadd(re[63:32], re[31:0]);\n",
         "    (* anyseq *) wire [31:0] e_new;\n"),
        ("    wire [255:0] sum = {\n"
         "        hh[255:224] + a, hh[223:192] + b, hh[191:160] + c, hh[159:128] + d,\n"
         "        hh[127:96]  + e, hh[95:64]   + f, hh[63:32]    + g, hh[31:0]    + h\n"
         "    };\n",
         "    (* anyseq *) wire [255:0] sum;\n"),
    ],
    "aes_core": [
        ("    wire [127:0] rk_fwd = key_next(rk_q, rcon(rnd_q + 4'd1));\n",
         "    (* anyseq *) wire [127:0] rk_fwd;\n"),
        ("    wire [127:0] rk_inv = key_prev(rk_q, rcon(rnd_q));\n",
         "    (* anyseq *) wire [127:0] rk_inv;\n"),
        ("    wire [127:0] enc_sr = shift_rows(sub_bytes(state_q));\n",
         "    (* anyseq *) wire [127:0] enc_sr;\n"),
        ("    wire [127:0] dec_t  = inv_sub_bytes(inv_shift_rows(state_q)) ^ rk_inv;\n",
         "    (* anyseq *) wire [127:0] dec_t;\n"),
        ("state_q <= mix_columns(enc_sr) ^ rk_fwd;", "state_q <= enc_sr ^ rk_fwd;"),
        ("state_q <= inv_mix_columns(dec_t);", "state_q <= dec_t;"),
    ],
}
# The clear-removed mutant: u_aes.state_q keeps its value through zeroize.
# state_q has no reset (aes_core is cleared by zeroize, which the top drives
# from ~rs2 after a reset), so this one edit removes its clear for every
# event, reset included.
AES_CLEAR_FROM = "        if (zeroize) begin\n            state_q <= 128'd0;\n"
AES_CLEAR_TO = "        if (zeroize) begin\n"


def write_variant(out: Path, texts: dict[str, str], suffix: str, abstract: bool,
                  aes_mutant: bool = False) -> None:
    for module in ORDER:
        src = texts[module]
        m = re.search(rf"^module {re.escape(module)}\b", src, re.M)
        src = module_text(src, module) + "\nendmodule\n"
        if abstract:
            for old, new in ABSTRACT.get(module, ()):
                src = once(src, old, new, f"{module} abstraction")
        if aes_mutant and module == "aes_core":
            src = once(src, AES_CLEAR_FROM, AES_CLEAR_TO, "aes_core clear-removed mutant")
        anchors = {c: a for (mod, c), a in ANCHORS.items() if mod == module}
        src, key_w, rest_w = splice_module(src, module, LAST_PORT[module], anchors)
        if module == "crypto_rot_top":
            src = once(src, "    output wire [31:0]  trng_bus_wdata,\n    output wire ",
                       "    output wire [31:0]  trng_bus_wdata,\n    output wire [4:0]   f_ev,\n"
                       "    output wire ", "top f_ev port")
            src = once(src, "    assign f_key = {",
                       "    assign f_ev = {zr, viol, sw_zeroize_wr, escalate_now, alarm_s2};\n"
                       "    assign f_key = {", "top f_ev assign")
        (out / f"{module}{suffix}.v").write_text(src)


def offsets() -> list[tuple[str, int, int]]:
    """[(flat register name, low bit offset in the top's f_key, width)], in
    the concatenation order splice_module builds: the first member of a
    concatenation is its most significant part."""
    out: list[tuple[str, int, int]] = []

    def walk(prefix: str, module: str, base: int) -> None:
        items: list[tuple[str, str, int]] = [("reg", r, w) for r, w in
                                             members(module, (key_regs.KEY, key_regs.SCRATCH))]
        items += [("child", c, widths(m)[0]) for c, m in key_regs.CHILDREN.get(module, ())]
        pos = base
        for kind, name, w in items:
            pos -= w
            if kind == "reg":
                out.append((key_regs.flat(prefix, name), pos, w))
            else:
                walk(key_regs.flat(prefix, name), dict(key_regs.CHILDREN[module])[name], pos + w)

    walk("", "crypto_rot_top", widths("crypto_rot_top")[0])
    return out


# The registers the formal cover tasks witness (on both models, within
# COVER_DEPTH cycles of reset): the slot values and metadata a key load
# writes, the KDF context and captured derivation parameters, the PRF's K0
# and first block bytes, the HMAC engine's K0 and first block bytes, the AES
# state and round keys, and one collected seed word. The registers that need
# a whole hash, a derivation or a DRBG instantiate to be loaded are too deep
# for a formal cover on this host and are witnessed by vacuity_tb.v.
COVERS_REAL = {
    "ctx_q", "u_kdf.s0", "u_kdf.s1", "u_kdf.s2", "u_kdf.s3", "u_kdf.v0", "u_kdf.v1", "u_kdf.v2",
    "u_kdf.v3", "u_kdf.m0", "u_kdf.m1", "u_kdf.m2", "u_kdf.m3", "u_kdf.l0", "u_kdf.l1", "u_kdf.l2",
    "u_kdf.l3", "u_kdf.d0", "u_kdf.d1", "u_kdf.d2", "u_kdf.d3", "u_kdf.cnt", "u_kdf.par_root",
    "u_kdf.par_sel", "u_kdf.dst", "u_kdf.mask_q", "u_kdf.ctx_q", "u_kdf.prf.k0", "u_kdf.prf.core.w",
    "u_hmac.k0", "u_hmac.core.w", "u_aes.state_q", "u_aes.rk_q", "u_drbg.u_if.seed_q",
}


def write_defs_and_covers(out: Path) -> dict:
    key_w, rest_w = widths("crypto_rot_top")
    reg_w = widths("drbg_top")[0]
    offs = offsets()
    # the registered group is the low part of f_key: every register below
    # u_drbg, and nothing else
    reg_names = {n for n, _, _ in offs if key_regs.is_registered(n)}
    low = {n for n, p, w in offs if p < reg_w}
    if reg_names != low or sum(w for _, p, w in offs if p < reg_w) != reg_w:
        sys.exit("gen.py: the registered-cleared group is not the low part of f_key")
    if sum(w for _, _, w in offs) != key_w:
        sys.exit("gen.py: cover offsets do not span f_key")
    (out / "p10_defs.vh").write_text(
        "// generated by gen.py from key_regs.py; do not edit\n"
        f"`define P10_KEY_W {key_w}\n`define P10_REG_W {reg_w}\n"
        f"`define P10_DIRECT_W {key_w - reg_w}\n`define P10_REST_W {rest_w}\n")
    lines = ["// generated by gen.py from key_regs.py; do not edit: one cover per",
             "// P-10 register a formal cover reaches on either model, in f_key's order",
             "// (included inside fv_p10.v). The rest of the list is witnessed by",
             "// vacuity_tb.v in simulation (p10_watch.v)."]
    by_name = {n: (pos, w) for n, pos, w in offs}
    unknown = sorted(COVERS_REAL - set(by_name))
    if unknown:
        sys.exit(f"gen.py: COVERS_REAL names registers not in the list: {unknown}")
    for n, pos, w in offs:
        if n in COVERS_REAL:
            lines.append(f"        p10_cov_{re.sub(r'\W', '_', n)}: cover (f_key[{pos} +: {w}] != 0);")
    (out / "p10_covers.v").write_text("\n".join(lines) + "\n")
    # the simulation witness's per-register watcher and report
    wl = ["// generated by gen.py from key_regs.py; do not edit: the simulation",
          "// witness's per-register watcher (included inside vacuity_tb.v).",
          f"    reg [{len(offs) - 1}:0] p10_seen = 0;",
          "    always @(posedge clk) begin"]
    for i, (n, pos, w) in enumerate(offs):
        wl.append(f"        if (f_key[{pos} +: {w}] != 0) p10_seen[{i}] <= 1'b1;")
    wl += ["    end",
           "    // the formal covers (a subset) and this watcher (all) cover the list between them",
           "    task p10_report;",
           "        integer i;",
           "        begin",
           f"            if (&p10_seen) $display(\"VACUITY-SIM: all {len(offs)} P-10 registers were nonzero in operation\");",
           "            else begin",
           "                $display(\"VACUITY-SIM: registers never nonzero:\");"]
    for i, (n, _, _) in enumerate(offs):
        wl.append(f"                if (!p10_seen[{i}]) $display(\"  {n}\");")
    wl += ["            end",
           "        end",
           "    endtask"]
    (out / "p10_watch.v").write_text("\n".join(wl) + "\n")
    shutil.copyfile(HERE / "vacuity_tb.v", out / "vacuity_tb.v")
    return {"key_w": key_w, "rest_w": rest_w, "reg_w": reg_w,
            "registers": [(n, p, w) for n, p, w in offs]}


# ---- bit-level completeness ---------------------------------------------------
def check_regs(design: Path) -> None:
    mod = json.loads(design.read_text())["modules"]["crypto_rot_top"]
    ports = {p: [b for b in mod["ports"][p]["bits"] if isinstance(b, int)]
             for p in ("f_key", "f_rest")}
    seen = {}
    for p, bits in ports.items():
        for b in bits:
            seen[b] = p
    names = {b: n for n, v in mod["netnames"].items() if not n.startswith("$") for b in v["bits"]}
    flops = [c for c in mod["cells"].values() if "ff" in c["type"].lower()]
    qbits = [b for c in flops for b in c["connections"]["Q"] if isinstance(b, int)]
    missing = sorted({names.get(b, str(b)) for b in qbits if b not in seen})
    consts = sorted(b for b in ports["f_key"] if b not in set(qbits) and b not in names)
    if not flops or missing:
        sys.exit(f"gen.py: register list incomplete -- flip-flops in neither f_key nor "
                 f"f_rest: {missing or 'no flip-flops found'}")
    print(f"register list complete: {len(qbits)} flip-flop bits, {len(ports['f_key'])} asserted "
          f"(f_key) and {len(ports['f_rest'])} observed only (f_rest)")
    if consts:
        print(f"note: {len(consts)} f_key bits are not flip-flop outputs after optimization")


# ---- one register layout for both harnesses ----------------------------------
Layout = list[tuple[str, int, int]]     # (flat register name, low bit, width)


def layout_of(members_msb_first: list[tuple[str, int]]) -> Layout:
    """The layout of a concatenation, lowest offset first."""
    out: Layout = []
    pos = 0
    for name, w in reversed(members_msb_first):
        out.append((name, pos, w))
        pos += w
    return out


def rtl_layout(stage: Path) -> Layout:
    """The layout of the top's f_key as the staged RTL actually wires it: each
    module's `assign f_key` is read back and every child port is expanded."""
    def walk(prefix: str, module: str) -> list[tuple[str, int]]:
        src = (stage / f"{module}_f.v").read_text()
        m = re.search(r"assign f_key = \{([^}]*)\};", src)
        if not m:
            sys.exit(f"gen.py: no f_key assignment in the staged {module}")
        children = dict(key_regs.CHILDREN.get(module, ()))
        out: list[tuple[str, int]] = []
        for item in (i.strip() for i in m.group(1).split(",")):
            child = item[2:-4] if item.startswith("f_") and item.endswith("_key") else None
            if child in children:
                out += walk(key_regs.flat(prefix, child), children[child])
            else:
                out.append((key_regs.flat(prefix, item), key_regs.REGISTERS[module][item][0]))
        return out

    return layout_of(walk("", "crypto_rot_top"))


def check_layout(reference: Layout, other: Layout, what: str) -> None:
    """Refuse unless every member has the same name, offset and width."""
    a, b = {n: (p, w) for n, p, w in reference}, {n: (p, w) for n, p, w in other}
    bad = sorted(n for n in set(a) | set(b) if a.get(n) != b.get(n))
    if bad or len(reference) != len(other):
        n = bad[0] if bad else "(duplicate member)"
        sys.exit(f"gen.py: {what}: f_key layout differs from the RTL harness in {len(bad)} "
                 f"members, first {n}: (offset, width) RTL {a.get(n)}, {what} {b.get(n)}")


# ---- committed netlist ------------------------------------------------------
def splice_netlist(flat: Path, out: Path) -> dict[str, int]:
    """Bind the P-10 registers in a FLATTENED netlist by their hierarchical
    wire names and splice f_key (and f_zr) into its top. Refuses a register
    that is missing or not at its RTL width."""
    text = flat.read_text()
    m = re.search(r"^module crypto_rot_top\b", text, re.M)
    if not m:
        sys.exit("gen.py: no module crypto_rot_top in the flattened netlist")
    end = text.index("\nendmodule", m.end())
    # a hierarchical name is an escaped identifier (`\u_kdf.s0 `, closed by the
    # space); a top-level one is plain (ctx_q)
    def vname(n: str) -> str:
        return "\\" + n + " " if "." in n else n

    bound: dict[str, int] = {}
    for name, w in key_regs.regs_of(key_regs.KEY) + key_regs.regs_of(key_regs.SCRATCH) + [("zr", 1)]:
        # a 1-bit wire is declared without a range
        rng = r"\[(\d+):0\] " if w > 1 else r"(?:\[(\d+):0\] )?"
        decl = re.findall(rf"wire {rng}{re.escape(vname(name))}(?!\w)", text)
        if not decl:
            sys.exit(f"gen.py: netlist register {name} did not survive synthesis as a named wire")
        if (int(decl[0]) + 1 if decl[0] else 1) != w:
            sys.exit(f"gen.py: netlist register {name} has {int(decl[0]) + 1} bits, the RTL declares {w}")
        bound[name] = w
    key_w, reg_w = widths("crypto_rot_top")[0], widths("drbg_top")[0]
    # the RTL harness's order (most significant first), NOT the table's KEY-then-
    # SCRATCH order: fv_p10.v splits f_key by offset into the two bound groups
    names = [n for n, _, _ in sorted(offsets(), key=lambda m: m[1], reverse=True)]
    if sorted(names) != sorted(n for n in bound if n != "zr"):
        sys.exit("gen.py: the netlist binding and the RTL layout name different registers")
    ports = f"  output [{key_w - 1}:0] f_key;\n  output f_zr;\n"
    assigns = ("  assign f_key = {" + ", ".join(vname(n) for n in names) + "};\n"
               "  assign f_zr = " + vname("zr") + ";\n")
    # the flattened module declares its ports in the header list: add them there too
    head = "module crypto_rot_top("
    if text.count(head) != 1:
        sys.exit("gen.py: unexpected module header in the flattened netlist")
    text = text.replace(head, head + "f_key, f_zr, ", 1)
    end = text.index("\nendmodule", text.index(head))
    out.write_text(text[:end + 1] + "\n// observation ports spliced by verification/formal/zeroize/gen.py\n"
                   + ports + assigns + text[end + 1:])
    # read the emitted assignment back and compare it with the RTL layout
    emitted = re.search(r"assign f_key = \{([^}]*)\};", assigns).group(1)
    got = [i.strip().lstrip("\\") for i in emitted.split(",")]
    check_layout(offsets(), layout_of([(n, bound[n]) for n in got]), "netlist")
    return {"registers": len(names), "bits": key_w, "registered_group": reg_w}


def wrapper_netlist(out: Path) -> None:
    """fv_p10_net.v: the RTL wrapper text with the netlist's observation ports
    (f_key and f_zr; no f_rest, no event sources)."""
    s = (HERE / "fv_p10.v").read_text()
    # the width definitions travel inside the file: the netlist stage has no
    # p10_defs.vh beside it
    s = once(s, "`include \"p10_defs.vh\"\n", (out.parent / "p10_defs.vh").read_text(), "wrapper defs")
    s = once(s, "    wire [`P10_REST_W-1:0]   f_rest;\n", "", "wrapper f_rest")
    s = once(s, "    wire [4:0]               f_ev;\n    wire                     f_zr     = f_ev[4];\n",
             "    wire                     f_zr;\n", "wrapper f_ev")
    s = once(s, ".f_key(f_key), .f_rest(f_rest), .f_ev(f_ev));", ".f_key(f_key), .f_zr(f_zr));",
             "wrapper ports")
    # the event-to-zr assertions are RTL-only (they read f_ev)
    out.write_text("`define P10_NETLIST\n" + s)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=Path, help="write the staged sources here (--netlist: the "
                    "directory for crypto_rot_top_net.v and fv_p10_net.v)")
    ap.add_argument("--netlist", type=Path, metavar="FLAT.v",
                    help="a flattened committed netlist (write_verilog): bind the P-10 registers "
                         "and splice the observation ports; writes crypto_rot_top_net.v beside --stage")
    ap.add_argument("--check-regs", type=Path)
    a = ap.parse_args()
    if a.stage:
        texts = check_sources()
        a.stage.mkdir(parents=True, exist_ok=True)
        # _f: real datapath; _fa: round functions abstracted; _fm/_fam: the
        # same two with u_aes.state_q's clear removed (negative control)
        write_variant(a.stage, texts, "_f", abstract=False)
        info = write_defs_and_covers(a.stage)
        write_variant(a.stage, texts, "_fa", abstract=True)
        write_variant(a.stage, texts, "_fam", abstract=True, aes_mutant=True)
        write_variant(a.stage, texts, "_fm", abstract=False, aes_mutant=True)
        for f in ("fv_p10.v", "p10.sby", "vacuity_tb.v"):
            (a.stage / f).write_text((HERE / f).read_text())
        check_layout(rtl_layout(a.stage), offsets(), "offsets()")
        print(f"staged: f_key {info['key_w']} bits (registered group {info['reg_w']}), "
              f"f_rest {info['rest_w']} bits, {len(info['registers'])} P-10 registers")
    if a.check_regs:
        check_regs(a.check_regs)
    if a.netlist:
        if not a.stage:
            sys.exit("gen.py: --netlist needs --stage (the directory to write into)")
        info = splice_netlist(a.netlist, a.stage / "crypto_rot_top_net.v")
        wrapper_netlist(a.stage / "fv_p10_net.v")
        print(f"netlist binding: {info['registers']} P-10 registers, {info['bits']} bits "
              f"(registered group {info['registered_group']}), every one at its RTL width")
    return 0


if __name__ == "__main__":
    sys.exit(main())

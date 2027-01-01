# crypto_rot_top -- committed gate-level netlist (T1 item 1)

The synthesized `sky130_fd_sc_hd` netlist of `rtl/crypto_rot_top.v`, committed
so the spec's netlist-marked properties (P-12 first; `spec/
key-isolation-properties.md`) are stated about a fixed artifact instead of a
regenerated one, and so the item-1 signoff inventory can bind it (issue #88).
The synthesis request itself is the pre-existing
`verification/rtl/crypto_rot_top/synth-request.json` (reused, not re-created).

| File | What it is |
|---|---|
| `crypto_rot_top_synth.v` | the netlist (90117 instances, `tt_025C_1v80`, pre-P&R). Not hand-edited: regenerate, never patch. |
| `synthesize-envelope.json` | the `klt synthesize` response of the run that produced the committed netlist (its `netlist_sha256` pins the netlist; `run_id`/scratch paths are that run's provenance, not reproducible). |
| `flow-log.ys` | the synthesis script that run recorded (a copy of the response's portable `script_path` artifact): the flow log the P-12 scan/DFT check reads. |
| `check-fresh.sh` | the freshness check: re-runs the committed request and byte-compares against the committed netlist. Exit `0` fresh, `3` stale (the `klt netlist --check` convention), other = hard error. This is the `derived` check of `manifests/inventories/item-1.json`. |

Byte-compare is sound because the flow is deterministic: two clean
`klt synthesize` runs of this request at different scratch paths produced
byte-identical netlists (pinned `klayout-tools==0.8.0`,
yowasp-yosys 0.68.0.0.post1208, sky130A `f6eeac7d`; verified 2026-11-17,
recorded in `verification/records/crypto-rot-top-netlist-formal/`; re-verified
the same way at the 0.9.2 re-pin, 2026-11-20, issue #294, at the
0.10.9 re-pin, 2026-12-23, issue #47, and at the 0.10.18 re-pin,
2027-01-01, issue #47; each regenerated netlist was byte-identical to a
second clean run under its pin). The 0.10.9 re-pin also
changed the netlist itself, since klt now runs ABC with its own mapping
script: 89164 instances where 0.9.2 gave 114694. It moved the fresh netlist
to `.klt/synthesize/<run_id>/` as well; the guard takes that path from the
response's `run_id`.

The 0.10.18 re-pin changed the netlist again, from the same RTL: 90117
instances (`60a1083eaef9`) where 0.10.9 gave 89973 (`51ec42d28a68`). klt's
generated synthesis script changed between the two releases, and ABC no
longer maps the sky130 delay cells, which are kept for hold repair in
place-and-route (klayout-tools#12063); `docs/environment.md` has the
detail. The netlist-level records written before that date name
`51ec42d28a68` or an earlier netlist. They are evidence about those
artifacts and do **not** cover the committed one until they are re-run.

Regenerate after an RTL edit (check-fresh prints the exact recipe on drift):

```sh
./scripts/setup-env.sh          # once: .venv with klt + pinned yosys
./verification/rtl/crypto_rot_top/netlist/check-fresh.sh   # must exit 0
# on drift: re-synthesize, copy the fresh netlist here, and refresh
# synthesize-envelope.json from the new run's response.
```

The P-12 structural proof of the committed netlist (and its negative
controls) is `verification/formal/crypto_rot_top/run.sh`, recorded under
`verification/records/crypto-rot-top-netlist-formal/`; each record names the
netlist hash it ran on. No security,
certification or side-channel claim attaches to any of this: it is a
reproducibility and structure statement about one committed artifact.

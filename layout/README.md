# layout

`place-and-route.json` is the committed `klt place-and-route` request for
the crypto_rot_top gate-level netlist (issues #295 and #47): PDN preset
`sky130hd` + tap cells, no scan insertion per `spec/target-spec.md`
section 5, OpenROAD threads `max` (the fleet worker's vCPUs), target stage
`route`. It is driven by
[`flow/pnr/crypto_rot_top/run.sh`](../flow/pnr/crypto_rot_top/run.sh) —
see that directory's README for the stage-bounded through-CTS invocation,
the full-route contract that runs the route as one batch fleet job on the
`heavylong` profile, and the records they write. No routed artifact is
committed yet: the detailed route and the GDS/DEF under this directory are
#47's, and until they land T1 item 2 stays `unmet`.

klt writes per-run scratch under `layout/.klt/` (gitignored) when the
committed request itself is run; the stage-bounded request scratches under
`flow/build/`, and the derived batch request beside the committed netlist
(`verification/rtl/crypto_rot_top/netlist/route-batch-request.json`,
gitignored), because the batch backend uploads the request's own directory.

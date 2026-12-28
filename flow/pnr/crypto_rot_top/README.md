# crypto_rot_top place-and-route flow

`layout/place-and-route.json` (one committed `klt place-and-route` request:
PDN preset `sky130hd` + tap cells, **no scan insertion** per
`spec/target-spec.md` section 5, OpenROAD `threads: "max"`) plus this
directory's driver place and route the committed gate-level netlist
(`verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v`) on
`sky130_fd_sc_hd` at `tt_025C_1v80`. Issue #295 landed the flow with a
**through-CTS record**; the detailed route is #47's.

## Prerequisites

`./scripts/setup-env.sh` (venv klt, pinned yosys, sky130A PDK) and an
`openroad` binary on `$PATH` for the local modes — a host install; see
[`docs/environment.md`](../../../docs/environment.md) (not content-pinned;
each record names the build it ran from the response's `engine_version`).
The batch mode needs klt 0.10.1 or later (0.10.0's client lands on a fleet
image without OpenROAD) and a provisioned fleet; nothing runs on this host.

## Invocations

```sh
./flow/pnr/crypto_rot_top/run.sh --through-cts          # guard + floorplan -> place -> CTS, LOCAL
./flow/pnr/crypto_rot_top/run.sh --through-cts --record # + record under verification/records/crypto-rot-top-pnr/
./flow/pnr/crypto_rot_top/run.sh --record               # full-route contract: guard, ONE fleet job (--backend batch),
                                                       # wait, stage GDS/DEF/post-route netlist under layout/, record
./flow/pnr/crypto_rot_top/run.sh --record --submit-only # launch the fleet job and exit (the job keeps running)
./flow/pnr/crypto_rot_top/run.sh --record --attach      # later: wait for that job, stage, record
./flow/pnr/crypto_rot_top/run.sh --record --local-full-route   # deliberate manual local route
```

The stale-netlist guard (`check-fresh.sh`) runs **first** on every path
that starts OpenROAD or collects a run that did, and the netlist hash it
verified binds every artifact of the run. `--through-cts` derives the stage
bound (`target_stage: "cts"`) from the committed request into build scratch
and runs it here with `LOCAL_THREADS` OpenROAD threads (default 2: the
committed request's `max` is for a fleet worker, not a shared host).

Bare `--record` is the **full-route** contract for #47: an explicit
`--backend batch` with `--wait-for-capacity 600` (the fleet is
vCPU-budgeted) and `batch.job_timeout_s` (default 6900 s) just under the
`heavy` image profile's 7200 s job ceiling, so a route that outlives the
ceiling ends as a clean `batch_job_timeout` with its logs collected rather
than a watchdog kill. The batch backend uploads the request file's **own
directory** and refuses a netlist outside it, so the derived batch request
is written beside the committed netlist
(`verification/rtl/crypto_rot_top/netlist/route-batch-request.json`,
gitignored by name) and names that file; klt then installs the job's
artifacts under that directory's `.klt/place-and-route/`. A fleet runner has
no git checkout, so the collected response reports its outputs as
`{"path": null, "scope": "external"}`; the driver stages them from the
install directory by their klt file names. On a pin without single-unit
batch the mode refuses and names the gap — no local route starts by default;
`--local-full-route` is the explicit manual opt-in.

`--submit-only` / `--attach` split the same contract across sessions, for a
route that can outlive the one that launched it: the manifest klt writes
under `.klt/place-and-route/` is the only state the two share. A second
`--submit-only` is refused while that manifest stands (its job may still
hold a fleet slot).

For both CTS and batch the runner checks with `cmp -s` that the input
matches the committed netlist byte for byte, then writes the committed
netlist's relative path into the derived request.

## Records

Every `--record` writes an append-only record under
`verification/records/crypto-rot-top-pnr/`: the instance count (read from
the run's own DEF), die/core area and utilization against the spec section 7
placeholder budget row (reported, never edited), the netlist hash, and the
tool/PDK pins. A route record also binds the staged artifacts by sha256 and
states that P-12 was not re-run on the post-route netlist (that is #49's).
Every timing figure in a record is labelled as the flow's own data; the
section 7 timing rows stay "target, unmeasured" until STA (#50). The record
generator refuses while any input is uncommitted, so commit the flow before
`--record`. No DRC, LVS or security claim: T1 item 3, 4 and every
key-isolation property stay with their own issues.

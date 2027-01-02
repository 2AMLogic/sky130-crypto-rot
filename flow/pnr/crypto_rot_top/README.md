# crypto_rot_top place-and-route flow

`layout/place-and-route.json` (one committed `klt place-and-route` request:
PDN preset `sky130hd` + tap cells, **no scan insertion** per
`spec/target-spec.md` section 5, OpenROAD `threads: "max"`) plus this
directory's driver place and route the committed gate-level netlist
(`verification/rtl/crypto_rot_top/netlist/crypto_rot_top_synth.v`) on
`sky130_fd_sc_hd` at `tt_025C_1v80`. Issue #295 landed the flow with a
**through-CTS record**; the detailed route is #47's. No full route has
finished yet, so there is no route record and no routed artifact under
`layout/`.

## Prerequisites

`./scripts/setup-env.sh` (venv klt, pinned yosys, sky130A PDK) and an
`openroad` binary on `$PATH` for the local modes — a host install; see
[`docs/environment.md`](../../../docs/environment.md) (not content-pinned;
each record names the build it ran from the response's `engine_version`).
The batch mode needs klt 0.10.16 or later (the first release that can name
the fleet's `heavylong` image profile; 0.10.1 is enough for the shorter
`heavy` one) and a provisioned fleet; no OpenROAD runs on this host.

## Invocations

```sh
./flow/pnr/crypto_rot_top/run.sh --through-cts          # guard + floorplan -> place -> CTS, LOCAL
./flow/pnr/crypto_rot_top/run.sh --through-cts --record # + record under verification/records/crypto-rot-top-pnr/
./flow/pnr/crypto_rot_top/run.sh --record               # full-route contract: guard, ONE fleet job (--backend batch),
                                                       # wait, stage GDS/DEF/post-route netlist under layout/, record
./flow/pnr/crypto_rot_top/run.sh --record --submit-only # launch the fleet job and exit (the job keeps running)
./flow/pnr/crypto_rot_top/run.sh --status               # one status read of that job; launches and collects nothing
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
vCPU-budgeted), `batch.image_profile: "heavylong"` (32-vCPU workers, a
28800 s whole-job ceiling) and `batch.job_timeout_s` (default 28500 s) just
under that ceiling, so a route that outlives it ends as a clean
`batch_job_timeout` with the stage files it had written collected. klt's
default profile, `heavy`, stops a job at 7200 s, and the route did not
finish inside it (job `klt-par-1116356a6181`, 2026-12-29, 16 vCPU). Whether
8 h is enough is unmeasured. `ROUTE_IMAGE_PROFILE` and `ROUTE_JOB_TIMEOUT_S`
override the two together. The batch backend uploads the request file's **own
directory** and refuses a netlist outside it, so the derived batch request
is written beside the committed netlist
(`verification/rtl/crypto_rot_top/netlist/route-batch-request.json`,
gitignored by name) and names that file; klt then installs the job's
artifacts under that directory's `.klt/place-and-route/`. A fleet runner has
no git checkout, so the collected response reports its outputs as
`{"path": null, "scope": "external"}`. The driver stages them from the
install directory by their klt file names. Before a blocking run or an
attach, the driver moves any previous GDS, DEF and Verilog outputs to a
new `flow/build/pnr/crypto_rot_top/previous-route.*` directory. It leaves
the submit manifest in place. All three files must appear in the install
directory again before the driver updates `layout/` or writes a record.
If the installed klt lacks single-unit batch support, the driver stops and
explains the requirement. A local route requires `--local-full-route`.

Only one run at a time can use a checkout's build and layout directories.
The driver takes the checkout lock before checking for a submitted job and
holds it through dispatch, staging and recording. A competing run exits
before synthesis. You can still use `--status` while a run waits.

`--submit-only` / `--attach` split the same contract across sessions, for a
route that can outlive the one that launched it: the manifest klt writes
under `.klt/place-and-route/` is the only state the two share. While that
manifest exists or `ROUTE_JOB_ID` is set, the driver refuses both new fleet
launches (`--record` and `--record --submit-only`). The submitted job may
still hold a fleet slot. `--status` reads the submitted job's state once (`klt
place-and-route --job-status`): no freshness guard, no launch, nothing
collected. Use it before `--attach`, which waits for a job that is still
running.

That manifest is gitignored scratch of the checkout that launched the job,
so a session on another host or in a fresh worktree does not have it.
`--submit-only` therefore prints the two values such a session needs, and
they belong in the issue or PR that tracks the run:

```sh
ROUTE_JOB_ID=klt-par-... ./flow/pnr/crypto_rot_top/run.sh --status
ROUTE_JOB_ID=klt-par-... ROUTE_REQUEST_SHA256=<64 hex digits> \
    ./flow/pnr/crypto_rot_top/run.sh --record --attach
```

With both set and no manifest present, `--attach` prepares a temporary
manifest using the supplied job id and request digest, the bucket, region
and jobs prefix from the job's own status read, and the profile and timeout
from this driver. klt compares the supplied digest with the request it is
handed. The driver saves the manifest as `par-submit.json` only after klt
succeeds. If klt reports `par_manifest_mismatch`, check the submitter's
digest and request before retrying in the same checkout.

The digest covers the netlist path. To check the file contents, the driver
also compares the response's input hash with the committed netlist's hash
before staging anything under `layout/`. The record generator repeats that
check.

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

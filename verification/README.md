# verification

`model/` holds the Python golden reference models and `vectors/` the published
known-answer vectors with provenance sidecars;
[`model/README.md`](model/README.md) is the maintained list of which model is
checked against which vectors. See the repo README for scope.

## What CI runs vs. what stays local

| Where | What |
|---|---|
| CI `lint` | `python3 -m compileall verification flow`; one `bash -n` per tracked project `*.sh` (the `git ls-files` set, excluding the tool-managed `.loom/`, `.claude/`, `.agents/` and `loom.sh`); `check_pins.py` (the pins in `scripts/setup-env.sh` appear in `docs/environment.md`, agree with the `pins` block of `manifests/inventories/item-9.json`, and every hand-copied `klayout-tools` version literal in `.github/workflows/signoff.yml`, `manifests/README.md` and `README.md` equals `KLT_VERSION`); `check_regmap.py` (the register-map table in `spec/decision-records/0009-register-map.md` parses, is internally consistent, and wires no readable register to a key, seed or key-load port); `check_roadmap.py` (every `#N` status token in `docs/roadmap.md`'s `## Now` and `## Next` sections agrees with WORK_LOG.md's issue/PR records -- issue #213); `check_script_docs.py` (every `check_*.py` invoked by `npm run lint` and every `test_*.py` in `npm run test` is named in this table's `lint` and `model` rows -- issue #229) |
| CI `model` | the whole `npm run test` pytest run: `verification/model` over the committed vectors (`model/README.md` lists them), plus the checker self-tests `test_check_pins.py`, `test_check_reuse.py`, `test_record_lib.py`, `test_timing_record.py`, `test_check_regmap.py`, `test_trng_if_record.py`, `test_gen_netlist_binding.py`, `test_netlist_graph_load.py`, `test_check_roadmap.py` and `test_check_script_docs.py` (pin resolution; the PDK-pin and dirty-input guards, and the gate-level record text, in `flow/common/record_lib.py`; the `yosys.wasm` digest reader `flow/common/yowasp_digest.py` as both of its callers run it -- fixture bytes hash to the recorded `yosys_wasm`, a missing module or an absent wheel is one line on stderr and a non-zero exit, and anything but a measured digest refuses the record before the write -- issue #356; the timing-input freshness guard in `flow/common/make_timing_record.py` that refuses a record whose measured inputs changed since the run -- issue #218; the register map's field-overlap and decodability rules; the TRNG interface record's skip-flag derivation; the netlist OP_GEN binding's bit order and strictness; the shared netlist loader's strict exact-name top-module selection -- the P-12 flow must run on the module it named, and a differently named module carrying the `top` attribute is refused (issue #281); the roadmap's `#N` status tokens against WORK_LOG.md's records; and this table's own lint/test inventory), and `test_core_flow.py` (the shared netlist-path checks and the gate-level refusals in `flow/common/core_flow.sh`: a stale netlist, a non-`ok` synthesis, and a bench testcase declared neither run nor excluded), `test_pnr_flow.py` (the P&R runner's stage bound and full-route refusal in `flow/pnr/crypto_rot_top/run.sh` -- the freshness guard runs before any klt call, `--through-cts` derives exactly a `target_stage: "cts"` request over the committed netlist bytes, a stale netlist prevents any invocation or record, and bare `--record` refuses without single-unit batch dispatch and never starts a local route -- issue #295. The record tests check the selected output directory, CTS and power-delivery evidence, DEF component counts, and pre-route timing labels), and `test_keyladder_formal_record.py` (the key-ladder formal record's Depth column is read from each run's `config.sby`, not from a knob -- issue #165; the flow it reports on stays local, so this is that generator's only automated check), and `test_drbg_trng_formal_record.py` (the drbg-trng formal record's `EXPECT` table is the sole judge of every `run.sh` invocation via `--check-only` -- a row that misses its expectation refuses the run, a timed-out plain-`PASS` netlist check included, and `--check-only` writes nothing -- issue #226; and the same record's mode-aware Depth rule: a run with no `config.sby`, or a bounded task whose `config.sby` names no depth, refuses to record, while a depth-less `mode prove` task records as `unbounded` -- issue #224; the flow it reports on stays local, so this is that generator's only automated check), and `test_ci_changed.py` (the shared CI changed-path gate `scripts/ci-changed.sh`: `pull_request` diffs `origin/<base_ref>...HEAD`, `merge_group` diffs the merge queue's trial merge against the event payload's base, every other event runs all steps, and an empty or unresolvable base fails the job closed instead of skipping -- issue #283), and `test_setup_env.py` (the provisioner's `--tools-only` split in `scripts/setup-env.sh`: the flag skips only the sky130A fetch -- every install and digest check still runs -- the no-argument form still fetches and verifies the PDK, and ci.yml's `verify` job restores no PDK cache while `netlist-freshness` keeps the full provisioner -- issue #342; the `yosys.wasm` digest is measured by the same `flow/common/yowasp_digest.py` the record generators use, run for real against a fixture wheel, so the provisioner still rejects a mismatched pin and stops, naming the reader's reason, when the module cannot be measured -- issue #356) |
| CI `reuse` | `check_reuse.py` re-hashes each `reuse.lock.json` file that has a local copy against its `sha256`; its self-test runs in `model` |
| CI `verify` | only on PRs and merge-group entries touching `rtl/`, `verification/`, `flow/` or the env pins: `scripts/setup-env.sh --tools-only` (the pinned venv tools; no PDK, since nothing here synthesizes), then `scripts/ci-verify.sh` (about 8 min): the sha256, aes, drbg, hmac, keyladder, crypto_rot_top and trng_if benches and each `*_NEG_*` negative control (must fail; including `HMAC_NEG_CTRL`, `HMAC_NEG_SCRUB`, `KL_NEG_MASK`, `KL_NEG_LOCK`, `KL_NEG_ZEROIZE`, `TOP_NEG_ZEROIZE`, `TOP_NEG_FAULT`), and `verification/formal/run.sh` (its `reach_*`/`neg_*` tasks must fail) |
| CI `netlist-freshness` | only on PRs touching `rtl/`, `verification/`, `flow/` or the env pins: `scripts/setup-env.sh` (PDK-cached), then `verification/rtl/crypto_rot_top/netlist/check-fresh.sh` (issue #88): the committed crypto_rot_top gate-level netlist is re-synthesized from the RTL and byte-compared -- exit `3` on drift fails the job, so an RTL edit cannot merge without its netlist. This is the item-1 attestation's `derived` check (marked `local_only` there, where `klt signoff --check` only carries its committed outcome) |
| CI `fv-report-freshness` | On changes to the RTL, verification, flow or environment pins, `python3 verification/rtl/crypto_rot_top/fv_report.py check` checks the committed report and its inputs, including the request, RTL, testbench and golden models/vectors. Exit 3 identifies drift. Regenerate the pair with `verification/rtl/crypto_rot_top/run.sh --sim-only` (issue #296). |
| Local only | pre-layout setup timing (`verification/rtl/aes/run.sh --timing` and the sha256 equivalent, with or without `--record`: a single `ss_100C_1v60` corner on the synthesized netlist, so it needs the PDK and `openroad` on `$PATH`; a negative slack does not fail the run), sha256 `--million-a` (about 10 min), the aes and sha256 `--gate-level` mode (the same benches re-run on the `klt synthesize` netlist; aes about 80 s, sha256 about 28 min, and its negative control the same again), the aes `--power-up` mode (issue #187: the gate-level run, then the same bench once per committed seed with every flop's power-up value seeded through klt `options.initial_state`, so one `zeroize` edge is shown to clear `state_q`, `rk_q`, `rnd_q`, `phase_q` and `done_q` from each seeded state before the first vector; about 80 s per seed, and it always runs its own negative control -- a netlist with the `rk_q` clear omitted must fail that startup check -- so the record carries the fault-detecting seeds), `verification/formal/keyladder` (its `neg_net` task synthesizes; over 30 min), `verification/formal/crypto_rot_top` (the P-12 structural re-proof, issue #88: two syntheses plus the mutant's, and its verdict/record are flow-local), place-and-route, DRC, LVS, `klt signoff --manifest` |

Dated evidence that `verify` behaves as the table says (throwaway draft PRs,
closed unmerged, 2026-10-31, against `70b0a85`):

- Red when a negative control stops failing: PR #104 disabled `AES_NEG_CTRL` in
  `rtl/aes/aes_core.v`; `verify` failed with `FAIL: the bench passed with a
  corrupted S-box`
  ([run 41151370459](https://github.com/2AMLogic/sky130-crypto-rot/actions/runs/41151370459/job/124388432839)).
- Docs-only skips the work: PR #105 touched only `docs/environment.md`; the
  `verify` job reported success with setup-python, apt, cache, `setup-env.sh` and
  `ci-verify.sh` all skipped
  ([run 41151373181](https://github.com/2AMLogic/sky130-crypto-rot/actions/runs/41151373181/job/124388440094)).

CI proves format, known-answer correctness and that the benches and formal
tasks catch their negative controls; it makes no security claim. `verify`
records nothing: records stay Builder- or re-run-produced under
`verification/records/`. The evidence-record linter is not wired yet: it is
deferred by decision record 0001 until the modexp pin moves. If a heavy leg
moves into CI, change this table, the README "Reproduce" section and
`.github/workflows/ci.yml` together.

## What a record's `supersedes` field asserts

`flow/common/record_lib.py` fills a new record's `supersedes` in from the tree:
it names the newest record git already tracks for the same experiment, or
`none` when the experiment has none. Nobody types the value.

It asserts exactly one thing: the named record is the **previous** record of
this experiment and is, from here on, frozen history rather than a claim about
current sources. It does **not** assert that the new record repeats or widens
every check the old one made -- what a record covers is stated by its own
Claim and Result bullets, and a narrower re-run still supersedes the record it
follows (the SHA-256 trail alternates on the `--million-a` KAT, for instance).
Records are append-only, so the chain is never edited afterwards: the records
written before this field worked stay unlinked.

# verification

`model/` holds the Python golden reference models and `vectors/` the published
known-answer vectors with provenance sidecars;
[`model/README.md`](model/README.md) is the maintained list of which model is
checked against which vectors. See the repo README for scope.

## What CI runs vs. what stays local

| Where | What |
|---|---|
| CI `lint` | `python3 -m compileall verification flow`; one `bash -n` per tracked project `*.sh` (the `git ls-files` set, excluding the tool-managed `.loom/`, `.claude/`, `.agents/` and `loom.sh`); `check_pins.py` (the pins in `scripts/setup-env.sh` appear in `docs/environment.md`, agree with the `pins` block of `manifests/inventories/item-9.json`, and every hand-copied `klayout-tools` version literal in `manifests/README.md` and `README.md` equals `KLT_VERSION`); `check_regmap.py` (the register-map table in `spec/decision-records/0009-register-map.md` parses, is internally consistent, and wires no readable register to a key, seed or key-load port); `check_roadmap.py` (every `#N` status token in `docs/roadmap.md`'s `## Now` and `## Next` sections agrees with WORK_LOG.md's issue/PR records -- issue #213); `check_script_docs.py` (every `check_*.py` invoked by `npm run lint` is named in this table's `lint` row -- issue #229) |
| CI `model` | the whole `npm run test` pytest run: `verification/model` over the committed vectors (`model/README.md` lists them), plus every top-level self-test (`test_*.py`) in `verification/` |
| CI `reuse` | `check_reuse.py` re-hashes each `reuse.lock.json` file that has a local copy against its `sha256`; its self-test runs in `model` |
| CI `verify` | only on PRs and merge-group entries touching `rtl/`, `verification/`, `flow/` or the env pins: `scripts/setup-env.sh --tools-only` (the pinned venv tools; no PDK, since nothing here synthesizes), then `scripts/ci-verify.sh` (about 8 min): the sha256, aes, drbg, hmac, keyladder, crypto_rot_top and trng_if benches and each `*_NEG_*` negative control (must fail; including `HMAC_NEG_CTRL`, `HMAC_NEG_SCRUB`, `KL_NEG_MASK`, `KL_NEG_LOCK`, `KL_NEG_ZEROIZE`, `KL_NEG_ROOT_HOLD`, `TOP_NEG_ZEROIZE`, `TOP_NEG_FAULT`), `verification/formal/run.sh` (its `reach_*`/`neg_*` tasks must fail), and `verification/formal/drbg_increment/prove.py` (`ctr_drbg`'s `v_inc` equals `V + 1` mod 2^128 for every `V`, by SAT on the RTL; the same query with one prefix bit inverted must give a counterexample, #521) |
| CI `netlist-freshness` | only on PRs touching `rtl/`, `verification/`, `flow/` or the env pins: `scripts/setup-env.sh` (PDK-cached), then `verification/rtl/crypto_rot_top/netlist/check-fresh.sh` (issue #88): the committed crypto_rot_top gate-level netlist is re-synthesized from the RTL and byte-compared -- exit `3` on drift fails the job, so an RTL edit cannot merge without its netlist. This is the item-1 attestation's `derived` check (marked `local_only` there, where `klt signoff --check` only carries its committed outcome) |
| CI `fv-report-freshness` | On changes to the RTL, verification, flow or environment pins, `.venv/bin/python3 verification/rtl/crypto_rot_top/fv_report.py check` checks the report against its request and HDL sources with pinned klt and checks the envelope against the full bench input set, including the golden models and vectors. Exit 3 identifies drift. Regenerate the pair with `verification/rtl/crypto_rot_top/run.sh --sim-only` (issue #296). |
| Local only | whole-top multi-corner pre-layout STA (`verification/sta/crypto_rot_top/run.sh`, `--record` to write `verification/records/crypto-rot-top-pre-layout-sta/`: the committed netlist at every spec corner, 20 ns on `clk`, no I/O delays, ideal wires; needs the PDK and `openroad`; a negative slack does not fail the run; about 3 min), the `root_key_valid` setup and hold limits (`verification/sta/crypto_rot_top/root_valid.sh`, then `root_valid.py record out/summary.json`; same netlist, corners and ideal wires, with an input delay on that port only, #501), pre-layout setup timing (`verification/rtl/aes/run.sh --timing` and the sha256 equivalent, with or without `--record`: a single `ss_100C_1v60` corner on the synthesized netlist, so it needs the PDK and `openroad` on `$PATH`; a negative slack does not fail the run), sha256 `--million-a` (about 10 min), the aes and sha256 `--gate-level` mode (the same benches re-run on the `klt synthesize` netlist; aes about 80 s, sha256 about 28 min, and its negative control the same again), the aes `--power-up` mode (issue #187: the gate-level run, then the same bench once per committed seed with every flop's power-up value seeded through klt `options.initial_state`, so one `zeroize` edge is shown to clear `state_q`, `rk_q`, `rnd_q`, `phase_q` and `done_q` from each seeded state before the first vector; about 80 s per seed, and it always runs its own negative control -- a netlist with the `rk_q` clear omitted must fail that startup check -- so the record carries the fault-detecting seeds), `verification/formal/keyladder` (its `neg_net` task synthesizes; over 30 min), `verification/formal/bus_fault` (P-11 on the bus front end, issue #444: RTL, engines abstracted; `run.sh` exits 0 only if the proofs and covers pass and every negative control fails, including those for the three defects fixed in #449; about 3 min after `scripts/setup-env.sh --tools-only`), `verification/formal/engine_release` (P-4, #445, RTL with abstract datapaths. `run.sh --record` checks result windows, DRBG status, denied starts and the START binding with back-to-back START writes allowed, recording proofs, covers and controls), `verification/formal/bus_isolation` (P-1 at the bus, #488: a two-copy check of the RTL top with abstract engines and a check of each tied engine signal; `run.sh` exits 0 only if the proofs and covers pass and the planted leaks fail; needs `scripts/setup-env.sh --tools-only`), `verification/formal/crypto_rot_top` (the P-12 structural re-proof, issue #88: two syntheses plus the mutant's, and its verdict/record are flow-local), place-and-route, DRC, LVS, `klt signoff --manifest` |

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

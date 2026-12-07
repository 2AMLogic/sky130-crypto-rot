# Work Plan

This snapshot records GitHub labels at the time shown below. The Guide regenerates
the region between the markers. For project milestones, see the [roadmap](docs/roadmap.md).

<!-- guide:plan-body:start -->
_Generated: 2026-12-07T04:55:22Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

_None._

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow *(held)*

## Important

`loom:important`; taken before unlabelled work.

_None._

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

- **#404**: Use the shared netlist path reader in the three formal synth drivers: each rebuilds the path from `run_id` and hand-copies the klt synthesize request

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#296**: T1 item 5, functional half: commit the klt functional-verification JSON report for the top-level suite (needs no layout)
- **#303**: core_flow.sh comments still name klayout-tools 0.8.0 as the pin after the 0.9.2 re-pin
- **#400**: Use one place-and-route response for validation and artifact staging
- **#405**: Remove the hand-kept pytest module list from package.json: let `npm run test` glob `verification/test_*.py`

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#401**: chore(loom): resync installed Loom to v0.20.101
- **#403**: refactor: check and stage artifacts from one place-and-route response

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

_None._

## Proposed

Issues carrying `loom:curated`.

- **#3**: Track the gap to T1 (klayout-tools design-evidence-tiers.md) *(curated)*
- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow *(curated)* *(held)*
- **#283**: Merge queue: add the merge_group trigger and adapt the PR-metadata gates *(curated)* *(held)*
- **#296**: T1 item 5, functional half: commit the klt functional-verification JSON report for the top-level suite (needs no layout) *(curated)*
- **#303**: core_flow.sh comments still name klayout-tools 0.8.0 as the pin after the 0.9.2 re-pin *(curated)*

## Proposed (Architect / Hermit)

_None._

## Epics

_None._

## Backlog Balance

| Bucket | Count |
|------|-------|
| Operator merge-risk holds | 0 |
| Very important | 1 |
| Important | 0 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 1 |
| In Progress (`loom:building`) | 4 |
| Held, no other bucket | 10 |
| PRs awaiting review | 2 |
| Approved PRs awaiting merge | 0 |
| Curated | 5 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->

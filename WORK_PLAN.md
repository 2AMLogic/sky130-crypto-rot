# Work Plan

This snapshot records GitHub labels at the time shown below. The Guide regenerates
the region between the markers. For project milestones, see the [roadmap](docs/roadmap.md).

<!-- guide:plan-body:start -->
_Generated: 2026-12-17T16:58:13Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

- **#422**: Bump Repo Skills 0.26.1 -> 0.29.20 *(held: kept-set hold: resync waiver NOT-ELIGIBLE (tag v0.29.20 not found upstream); settings.json guard wiring removed — operator confirmation needed)*

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow *(held)*

## Important

`loom:important`; taken before unlabelled work.

_None._

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

_None._

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#296**: T1 item 5, functional half: commit the klt functional-verification JSON report for the top-level suite (needs no layout)
- **#303**: core_flow.sh comments still name klayout-tools 0.8.0 as the pin after the 0.9.2 re-pin

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

_None._

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#422**: Bump Repo Skills 0.26.1 -> 0.29.20 *(held: kept-set hold: resync waiver NOT-ELIGIBLE (tag v0.29.20 not found upstream); settings.json guard wiring removed — operator confirmation needed)*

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
| Operator merge-risk holds | 1 |
| Very important | 1 |
| Important | 0 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 2 |
| Held, no other bucket | 8 |
| PRs awaiting review | 0 |
| Approved PRs awaiting merge | 1 |
| Curated | 5 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->

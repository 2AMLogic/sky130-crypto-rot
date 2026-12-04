# Work Plan

This snapshot records GitHub labels at the time shown below. The Guide regenerates
the region between the markers. For project milestones, see the [roadmap](docs/roadmap.md).

<!-- guide:plan-body:start -->
_Generated: 2026-12-04T10:30:01Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

_None._

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

_None._

## Important

`loom:important`; taken before unlabelled work.

- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow *(held)*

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
- **#382**: Use one streaming SHA-256 reader for place-and-route and shared verification records

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

_None._

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

- **#384**: perf(flow): stream record file digests through one chunked sha256 reader — closes #382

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
| Very important | 0 |
| Important | 1 |
| Ready (`loom:issue`, net of holds/building/open-linked-PRs) | 0 |
| In Progress (`loom:building`) | 3 |
| Held, no other bucket | 7 |
| PRs awaiting review | 0 |
| Approved PRs awaiting merge | 1 |
| Curated | 5 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->

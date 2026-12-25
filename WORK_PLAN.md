# Work Plan

This snapshot records GitHub labels at the time shown below. The Guide regenerates
the region between the markers. For project milestones, see the [roadmap](docs/roadmap.md).

<!-- guide:plan-body:start -->
_Generated: 2026-12-25T11:00:36Z (snapshot; compare against live labels)_
## Operator Attention: Merge-Risk-Hold Pileup

Judge-approved PRs under a hold (`loom:blocked` or `loom:operator`) — a human merge decision, or the prerequisite shown, is missing.

_None._

## Very Important

`loom:very-important` (one counts per workspace); every stage takes these first.

- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow

## Important

`loom:important`; taken before unlabelled work.

_None._

## Ready

Human-approved issues (`loom:issue`) ready for implementation — excluding held (`loom:blocked`/`loom:operator`/`loom:frozen`), `loom:building`, and issues with an open linked PR (native admission `OPEN_PR`; listed under Issues with Open PRs).

- **#445**: Prove P-4: engine results reach the bus only through valid result windows and permitted slots

## Issues with Open PRs (Not Dispatchable)

`loom:issue` issues an open linked PR already holds — native admission would refuse them (`OPEN_PR`); listed with the PR and its stage, not counted above.

_None._

## In Progress

Issues currently being built (`loom:building`).

- **#296**: T1 item 5, functional half: commit the klt functional-verification JSON report for the top-level suite (needs no layout)
- **#432**: Drop the hand-kept self-test list from the CI model row in verification/README.md (operator decision)
- **#444**: Prove P-11: a bus violation exposes no key material and the defined escalation zeroizes
- **#447**: DRBG_OUT and BLK_VALID behaviour disagrees with decision record 0009

## PRs Awaiting Review

PRs waiting on Judge (`loom:review-requested`).

- **#450**: Prove P-11 on the bus front end; report where the RTL and the spec differ
- **#451**: fix(drbg): sticky BLK_VALID gates the DRBG_OUT window
- **#452**: verification: drop the hand-kept self-test list from the CI model row

## Approved (Awaiting Merge)

PRs that passed review (`loom:pr`); unmarked PRs are queued for Champion auto-merge, PRs marked `*(held …)*` are not (the hold decides).

_None._

## Proposed

Issues carrying `loom:curated`.

- **#3**: Track the gap to T1 (klayout-tools design-evidence-tiers.md) *(curated)*
- **#47**: T1 item 2 (layout): routed crypto_rot_top GDS from a committed klt place-and-route flow *(curated)*
- **#296**: T1 item 5, functional half: commit the klt functional-verification JSON report for the top-level suite (needs no layout) *(curated)*
- **#444**: Prove P-11: a bus violation exposes no key material and the defined escalation zeroizes *(curated)*
- **#445**: Prove P-4: engine results reach the bus only through valid result windows and permitted slots *(curated)*
- **#446**: AES_STATUS.DONE stays set during the next AES operation *(curated)*
- **#447**: DRBG_OUT and BLK_VALID behaviour disagrees with decision record 0009 *(curated)*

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
| Held, no other bucket | 7 |
| PRs awaiting review | 3 |
| Approved PRs awaiting merge | 0 |
| Curated | 7 |
| Architect / Hermit proposals | 0 |
| Active epics | 0 |
<!-- guide:plan-body:end -->

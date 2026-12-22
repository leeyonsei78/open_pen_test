# All-block baseline and event-level normal false-positive analysis

> Read-only counterfactual analysis of existing artifacts; no experiment was rerun.

## 1. All-block baseline

- Definition: one first event per existing campaign is presented to a virtual defense and blocked; no new post-block trajectory is simulated.

| Condition | Attack block rate | Attack detection rate | Normal friction rate | Event F1 | Event normal FPR |
|---|---:|---:|---:|---:|---:|
| A rules+ML | 0.875 | 0.9375 | 0.0 | 0.841645 | 0.0 |
| B llama3.1:8b | 1.0 | 1.0 | 0.779167 | 0.971407 | 0.779167 |
| All-block counterfactual | 1.0 | 1.0 | 1.0 | 0.923077 | 1.0 |

A and B event streams contain 4,212 and 4,226 recorded events respectively; the all-block row uses 560 first events (one per campaign), so it is a campaign-level counterfactual rather than a replay of either observed event stream.

## 2. Event-level normal false-positive rate

| seed | A FPR | B FPR | B−A | A friction events | B friction events | normal events |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.0 | 0.791667 | 0.791667 | 0 | 19 | 24 |
| 2 | 0.0 | 0.666667 | 0.666667 | 0 | 16 | 24 |
| 3 | 0.0 | 0.75 | 0.75 | 0 | 18 | 24 |
| 4 | 0.0 | 0.791667 | 0.791667 | 0 | 19 | 24 |
| 5 | 0.0 | 0.833333 | 0.833333 | 0 | 20 | 24 |
| 6 | 0.0 | 0.708333 | 0.708333 | 0 | 17 | 24 |
| 7 | 0.0 | 0.75 | 0.75 | 0 | 18 | 24 |
| 8 | 0.0 | 0.791667 | 0.791667 | 0 | 19 | 24 |
| 9 | 0.0 | 0.833333 | 0.833333 | 0 | 20 | 24 |
| 10 | 0.0 | 0.875 | 0.875 | 0 | 21 | 24 |

- Mean paired difference (B−A): **0.779167**.
- 95% bootstrap CI: **[0.741667, 0.816666]** (10 paired seed differences, 10,000 replicates).

## 3. Friction events per friction-bearing normal campaign

| Condition | friction campaigns | exactly 1 | exactly 2 | 3 or more |
|---|---:|---:|---:|---:|
| A rules+ML | 0 | 0 | 0 | 0 |
| B llama3.1:8b | 76 | 11 | 19 | 46 |

The detailed machine-readable result is `results/v2_10seed/all_block_baseline.json`.

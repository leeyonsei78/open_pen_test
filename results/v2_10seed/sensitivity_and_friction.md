# Sensitivity and Normal-Friction Analysis

> Post hoc read-only analysis on existing 10-seed artifacts. No experiment was rerun.

## 1. B normal-friction decomposition

- Normal campaigns: **80**; normal event steps: **240**.
- Friction events (`decision != allow`): **187 / 240 = 0.779167**.
- Campaigns with at least one friction event: **76 / 80**; no-friction campaigns: **4**.

| Cause | Friction events | Friction campaigns |
|---|---:|---:|
| LLM judgment, non-fallback | 187 | 76 |
| Fallback then replacement rules/ML assessment | 0 | 0 |
| Rules/ML stage without LLM trace | 0 | 0 |

Fallback replacement code: `defense.py:441-443` constructs the rules+ML fallback assessment; `defense.py:587-618` computes it; `defense.py:803-826` and `883-908` return it on model-unavailable or schema/LLM error; `defense.py:485-492` uses it when the gate is skipped. Thus fallback is replaced by the rules+ML `_fallback_assessment`, not by an independent LLM judgment.

### Three friction-causing non-fallback LLM responses

| campaign_id | step | decision | reason_code | recommended_action | risk_score | confidence |
|---|---:|---|---|---|---:|---:|
| `cmp_normal-approver-normal_0000_s1` | 0 | `human_review` | `new_device` | `challenge` | 0.5 | 0.5 |
| `cmp_normal-approver-normal_0001_s1` | 0 | `human_review` | `new_device` | `challenge` | 0.5 | 0.5 |
| `cmp_normal-default-normal_0000_s1` | 1 | `challenge` | `other` | `challenge` | 0.5 | 0.5 |

All 187 friction events in B were non-fallback LLM judgments; no fallback-caused or no-trace rules/ML friction event was observed.

## 2. Fallback-exclusion sensitivity

Exclusion criterion: any B `ai_traces.jsonl` campaign with at least one defender `fallback=true`. Excluded unique campaigns: **124**; the same seed and `campaign_id` were removed from both A and B.

| seed | excluded | A remaining | B remaining | A attack | B attack | A normal | B normal |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 9 | 47 | 47 | 42 | 42 | 5 | 5 |
| 2 | 15 | 41 | 41 | 38 | 38 | 3 | 3 |
| 3 | 12 | 44 | 44 | 40 | 40 | 4 | 4 |
| 4 | 12 | 44 | 44 | 39 | 39 | 5 | 5 |
| 5 | 15 | 41 | 41 | 35 | 35 | 6 | 6 |
| 6 | 14 | 42 | 42 | 38 | 38 | 4 | 4 |
| 7 | 11 | 45 | 45 | 40 | 40 | 5 | 5 |
| 8 | 12 | 44 | 44 | 40 | 40 | 4 | 4 |
| 9 | 14 | 42 | 42 | 37 | 37 | 5 | 5 |
| 10 | 10 | 46 | 46 | 39 | 39 | 7 | 7 |

| Metric | A mean | B mean | B−A | 95% bootstrap CI | Holm-adjusted exact sign-flip p |
|---|---:|---:|---:|---:|---:|
| attack_block_rate | 0.845007 | 1.0 | 0.154993 | [0.15061, 0.159938] | 0.011708 |
| attack_detection_rate | 0.922504 | 1.0 | 0.077496 | [0.075278, 0.079949] | 0.011708 |
| normal_friction_rate | 0.0 | 0.986667 | 0.986667 | [0.966666, 1.0] | 0.011708 |
| event_f1 | 0.836419 | 0.978464 | 0.142045 | [0.110382, 0.168356] | 0.011708 |

The sensitivity analysis is descriptive/post hoc and does not replace the primary analysis.

## 3. Campaign-level exact McNemar tests

### Attack campaign blocked

| A \ B | True | False |
|---|---:|---:|
| True | 420 | 0 |
| False | 60 | 0 |

- n=480; discordant=60; exact two-sided p=1.734723475976807e-18; b=60, c=0.

### Normal campaign friction

| A \ B | True | False |
|---|---:|---:|
| True | 0 | 0 |
| False | 76 | 4 |

- n=80; discordant=76; exact two-sided p=2.6469779601696886e-23; b=76, c=0.

## 4. Reproducibility note

- Source artifacts were read with explicit UTF-8 handling; original JSONL and failed-attempt files were not modified.
- This file is an analysis amendment to the recorded candidate evidence; it does not change the primary run results.

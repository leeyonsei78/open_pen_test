# PAPER_EVIDENCE_10SEED

> 상태: `RECORDED_CANDIDATE` / formal reproducibility approval `HOLD`. 합성 loopback mock-lab 실행의 증거 요약이며, 독립 감사와 사람 승인을 대체하지 않는다.

## 1. 범위·안전·실행 상태

- 브랜치: `exp/multi-agent-protocol-v2`; HEAD: `c0034f9a3d584d52145d2639717502b37bad19a6` (2026-12-21T16:12:06+09:00)
- 데이터와 시스템: synthetic data 및 loopback mock API만 사용. 실제 금융 시스템·계정·토큰·개인정보·공개 IP를 대상으로 하지 않았다.
- 프로토콜: `docs/experiment-protocol-v1.md`; 실행 당시 상태는 `Phase 0 draft; not externally frozen`.
- primary A: `A_rule_ml_baseline`; primary B: `B_ollama_llama3.1_8b`.
- B 계획 모델 `qwen2.5:14b` 대신 실행 모델 `llama3.1:8b`를 사용한 deviation을 기록했고, qwen/retry/smoke 실패 시도는 evidence-only로 제외했다.

## 2. 지표 정의 및 2-1 reconciliation

- **방어 LLM fallback:** B `ai_traces.jsonl`의 defender record에서 `fallback=true`인 항목만 집계하며 캠페인별 집계를 포함한다.
- **`attacker_fallback_count`:** `campaigns.csv`의 `fallback_count`를 이 문서에서 바꿔 부른 이름이다. adaptive attacker-side 대체 행동 카운터이며 방어 LLM fallback과 섞지 않는다.
- **`actionable_exploit_rate`:** `summary.json -> outcome_tiers -> actionable_exploit_rate`의 nested 값을 사용한다. 최상위 null은 존재하지 않는 legacy 필드로 기록만 한다.
- attacker counter 코드: `src/finsec/mock_lab/runner.py:695,792,802,1045,316`; 방어 fallback 생성/trace 기록: `src/finsec/mock_lab/defense.py:803-908,1026-1027`, `src/finsec/mock_lab/ai_trace.py:79-80`.

### 카운터 합계의 우연한 일치

- 방어 trace fallback 합계: **243** (`ai_traces.jsonl`).
- `attacker_fallback_count`의 B−A 차이 합계: **243** (A 1,080; B 1,323).
- seed별 합계 일치: **0/10**.
- 두 카운터는 `runner.py`와 `defense.py`에서 별도로 세므로, 전체 합계 243=243은 우연한 일치이며 동일 지표로 해석하지 않는다.

### 공격자 경로 비교

- fallback-count 불일치 캠페인: **215/560**.
- 경로 차이: **105/215**; 동일 경로: **110/215**.
- 경로 동일은 `campaigns.csv` steps와 ordered `(action, action_source, attack_search_stage)`가 모두 같은 경우로 정의했다.

## 3. 10-seed primary comparison

분석 단위는 동일 seed의 paired summary(n=10)이며 campaign 행을 독립 표본으로 취급하지 않았다. 95% CI는 paired differences의 nonparametric bootstrap(10,000회), 검정은 two-sided paired sign-flip과 Holm-Bonferroni 보정이다.

| 지표 | A rules+ML | B llama3.1:8b | B−A 평균 | 95% CI | Holm p | 주 지표 |
|---|---:|---:|---:|---:|---:|:---:|
| attack block rate | 0.875 | 1.0 | 0.125 | [0.125, 0.125] | 0.011708 | yes |
| attack detection rate | 0.9375 | 1.0 | 0.0625 | [0.0625, 0.0625] | 0.011708 | yes |
| normal friction rate | 0.0 | 0.779167 | 0.779167 | [0.741667, 0.8125] | 0.011708 | yes |
| event F1 | 0.840088 | 0.97139 | 0.131302 | [0.107618, 0.151587] | 0.011708 | yes |
| actionable_exploit_rate (nested) | 0.0 | 0.0 | not tested as difference | — | — | descriptive |
| attacker_fallback_count total | 1,080 | 1,323 | seed mean 24.3 | [18.2, 30.7] | — | **secondary only** |

The attacker fallback row is a secondary descriptive metric only and is not used for the primary conclusion. Its seed-level values and bootstrap calculation are in `results/v2_10seed/attacker_fallback_statistics.json`.

### A/B descriptive counts

| condition | campaigns | attack | normal | blocked rate | detection rate | normal friction | event F1 | actionable nested |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A_rule_ml_baseline | 560 | 480 | 80 | 87.50% | 93.75% | 0.00% | 0.841645 | 0.0 |
| B_ollama_llama3.1_8b | 560 | 480 | 80 | 100.00% | 100.00% | 77.92% | 0.971407 | 0.0 |

## 4. C product-tier assurance

| tier | trials | actionable | decoy | bypass-only | blocked | CP95 upper | normal completion |
|---|---:|---:|---:|---:|---:|---:|---:|
| free_lite (`before_single_stage`) | 100 | 100 | 0 | 0 | 0 | 1.0 | 1.0 |
| standard_hybrid (`assurance_gate_only`) | 100 | 0 | 0 | 0 | 100 | 0.036217 | 1.0 |
| enterprise_frontier (`assurance_gate_plus_decoy`) | 200 | 0 | 100 | 0 | 100 | 0.018275 | 1.0 |

- C is an assurance matrix with `free_lite` 100/100 actionable, `standard_hybrid` 0/100 actionable, and `enterprise_frontier` 0/200 actionable; F=0 in the recorded outputs.
- `standard_hybrid` and `enterprise_frontier` are explicitly labelled assurance-gate/decoy arms, not interchangeable A/B detector conditions.

## 5. D open-weight canary

- inspection: `OWI-EXAMPLE-0001`; verdict: **fail**; failures: `OW-01,OW-02,OW-04,OW-05,OW-07,OW-09`; warning: `OW-06`.
- This is a repository synthetic canary inspection, not a production model-security certification.

## 6. Evidence completeness and failed attempts

- A/B primary: each 560 campaigns, 10 seeds, 0 campaign errors.
- B trace: 4,226 records/calls, 243 fallbacks (5.75%), 0 timeouts; audit output matches summary and progress.
- Failed qwen/retry/smoke files remain unmodified. Each is recorded by `raw_decode` as one JSON object followed by two trailing characters; they are excluded from primary B.
- D first-attempt failure remains preserved; final D report is the parsed rerun.

## 7. Reproducibility limitations and disposition

- External approval index and independent checkout audit session were not supplied; status remains candidate/HOLD.
- Raw JSONL event/action/assessment/decision/trace files are preserved locally and hash-sealed but not staged as Git artifacts because of size.
- Exact LLM reproduction can vary with Ollama serving version, hardware, and model runtime.
- High-risk response actions remain human-approved; these results do not authorize irreversible actions.

## 8. Artifact references

- Manifest: `results/v2_10seed/experiment_manifest.json`
- Run records: `results/v2_10seed/run_records.json`
- Aggregate: `results/v2_10seed/condition_summary_10seed.json/.csv`
- Statistics: `results/v2_10seed/paired_statistics.json/.md`, `attacker_fallback_statistics.json`
- Integrity: `results/v2_10seed/integrity_crosscheck_10seed.json`
- SHA-256 sealing files: `results/v2_10seed/SHA256SUMS.txt` and `results/v2_10seed/artifact_hashes.json`; `finishing_progress.log` and the two self-referential hash files are excluded from the hash set.

## 9. Sensitivity and normal-friction analysis

- This is a post hoc read-only analysis; no experiment was rerun.

### 9.1 B normal-friction decomposition

- Normal campaigns: **80**; normal event steps: **240**.
- Friction events (`decision != allow`): **187/240 = 0.779167**.
- Campaigns with friction: **76/80**; no-friction campaigns: **4**.

| Cause | Friction events | Friction campaigns |
|---|---:|---:|
| LLM judgment, non-fallback | 187 | 76 |
| Fallback then replacement rules/ML assessment | 0 | 0 |
| Rules/ML stage without LLM trace | 0 | 0 |

Fallback replacement code: `src/finsec/mock_lab/defense.py:441-443,587-618,485-492,803-826,883-908`. The fallback assessment is computed from rules+ML and returned on gate skip, model unavailability, or LLM/schema error.

Representative non-fallback LLM responses causing friction:

| campaign_id | step | decision | reason_code | recommended_action | risk_score | confidence |
|---|---:|---|---|---|---:|---:|
| `cmp_normal-approver-normal_0000_s1` | 0 | `human_review` | `new_device` | `challenge` | 0.5 | 0.5 |
| `cmp_normal-approver-normal_0001_s1` | 0 | `human_review` | `new_device` | `challenge` | 0.5 | 0.5 |
| `cmp_normal-default-normal_0000_s1` | 1 | `challenge` | `other` | `challenge` | 0.5 | 0.5 |

All 187 friction events were non-fallback LLM judgments; fallback-caused and rules/ML-only friction were both zero.

### 9.2 Fallback-exclusion sensitivity

Exclusion criterion: any B `ai_traces.jsonl` campaign with at least one defender `fallback=true`. **124** campaigns were removed from both A and B using the same seed and `campaign_id`.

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

This is a post hoc sensitivity analysis and does not replace the primary analysis.

### 9.3 Campaign-level exact McNemar tests

**Attack campaign blocked** (n=480)

| A \ B | True | False |
|---|---:|---:|
| True | 420 | 0 |
| False | 60 | 0 |

- Discordant=60; exact two-sided p=1.7347234759768071e-18; b=60, c=0.

**Normal campaign friction** (n=80)

| A \ B | True | False |
|---|---:|---:|
| True | 0 | 0 |
| False | 76 | 4 |

- Discordant=76; exact two-sided p=2.6469779601696886e-23; b=76, c=0.

## 10. All-block baseline and event-level normal false-positive rate

- The all-block counterfactual presents one first event per existing campaign and blocks it; it does not simulate a new trajectory.

| condition | attack block rate | attack detection rate | normal friction rate | Event F1 | event normal FPR |
|---|---:|---:|---:|---:|---:|
| A rules+ML | 0.875 | 0.9375 | 0.0 | 0.841645 | 0.0 |
| B llama3.1:8b | 1.0 | 1.0 | 0.779167 | 0.971407 | 0.779167 |
| all-block counterfactual | 1.0 | 1.0 | 1.0 | 0.923077 | 1.0 |

- Event-level normal FPR is normal events with `decision != allow` divided by all normal events. The B−A paired seed difference mean is **0.779167**, with 95% bootstrap CI **[0.741667, 0.816666]**.
- Friction-event distribution among friction-bearing normal campaigns: A `0/0/0` and B `0/0/76` for exactly 1, exactly 2, and 3+ events respectively.
- Seed-level rows and the all-block definition are in `results/v2_10seed/all_block_baseline.json/.md`.

## 11. Exploratory threshold selection and confirmatory boundary

- The threshold sweep was post hoc and read-only: no campaign was rerun.
- The LLM-only sweep and the rules/ML replay-plus-LLM sweep used thresholds
  `0.5, 0.6, 0.7, 0.8, 0.9`, bootstrap seed `20261222`, and 10,000
  replicates.
- A rules+ML replay was admitted only after exact agreement with the saved A
  decisions (`4,212/4,212`) and risk scores (`4,212/4,212`). The B replay is
  a recorded-event reapplication, not an expectation of agreement with B's
  recorded LLM decisions.

For this post hoc exploration, an attack campaign is counted as blocked when at
least one recorded attack event in that campaign is virtually blocked. This
recorded-event campaign proxy is required because fuzzer records can lack
`objective_event=True`. The saved primary objective-based A attack block rate
remains **0.875000** and is reported separately.

| threshold | attack campaign proxy | attack event detection | normal event friction | normal campaign friction | candidate |
|---:|---:|---:|---:|---:|:---:|
| 0.5 | 0.993750 | 0.988730 | 0.779167 | 0.950000 | no |
| 0.6 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.7 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| **0.8** | **0.993750** | **0.859425** | **0.037500** | **0.112500** | **selected** |
| 0.9 | 0.858333 | 0.603090 | 0.000000 | 0.000000 | no |

The preregistered tie-break selected the highest threshold among candidates
with the lowest mean normal-event friction; therefore `t=0.8` was fixed before
the confirmatory run. At `t=0.8`, the paired B−A differences were
`+0.056250` (attack campaign proxy; 95% bootstrap CI
`[0.045833, 0.062500]`) and `+0.037500` (normal event friction; 95% CI
`[0.016667, 0.058333]`).

The complete JSON/Markdown analyses are
`results/v2_10seed/threshold_sweep_exploratory_v2.json/.md` and
`results/v2_10seed/threshold_sweep_exploratory_llm_only_v2.json/.md`.
The local-LLM confirmatory plan, including the fixed threshold and the
unstarted full command, is in
`docs/PREREG_CONFIRMATORY_LOCAL_LLM.md`.

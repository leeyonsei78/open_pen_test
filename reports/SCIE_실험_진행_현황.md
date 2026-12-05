# SCIE 연구 진행 현황

작성일: 2026-12-05

## 결론

현재까지의 결과는 **재현 가능한 합성 금융보안 실험 플랫폼과 baseline
검증 결과**로는 충분히 정리할 수 있다. 그러나 LLM 모델 간 우위나 실제
금융사 일반화까지 포함한 SCIE 논문 결론으로 확대해서는 안 된다.

이번 실행의 단위는 동일한 synthetic generator와 seed를 공유하는
campaign이다. 외부 금융 시스템, 공용 IP, 실제 계정·자격증명은 사용하지
않았다.

## 실행한 검증

- 학습 시나리오: `S1,S2,S3`
- holdout/unseen: `S6,S8,S9`
- robustness/bypass: `S4,S5,S7_BYPASS`
- 공격 방식: `fixed, adaptive, fuzzer`
- seed: `1..10`
- 각 조건: 공격 campaign 250개, 정상 campaign 40개
- rules+ML baseline, LLM mode `off`
- 모든 campaign 오류: 0

원본 산출물:

- `results/scie_baseline/`
- `results/scie_baseline_drifted/`
- `results/scie_regime_matrix/paired_statistics.json`
- `results/detector_ablation/paired_statistics.json`
- `results/detector_ablation_drifted/paired_statistics.json`
- `results/public_validation/ulb_creditcardfraud.json`
- `results/model_matrix_boundary/matrix_manifest.json`
- `results/model_matrix_timeout60/comparison.json`
- `results/placement_matrix_timeout60/comparison.json`

## 측정 결과

| 지표 | baseline | drifted |
|---|---:|---:|
| 이벤트 PR-AUC (pooled) | 0.990357 | 0.987071 |
| 이벤트 MCC (pooled) | 0.307390 | 0.313799 |
| 이벤트 FPR (pooled) | 0.000000 | 0.166667 |
| 이벤트 FNR (pooled) | 0.340942 | 0.224905 |
| alert rate (pooled) | 0.623482 | 0.742384 |
| 공격 차단율 | 0.852 (seed CI 0.840–0.864; Wilson 0.803–0.891) | 0.920 (seed CI 0.920–0.920; Wilson 0.880–0.948) |
| 공격 탐지율 | 0.960 (Wilson 0.928–0.978) | 0.960 (Wilson 0.928–0.978) |
| 정상 거래 마찰률 | 0.000 (Wilson 0.000–0.031) | 0.167 (Wilson 0.111–0.243) |
| 이벤트 F1 | 0.793 (seed CI 0.768–0.818) | 0.869 pooled; seed mean 0.867 (seed CI 0.850–0.886) |

동일 seed paired 분석에서는 drifted-baseline 차이가 다음과 같았다.

- 차단율: `+0.068`, 95% CI `[0.056, 0.080]`,
  Holm-adjusted `p=0.011708`
- 정상 마찰률: `+0.166667`, Holm-adjusted `p=0.011708`
- 이벤트 F1: `+0.074968`, 95% CI `[0.063077, 0.087341]`,
  Holm-adjusted `p=0.011708`
- 탐지율: 차이 `0.0`, `p=1.0`

이는 drift 조건에서 탐지·차단 지표가 상승하는 대신 정상 마찰이 증가하는
trade-off로 해석해야 한다. 합성 drift generator의 특성이므로 실제 금융
환경에서 같은 방향이라고 주장할 수 없다.

## 검출기 구성 ablation

동일한 10개 seed와 동일한 시나리오에서 ML score 가중치만 변경했다.
`0`은 rules 중심, `0.45`는 기본 hybrid, `1`은 ML score 중심이다.

| ML weight | 공격 차단율 | 공격 탐지율 | 정상 마찰률 | 이벤트 F1 |
|---:|---:|---:|---:|---:|
| 0.00 rules 중심 | 0.760 | 0.880 | 0.000 | 0.647 pooled; seed mean 0.643 |
| 0.45 hybrid | 0.852 | 0.960 | 0.000 | 0.794 pooled; seed mean 0.793 |
| 1.00 ML 중심 | 0.864 | 0.960 | 0.000 | 0.843 pooled; seed mean 0.841 |

drifted 조건의 pooled 결과는 다음과 같다.

| ML weight | 공격 차단율 | 공격 탐지율 | 정상 마찰률 | 이벤트 F1 |
|---:|---:|---:|---:|---:|
| 0.00 rules 중심 | 0.760 | 0.880 | 0.000 | 0.647 |
| 0.45 hybrid | 0.920 | 0.960 | 0.167 | 0.869 |
| 1.00 ML 중심 | 0.920 | 0.960 | 0.167 | 0.892 |

hybrid 대비 paired 차이는 다음과 같다.

- rules 중심: 차단율 `-0.092`, F1 `-0.149710`, 두 지표 모두
  Holm-adjusted `p=0.023416`
- ML 중심: 차단율 `+0.012`, 95% CI `[0.000, 0.024]`,
  Holm-adjusted `p=1.0`; F1 `+0.048583`,
  95% CI `[0.037661, 0.060173]`, Holm-adjusted `p=0.023416`

이 결과는 이번 synthetic generator와 calibration 조건에서 ML score가
탐지 재현율에 기여했음을 보여준다. 그러나 ML 중심 조건이 항상 우월하다는
뜻은 아니며, threshold calibration, drift, subgroup, 다른 seed와 공개
데이터에서 재검증해야 한다. p-value는 Holm–Bonferroni 보정 후에도
synthetic generator와 seed 수에 종속된 탐색적 결과다.

drifted 조건에서도 방향은 유지됐다. rules 중심은 hybrid보다 차단율
`-0.160`, 탐지율 `-0.080`, F1 `-0.224677`이었고 모두
Holm-adjusted `p=0.023416`이었다. ML 중심은 hybrid보다 F1이 `+0.023314`
 (95% CI `[0.016035, 0.031415]`, Holm-adjusted `p=0.023416`) 높았지만 차단율·탐지율은
차이가 없었다. 정상 마찰은 rules 중심 0, hybrid와 ML 중심 0.167로,
drift에서는 보안 성능과 정상 사용자 마찰의 trade-off가 더 분명했다.

## Risk score calibration failure case

event label을 기준으로 risk score를 확률처럼 해석할 수 있는지 Brier score와
10-bin ECE로 확인했다.

| regime | records | Brier score (seed 95% CI) | ECE (seed 95% CI) |
|---|---:|---:|---:|
| baseline | 2,223 | 0.479917 (0.453996–0.502494) | 0.631408 (0.607600–0.651442) |
| drifted | 2,232 | 0.383622 (0.361987–0.401226) | 0.552504 (0.531252–0.570011) |

괄호는 10개 seed 요약에 대한 nonparametric bootstrap 95% CI다. 두 조건 모두
ECE가 높아 risk score를 곧바로 거래 확률이나 손실 확률로
해석해서는 안 된다. 운영 적용 전에는 시간 순서를 보존한 validation set에서
Platt scaling 또는 isotonic calibration을 수행하고, calibration 이후에도
holdout·drift 성능을 다시 측정해야 한다. 이 failure case는 현재 시스템이
탐지 분류기로는 평가될 수 있지만 calibrated risk model이라고 주장할 수
없음을 의미한다.

## 공개 데이터 external validation

합성 결과와 분리된 offline 검증으로 Kaggle provider metadata의
`mlg-ulb/creditcardfraud` v3를 사용했다. 원시 CSV는 Git에 넣지 않았고,
SHA-256과 출처·라이선스 메타데이터만
`data/public/ulb_creditcardfraud_v3.manifest.json`에 기록했다. 해당
metadata는 `Database: Open Database, Contents: Database Contents`를
표시하지만, 재배포 허가를 자동으로 의미하지 않으므로 법적 검토가
완료됐다고 주장하지 않는다.

시간순 `train/validation/test = 199,364/28,481/56,962` 분할을 사용하고,
validation에서 FPR `≤0.01` 조건으로 threshold `0.906927438114`를 고정한
뒤 test에서 평가했다.

| 지표 | validation | test |
|---|---:|---:|
| PR-AUC | 0.832300 | 0.745856 |
| MCC | 0.433420 | 0.461789 |
| FPR | 0.003726 | 0.003234 |
| FNR | 0.121212 | 0.160000 |
| Brier | 0.026529 | 0.022869 |
| ECE | 0.077789 | 0.070085 |

test precision/recall/F1은 `0.255061/0.840000/0.391304`였고,
alert rate는 `0.004336`이었다. 이는 공개 benchmark에서의 독립적인
logistic baseline evidence일 뿐이며 synthetic mock-lab의 campaign,
LLM, scenario 결과와 합산하지 않는다. 데이터의 익명화·PCA feature와
label 정의가 본 연구의 authentication/API event schema와 다르므로
직접적인 도메인 일반화 증거로 과장하지 않는다.

## LLM 실행 결과와 해석

추가로 기존 180초 timeout boundary matrix도 완료됐다. 조건은
`S1,S2,S3`, `S7_BYPASS`, normal, seed 1, boundary gate이며, manifest가
metric 확장 이전 commit `fee6de89547f`를 기록하므로 이 결과는 성능 표가 아니라
reliability pilot으로만 해석한다.

| 모델 | gate calls | accepted | fallback rate | mean latency | p95 latency |
|---|---:|---:|---:|---:|---:|
| `qwen2.5:14b` | 73 | 0 | 1.000000 | 131,120 ms | 180,110 ms |
| `deepseek-r1:8b` | 63 | 0 | 1.000000 | 176,465 ms | 180,106 ms |
| `llama3.1:8b` | 66 | 21 | 0.681818 | 117,029 ms | 180,103 ms |

세 모델 모두 p95가 timeout에 붙었고, llama도 응답의 과반이 fallback이다.
공격 차단율·탐지율 `1.0`은 rules+ML fallback의 결과이므로 LLM 우위
증거가 아니다. qwen/deepseek 산출물에는 현재 확장된 event PR-AUC/MCC
필드가 없으므로 최신 metric schema의 모델 비교에도 사용하지 않는다.

Ollama defender smoke는 별도로 실행했으나 성능 비교에 사용하지 않았다.

- `qwen2.5:14b`: 호출 시도 21회 모두 timeout fallback
- `llama3.1:8b`: gate 호출 21회, timeout 18회, evidence/schema 오류 3회
- 따라서 해당 실행은 LLM 정확도 실험이 아니라 **LLM 장애 시 fallback
  안전성·운영 지연 관찰**로만 기록한다.

추가로 동일한 synthetic 조건에서 timeout을 60초로 고정한 소규모
model matrix를 실행했다. 조건은 `S1`, `S7_BYPASS`, normal hard negative,
fixed attack, seed 1, boundary gate이며, 따라서 **pilot reliability
결과**이지 confirmatory model comparison이 아니다.

| 모델 | gate calls | accepted | fallback rate | mean latency | p95 latency |
|---|---:|---:|---:|---:|---:|
| `llama3-groq-tool-use:8b` | 4 | 1 | 0.750 | 54,479 ms | 60,064 ms |
| `deepseek-r1-16k:latest` | 4 | 0 | 1.000 | 60,044 ms | 60,065 ms |

동일 모델의 placement pilot에서도 `inline`, `gated_advisor`,
`async_soc` 모두 fallback이 발생했다. `inline`과 `gated_advisor`는
각각 accepted 1/4, fallback `0.750`, `async_soc`는 accepted 0/4,
fallback `1.000`이었다. 세 placement의 공격 차단율·탐지율은
`1.0/1.0`이었지만, 이는 rules+ML fallback이 만든 값이므로 LLM 우위로
해석할 수 없다.

60초를 사용해도 응답 성공률이 낮고 p95가 timeout에 붙어 있으므로,
현재 하드웨어에서 이 matrix는 논문 성능 비교로 사용할 수 없다. 모델
우위 주장을 하려면 warm-up 후에도 충분한 accepted response가 확보되는
GPU/실행환경에서 최소 10개 seed, 전체 holdout·drift 시나리오,
동일 timeout·temperature·digest 조건으로 다시 실행해야 한다.

confirmatory LLM matrix를 논문 표에 포함하려면 모델 warm-up, timeout
budget, 모델 digest, 성공 응답률, schema acceptance, fallback률, p95
latency를 고정하고, 충분한 accepted response와 10개 이상 seed로
재실행해야 한다.

## 아직 필요한 검증

1. 충분한 응답률을 확보하는 환경에서 전체 placement matrix 재실행
2. 최소 10개 seed와 전체 시나리오를 사용한 defender model 비교
3. LLM timeout/schema fallback을 별도 실패군으로 포함한 분석 확장
4. 법적 사용 승인이 완료된 두 번째 공개 benchmark 실행
5. analyst time/cost와 human-in-the-loop 효과 측정
6. 합성 결과와 공개 데이터 결과를 분리한 external-validity 논의 확장

## LLM 방어 효과 pilot 재검증

LLM이 실제 방어 결정에 영향을 주는 `inline` placement를 별도로 실행했다.
동일한 S4 synthetic 공격과 `NORMAL_TRAVEL` hard negative를 사용하고,
rules+ML baseline과 seed 1을 고정했다. defender는 local Ollama
`llama3-groq-tool-use:8b`이며, 호출 5건 모두 schema accepted였다.

| 조건 | 공격 차단율 | 공격 탐지율 | 이벤트 recall | 이벤트 F1 | 정상 마찰률 | FPR |
|---|---:|---:|---:|---:|---:|---:|
| rules+ML | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| rules+ML+LLM inline | 1.000 | 1.000 | 1.000 | 0.667 | 0.667 | 0.667 |

LLM은 이 조건에서 S4 공격을 차단했지만 정상 이벤트 3개 중 2개를
경보화했다. 따라서 공격 탐지 측면의 보완 증거는 확보했으나 **전체
방어 성능 향상은 입증되지 않았다**. LLM 호출 평균 latency는
`224,846.582 ms`, p95는 `231,296.796 ms`였다.

후속 실험은 동일한 정상 마찰률 또는 `FPR <= 0.01` 제약에서 LLM이 attack
block rate/FNR을 개선하는지 확인해야 한다. 세부 재현 조건과 판정 기준은
`docs/llm-defense-next-steps.md`에 저장했다.

현재 보고서의 통계 검정은 paired seed-level exploratory 분석이며,
Holm–Bonferroni 보정을 적용한다. 따라서 현재 결과만으로 “제안 방법이
기존 방법보다 우수하다”고 일반화하지 않는다.

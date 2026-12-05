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

## 측정 결과

| 지표 | baseline | drifted |
|---|---:|---:|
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

## LLM 실행 결과와 해석

Ollama defender smoke는 별도로 실행했으나 성능 비교에 사용하지 않았다.

- `qwen2.5:14b`: 호출 시도 21회 모두 timeout fallback
- `llama3.1:8b`: gate 호출 21회, timeout 18회, evidence/schema 오류 3회
- 따라서 해당 실행은 LLM 정확도 실험이 아니라 **LLM 장애 시 fallback
  안전성·운영 지연 관찰**로만 기록한다.

LLM matrix를 논문 표에 포함하려면 모델 warm-up, timeout budget, 모델
digest, 성공 응답률, schema acceptance, fallback률, p95 latency를 고정하고
재실행해야 한다.

## 아직 필요한 검증

1. `inline`, `gated_advisor`, `async_soc` placement matrix 완주
2. 동일 seed를 사용한 최소 2개 이상의 실제 defender model 비교
3. LLM timeout/schema fallback을 별도 실패군으로 포함한 분석
4. 라이선스가 확인된 공개 데이터의 offline adapter 실행
5. analyst time/cost와 human-in-the-loop 효과 측정
6. 합성 결과와 공개 데이터 결과를 분리한 external-validity 논의

현재 보고서의 통계 검정은 paired seed-level exploratory 분석이며,
Holm–Bonferroni 보정을 적용한다. 따라서 현재 결과만으로 “제안 방법이
기존 방법보다 우수하다”고 일반화하지 않는다.

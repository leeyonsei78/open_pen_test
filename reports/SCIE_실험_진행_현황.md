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

## 측정 결과

| 지표 | baseline | drifted |
|---|---:|---:|
| 공격 차단율 | 0.852 (seed CI 0.840–0.864; Wilson 0.803–0.891) | 0.920 (seed CI 0.920–0.920; Wilson 0.880–0.948) |
| 공격 탐지율 | 0.960 (Wilson 0.928–0.978) | 0.960 (Wilson 0.928–0.978) |
| 정상 거래 마찰률 | 0.000 (Wilson 0.000–0.031) | 0.167 (Wilson 0.111–0.243) |
| 이벤트 F1 | 0.793 (seed CI 0.768–0.818) | 0.869 pooled; seed mean 0.867 (seed CI 0.850–0.886) |

동일 seed paired 분석에서는 drifted-baseline 차이가 다음과 같았다.

- 차단율: `+0.068`, 95% CI `[0.056, 0.080]`, sign-flip `p=0.002927`
- 정상 마찰률: `+0.166667`, `p=0.002927`
- 이벤트 F1: `+0.074968`, 95% CI `[0.063077, 0.087341]`,
  `p=0.002927`
- 탐지율: 차이 `0.0`, `p=1.0`

이는 drift 조건에서 탐지·차단 지표가 상승하는 대신 정상 마찰이 증가하는
trade-off로 해석해야 한다. 합성 drift generator의 특성이므로 실제 금융
환경에서 같은 방향이라고 주장할 수 없다.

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
5. 다중 비교 보정, failure-case 표, analyst time/cost 측정
6. 합성 결과와 공개 데이터 결과를 분리한 external-validity 논의

현재 보고서의 통계 검정은 paired seed-level exploratory 분석이며,
다중비교 보정이 없다. 따라서 현재 결과만으로 “제안 방법이 기존 방법보다
우수하다”고 결론내리지 않는다.

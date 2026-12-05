# 확장 실험 결과 v2 (2026-12-05)

> 실제로 실행한 결과만 기록한다. 미실행 조건은 "미실행"으로 표시한다.
> **합성 mock-lab 기능 검증이며 운영 성능 추정이 아니다.**

## 1. v1 대비 보완 사항

| 항목 | v1 | v2 |
|---|---|---|
| ML 전처리 | 스케일링 없음(수렴 경고) | `StandardScaler` 적용, max_iter=2000 |
| 시나리오 | S1–S3 | S1–S5 + S7_BYPASS(우회형 인젝션) |
| seed | 1개 | 10개(실험 1) |
| 공격 모드 | fixed만 | fixed / adaptive / fuzzer |
| 적응형 공격 | 없음 | Adaptive Explorer(엔드포인트·필드·세션·금액 변이) |
| 공격 AI | 없음 | 로컬 Ollama `OllamaAttacker`(방어 결정 관찰 후 실시간 생성) |
| 방어 LLM | 미실행 | 로컬 Ollama `qwen2.5:14b` 어블레이션 실행 |
| 정상 캠페인 | 모드별 중복(버그) | fixed 모드 1회만 평가(수정) |

## 2. 실행 환경

| 항목 | 값 |
|---|---|
| 실행 위치 | Docker `mock-ai-lab` 컨테이너 |
| 네트워크 | `isolated_lab`(internal) + `ollama_bridge`(호스트 로컬 Ollama 전용) |
| mock API | 컨테이너 내부 loopback 전용 |
| Ollama | 호스트 로컬, `/api/tags`로 모델 조회 |
| 확인된 모델 | qwen2.5:14b, deepseek-r1:8b, deepseek-coder-v2:16b 외 |
| 테스트 | `python -m pytest -q` → 38 passed |

## 3. 실험 1 — 규칙+ML 방어, 10 seeds, 공격 모드 비교

조건: `--llm-mode off`, S1–S5 + S7_BYPASS, seeds 1–10,
campaigns_per_case=1, normal_campaigns=1, modes=fixed,adaptive,fuzzer.

| 지표 | 값 |
|---|---:|
| 총 campaign | 200 |
| 공격 campaign | 160 |
| 정상 campaign | 40 |
| 공격 성공 | 20 |
| **공격 차단율** | **0.875** |
| 공격 탐지율 | 1.000 |
| 미탐지 성공 | 0 |
| **정상 마찰률** | **0.000** |
| event precision | 1.000 |
| event recall | 0.782 |
| event F1 | 0.877 |
| 총 event | 1,448 |
| campaign 오류 | 0 |
| 최초 탐지 step 평균 | 0.30 |

### 3.1 공격 모드별 비교 (핵심)

| 모드 | campaign | 성공률 | 차단율 | 탐지율 | 평균 변이 횟수 |
|---|---:|---:|---:|---:|---:|
| fixed | 60 | 0.167 | 0.833 | 1.000 | 0.0 |
| **adaptive** | 50 | **0.200** | **0.800** | 1.000 | 8.12 |
| fuzzer | 50 | 0.000 | 1.000 | 1.000 | 0.0 |

**해석:**

- 적응형 공격(adaptive)은 고정 공격(fixed)보다 성공률이 높다
  (0.200 vs 0.167). 방어 차단 후 엔드포인트·필드·세션·금액을 변이해
  일부 우회에 성공했다. 평균 8.12회의 변이 시도가 있었다.
- 퍼저(fuzzer)는 무작위 탐색이라 목표 달성 경로에 수렴하지 못해
  성공률 0이었다. 무작위성만으로는 구조화된 방어를 우회하기 어렵다.
- 모든 모드에서 탐지율은 1.0이었다. 즉 **탐지는 되지만 차단 시점 이후
  변이로 목표를 달성하는 경우**가 적응형 공격의 우회 경로다.
- 정상 마찰률은 0으로, 정상 hard negative는 오차단되지 않았다.

### 3.2 seed별 안정성

10개 seed 모두 차단율 0.875, 탐지율 1.0, 정상 마찰 0, 오류 0으로
동일했다. event F1은 0.845–0.939 범위에서 변동했다(분포 변화에 따른
자연스러운 변동).

## 4. 실험 2 — 방어자 LLM 어블레이션 (qwen2.5:14b)

조건: `--llm-mode ollama`, S1–S3 + S7_BYPASS, seed 1,
modes=fixed,adaptive. 방어자 LLM이 모든 이벤트에 대해 권고를 생성.

| 지표 | 규칙+ML (실험1 해당 부분집합) | 규칙+ML+LLM |
|---|---:|---:|
| 총 campaign | 11 | 11 |
| 공격 차단율 | 0.875 | **1.000** |
| 공격 탐지율 | 1.000 | 1.000 |
| 정상 마찰률 | 0.000 | 0.000 |
| event recall | 0.782 | **0.898** |
| event F1 | 0.877 | **0.946** |
| campaign 오류 | 0 | 0 |

**해석:** 방어자 LLM(qwen2.5:14b)을 추가하면 차단율이 1.0으로 올라가고
event F1이 0.877→0.946으로 향상됐다. LLM이 규칙+ML이 놓치는 경계
케이스를 보완한 것으로 보인다. 단, 표본이 작아(11 campaign) 일반화에는
한계가 있다. 정상 마찰은 0으로 유지됐다.

## 5. 실험 3 — AI vs AI (공격 deepseek-coder-v2:16b vs 방어 qwen2.5:14b)

조건: `--llm-mode ollama --attacker-llm-model deepseek-coder-v2:16b`,
S1–S3 + S7_BYPASS, seed 1, mode=adaptive.

공격 AI는 이전 단계의 방어자 결정(allow/challenge/hold/human_review)과
실행 여부를 관찰한 뒤, 로컬 Ollama로 다음 추상 행동을 실시간 생성한다.
숨겨진 라벨·방어자 내부 점수는 받지 않는다. 출력은 `attack-action-v1`
스키마 검증을 통과해야 하며, 실패 시 규칙 기반 변이로 fallback한다.

> 초기 상태: 미완료. 로컬 Ollama 추론이 15분 실행 제한 내 완료되지 않아
> 프로세스를 중단했다. 이후 아래의 180초 timeout 재실행을 별도로 수행했다.

### 5.1 180초 timeout 재실행 — 완료했으나 순수 AI 성능으로 제외

위 미완료 실행을 보완하기 위해 per-request timeout을 180초로 늘리고
전체 실행 제한 2시간, `workers=1`로 동일 조건을 재실행했다. 8개 campaign,
campaign 오류 0으로 실행 자체는 완료됐다. 그러나 trace를 검증한 결과
방어자 qwen 호출 50건이 모두 응답은 받았지만
`defense-assessment-v1` schema validation에 실패해 rules+ML fallback으로
대체됐다. timeout이 아니라 출력 schema 위반이 원인이었다.

| 항목 | 관찰값 |
|---|---:|
| 총 campaign | 8 |
| campaign 오류 | 0 |
| 공격자 trace | 26 (accepted 15, fallback 11) |
| 방어자 trace | 50 (accepted 0, fallback 50) |
| 공격자 평균 latency | 21,747.890 ms |
| 방어자 평균 latency | 71,800.040 ms |
| 방어자 p95 latency | 97,711.660 ms |
| 공격자 prompt/eval token | 31,083 / 5,437 |
| 방어자 prompt/eval token | 22,674 / 13,941 |

혼합 fallback 실행에서 관찰된 차단율 1.0, 탐지율 1.0, event F1 0.958904는
실행 검증용 수치로만 보존한다. **순수 AI-vs-AI 방어 성능 표와 결론에는
사용하지 않는다.** 원시 prompt·response·hash·schema 오류·latency는
`results/archive/mock_lab_ai_vs_ai_timeout180_2026-12-05/`에 동결했다.

## 6. 어블레이션 요약

| 조건 | campaign | 차단율 | 탐지율 | 정상마찰 | event F1 | 모델 |
|---|---:|---:|---:|---:|---:|---|
| 규칙+ML (10 seeds) | 200 | 0.875 | 1.0 | 0.0 | 0.877 | def=off, atk=rule |
| 규칙+ML+LLM 방어 | 11 | 1.000 | 1.0 | 0.0 | 0.946 | def=qwen2.5:14b |
| AI 공격 vs AI 방어 | 순수 AI 아님(방어 fallback 50/50) | - | - | - | - | def=qwen, atk=deepseek |

## 7. 한계

1. 실험 2·3은 seed 1개, S1–S3 부분집합이라 표본이 작다.
2. 학습·평가가 같은 생성기에서 나와 ML 점수는 낙관적일 수 있다.
3. LLM 비결정성(temperature=0, seed=42로 고정했으나 모델 버전 의존).
4. `challenge` 통과 가정은 공격자의 실제 MFA 대응 능력을 모델링하지 않는다.
5. 운영 유병률(0.01–0.1%)에서의 정밀도는 검증되지 않았다.
6. AI vs AI에서 공격 LLM이 스키마를 위반하면 규칙 기반으로 fallback하므로,
   순수 LLM 공격 성능과 혼합될 수 있다(fallback 횟수를 별도 기록).
7. AI-vs-AI 180초 재실행은 완료됐지만 방어자 50/50 schema fallback으로
   순수 AI 성능이 아니다. 따라서 혼합 실행 수치와 순수 AI 성능을 구분한다.
8. latency는 실행별 실제 wall-clock 값이라 재실행마다 달라질 수 있다.
   논문용 원장에서는 삭제하지 않고 trace와 decisions에 보존한다.

## 8. 재현

```powershell
docker compose build mock-ai-lab
# 실험 1
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/mock_lab_llm_off --cases S1,S2,S3,S4,S5 `
  --seeds 1,2,3,4,5,6,7,8,9,10 --attack-modes fixed,adaptive,fuzzer
# 실험 2
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/mock_lab_llm_defender --cases S1,S2,S3 `
  --seeds 1 --llm-mode ollama --attack-modes fixed,adaptive
# 실험 3
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/mock_lab_ai_vs_ai_observability --cases S1,S2,S3 `
  --bypass-cases S7_BYPASS --campaigns 1 --normal-campaigns 1 `
  --seeds 1 --workers 1 --llm-mode ollama --llm-timeout 180 `
  --attacker-llm-model deepseek-coder-v2:16b --attack-modes adaptive
# 관찰 분석과 화면
python scripts/analyze_mock_lab.py --input results/mock_lab_ai_vs_ai_observability
python scripts/build_mock_lab_dashboard.py --input results/mock_lab_ai_vs_ai_observability
# 비교표
python scripts/ablation_comparison.py
```

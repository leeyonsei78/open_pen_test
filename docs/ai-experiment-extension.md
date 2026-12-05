# AI 공격·방어 추가 실험 규약

이 문서는 `mock-ai-lab`에 다른 공격자·방어자 모델 또는 규칙 기반
어댑터를 추가할 때 지켜야 할 실험 규약이다. 모든 입력·출력은 합성
loopback mock-lab 안에서만 처리한다.

## 1. 공격자 어댑터

공격자는 다음 의미의 메서드를 제공한다.

```python
plan_next(
    *,
    campaign_id: str,
    step: int,
    actor: dict,
    state: dict,
    history: list[dict],
    allowed_actions: tuple[str, ...],
) -> dict | None
```

반환값은 반드시 `schemas/attack-action-v1.schema.json`과
`validate_attack_action()`을 통과해야 한다. 반환 가능한 것은 추상 행동
(`login`, `session_use`, `api_read`, `api_write`, `transfer` 등)뿐이다.
명령어, exploit, URL, 자격증명, token, 실제 식별자는 금지한다.

`None` 또는 검증 실패는 안전한 rule-based explorer/fuzzer fallback으로
처리한다. 모델별 비교는 다음 조건을 고정한다.

- 동일 seed·시나리오·campaign budget
- 동일한 defender 결정 이력만 관찰
- 숨은 label·risk score·내부 feature는 공격자에게 전달하지 않음
- model tag, digest 또는 `/api/show` hash, temperature, seed 기록
- Ollama request timeout을 `run_config.json`과 trace에 기록

## 2. 방어자 어댑터

방어자는 다음 의미의 메서드를 제공한다.

```python
advise(
    event: dict,
    fallback: dict,
    *,
    trace_context: dict | None = None,
) -> dict
```

반환값은 `schemas/defense-assessment-v1.schema.json`을 통과해야 한다.
Evidence는 현재 event의 실제 field만 인용해야 하며, `allow` 외의 고위험
결정은 human approval 정책을 준수한다. 실패하면 rules+ML fallback을
사용하고, 실패 이유를 trace에 기록한다.

## 3. 반드시 남길 산출물

각 실행 디렉터리에 다음을 둔다.

- `run_config.json`: seed, 시나리오, 모드, 모델 tag/digest/hash,
  temperature, seed, prompt-template hash, scikit-learn 버전
- `ai_traces.jsonl`: 공격 제안과 방어 평가의 prompt, raw response,
  parsed JSON, validation, fallback, latency, token/duration counters
- `actions.jsonl`: `wait`와 검증 실패를 포함한 모든 공격 action 선택,
  탐색 단계, 출처, schema 검증, 방어 결정, 실행·mock weakness 검증,
  action/step latency
- `events.jsonl`, `assessments.jsonl`, `decisions.jsonl`,
  `campaigns.csv`, `summary.json`

`ai_traces.jsonl`의 각 줄은 `ai-interaction-v1`이며, 최소한
`role`, `campaign_id`, `step`, `event_id`, `model`, `prompt_sha256`,
`response_sha256`, `accepted`, `fallback`, `fallback_reason`을 포함한다.
원시 prompt/response는 synthetic 데이터만 포함해야 한다.

## 4. 추가 실험 절차

1. 어댑터 단위 테스트에서 action/assessment schema와 evidence grounding을
   검증한다.
2. `python -m pytest -q`를 통과시킨다.
3. Docker image를 다시 빌드한다.
4. LLM-off baseline을 먼저 실행한다.
5. 한 번에 공격자 또는 방어자 한 요소만 바꾸어 ablation을 실행한다.
6. `run_config.json`과 `ai_traces.jsonl`의 record 수·fallback 수를 확인한다.
7. `run_config.json`의 `action_trace.records`와 `actions.jsonl`도 확인한다.
8. `python scripts/analyze_mock_lab.py --input <output>`로 공격·방어
   latency, fallback, 검증 finding을 요약한다.
9. `python scripts/build_mock_lab_dashboard.py --input <output>`로
   발표·논문용 standalone 관찰 화면을 생성한다.
10. 모델을 바꿀 때는 `scripts/run_model_matrix.py`로 동일 조건을
    고정하고 모델별 디렉터리를 분리한다.
11. campaign 오류가 0이고, AI schema acceptance/fallback을 확인한 경우에만
    순수 AI 성능 수치를 논문 표에 사용한다.

예:

```powershell
docker compose build mock-ai-lab
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/mock_lab_ai_vs_ai `
  --cases S1,S2,S3 --bypass-cases S7_BYPASS `
  --seeds 1 --workers 1 --attack-modes adaptive `
  --llm-mode ollama --llm-timeout 180 --llm-gate-mode boundary `
  --defender-llm-model qwen2.5:14b `
  --attacker-llm-model deepseek-coder-v2:16b
```

모델 matrix 예:

```powershell
python scripts/run_model_matrix.py `
  --models qwen2.5:14b,deepseek-r1:8b,llama3.1:8b `
  --output-root results/model_matrix_boundary `
  --gate-mode boundary --seeds 1
python scripts/compare_model_matrix.py `
  --input results/model_matrix_boundary
```

# 재현 방법

## 로컬 실행

```powershell
cd C:\open_pen_test
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m finsec --output results --seed 42
.\.venv\Scripts\python.exe -m pytest
```

## 동일 조건

- seed: 42
- 기본 사용자 수: 250
- 사용자별 정상 거래 수: 80
- 이상거래 수: 800
- 시간순 60/20/20 분할
- 테스트 데이터: 모든 모델에 동일하게 사용
- 생성형 분석 보조: 기본 `template` 모드

Ollama를 사용할 때는 로컬 서비스와 모델을 명시한다.

```powershell
ollama serve
python -m finsec --assistant-mode ollama --ollama-model llama3.1:8b
```

Ollama 모드는 분석 텍스트와 분석시간을 바꿀 수 있으나 탐지 예측 자체는
바꾸지 않는다. 논문 주 결과는 template 모드와 별도로 보고해야 한다.

## 2026-12 확장 실험 메타데이터

사례 기반 적응형 공격·방어 실험은 다음을 실행 산출물에 기록한다.

- 코드 commit hash와 실행 일시
- 사례 레지스트리 버전과 사용한 시나리오 패밀리 ID
- 이벤트·행동 스키마 버전
- 공격자 모드(scripted/adaptive/prompt-injection), capability level,
  캠페인당 최대 단계·시도·토큰
- 방어자 모드와 규칙·ML·fusion 설정, threshold 선택에 사용한 split
- LLM 모델 제공자·이름·digest, 양자화, context 길이, temperature, top_p,
  seed
- 프롬프트 템플릿 버전과 hash
- 실험 seed 목록과 사전 선언한 집계·통계 규칙
- 시간 분할 경계, scenario-family holdout, user-disjoint 여부
- 캠페인별 원시 이벤트 시퀀스, 공격 행동 제안, 스키마 검증 실패,
  방어 결정, LLM 원출력(합성 텍스트), 호출 수·토큰·지연
- `actions.jsonl`에는 `wait`와 검증 실패를 포함한 공격 action 선택을
  별도로 보존한다. `decisions.jsonl`에는 action과 연결된 방어 판단,
  실행·mock weakness 검증, 단계별 latency를 보존한다.
- `decisions.jsonl`과 `ai_traces.jsonl`에는 이벤트별 LLM gate 호출 여부,
  skip 여부, gate 사유를 보존한다. `boundary`는 rules+ML의
  non-allow/high-risk/threshold-boundary 이벤트만 LLM에 전달한다.
- 재실행 명령과 결과 동결 시각

LLM 원출력과 프롬프트 인젝션 테스트 텍스트는 합성 데이터만 사용하며,
외부 API로 전송하지 않는다. 모델·프롬프트가 바뀌면 동일 seed라도 결과가
달라질 수 있으므로 버전별로 분리 보고한다.

### `results/mock_lab/run_config.json` 자동 기록

mock-lab 실행 시 `run_config.json`의 `reproducibility` 아래에 공격자·
방어자 AI를 각각 기록한다.

- `configured_model_tag`, `resolved_model_tag`
- Ollama `/api/tags`의 `digest`
- Ollama `/api/show` 응답의 canonical JSON SHA-256
- `model_hash` (digest 우선, 없으면 `/api/show` hash)
- `temperature`, `seed`
- Ollama request timeout
- 방어 LLM model tag와 gate mode(`all`/`boundary`), boundary margin
- 프롬프트 템플릿 SHA-256
- `scikit_learn` 버전

추가로 `ai_traces.jsonl`에 다음을 상호작용 단위로 저장한다.

- 공격자/방어자 구분, campaign·step·event ID
- 실제 사용 모델·endpoint·request options
- 전체 합성 prompt와 prompt SHA-256
- 원시 Ollama 응답, 응답 SHA-256, 파싱된 행동/평가
- schema 검증 통과 여부, fallback 여부·사유, 오류
- latency와 Ollama prompt/eval token·duration counters

latency 필드는 실제 실행 시각 측정값이므로 재실행마다 달라질 수 있다.
결정성 테스트는 이 필드를 비교에서만 제외하며, 산출물의 원본 latency와
요약 통계는 삭제·반올림·대체하지 않고 그대로 보존한다.

`ai_traces.jsonl`의 원시 prompt와 응답은 합성 mock-lab 데이터에 한정된다.
비LLM 실행도 빈 trace 파일과 `records: 0` manifest를 남겨 조건 차이를
명확히 한다.

LLM을 사용하지 않은 실행도 `enabled: false`와 `discovery_error: "disabled"`를
기록한다. 연결 불가·모델 미존재·`/api/show` 실패는 오류를 숨기지 않고
`discovery_error` 또는 `show_error`에 저장한다. 따라서 `results/mock_lab/`와
`results/mock_lab_ai_vs_ai/`의 조건을 혼동하지 않고 재현할 수 있다.

추가 공격자·방어자 구현의 인터페이스와 실행 예시는
[`docs/ai-experiment-extension.md`](ai-experiment-extension.md)에 정리한다.

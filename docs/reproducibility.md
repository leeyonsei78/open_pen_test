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
- 재실행 명령과 결과 동결 시각

LLM 원출력과 프롬프트 인젝션 테스트 텍스트는 합성 데이터만 사용하며,
외부 API로 전송하지 않는다. 모델·프롬프트가 바뀌면 동일 seed라도 결과가
달라질 수 있으므로 버전별로 분리 보고한다.

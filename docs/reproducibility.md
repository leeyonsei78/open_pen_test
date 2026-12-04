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

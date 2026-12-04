# FinSec Anomaly Lab

합성 금융거래 데이터로 이상거래 탐지 방법을 비교하는 재현 가능한 연구용
프로그램입니다. 실제 금융회사 시스템, 실계좌, 개인정보, 외부 사이트에
접근하지 않습니다.

## 구현 범위

동일한 시간 분할과 테스트 데이터에서 다음 네 가지를 비교합니다.

1. 규칙 기반 탐지
2. 머신러닝 기반 탐지
3. 규칙 + 머신러닝 하이브리드 탐지
4. 하이브리드 탐지 + 생성형 AI 분석 보조

네 번째 방법의 기본 분석 보조는 재현 가능한 로컬 템플릿 모드입니다. Ollama가
설치되어 있고 로컬 모델을 사용하고 싶을 때만 `--assistant-mode ollama`를
선택할 수 있습니다. 외부 API 호출은 기본적으로 하지 않습니다.

## 환경 확인 결과

초기 개발 환경 확인 시:

- Windows 작업 폴더: `C:\open_pen_test`
- Python: 3.13.3
- pip: 25.3
- NumPy, pandas, scikit-learn, matplotlib: 설치됨
- Docker Desktop: 4.101.0
- Docker Engine: 29.10.1
- Docker Compose: 5.8.1
- Docker 실행 컨텍스트: `desktop-linux` / WSL 2
- Git: 2.53.0
- Ollama: 0.40.21

Docker를 사용할 수 없는 환경에서는 아래의 로컬 Python 실행 방법을 사용할
수 있습니다.

## 로컬 설치

PowerShell에서 프로젝트 폴더로 이동합니다.

```powershell
cd C:\open_pen_test
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

PowerShell 실행 정책 때문에 활성화가 막히면 활성화하지 않고 다음처럼
가상환경 Python을 직접 사용해도 됩니다.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## 실험 실행

기본 실험은 고정 seed 42로 실행되며, 합성 데이터와 결과를 `results/`에
저장합니다.

```powershell
python -m finsec --output results --seed 42
```

주요 옵션:

```text
--users                 합성 사용자 수
--normal-per-user       사용자별 정상 거래 수
--anomalies             합성 이상거래 수
--assistant-mode        template 또는 ollama
--ollama-model          로컬 Ollama 모델 이름
--max-ollama-alerts     Ollama 분석 호출 최대 건수
```

예시:

```powershell
python -m finsec --output results --seed 42 --users 250 --normal-per-user 80 --anomalies 800
```

## 생성 결과

```text
results/
├─ config.json                 실험 조건과 실행 환경
├─ dataset.csv                 합성 전체 데이터
├─ prediction_logs.csv         모델별 테스트 이벤트 상세 결과
├─ summary.csv                 모델별 평가 지표
├─ summary.json                평가 지표와 혼동행렬
├─ model_comparison.png        비교 그래프
├─ dashboard.html              브라우저용 독립 HTML 대시보드
└─ run_metadata.json           실행 시각과 재현 정보
```

`results/dataset.csv`와 `results/prediction_logs.csv`는 크기 때문에 기본
`.gitignore`에 포함되어 있습니다. 논문 부록으로 배포할 때는 별도 저장소나
릴리스 아카이브를 사용하세요.

## 대시보드 확인

실험 후 `results/dashboard.html`을 브라우저로 엽니다.

```powershell
Start-Process .\results\dashboard.html
```

대시보드는 실험 조건, 모델별 지표, 비교 그래프, 테스트 경보 상세 내역을
표시합니다.

## 테스트

```powershell
python -m pytest
```

## Docker 격리 실행

Docker Desktop이 실행 중인 환경에서는 다음 명령을 사용할 수 있습니다.

```powershell
docker compose build
docker compose run --rm finsec-lab
```

Compose 네트워크는 `internal: true`로 설정되어 외부 네트워크 연결을
허용하지 않습니다. Ollama를 사용하는 경우에도 컨테이너에서 외부로
데이터를 보내는 설정은 포함하지 않습니다.

## 연구상 주의사항

- 모든 결과는 프로그램을 실제 실행하여 생성합니다. 결과를 임의로 만들지
  않습니다.
- 테스트 데이터는 학습에 사용하지 않습니다.
- 시간 기준으로 train/validation/test를 분리합니다.
- 생성형 AI 분석 보조는 탐지 결과를 변경하지 않고 설명과 대응 권고만
  생성합니다.
- 실제 금융회사 배포 전에는 금융보안, 개인정보보호, 모델 리스크, 법무
  검토가 필요합니다.

자세한 연구방법, 위협모델, 한계점, 재현 절차는 `docs/`를 확인하세요.

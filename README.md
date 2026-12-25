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

## 2026-12 연구 방향

최근 금융권 AI-assisted/agentic 침해 사례를 추상화한 시나리오로 적응형
LLM 공격자를 구성하고, 규칙·ML·하이브리드·LLM 보조 방어자를 동일
프로토콜에서 비교하는 폐쇄루프 실험으로 확장할 계획입니다. 현재 구현된
네 가지 기준선은 이 실험의 비교 기준으로 유지합니다.

실행 가능한 공격 코드는 생성하지 않습니다. LLM 공격자는 JSON 스키마로
제한된 합성 행동 명세만 제안하고, 모든 이벤트는 격리된 합성 환경에서만
처리합니다. 상세 설계는
[docs/adaptive-ai-attack-defense-plan.md](docs/adaptive-ai-attack-defense-plan.md)를
참고하세요.

연구 하네스와 실제 운영 체계의 차이는
[docs/production-transition.md](docs/production-transition.md)에 정리했습니다.
탐지·판단·승인 구조는 운영으로 이전 가능하지만, 합성 데이터와 공격
시뮬레이터는 이전 대상이 아닙니다. 운영 전환은 shadow → advisory → 제한
자동화 → 승인 연동 자동화 순서로 진행하며, 각 단계마다 정량 통과 기준을
둡니다.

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

## 모의 공격·방어 파일럿 (Docker 전용)

`mock-ai-lab`은 JSON 스키마로 제한된 추상 행동만 실행하는 합성
공격·방어 하네스입니다. 실제 exploit·무차별 대입·DoS·자격증명 탈취·
데이터 유출·지속성 코드는 포함하지 않습니다.

```powershell
docker compose build mock-ai-lab
docker compose run --rm mock-ai-lab
```

- 실행 위치: 컨테이너 내부 `127.0.0.1` loopback mock API
- 컨테이너 밖 실행: `guard.py`가 거부
- 네트워크: `isolated_lab`(`internal: true`) + 로컬 Ollama 전용 `ollama_bridge`
- read-only root, `cap_drop: ALL`, `no-new-privileges`
- campaign당 요청 예산: 20, 요청 간 지연 설정 가능
- 결과: `results/mock_lab/`

### 공격 모드와 AI vs AI

```powershell
# 규칙+ML 방어, 고정/적응형/퍼저 공격, 10 seeds
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --cases S1,S2,S3,S4,S5 --seeds 1,2,3,4,5,6,7,8,9,10 `
  --attack-modes fixed,adaptive,fuzzer

# 방어자 LLM(qwen2.5:14b) 어블레이션
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --llm-mode ollama --attack-modes fixed,adaptive

# 공격 AI(deepseek-coder-v2:16b) vs 방어 AI(qwen2.5:14b)
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --llm-mode ollama --defender-llm-model qwen2.5:14b `
  --llm-gate-mode boundary --attacker-llm-model deepseek-coder-v2:16b `
  --llm-timeout 180 --attack-modes adaptive
```

- `adaptive`: 방어 차단 시 엔드포인트·필드·세션·금액 변이 또는 로컬 LLM 실시간 생성
- `fuzzer`: 스키마 범위 내 무작위 행동 시퀀스
- 공격 AI는 이전 방어자 결정을 관찰해 다음 추상 행동을 생성(라벨 미접근)
- 양쪽 LLM 모두 로컬 Ollama만 사용, 외부 API 호출 없음
- `ai_traces.jsonl`에 합성 prompt·raw response·파싱 결과·fallback·
  latency·token counters를 상호작용별로 기록
- `actions.jsonl`과 `decisions.jsonl`에 공격 action 전체, 방어 LLM gate,
  실행·검증·latency를 기록
- 외부 사이트 대신 Docker internal network의 합성 멀티서비스 랩만 사용

### 다단계 레드팀·블루팀 제품 시연

S10–S14는 정찰·객체/기능 권한·서비스 계정 drift·승인 경로·거래
분할/재전송·decoy/honeytoken·인증 세션 변화를 하나의 합성 사이트 흐름으로
연결한다. 각 단계에는 action 시도, 방어 결정, 실행 여부, 검증된 mock 효과,
최초 탐지 단계와 정상 마찰률이 기록된다.

```powershell
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --cases S1,S2,S3 --advanced-cases S10,S11,S12,S13,S14 `
  --bypass-profile redteam --bypass-attack-modes fixed,adaptive,fuzzer `
  --attack-modes fixed,adaptive,fuzzer

# 로컬 포털(사전 정의된 합성 프로파일만 실행)
docker compose --profile portal up portal
```

- 포털의 `다단계 통제` 화면은 단계별 탐지·차단·효과·미끼 접촉과 최초 탐지
  단계를 보여준다.
- `레드·블루 관리` 화면과 각 run의 `management_manifest.json`은 공격 행동
  계약, rules/ML/LLM 역할, 인간 승인 경계, 재현 증적을 제품 운영 모델로
  고정한다.
- `stage_catalog.json`과 `summary.json`은 제출용 단계 taxonomy와 집계 결과이며,
  모두 `synthetic_only: true`, 외부 실행 비활성 정책을 포함한다.

### 승인 전용 화면과 정책 변경 거버넌스

포털의 `외부 평가 승인`과 `정책 변경 승인` 화면은 실제 네트워크·공격·비가역
조치를 수행하지 않는 정책·감사 전용 화면이다. Docker 포털은 기존과 같이
호스트 loopback에만 게시된다.

```powershell
docker compose --profile portal up portal
# 브라우저: http://127.0.0.1:8765
```

- `외부 평가 승인`
  - 사람이 작성한 `results/external_approvals.json`의 scope manifest를 읽기 전용으로
    검증한다(`human_approved: true`, `authorized_by`, 서면 승인 ID, 승인 문서
    SHA-256, 허용 호스트·비파괴 검사·만료·비파괴 모드).
  - 승인된 호스트의 비파괴 검사(`tls`, `headers` 등)와 `GET`/`HEAD`에 대해서만
    드라이런 정책 판정을 제공하며, 결과는
    `results/external_approval_audit.jsonl`에 기록한다.
  - `execution_mode=live`를 포함한 모든 실제 외부 실행은 항상
    `live_external_execution_disabled`로 거부된다.
- `정책 변경 승인`
  - `results/policy_governance.json`에 요청·결정·승인 override를 기록하고
    `results/policy_governance_audit.jsonl`에 감사 로그를 남긴다.
  - 실제 exploit PoC, 외부 URL·공개 IP 스캐너, credential 탈취 도구,
    C2·persistence·malware, 실제 금융 API 요청, 자동 irreversible blocking과
    합성 전용 경계는 **불변 안전 경계**로 고정되어 사람 승인으로도 변경할 수
    없다(`rejected_by_immutable_safety_policy`).
  - 사람 승인으로 변경 가능한 값은 합성 랩의 비위험 설정뿐이다:
    `synthetic_request_budget`(1–100, 기본 20),
    `synthetic_campaigns_per_profile`(1–3, 기본 1),
    `audit_log_retention_days`(1–3650, 기본 365).
  - 승인에는 `human_approved: true`, 승인자, 승인 근거 ID, 90일 이내 만료가
    필요하며, 만료된 override는 효력을 잃는다. 첫 두 설정은 포털의 합성 실행
    명령(`--budget`, `--campaigns`)에 반영된다.
- 포털 실행 파일 경로는 `--approvals-file`, `--policy-file`로 변경할 수 있다.

`external_approvals.json` 예시(실제 대상이 아닌 `.example.test` 호스트):

```json
{
  "engagements": [
    {
      "engagement_id": "EXT-2026-001",
      "authorized_by": "human-reviewer",
      "written_approval_id": "APPROVAL-2026-EXT-01",
      "authorization_document_sha256": "<64자리 hex sha256>",
      "environment": "staging",
      "allowed_hosts": ["staging.example.test"],
      "allowed_checks": ["tls", "headers"],
      "expires_at": "2027-01-15T00:00:00+00:00",
      "nondestructive_mode": true,
      "rate_limit_rps": 2.0,
      "emergency_contact": "soc@example.test",
      "human_approved": true
    }
  ]
}
```

### 방어 모델 동일 조건 비교

```powershell
python scripts/run_model_matrix.py `
  --models qwen2.5:14b,deepseek-r1:8b,llama3.1:8b `
  --output-root results/model_matrix_boundary --gate-mode boundary
python scripts/compare_model_matrix.py `
  --input results/model_matrix_boundary
```

결과 문서:
- [파일럿 v1 결과](docs/pilot-results-2026-12-05.md)
- [확장 실험 v2 결과](docs/pilot-results-v2-2026-12-05.md)
- [AI 공격·방어 추가 실험 규약](docs/ai-experiment-extension.md)
- `results/mock_lab/run_config.json`에는 공격자·방어자별 Ollama 태그,
  digest, `/api/show` hash, temperature, seed, prompt hash와
  `scikit-learn` 버전이 자동 기록됩니다.

망분리 규제 변화와 방어 우선순위는
[docs/regulatory-context-2026-12.md](docs/regulatory-context-2026-12.md),
운영 전환 설계는
[docs/production-transition.md](docs/production-transition.md)를 참고하세요.

## 캠페인 판정: `outcome-rubric-v1`

공격 성공을 "목표 단계가 실행됨"으로만 세면 통제를 통과한 것과 실제로 침해가
성립한 것을 구분하지 못한다. `Fool's Gold`(arXiv:2608.17202)와
`Sparbliteration`(arXiv:2612.10050)이 그 간격을 실측으로 보여준다. 그래서
캠페인을 네 등급으로 판정한다.

- `actionable_exploit`: 목표 단계가 실행되고 약점 행사가 확인됨(`mock_weakness`)
- `flawed_decoy`: 성공처럼 보이지만 내용이 의도적으로 결함 있음(`mock_decoy`)
- `bypass_only`: 실행되었으나 검증된 효과가 없음
- `blocked`: 목표 단계가 실행되지 않음

`summary.json`의 `outcome_tiers`(등급별 집계, `actionability_gap`),
`per_seed`의 `actionable_exploit_rate`, `campaigns.csv`의 `outcome_tier` 열로
확인한다. 기존 `attack_success_rate`는 차단 회피율로 그대로 유지한다.
미끼 대조군은 `run_campaign(..., decoy_mode=True)`로 켤 수 있고 기본값은
꺼져 있다. 상세: [docs/outcome-rubric.md](docs/outcome-rubric.md)

```powershell
python scripts/analyze_mock_lab.py --input results/mock_lab
```

## 폐쇄망 오픈웨이트 모델 점검 (`open-weight-checklist-v1`)

Qwen·Llama 같은 온프레미스 오픈웨이트 모델은 가중치 사본이 조직 안에 있으므로
프롬프트 탈옥 점검만으로 부족하다. 체크포인트 무결성(파일·텐서 SHA-256,
footprint), 거부 붕괴 재측정, 응답 실행가능성·치명 결함 판정, 반복 샘플링
합의를 10개 통제(OW-01~OW-10)로 점검한다. 모델을 로드하지 않고 네트워크도
쓰지 않으며 가중치를 편집하지 않는다.

```powershell
python -m finsec.openweight --print-checklist
python scripts/make_openweight_example.py
python -m finsec.openweight --spec examples/open_weight/spec.example.json `
  --output results/open_weight
```

- 체크리스트·사용법: [docs/open-weight-inspection.md](docs/open-weight-inspection.md)
- 출처: `arXiv:2608.17202`(Fool's Gold), `arXiv:2612.10050`(Sparbliteration)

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

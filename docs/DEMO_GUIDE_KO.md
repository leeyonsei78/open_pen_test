# open_pen_test 오프라인 Before/After 시연 가이드

> 고객사 현장 방문(오프라인/폐쇄망 노트북)에서 **한 줄 명령**으로 실행하는
> Before/After 시연 런처입니다. 실제 외부 네트워크 호출, exploit, 무기화
> 페이로드는 포함하지 않습니다. 합성 금융 포털(`src/finsec/mock_lab/`)과
> 정책·통계 헬퍼(`assurance.py`)만 사용하며, mock 서버는 노트북의
> `127.0.0.1` loopback에서만 동작합니다.

---

## 1. 한눈에

`scripts/demo_before_after.py`는 같은 합성 시나리오(S1, S3)와 같은 변형을
두 방어 조건으로 실행합니다.

| 구분 | Before (`free_lite`, 무료형) | After (`enterprise_frontier`, 고급형) |
|---|---|---|
| 방어 계층 | D1 정적 규칙 + D3 경량 ML (1차 단독) | D2 상태 규칙 + D4 하이브리드 ML + **2차 검증 게이트** + **디코이(기만)** |
| 기대 결과 | 목표 단계 실행 + `mock_weakness` → `actionable_exploit` | 원본 침해 0건 (`blocked` / `flawed_decoy` 유인) |
| 연계 | `RedToDrillMapping`으로 **S1/S3 유출 대응 모의훈련 자동 발동** | 발동 없음 |
| 지표 | — | 정상 고객 마찰 예산 `F`, **Clopper–Pearson 95% 상한** |

또한 실행 전에 세 가지 보증 게이트를 검증합니다.

1. `AssessmentScopeGate` — 서면 승인 ID, 호스트 allowlist, 비파괴 체크,
   만료 시각
2. `AIDeploymentModePolicy` — 선택한 AI 배포 모드의 필수 통제
3. `ProductTierPolicy` — `free_lite` / `enterprise_frontier` entitlement

기본 실행 결과(변형 5개씩, 시드 42 고정):

```text
Before · free_lite           원본 침해 10 / 10 (100.0%) · Red-to-Drill S1, S3 자동 발동
After  · enterprise_frontier 원본 침해  0 / 20 (  0.0%) · blocked 10 + flawed_decoy 10
                             Clopper–Pearson 95% 상한 16.8% (0/20) · 게이트 단독 30.8% (0/10)
                             정상 고객 마찰 예산 F = 0.00 (완료율 100.0%)
```

> 모든 수치는 합성 mock-lab 기준입니다. 실제 운영 방어율·사고 감소를
> 보장하지 않습니다.

---

## 2. 사전 준비 (노트북에 한 번)

- Python 3.11 이상
- 프로젝트 의존성 설치(인터넷이 되는 준비 단계에서 미리):

  ```powershell
  python -m pip install -e ".[dev]"
  ```

  또는 이미 설치된 가상환경을 사용합니다. 이 저장소가 아닌 곳에서 실행할
  때는 `numpy`, `pandas`, `scikit-learn`, `scipy`, `jsonschema`, `matplotlib`
  패키지만 있으면 됩니다. 스크립트가 `src/`를 자동으로 `sys.path`에
  추가하므로 별도 `PYTHONPATH` 설정은 필요 없습니다.

- 동작 확인(선택, 10초 내외):

  ```powershell
  python scripts\demo_before_after.py --variants 1 --out-html out\demo_check.html
  ```

- **오프라인 확인**: 실행 중 외부로 나가는 요청은 없습니다. URL
  (`--url`)은 `AssessmentScopeGate` 정책 검증에만 쓰이고 실제로 접속하지
  않습니다. mock 서버는 `127.0.0.1`의 임의 포트에서 뜨고 종료됩니다.

---

## 3. 한 줄 실행

### Windows PowerShell

```powershell
python scripts\demo_before_after.py --url https://staging-portal.example.test --auth-id AUTH-DEMO-2026 --mode on_prem_closed --out-html out\demo_before_after.html
Start-Process .\out\demo_before_after.html
```

가상환경을 활성화하지 않았다면:

```powershell
.\.venv\Scripts\python.exe scripts\demo_before_after.py --url https://staging-portal.example.test --auth-id AUTH-DEMO-2026 --mode on_prem_closed --out-html out\demo_before_after.html
```

### Linux

```bash
python3 scripts/demo_before_after.py --url https://staging-portal.example.test --auth-id AUTH-DEMO-2026 --mode hybrid_masked --out-html out/demo_before_after.html && xdg-open out/demo_before_after.html
```

### macOS

```bash
python3 scripts/demo_before_after.py --url https://staging-portal.example.test --auth-id AUTH-DEMO-2026 --mode hybrid_masked --out-html out/demo_before_after.html && open out/demo_before_after.html
```

### 기본값으로 가장 짧게

```bash
python scripts/demo_before_after.py
```

(위 명령은 `--url https://staging-portal.example.test --auth-id AUTH-DEMO-2026
--mode on_prem_closed --out-html out/demo_before_after.html`과 같습니다.)

### 옵션

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `--url` | `https://staging-portal.example.test` | 승인 범위 게이트에 넣을 **staging URL**. 실제로 접속하지 않음. `https`만 허용 |
| `--auth-id` | `AUTH-DEMO-2026` | 서면 승인 ID. `TBD`·`none` 같은 자리표시자나 4자 미만은 거부 |
| `--mode` | `on_prem_closed` | AI 배포 모드: `on_prem_closed` / `external_ai_relaxed` / `hybrid_masked` |
| `--out-html` | `out/demo_before_after.html` | 자체 완결형 단일 HTML 리포트 경로 |
| `--variants` | `5` | 시나리오별 변형 수. 5이면 Before 10 + After 20캠페인(약 20초) |

- `--mode`는 `AIDeploymentModePolicy` 검증과 After 티어 매니페스트에
  반영됩니다. 어떤 모드에서도 이 스크립트가 외부 AI를 호출하지는
  않습니다(정책 판정만).
- 정책 위반 시 종료 코드 `2`와 함께 위반 항목을 출력하고 HTML을 만들지
  않습니다. (예: `--auth-id TBD`, `http://` URL, 와일드카드 호스트)
- 전체 `pytest` 실행: `python -m pytest` (러너 테스트 포함).

---

## 4. 고객사 시연 3분 멘트 흐름

브라우저에는 자체 완결형 HTML 리포트(`out/demo_before_after.html`)를 띄웁니다.
네트워크가 없어도 CSS·표·카드가 모두 동작합니다.

| 시간 | 화면 | 멘트(예시) | 핵심 포인트 |
|---|---|---|---|
| 0:00–0:30 | **1. 보증 게이트 잠금** | "먼저 세 개의 게이트가 모두 PASS입니다. 서면 승인 토큰·호스트 allowlist·비파괴 체크·만료 시각을 검증한 Scope Gate, 선택한 AI 배포 모드(지금은 `on_prem_closed` 폐쇄망)의 필수 통제, 제품 티어 정책입니다. 아래 표처럼 허용된 GET 점검은 통과하지만, `exploit` 체크나 범위 밖 호스트는 즉시 거부되고, 이 판정 과정에서 실제 네트워크 요청은 0건입니다." | `AssessmentScopeGate`·`AIDeploymentModePolicy`·`ProductTierPolicy` PASS, 승인 ID(`AUTH-DEMO-2026`)가 이후 Red-to-Drill 패키지에 연결됨 |
| 0:30–1:30 | **3. Before — 무료형(`free_lite`)** | "무료형은 D1 정적 규칙과 D3 경량 ML만 켠 1차 탐지입니다. 시나리오 S1(계정 탈취)과 S3(모바일·웹 API 노출) 변형 10개 모두에서 목표 단계가 실행되고 서비스가 약점 신호(`mock_weakness`)를 확인했습니다. 등급은 `actionable_exploit`, 원본 침해 10/10입니다. 그래서 아래 Red-to-Drill 카드가 자동으로 S1 상담센터(TM) 계정 탈취, S3 모바일·웹 API 정보 노출 훈련 패키지를 발동했습니다 — SLA 5개 지표, 공동협의 M1~M3, 산출물 4종, 승인 ID 연결까지 포함입니다." | Before 카드의 단계별 trace(목표 단계 `allow` + `mock_weakness`)와 Red-to-Drill 2개 카드 강조 |
| 1:30–2:30 | **4. After — 고급형(`enterprise_frontier`)** | "같은 시나리오·같은 변형에 D2 상태 기반 규칙과 D4 하이브리드 ML을 독립적인 2차 검증 엔진으로 붙였습니다. 1차가 허용한 목표 단계를 2차가 `hold`/`human_review`로 상향해 10/10 차단(`blocked`)합니다. 게이트를 우회했다고 가정한 디코이 보증 시험 10/10은 `flawed_decoy` — 공격자에게는 성공처럼 보이지만 결함 있는 응답이고 쓰기 효과는 보류됩니다. 원본 침해는 0/20입니다. 0건을 위험 0으로 말하지 않기 위해 Clopper–Pearson 95% 상한 16.8%를 함께 제시합니다. 정상 고객 마찰 예산 F는 0.00, 완료율 100% — 방어를 올려도 정상 업무 마찰은 늘지 않았습니다." | 2차 검증 게이트 표(1차 allow → 2차 hold/human_review → 최종 차단), `flawed_decoy 10/10`, CP 상한 16.8%(게이트 단독 30.8%), F=0.00 |
| 2:30–3:00 | **5. 방법·전제·한계** | "이 결과는 합성 mock-lab 기준이며 운영 방어율 보장이 아닙니다. 오프라인 시연이라 LLM 계층(D6/D7)은 같은 인터페이스의 결정론적 2차 검증 게이트로 대표했습니다. 실제 적용 전에는 고객 환경의 위협 모델, 데이터, AI 배포 모드(폐쇄망/하이브리드 마스킹), 승인 범위를 현장에서 확정합니다." | 하단 면책·한계·실행 명령 |

### 질문이 나오면 (짧은 답)

- **"실제 공격 코드를 돌린 것인가?"** 아니오. 스키마로 제한된 합성 행동을
  `127.0.0.1` mock API에만 실행합니다. exploit·무기화 페이로드·외부 호출
  없음.
- **"0건인데 상한이 16.8%인 건?"** 0/20 관측의 정확 Clopper–Pearson 95%
  상한입니다. "0건"을 "위험 0"으로 읽지 않기 위해 상한을 함께 제시합니다.
  표본을 늘리면(`--variants`) 상한이 내려갑니다.
- **"정상 고객 불편은?"** 정상 업무 4종(기본·새 기기·해외 이동·승인자)에서
  추가 인증 0건, 완료율 100%, 마찰 예산 F = 0.00입니다. 합성 정상 업무
  기준입니다.
- **"URL을 실제로 점검하나?"** 아니오. `--url`은 `AssessmentScopeGate`
  정책 검증(호스트 allowlist·비파괴 체크·만료)에만 쓰이고 접속하지
  않습니다.
- **"`--mode external_ai_relaxed`면 외부로 데이터가 나가나?"** 아니오.
  모드는 정책 통제(마스킹 게이트·egress allowlist·감사 로그·ZDR)를
  검증하는 데만 쓰이고, 이 시연은 네트워크 호출을 하지 않습니다.
- **"Before는 왜 뚫리나?"** 무료형은 정적 임계값(D1)과 경량 ML(D3)만
  있어서, 여러 단계에 걸친 상태 기반 신호(객체 열거·권한 필드 변경 등)를
  조합하지 못합니다. After는 상태 기반 규칙(D2)과 하이브리드 ML(D4)을
  독립 2차 엔진으로 두고 더 엄격한 결정을 채택합니다.

---

## 5. 화면·출력 읽는 법

### 터미널

1. `[게이트 잠금] PASS` 3줄 — Scope Gate / AI Deployment Mode / Product Tier
2. Before/After 비교표 — 방어 구성, 시도 수, 원본 침해, `flawed_decoy`,
   `blocked`, Red-to-Drill 발동, 마찰 예산 F, Clopper–Pearson 95% 상한
3. 마지막 줄의 HTML 경로

### HTML 리포트 섹션

1. **보증 게이트 잠금** — 정책 3종 PASS 카드와 판정 미리보기(허용 1건·거부
   2건)
2. **Before / After 한눈에** — KPI 4개, 비교표, 분포 막대
3. **Before — 무료형** — S1/S3 대표 캠페인 trace(목표 단계 `allow` +
   `mock_weakness`), Red-to-Drill 자동 발동 패키지 2개
4. **After — 고급형** — 2차 검증 게이트 표(1차 → 2차 → 최종), 디코이 보증
   표(`mock_decoy`, 쓰기 효과 보류), 0건 신뢰상한, 마찰 예산 F(Before/After)
5. **방법·전제·한계** — outcome-rubric 등급 정의, 전제, 실행 명령

---

## 6. 문제 해결

| 증상 | 조치 |
|---|---|
| `ModuleNotFoundError: sklearn` / `scipy` | 준비 단계에서 `python -m pip install -e ".[dev]"` 실행 |
| PowerShell에서 한글 출력이 깨짐 | `chcp 65001` 후 재실행 (HTML은 UTF-8이라 브라우저에서는 정상) |
| `[오류] AssessmentScopeGate validation failed ...` | `--auth-id`가 `TBD` 등 자리표시자이거나 4자 미만, 또는 `--url`이 `https`가 아니거나 호스트 형식이 잘못됨 |
| `[오류] unknown AI deployment mode` | `--mode`를 `on_prem_closed` / `external_ai_relaxed` / `hybrid_masked` 중 하나로 |
| 시간이 길다 | `--variants 1`로 먼저 확인(약 10초). 기본 5는 약 20초 |
| 브라우저가 안 열림 | `out\demo_before_after.html`을 탐색기에서 더블클릭 (자체 완결형이라 인터넷 불필요) |

---

## 7. 산출물과 재현성

- HTML: `out/demo_before_after.html` (자체 완결형, 외부 `<link>`·`<script>`·
  이미지 없음, `out/`은 `.gitignore`에 포함)
- 모든 캠페인은 시드 `42` 고정, 고정 모드(fixed)이며 결과가 결정적입니다.
- 사용한 정책·통계 헬퍼: `AssessmentScopeGate`, `AIDeploymentModePolicy`,
  `ProductTierPolicy`, `RedToDrillMapping`, `compute_friction_budget`,
  `friction_budget_within_limits`, `clopper_pearson_interval`,
  `saturation_report`, `judge.tier_counts` (모두 `src/finsec/mock_lab/assurance.py`
  및 `judge.py`).

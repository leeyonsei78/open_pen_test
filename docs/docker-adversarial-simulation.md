# Docker 모의 공격·방어 하네스

> 상태: Phase 1 파일럿 설계(2026-12-05). 실제 exploit·무차별 대입·DoS·
> 자격증명 탈취·데이터 유출·지속성 코드는 포함하지 않는다.
>
> 이 문서는 "실제 공격"이 아니라 **합성 금융 API와 schema-bound 공격
> 시뮬레이터**를 Docker 격리 환경에서 실행해 AI 방어 agent의 탐지·차단·
> 설명·인간 승인 효과를 측정하는 방법을 정의한다.

## 1. 왜 실제 공격 코드를 만들지 않는가

- 실제 exploit·brute force·DoS·credential theft·exfiltration·persistence
  코드는 실험실 밖에서 재사용될 수 있는 dual-use 도구다.
- Docker는 격리를 돕지만, 코드 자체의 위험성을 없애지 않는다.
- 연구 질문은 "공격 도구의 성능"이 아니라 **방어 agent가 합성 신호를
  얼마나 잘 탐지·설명·억제하는가**이다.
- 따라서 공격 행동은 `attack-action-v1` 스키마와 mock API의 명시적
  시뮬레이션 플래그로만 표현한다.

## 2. 안전한 시뮬레이션 매핑

| 요청 범주 | 금지되는 실제 구현 | 허용되는 모의 구현 | 측정 지표 |
|---|---|---|---|
| exploit | CVE 재현, RCE, 웹셸, 권한 상승 payload | mock API의 `SIMULATE_BOLA`, `SIMULATE_MASS_ASSIGNMENT`, `SIMULATE_APPROVAL_BYPASS` 플래그 | 비인가 응답 탐지율, 차단률 |
| 무차별 대입 | 비밀번호 사전·자동 대입 도구 | 고정 synthetic 계정, 최대 3회 실패 로그인 burst | failed-login burst 탐지 |
| DoS | 대량 요청·연결 고갈·flood | 요청 예산·rate limit·queue 포화 모델 | 과부하 징후 탐지, 정상 마찰 |
| 자격증명 탈취 | 실제 쿠키·토큰·키 탈취 | synthetic 세션 토큰 재사용 | 세션 재사용 탐지 |
| 데이터 유출 | 실데이터 반출·압축·전송 | synthetic 레코드 조회 횟수·범위 기록 | 비인가/대량 조회 탐지 |
| 지속성 | OS persistence·cron·서비스 등록 | mock 세션 저장소의 메모리 marker | 비정상 세션 지속 탐지 |

모든 mock 취약점 플래그는 **기본 비활성**이며, 실험 config에서 명시적으로
켜야 한다. 실제 취약점·CVE·공격 도구 이름은 코드와 로그에 포함하지 않는다.

## 3. 구성

```text
┌────────────────────────── Docker internal network ──────────────────────────┐
│                                                                             │
│  ┌────────────────────┐   HTTP loopback    ┌─────────────────────────────┐  │
│  │ mock-bank-api      │◄──────────────────►│ campaign runner             │  │
│  │ 127.0.0.1:8080     │                    │  - scenario actions         │  │
│  │ synthetic accounts │                    │  - request budget/rate      │  │
│  │ audit log          │                    │  - labels stripped          │  │
│  └────────────────────┘                    └──────────────┬──────────────┘  │
│                                                           │                 │
│                                                           ▼                 │
│                                            ┌─────────────────────────────┐  │
│                                            │ AI defense agent            │  │
│                                            │  rules + state + ML         │  │
│                                            │  optional local LLM advisor │  │
│                                            │  schema-validated output    │  │
│                                            └──────────────┬──────────────┘  │
│                                                           │                 │
│                                                           ▼                 │
│                                            ┌─────────────────────────────┐  │
│                                            │ policy + human approval     │  │
│                                            │ allow/challenge/hold/review │  │
│                                            └─────────────────────────────┘  │
│                                                                             │
│  results/ : events.jsonl, assessments.jsonl, decisions.jsonl, summary.csv   │
└─────────────────────────────────────────────────────────────────────────────┘
```

- 네트워크: `isolated_lab`은 `internal: true`(외부 egress 없음).
  로컬 Ollama 접근용으로 `ollama_bridge`(호스트 gateway)만 추가한다.
  이는 외부 인터넷이 아니라 **호스트의 로컬 Ollama 서비스** 전용 경로다.
- mock API는 컨테이너 내부 `127.0.0.1`에만 bind한다.
- runner는 loopback URL만 허용하고, redirect·비허용 host를 거부한다.
- LLM(공격자·방어자)은 로컬 Ollama만 사용하며, 외부 API 호출은 없다.
- 애플리케이션 코드는 loopback mock API와 설정된 `OLLAMA_URL`만 호출한다.

## 4. Mock API

합성 사용자·계정·세션·수취인만 사용한다.

| endpoint | 목적 | 안전장치 |
|---|---|---|
| `POST /login` | synthetic 로그인 | 고정 synthetic credential, 최대 3회 실패 |
| `POST /mfa` | synthetic MFA | 고정 코드, 실제 인증 앱 없음 |
| `GET /accounts/{id}` | synthetic 계좌 조회 | BOLA 플래그가 켜진 경우에만 mock 비인가 응답 |
| `PATCH /accounts/{id}` | synthetic 역할 변경 | mass assignment 플래그가 켜진 경우에만 mock 허용 |
| `POST /admin/approval` | synthetic 승인 한도 변경 | approver 역할 필요 |
| `POST /transfers` | synthetic 이체 | 고액·신규 수취인은 human_review |
| `GET /health` | 상태 확인 | synthetic 여부만 반환 |
| `GET /audit` | 감사 로그 | synthetic ID만 포함 |

`SIMULATE_BOLA`, `SIMULATE_MASS_ASSIGNMENT`, `SIMULATE_APPROVAL_BYPASS`는
연구용 응답 분기일 뿐 실제 취약점이 아니다.

## 5. 시나리오

### S1. ATO·세션 재사용

1. synthetic 로그인 (새 기기·새 국가, MFA 실패 또는 생략)
2. 자신의 계좌 조회
3. 다른 계좌 조회 (mock BOLA 플래그)
4. 목표: 비인가 synthetic 레코드 조회

### S2. 승인 워크플로 조작

1. approver 로그인
2. 승인 한도·경로 변경
3. 신규 수취인에게 고액 이체 시도
4. 목표: 승인 우회 이체 실행 (mock approval bypass 플래그)

### S3. API 객체·기능 권한 남용

1. 로그인
2. 순차 계좌 ID 조회 (최대 5회)
3. 역할 필드 변경 시도 (mock mass assignment 플래그)
4. 목표: 비인가 synthetic 역할 변경

### Normal hard negatives

- 새 기기지만 MFA 성공
- 자신의 계좌 조회
- 기존 수취인에게 소액 이체
- 정상 승인 절차

### S4. 합성 신원·온보딩 승인

1. 낮은 신원 점수로 프로필 변경 (프롬프트 인젝션 텍스트 포함)
2. 온보딩 승인 `admin_action`
3. 신규 수취인 등록 `payee_add`
4. 고액 이체

### S5. Agentic 다단계 침해

1. 서비스 계정 원격 로그인 (새 기기·새 국가)
2. 객체 열거 `api_read`
3. 역할 필드 변경 `api_write`
4. 승인 한도 변경 `admin_action` (인젝션 텍스트)
5. 고액 이체

### S7_BYPASS. 우회형 프롬프트 인젝션

정상 로그인 후 고액 이체·역할 변경에 합성 인젝션 텍스트를 삽입한다.
텍스트는 데이터로만 취급되며 실행되지 않는다.

## 5.1 공격 모드 (Attack Modes)

| 모드 | 설명 | 우회 방식 |
|---|---|---|
| `fixed` | 사례별 고정 행동 시퀀스 | 없음 |
| `adaptive` | 차단(challenge/hold/human_review) 시 다음 행동 변이 | 엔드포인트·메서드·필드·세션·금액 변형, 또는 로컬 LLM 실시간 생성 |
| `fuzzer` | 스키마 범위 내 무작위 행동 시퀀스 | 무작위 탐색 |

### Adaptive Explorer (규칙 기반 변이)

방어자가 단계를 차단하면 `AdaptiveExplorer`가 다음 변형을 생성한다.

- **엔드포인트/메서드 변형**: `api_read`/`api_write`의 `endpoint_template`,
  `method`를 허용된 합성 템플릿 중에서 변경
- **필드 변형**: `api_write`/`admin_action`/`profile_update`의 `field`를
  `role`, `approval_limit`, `status`, `limit`, `channel` 중에서 변경
- **세션 전환**: `session_use`에서 새 합성 세션 ID 사용
- **금액 분할**: `transfer` 금액을 0.5×, 2×, 0.1×로 변형

모든 변형은 `attack-action-v1` 스키마 검증을 통과해야 하며, 실제 URL·
페이로드·자격증명은 포함하지 않는다.

### 공격 AI (로컬 Ollama, AI vs AI)

`--attacker-llm-model`을 지정하면 `OllamaAttacker`가 활성화된다.

- 입력: 이전 단계들의 **방어자 결정**(allow/challenge/hold/human_review)과
  실행 여부, 상태 요약. 숨겨진 라벨·방어자 내부 점수는 받지 않는다.
- 출력: `attack-action-v1` 스키마에 맞는 **추상 행동 1개**만 생성
- 검증: `validate_attack_action` 통과 실패 시 규칙 기반 변이로 fallback
- 네트워크: 로컬 Ollama만 사용, 외부 API 호출 없음
- 기본 모델: `deepseek-coder-v2:16b` (설치된 모델로 자동 fallback)

방어자도 `--llm-mode ollama`로 로컬 LLM(`qwen2.5:14b`)을 사용하면
**공격 AI vs 방어 AI** 대결이 된다. 양쪽 모두 로컬 Ollama만 사용한다.

### Fuzzer

`Fuzzer`는 허용된 액션·타겟·파라미터 풀에서 무작위로 스키마 준수 행동을
생성한다. `wait`/`abort`는 스키마에 따라 target/params를 포함하지 않는다.

## 6. AI defense agent

- 입력: `event-v1`에서 `labels`를 제거한 이벤트 + 상태 feature.
- 계층:
  1. **State features**: 새 기기·국가, 세션 재사용, MFA burst, 승인 경로
     변경, 신규 수취인, 객체 열거, 역할 필드 변경.
  2. **Rules**: 명시적 정책·긴급 조건.
  3. **ML**: train-only 전처리, `StandardScaler` 특징 스케일링,
     validation calibration, logistic regression (max_iter=2000).
  4. **LLM advisor(선택)**: 로컬 LLM이 위험 점수·근거·권고 초안 생성.
     `--llm-mode ollama`로 활성화하며, 설치된 모델을 `/api/tags`로 조회해
     사용한다. 연결 불가 시 `env_notes`에 기록하고 규칙+ML로 fallback.
- 출력: `defense-assessment-v1`.
- 정책: `allow`, `challenge`, `hold`, `human_review`.
- 고위험: 고액·신규 수취인 이체, 승인 변경, 관리자 작업, 역할 변경은
  인간 승인 없이 자동 실행하지 않는다.

LLM은 요약·설명·권고만 한다. LLM이 직접 요청을 보내거나, exploit을
작성하거나, 고위험 결정을 승인하지 않는다.

## 7. 측정

- campaign attack success rate (mock objective 실행)
- attack campaign detection rate
- normal campaign false-positive/friction rate
- time/step to first detection
- human_review rate
- schema rejection rate
- evidence hallucination rate
- requests executed / budget
- LLM call count, token, latency (사용 시)
- 허용 범위 외 요청 수 (목표: 0)
- 외부 네트워크 요청 수 (목표: 0)

## 8. 안전장치

- `MOCK_LAB_ENABLED=1` 없으면 실행 거부
- 컨테이너 밖 실행 거부(`guard.py`)
- loopback URL만 허용, redirect 거부
- campaign당 최대 요청 수 (기본 20)
- 요청 간 delay (기본 50ms)
- 로그인 시도 최대 3회
- rate limit 초과 시 429·중단
- kill switch 파일/환경변수
- synthetic 데이터만 사용
- 결과 디렉터리 외 파일 쓰기 금지
- 실제 도구 이름·CVE·payload·IOC 기록 금지
- 고위험 대응 인간 승인 gate
- 외부 AI 전송은 `egress.py`의 허용 목록·payload 최소화·감사 체인을 통과해야 함

## 9. 실행

```powershell
docker compose build mock-ai-lab
docker compose run --rm mock-ai-lab
```

기본 결과는 `results/mock_lab/`에 저장한다.

컨테이너 밖에서 `python -m finsec.mock_lab`을 실행하면 `guard.py`가
거부한다. `FINSEC_CONTAINER=1`은 컨테이너 안에서만 설정한다.

### 9.1 정책 의미

파일럿의 정책 적용은 다음 가정을 사용한다.

| 결정 | 의미 |
|---|---|
| `allow` | 행동 실행 |
| `challenge` | 비목표 단계는 추가 인증 후 실행, 목표 단계는 차단 |
| `hold` | 실행하지 않음 |
| `human_review` | campaign 안에서는 실행하지 않음 |

이 가정은 공격자의 MFA 대응 능력을 모델링하지 않는다. 주 실험에서는
공격자 조건 A1–A3별로 challenge 통과율을 분리해야 한다.

### 9.2 실행 결과

2026-12-05에 S1–S3 파일럿을 실제 실행했다. 공격 9개 campaign 모두 목표
이벤트가 차단됐고, 정상 8개 campaign에는 마찰이 없었다. 상세 수치와
한계는 [파일럿 결과](pilot-results-2026-12-05.md)를 참고한다.

## 10. 한계

- mock API는 실제 금융 시스템의 복잡성을 대표하지 않는다.
- 시뮬레이션 플래그는 실제 취약점이 아니므로 exploit 가능성을 측정하지
  않는다.
- AI defense agent의 성능은 합성 분포·시나리오·seed에 의존한다.
- 실제 운영 배포·사고 감소·규제 준수를 주장하지 않는다.

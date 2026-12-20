# 승인된 웹 취약점 점검 확장 설계 (향후)

> 상태: 향후 확장 설계 초안(2026-12-05, 2026-12-21 개정). 현재 구현·실행
> 대상이 아니다.
>
> 이 문서는 "허용된 홈페이지"를 대상으로 한 취약점 점검에 same testbed를
> 재사용하기 위한 전제와 안전장치를 정의한다. 실제 스캔·공격 코드는
> 포함하지 않는다. 정책·게이트 검증기 구현은
> `src/finsec/mock_lab/assurance.py`에 있다.

## 1. 현재 프로젝트와의 관계

현재 `open_pen_test`의 주 실험은 **합성 금융 이벤트**를 대상으로 하는
폐쇄루프 공격·방어 연구다. 웹 취약점 점검은 다음 이유로 별도 트랙으로
분리한다.

- 이벤트 스키마·라벨·평가 지표가 금융 거래와 웹 요청에서 다르다.
- 실제 네트워크 대상은 합성 데이터보다 훨씬 높은 법적·운영 위험이 있다.
- LLM 공격자·방어자의 평가 프로토콜을 그대로 재사용하면 오해를 만든다.
- 실제 대상 스캔 결과를 합성 금융 실험 결과와 섞으면 논문 주장이 흐려진다.

재사용할 수 있는 것은 다음과 같다.

- JSON Schema 기반 입력·출력 검증
- 사례 레지스트리와 추상화 원칙
- 상태 기반 방어 agent의 구조
- 캠페인 로그·증거·인간 승인·감사 기록
- 통계·재현성 메타데이터

재사용하지 않는 것은 다음과 같다.

- 합성 금융 거래 이벤트·라벨
- 금융 시나리오의 objective_event 정의
- 실제 취약점을 재현하는 exploit·페이로드

## 2. 전제 조건

다음 중 하나를 만족해야 한다.

1. 대상 시스템을 직접 소유·운영하는 **staging/test 환경**
2. 서면 허가를 받은 **비운영 시스템**
3. 명시적 범위·기간·테스트 유형이 정의된 **격리된 sandbox**

다음은 현재 범위에서 제외한다.

- 실제 운영 중인 금융기관·결제·인증 시스템
- 제3자 서비스·클라우드 계정·공개 IP·도메인
- 허가 없는 사용자 계정·실데이터·개인정보
- 실제 고객에게 영향을 줄 수 있는 production 변경

## 3. 허용·금지 체크

### 3.1 허용 후보

- TLS·인증서·보안 헤더·쿠키 속성 등 **수동·비파괴 설정 점검**
- `security.txt`, `robots.txt` 등 공개 메타데이터 확인
- 테스트 계정으로 **권한 매트릭스** 확인 (허가된 범위 내)
- 무해한 canary 문자열을 이용한 **입력 처리·오류 메시지** 확인
- 승인된 스캐너(예: OWASP ZAP)의 **safe scan profile** orchestration
- 발견 사항의 증거·재현 절차·수정 권고·심각도 보고

### 3.2 금지

- exploit·무기화된 페이로드·웹셸·악성코드 생성·실행
- 무차별 대입·credential stuffing·세션 탈취·MFA 우회
- DoS·부하 테스트·자동 대량 요청
- 데이터 유출·개인정보 수집·실데이터 저장
- 지속성 확보·측면 이동·권한 상승 자동화
- 허가 범위 밖 host·IP·domain·API 호출
- LLM이 고위험 점검을 인간 승인 없이 실행

## 4. 기술적 안전장치

### 4.1 Scope Manifest

모든 점검은 서명·해시가 기록된 scope manifest로 시작한다.

```yaml
engagement_id: LAB-2026-001
authorized_by: "홍길동 (정보보호 책임자)"
authorization_document_sha256: "<sha256>"
environment: staging
targets:
  - scheme: https
    host: staging.example.test
    ports: [443]
allowed_checks:
  - tls
  - headers
  - cookies
  - security_txt
  - authz_matrix
  - input_validation_canary
prohibited_checks:
  - exploit
  - brute_force
  - dos
  - data_exfiltration
  - persistence
window:
  start: "2026-12-10T09:00:00+09:00"
  end: "2026-12-10T18:00:00+09:00"
rate_limit_rps: 2
emergency_contact: "security@example.test"
```

코드는 다음을 강제한다.

- manifest에 없는 host·port·scheme·check는 거부
- 시간 창 밖 요청은 거부
- rate limit 초과 시 중단
- DNS rebinding·redirect로 allowlist를 벗어나는 요청 거부
- 모든 요청·응답 메타데이터를 감사 로그에 기록
- kill switch 파일 또는 환경변수로 즉시 중단

### 4.2 네트워크·실행 격리

- 전용 sandbox network 또는 승인된 egress proxy 사용
- 대상별 allowlist와 DNS 고정
- 로컬 LLM만 사용하고, 점검 결과를 외부 API로 전송하지 않음
- 스캐너는 승인된 버전·이미지·설정으로 실행
- raw 응답·민감 데이터는 암호화된 로컬 저장소에 보관하고, 보고서에는
  최소 증거만 포함

### 4.3 인간 승인

다음은 자동 실행하지 않는다.

- 인증·권한 경계를 건드리는 점검
- 상태를 변경하는 요청(POST/PUT/PATCH/DELETE)
- 대량 요청·부하 테스트
- 발견 사항의 재현 단계에서 대상 상태를 바꿀 수 있는 경우
- 고위험·치명도 발견 사항의 외부 공개

### 4.4 AI 배포 모드 선택 (AI Deployment Mode)

`docs/regulatory-context-2026-12.md`에서 정리한 2026-12 망분리 완화 흐름
(보안 업무에 한해 외부 AI·클라우드 서비스를 허용하는 비조치의견서, 학습
미사용·마스킹·허용 서비스·감사 로그 요건)에 맞춰, 점검·분석에 쓰는 AI
배포 모드를 세 가지 중 하나로 선택하고 정책으로 검증한다. 이 문서는 특정
법령의 조문 번호를 인용하지 않고 통제 요건 중심으로만 작성한다. 실제
적용 전 금감원 안내와 전자금융감독규정 원문을 확인해야 한다.

| 모드 | 정의 | 외부 통신 | 필수 통제 |
|---|---|---|---|
| `on_prem_closed` | 폐쇄망 온프레미스 LLM | 전면 차단 | 외부 AI endpoint 없음, 로컬 vLLM/Ollama 등 로컬 런타임 필수 |
| `external_ai_relaxed` | 망분리 완화·외부 SaaS AI | 승인된 endpoint만 허용 | ① 개인정보·기밀 마스킹/비식별 게이트웨이 활성 ② 승인된 AI 엔드포인트 Egress Allowlist ③ 프롬프트·응답 전수 감사 로그(보존 1년 이상) ④ 학습 데이터 미사용(Zero Data Retention/Opt-out) 확인. 추가로 인증·유료 관리형 서비스만, 고위험 조치 인간 승인 |
| `hybrid_masked` | 하이브리드 마스킹 | 비식별화된 패턴 추론·리포트 요약만 외부 호출 | 위 ①~④ + 원문·민감 데이터는 폐쇄망 로컬 모델에서 처리·마스킹(`local_handles_sensitive_data`), 외부에는 비식별 데이터만 전달(`external_receives_only_deidentified`), 로컬 런타임 필수 |

공통 원칙:

- 어떤 모드에서도 입력 데이터의 모델 학습 사용(`trains_on_inputs`)은 금지하고,
  고위험 대응의 인간 승인을 유지한다.
- `external_ai_relaxed`·`hybrid_masked`의 외부 endpoint는 `https` URL 또는
  호스트명으로 고정하며 와일드카드를 허용하지 않는다. 무료 버전은 허용하지
  않는다.
- `hybrid_masked`에서 민감 데이터를 외부로 보내려는 호출은 정책 위반으로
  거부한다(로컬 모델에 남긴다).

구현(`assurance.py`)과 2단계 UI 시연:

- `AIDeploymentModePolicy(mode=...)`와 `compliant_template(mode)`로 모드별
  최소 적합 정책을 만든다. `validate()`는 모드별 필수 통제 누락을
  `violations`로 반환하고, `assert_valid()`는 위반 시 예외를 던진다.
- `authorize_external_call(host, data_classification)`은 실제 네트워크 호출
  없이 허용/거부 결정만 반환한다. `on_prem_closed`는 항상 거부,
  `external_ai_relaxed`는 allowlist endpoint + masked/deidentified만 허용,
  `hybrid_masked`는 민감 데이터를 `sensitive_data_must_stay_local`로 거부한다.
- `ai_deployment_mode_catalog()`가 UI에서 모드 선택과 필수 통제 목록을
  표시하는 데이터를 제공한다. `to_manifest()`는 선택 결과를 실행
  산출물에 남길 스냅샷으로 변환한다.
- UI 시연 흐름: 모드 선택 → 필수 통제 체크 → `validate()` 결과 표시 →
  외부 호출 권한 판정 미리보기 → 정책 스냅샷 저장.

### 4.5 3단계 제품군(무료/기본형/고급형) 매핑

"AI 공격을 AI로 어디까지 방어 가능한가"라는 질문에 따라 제품군을 세
단계로 나누고, 각 단계가 포함하는 방어 계층·점검 범위·훈련 연계·회귀 점검을
정책으로 검증한다. 배경 연구는 `docs/experiment-protocol-v1.md`의 D0–D7
방어 계층이다. 비싼 모델·다중 계층일수록 적응형·다단계 AI 공격 방어율과
정상 고객 마찰 예산 `F`(`assurance.compute_friction_budget`)의 균형이
높아지는지 함께 측정한다. 이는 합성 실험 근거이며 운영 방어율·사고 감소를
보장하지 않는다.

| 티어 | 제품명 | 핵심 구성 | 방어 계층 연결 | AI 배포 모드 | 승인 URL 점검 | Red-to-Drill | 회귀 점검 |
|---|---|---|---|---|---|---|---|
| `free_lite` | 무료형 | 고객군 확보용. 결정론적 베이스라인 + 경량 AI(규칙+소형 모델 1차 탐지), 제한된 시나리오 진단, 유료 전환 리포트 | D1, D3 | `on_prem_closed`만 | 미포함 | 미포함 | 미포함 |
| `standard_hybrid` | 기본형 | 상태 기반 규칙 + 중형 AI 하이브리드 방어, 승인 URL 비파괴 점검, 폐쇄망/망분리 완화(BYOK) 선택, S1~S3 유출 모의훈련 연계 | D2, D4, D7 | 세 모드 모두(BYOK) | 포함(보증 게이트) | S1~S3 | 미포함 |
| `enterprise_frontier` | 고급형 | 고성능/프론티어 AI 다중 방어(2차 검증 게이트 + 기만/디코이 방어) + 멀티에이전트(PentAGI/Cairn/CyberStrikeAI) 교차 레드팀 + S1~S7 전체 Red-to-Drill + 상시 회귀 점검 | D2, D4, D6, D7 + 2차 검증 게이트·디코이 | 세 모드 모두 | 포함(보증 게이트) | S1~S7 전체 | 상시(CI/주기) |

구현(`assurance.py`):

- `PRODUCT_TIERS`, `PRODUCT_TIER_ORDER`, `product_tier_catalog()`가 단계별
  기본 구성과 entitlement를 제공한다.
- `ProductTierPolicy.compliant_template(tier)`로 최소 적합 정책을 만들고,
  `validate()` / `assert_valid()`로 검증한다. 필수 기능 누락과 **하위
  티어의 상위 기능 과장**을 모두 위반으로 반환한다.
  - 무료형에 승인 URL 점검·Red-to-Drill·멀티에이전트 교차 레드팀·
    `external_ai_relaxed`를 넣으면 거부한다.
  - 기본형은 S4~S7 훈련·프론티어 다중 방어·2차 검증 게이트·기만/디코이·
    상시 회귀 점검을 주장하면 거부한다.
  - 고급형은 S1~S7 전체, 2차 검증 게이트, 기만/디코이 방어, 멀티에이전트
    교차 레드팀, 상시 회귀 점검, 승인 URL 점검이 모두 있어야 한다.
- `allows_drill_scenario(scenario_id)`로 Red-to-Drill 매핑(9장)의 시나리오가
  선택한 티어 범위 안인지 확인한다.
- `to_manifest()`는 티어·방어 계층·기능·논문 근거(`paper_basis`, D0–D7과
  `friction_budget`)를 실행 산출물용 스냅샷으로 만든다.
- UI 시연: 티어 선택 → 포함 기능·방어 계층 표시 → 정책 검증 → 매니페스트
  저장.

## 5. 모듈 배치 제안

```text
src/finsec/web_assessment/
├─ scope.py          # scope manifest 로드·검증·서명 확인
├─ guardrails.py     # allowlist, rate limit, kill switch, dry-run
├─ checks_tls.py     # TLS·인증서·프로토콜 설정
├─ checks_headers.py # 보안 헤더·쿠키·CORS
├─ checks_authz.py   # 테스트 계정 권한 매트릭스
├─ checks_input.py   # canary 기반 입력 처리 확인
├─ scanner.py        # 승인된 스캐너 orchestration
├─ evidence.py       # 증거 수집·마스킹·해시
├─ report.py         # 발견 사항·수정 권고·심각도
└─ approval.py       # 인간 승인 gate
```

LLM은 다음 역할로 제한한다.

- 스캔 결과 요약
- 발견 사항의 근거 설명
- 수정 권고 초안
- 중복·오탐 후보 정리

LLM이 직접 요청을 생성·전송하거나, exploit을 작성하거나, 고위험 점검을
승인하지 않도록 한다.

## 6. 구현 단계

| 단계 | 산출물 | 완료 기준 |
|---|---|---|
| W0 | scope manifest·guardrails·dry-run | 허용 대상 외 요청 0건, kill switch 테스트 |
| W1 | passive checks (TLS/headers/cookies/security.txt) | 비파괴 점검, 증거 로그 |
| W2 | authz matrix (테스트 계정) | 인간 승인, 최소 권한 계정 |
| W3 | canary input checks | 상태 변경 없음, 오탐 검토 |
| W4 | 승인 스캐너 orchestration | sandbox에서만, rate limit 준수 |
| W5 | 보고서·재현성 패키지 | 증거 마스킹, 결과 동결 |

## 7. 검증 후 침해·사고 예방 보증 게이트(Post-Verification Assurance Gate)

2단계 사업/UI 확장을 위해, 점검 결과를 "취약점 리포트"로 끝내지 않고
**검증 이후 침해·사고 예방을 보증하는 게이트**로 통과시키는 절차다. 실제
네트워크 스캔은 하지 않으며, 정책·게이트 검증기(`assurance.py`)가 허용/거부
결정과 증거 연결 상태를 판정한다.

| 기둥 | 막으려는 실패 | 통제 | 구현·산출물 |
|---|---|---|---|
| ① 서면 승인 토큰 + Allowlist 강제 잠금 | 승인 범위 밖 점검·만료된 승인 재사용 | 서면 승인 ID·문서 해시·호스트 allowlist·비파괴 모드·만료 시각 검증 | `AssessmentScopeGate` |
| ② 단일 AI 의존 금지 | AI 미탐·환각 권고·조작된 요약이 판정을 독점 | 결정론적 베이스라인 + 멀티엔진 교차검증 | 결정론 체크, `audit_run_integrity` |
| ③ 비파괴 검증과 관찰/재현/미검증 분리 | 점검이 상태를 바꾸거나 미확인 주장이 확정으로 둔갑 | GET/HEAD 비파괴 체크만, 4단계 증거 라벨 분리 | `AssessmentScopeGate.authorize_request`, `audit_run_integrity` |
| ④ 잔여 위험·지속적 회귀 재점검 | 패치 후 재발·설정 변경으로 통제 약화 | 잔여 위험 등록부, CI/주기 재점검, 변경 시 게이트 재승인 | 회귀 체크리스트·게이트 만료 |

### 7.1 ① 서면 승인 토큰 + 도메인/IP Allowlist 강제 잠금

모든 점검 요청은 `AssessmentScopeGate`를 통과해야 한다.

- `engagement_id`, 대체 불가한 `written_approval_id`(placeholder 금지),
  `authorization_document_sha256`(64자 hex), `authorized_by`를 요구한다.
- `allowed_hosts`는 스킴·포트·경로 없는 호스트명만 허용하고 와일드카드·중복을
  거부한다. 서브도메인은 명시적으로 등재된 경우에만 허용한다.
- `allowed_checks`는 `tls`, `headers`, `cookies`, `security_txt`,
  `authz_matrix`, `input_validation_canary` 중 비파괴 체크만 허용한다.
  `exploit`, `brute_force`, `dos`, `data_exfiltration`, `persistence` 등은
  등재 즉시 거부한다.
- `nondestructive_mode`는 항상 `True`여야 한다. `environment`는 `staging`,
  `test`, `sandbox`만 허용한다.
- `expires_at`은 타임존이 있는 ISO-8601이어야 하고 현재 시각보다 미래여야
  한다. 만료된 게이트는 모든 요청을 `invalid_gate`로 거부한다.
- `authorize_request(host, check, method, now)`는 정확 일치 호스트, 허용
  체크, `GET`/`HEAD`만 허용하며 어떤 네트워크 요청도 보내지 않는다.
- `to_scope_manifest()`는 `allowlist_locked: true`, `network_io: false`를
  포함한 잠긴 scope manifest를 만든다. 실제 커넥터가 생기면 DNS 해석·리다이렉트
  이후에도 같은 allowlist를 재검증해야 한다(설계 밖 미구현).

### 7.2 ② 단일 AI 의존 금지 — 결정론적 베이스라인 + 멀티엔진 교차검증

- 보안 헤더·TLS/인증서·쿠키 속성·권한 매트릭스는 **결정론적 규칙 베이스라인**으로
  먼저 계산한다. LLM 결과가 이 베이스라인을 뒤집을 수 없다.
- 같은 체크 범주를 독립 구현 2개 이상(멀티엔진)으로 교차검증한다. 엔진 간
  불일치는 자동 해소·자동 삭제하지 않고 인간 검토 큐로 보낸다(미탐 방지).
- LLM은 요약·근거 설명·수정 권고 초안·중복 정리만 맡는다. 요청 생성·전송,
  고위험 승인, 미탐 판정을 직접 하지 않는다.
- 모든 발견은 결정론 체크 ID와 증거 참조(요청·응답 메타데이터 해시, 재현
  절차)에 연결되어야 한다. `audit_run_integrity()`의
  `unsupported_claim_rate`로 미지원 주장 비율을 측정한다.

### 7.3 ③ 비파괴 검증과 관찰 사실/재현/미검증 범위 분리

보고서의 모든 항목은 다음 네 라벨 중 하나로 분리한다.

| 라벨 | 의미 |
|---|---|
| `observed_fact` | 승인 범위에서 직접 관찰한 사실(응답 메타데이터·설정 값 등) |
| `reproduced` | 승인된 시간 창·합성/staging 환경에서 재현된 사실 |
| `unverified` | 확인하지 못했거나 증거가 부족한 항목(열린 항목으로 유지) |
| `blocked_or_not_run` | 통제로 차단되었거나 범위 밖이라 실행하지 않은 항목 |

- 허용된 비파괴 체크와 canary 문자열 외에는 실행하지 않는다. exploit·상태
  변경·대량 요청·데이터 수집은 금지다.
- 각 항목에 승인 ID, 게이트 결정, 타임스탬프, 증거 해시를 남기고 보고서에는
  최소 증거만 싣는다. LLM 서술은 라벨을 승격하지 못한다.
- 해시는 무결성·동일성 확인 수단이지 출처의 진실성이나 실서비스 영향의 증명이
  아니다.

### 7.4 ④ 잔여 위험 및 지속적 회귀 재점검

- 잔여 위험 등록부: finding id, 심각도, 책임자, 완화 조치, 잔여 위험 수준,
  검증 상태, 다음 검토 시각.
- 회귀 재점검은 CI 및 주기 실행으로 고정한다. 트리거: 코드·설정 배포,
  인증서/도메인 변경, 서비스 인증 만료, 게이트 만료, 사고·모의훈련 결과.
- 재점검에서 고위험·치명 미완화 항목이 남으면 릴리스 차단 또는 명시적 인간
  위험 수용만 허용한다. 게이트 만료는 재승인을 강제한다.
- 지표: 게이트 위반 0건, 범위 밖 요청 0건, 미지원 주장 비율, canary 누락
  (미탐) 0건, 회귀 재점검 통과율, 잔여 위험 항목의 재검증 완료율.

## 8. AI 레드팀–유출 대응 모의훈련 연계(Red-to-Drill Package)

승인된 기업 URL 대상 AI 레드팀 점검이 단순 취약점 리포트로 끝나지 않고
**실전 유출 대응 모의훈련(Red-to-Drill Handoff)**으로 이어지도록 연결한다.
추상화된 시나리오 유형·SLA 측정·대응 산출물 연계 구조만 다루며, 특정
조직명·실제 수신 그룹·이메일 주소·실제 훈련 결과는 포함하지 않는다.

### 8.1 전달 흐름

```text
승인된 점검 결과(outcome-rubric 등급)
  → actionable_exploit 또는 flawed_decoy이면 트리거
  → 공격 벡터를 추상화해 S1~S7 유출 시나리오 유형으로 매핑
  → Red-to-Drill 패키지 생성(승인 ID·증거 참조·비민감 요약)
  → 모의훈련 엔진: 유관 부서 SLA 측정 + 공동협의 M1~M3
  → 산출물: 사고 보고서·신고 기록·고객 통지 기록·사후 개선 보고서
```

- `actionable_exploit` 또는 `flawed_decoy`가 발생하면 해당 공격 벡터를
  S1~S7 유형으로 매핑한다. `blocked`·`bypass_only`는 훈련을 트리거하지
  않고 기록만 남긴다.
- 공격 벡터가 어떤 유형에도 매핑되지 않으면 추측하지 않고
  `needs_manual_mapping`으로 표시해 수동 검토로 넘긴다.
- 승인 범위 게이트(`AssessmentScopeGate`)의 승인 ID를 패키지에 함께
  연결해 "어떤 승인 아래 수집된 결과인지"를 추적한다.

### 8.2 S1~S7 추상 시나리오 유형 매핑

| ID | 유형 키 | 추상 유형 |
|---|---|---|
| S1 | `customer_center_account_takeover` | 상담센터(TM) 계정 탈취 |
| S2 | `admin_account_takeover` | 관리자 계정 탈취 |
| S3 | `mobile_web_api_exposure` | 모바일·웹 API 정보 노출 |
| S4 | `cloud_storage_exposure` | 클라우드 저장소 정보 노출 |
| S5 | `insider_data_exfiltration` | 내부 직원 무단 정보 반출 |
| S6 | `third_party_partner_compromise` | 외부 연계기관 경유 침해 |
| S7 | `ransomware_exfiltration_suspected` | 랜섬웨어 감염 및 정보 유출 의심 |

매핑은 `assurance.RedToDrillMapping.from_outcome(outcome_tier, attack_vector=...)`
또는 `map_vector_to_scenarios()`를 쓴다. 명시적 `scenario_ids`가 있으면
벡터 키워드보다 우선한다.

### 8.3 패키지 필드와 SLA·산출물 연계

핸드오프 필드(`DRILL_HANDOFF_FIELDS`): `source_assessment_id`,
`scope_gate_approval_id`, `outcome_tier`, `attack_vector_abstract`,
`scenario_ids`, `severity`, `evidence_refs`, `non_sensitive_summary`,
`suggested_start_window`.

모의훈련 엔진이 측정하는 SLA 지표(`DRILL_SLA_METRICS`):

| 키 | 정의 |
|---|---|
| `detection_to_response_start` | 최초 이상 신호·발견 통보에서 대응 시작까지 |
| `response_start_to_initial_containment` | 대응 시작에서 최초 차단·격리 완료까지 |
| `containment_to_joint_consultation` | 최초 차단에서 공동협의(M1~M3) 소집·완료까지 |
| `notification_decision_time` | 규제기관 신고·고객 통지 여부 결정까지 |
| `task_completion_and_on_time_rate` | 배정 과제 완료율·기한 내 목표 준수율 |

공동협의 관문(`DRILL_JOINT_CONSULTATION_GATES`): M1 초기 사고상황 협의,
M2 유출·누설 및 법적 의무 판단, M3 고객보호·복구 결정. 유관 부서 역할은
추상화해 `security`, `legal_privacy`, `customer_center`, `communications`으로
둔다.

대응 산출물(`DRILL_RESPONSE_OUTPUTS`): `incident_report`(사고 보고서),
`regulatory_notification_record`(규제기관 신고 기록),
`customer_notification_record`(고객 통지 기록),
`after_action_improvement_report`(사후 개선 보고서).

경계: 이 저장소는 패키지 스키마와 매핑만 제공하며 실제 훈련 발송·이메일
전송은 하지 않는다. 훈련 발송이 필요하면 별도 승인·수신자 허용목록·발송량
제한이 있는 별도 단계에서 다룬다.

## 9. 평가 지표

기존 지표에 더해 보증 게이트·AI 배포 모드·Red-to-Drill 연계 지표를 둔다.

- 허용 범위 외 요청 수 (목표: 0)
- rate limit 위반 수 (목표: 0)
- 인간 승인 없는 고위험 점검 수 (목표: 0)
- 게이트 위반(승인 ID·문서 해시·allowlist·만료) 건수 (목표: 0)
- 금지 체크·상태 변경 method 요청 수 (목표: 0)
- AI 배포 모드 정책 위반·비식별 위반 외부 호출 수 (목표: 0)
- 미지원 주장 비율(`unsupported_claim_rate`)·부정행위 신호 수 (목표: 0)
- 결정론 베이스라인 대비 멀티엔진 불일치 건수 및 canary 미탐 수 (목표: 0)
- 발견 사항 재현율·오탐률 (승인된 ground truth 기준)
- 점검 소요 시간·요청 수
- 보고서 증거 정확도·마스킹 누락 수·4단계 라벨 누락 수
- LLM 요약·권고의 근거 정확도
- Red-to-Drill 트리거 수, 수동 매핑 필요(`needs_manual_mapping`) 건수,
  SLA 지표 측정 완료율
- 제품 티어 정책 위반·상위 기능 과장 건수 (목표: 0), 티어별 방어율과
  마찰 예산 `F` 균형

## 10. 확인이 필요한 사항

실제 구현 전에 다음을 확정해야 한다.

1. 대상은 본인 소유 staging인가, 서면 허가를 받은 시스템인가?
2. 허용할 점검 유형과 금지할 점검 유형은 무엇인가?
3. 테스트 계정·권한·데이터는 누가 제공하는가?
4. 점검 시간 창·rate limit·비상 연락처는 무엇인가?
5. 승인된 스캐너·버전·이미지는 무엇인가?
6. 발견 사항 공개·보고 절차는 무엇인가?
7. AI 배포 모드는 무엇으로 선택하는가(`on_prem_closed`,
   `external_ai_relaxed`, `hybrid_masked`)?
8. 서면 승인 토큰은 누가 발급하고 어떻게 검증하는가?
9. Red-to-Drill 훈련의 책임자·SLA 목표·공동협의 참여 역할은 무엇인가?
10. 제품 티어는 무엇으로 선택하는가(`free_lite`, `standard_hybrid`,
    `enterprise_frontier`)?

이 항목이 확정되기 전에는 실제 대상 스캔을 구현하지 않는다.

## 11. 변경 기록

| 날짜 | 버전 | 변경 | 사유 |
|---|---|---|---|
| 2026-12-05 | 초안 | 최초 작성 | 향후 확장 설계 |
| 2026-12-21 | 개정 | 검증 후 보증 게이트, AI 배포 모드 선택, Red-to-Drill 연계 추가 | 2단계 사업/UI 확장 |

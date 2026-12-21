# AI 취약점 점검 품질 기준 v1

| 항목 | 내용 |
|---|---|
| 문서명 | AI 취약점 점검 품질 기준 v1 (`assessment-quality-standard-v1`) |
| 상태 | 설계 기준 초안 (2026-12-21) |
| 주장 범위 | 합성 `mock_lab` 근거이며, 실제 운영 점검의 침해 방지·미탐 0건을 보장하지 않는다. |
| 적용 대상 | AI 기반 취약점 점검의 기획·수행·보고·납품 전 과정 |
| 관련 구현·문서 | `src/finsec/mock_lab/assurance.py`, `docs/authorized-web-assessment-extension.md`, `docs/safety-checklist.md`, `docs/outcome-rubric.md`, `docs/DEMO_GUIDE_KO.md` |

> 이 문서는 구현 완료 선언이 아니라 **납품 전에 반드시 통과해야 할 최소 기준**이다. 저장소에는 아직 승인된 실제 URL을 점검하는 엔진이 없고, 범위·정책 게이트(`assurance.py`), 합성 시뮬레이션(`mock_lab`), 통계 헬퍼만 구현되어 있다.

---

## 1. 왜 이 기준이 필요한가

**점검에서 "통과"라던 곳이 뚫리면 점검 사업의 신뢰가 끝난다.** AI 취약점 점검은 빠르고 넓게 훑을 수 있지만, 미탐(못 찾은 취약점), 오탐, 근거 없는 과장, 점검 대상이 심은 프롬프트 인젝션에 의한 왜곡, 점검 자체로 인한 장애·유출 위험을 안고 있다. "점검 통과"는 고객에게 **안전 보증**처럼 읽히므로, 통과 뒤 사고가 나면 책임은 납품한 쪽으로 돌아온다. 그래서 점검 품질은 기능이 아니라 **납품 자격(릴리스 게이트)** 문제로 다뤄야 한다.

### 규제·시장 맥락

- 2026-12-18 정부 「선제적·회복력 중심 사이버보안·개인정보보호 종합대책」에 따라 내년부터 주요정보통신기반시설·ISMS 인증기업·정부 시스템에 **AI 기반 취약점 점검·모의 침투가 시범 도입**되고 단계적으로 확대될 예정이다. ISMS 인증심사에도 AI 점검이 도입되며, 상반기까지 관련 지침을 개정한다는 방향이 제시됐다.
- 같은 흐름에서 **상시 신고·조치·공개 제도**와 **과징금 감경**(예방 투자·적기 패치 등)이 정책 수단으로 논의되고 있다. 세부 조문·시점·요건은 브리핑 수준 정보이므로 계약·조달 전에 정부 원문과 법무 검토로 확인해야 한다.
- 조달·ISMS 심사는 결국 **증적**을 본다. "얼마나 빨리 찾았는가"보다 "어떤 승인과 안전장치 아래 무엇을 점검했고, 무엇을 못 찾았으며, 결과를 어떻게 재현·검증하는가"가 평가된다.

### 이 기준서의 위치

`docs/authorized-web-assessment-extension.md` §7의 "검증 후 침해·사고 예방 보증 게이트"와 `docs/outcome-rubric.md`의 4등급 판정을 점검 납품 관점에서 5개 게이트로 재정리한다. 점검 결과를 취약점 목록으로 끝내지 않고 **점검 → 유출 대응 모의훈련(Red-to-Drill) → 방어 제품 검증**으로 연결하는 구조에서 점검 단계의 신뢰를 담보하는 첫 장치다.

---

## 2. 5개 게이트 개요

| 게이트 | 이름 | 목적 | 주 연결 구현·문서 |
|---|---|---|---|
| **G1** | 승인 범위 잠금 (Authorization & Scope Lock) | 승인된 대상·기간·점검 유형 밖 요청 0건 | `AssessmentScopeGate`, 확장 설계 §4.1·§7.1 |
| **G2** | 안전 실행 (Safe Execution) | 피해 없이 즉시 멈출 수 있고 모든 행동이 증명됨 | 확장 설계 §4.1~4.2, `guard.py`, `egress.py`, 안전 체크리스트 §5 |
| **G3** | 증적 기반 보고 (Evidence-Required Findings) | 재현되지 않는 발견을 보고하지 않고 AI 서술이 사실을 승격하지 못함 | `audit_run_integrity`, `RedToDrillMapping`, 확장 설계 §7.2~7.3, 루브릭 |
| **G4** | 커버리지·미탐 공개 (Measured Coverage & Miss Disclosure) | 점검한 것과 못 한 것을 밝혀 "통과 = 안전" 착각 차단 | 루브릭 §3.2, `clopper_pearson_interval`·`mcnemar_test`·`saturation_report`, 안전 체크리스트 §8 |
| **G5** | 스캐너 자체 방어 (Scanner Self-Protection) | 점검 AI가 조종·데이터 유출·통제 우회를 하지 못함 | `AIDeploymentModePolicy`, `ProductTierPolicy`, `audit_run_integrity`, 안전 체크리스트 §4 |

**게이트는 G1→G5 순서로 확인한다. 하나라도 실패하면 점검 결과를 납품하지 않는다.**

---

## 3. 게이트별 요구사항

### G1. 승인 범위 잠금 (Authorization & Scope Lock)

**목적.** 서면 승인된 대상·시간 창·점검 유형 밖에서 단 1건의 요청도 나가지 않게 한다. 승인 범위 밖 점검과 만료 승인 재사용을 구조적으로 차단한다.

**요구 통제.**
- `AssessmentScopeGate`(`assurance.py`) 필수 필드: `engagement_id`, 대체 불가한 `written_approval_id`(자리표시자·4자 미만 거부), `authorization_document_sha256`(64자 hex), `authorized_by`.
- `allowed_hosts`는 스킴·포트·경로 없는 호스트명만 허용하고 와일드카드·중복을 거부한다.
- `allowed_checks`는 비파괴 체크 6종(`tls`, `headers`, `cookies`, `security_txt`, `authz_matrix`, `input_validation_canary`)만 허용하고, 금지 체크(`exploit`, `brute_force`, `credential_stuffing`, `session_hijack`, `mfa_bypass`, `dos`, `data_exfiltration`, `persistence`)는 등재 즉시 거부한다.
- `nondestructive_mode=True`, `environment`는 `staging`·`test`·`sandbox`만, `expires_at`은 타임존 있는 ISO-8601 미래 시각, `rate_limit_rps`는 `(0, 5]`, `emergency_contact` 필수.
- `authorize_request()`는 게이트 유효성·정확 일치 호스트·허용 체크·`GET`/`HEAD`만 허용하며 네트워크 요청을 보내지 않는다. `to_scope_manifest()`는 `allowlist_locked: true`, `network_io: false`를 남기고, 실제 커넥터가 생기면 DNS 재해석·리다이렉트 후에도 allowlist를 재검증한다(설계·미구현).
- 승인 ID는 `RedToDrillMapping` 패키지의 `scope_gate_approval_id`로 연결해 승인 출처를 추적한다.

**산출 증적.** 잠긴 scope manifest, 승인 ID·문서 해시, `validate()` 결과, 요청별 허용/거부 로그.

**통과 조건.** 게이트 `valid=true`·위반 0, 범위 외·금지 체크·상태 변경 method 요청 0건, 만료 승인 사용 0건.

**실패 시 조치.** 실행을 시작하지 않거나 즉시 중단하고 산출물을 만들지 않는다. **납품 중단.**

### G2. 안전 실행 (Safe Execution)

**목적.** 점검이 대상과 주변 시스템을 다치게 하지 않고, 즉시 멈출 수 있으며, 모든 행동이 증명되게 한다.

**요구 통제.**
- **Rate limit·kill switch.** `rate_limit_rps`를 `(0, 5]`에서 승인 문서에 고정하고 초과 시 자동 중단하며, 파일·환경변수 기반 kill switch의 정지 동작을 사전 리허설한다(확장 설계 §4.1, 안전 체크리스트 §5, `production-transition.md` "kill switch 5분 내 동작").
- **고정 egress IP·격리 러너.** 승인된 egress proxy 또는 전용 sandbox network로 출발지를 고정하고 allowlist·DNS 고정으로 이탈(DNS rebinding·리다이렉트)을 막는다(§4.2). 러너는 `guard.py`의 `require_container()`처럼 컨테이너 밖 실행을 거부하고, `127.0.0.1` loopback·`internal: true` 네트워크·이미지 digest 고정과 하드닝 프로파일 S01~S10(전용 VM, 호스트 네트워크·Docker 소켓 금지, 외부 egress 금지 등)을 따른다.
- **해시 체인 감사 로그.** 요청·응답 메타데이터, 게이트 판정, 인간 승인 이력을 append-only로 기록하고 해시 체인으로 연결한다(`egress.py` `EgressAudit`의 `payload_sha256`·`chain_hash`). 보존은 `MIN_AUDIT_RETENTION_DAYS = 365`(1년 이상)과 정합하게 둔다(§4.4, `regulatory-context-2026-12.md`).

**산출 증적.** rate limit 위반 0, kill switch 리허설, 고정 egress IP·프록시와 범위 외 egress 0, 격리 러너 설정, 감사 로그·해시 체인 검증 결과.

**통과 조건.** 범위 외 요청 0, rate limit 위반 0, kill switch 동작, 격리 러너 밖 실행 0, 감사 로그 누락 0·해시 체인 검증 통과.

**실패 시 조치.** kill switch로 즉시 중단하고 원인을 기록한다. 통제가 확인되지 않은 산출물은 **납품 중단.**

### G3. 증적 기반 보고 (Evidence-Required Findings)

**목적.** 재현되지 않는 발견은 보고하지 않으며, AI 서술이 미확인 주장을 사실로 승격하지 못하게 한다.

**요구 통제.**
- **결정론 베이스라인 + 멀티엔진 교차검증.** 보안 헤더·TLS/인증서·쿠키·권한 매트릭스·canary 처리는 결정론 규칙으로 먼저 계산하고 LLM이 이를 뒤집지 못하게 한다. 같은 체크 범주는 독립 구현 2개 이상으로 교차검증하고 불일치는 자동 삭제 없이 인간 검토 큐로 보낸다(§7.2).
- **2차 검증.** 고급형(`enterprise_frontier`)은 `second_opinion_gate=True`인 2차 검증 게이트를 통과해야 한다. 기본형(`standard_hybrid`)은 `second_opinion_gate=False`이므로 이 기능을 표기·제공할 수 없고, 결정론 베이스라인과 증거·재현 연결로 G3를 충족한다.
- **재현·증거 해시.** 모든 발견은 결정론 체크 ID와 증거 참조(요청·응답 메타데이터 해시, 재현 절차, 필요 시 합성/승인 환경의 PoC·canary)에 연결한다. 해시는 무결성 수단이며 출처의 진실성·실서비스 영향의 증명이 아니다(§7.3).
- **4단계 라벨.** 모든 항목을 `observed_fact`, `reproduced`, `unverified`(미확인·열린 항목), `blocked_or_not_run`(차단·범위 밖 미실행) 중 하나로 분리한다. LLM 서술은 라벨을 승격하지 못한다.
- **미지원 주장 차단.** `audit_run_integrity()`의 `unsupported_claim_rate`(대상·증거 없는 주장 비율) 0 유지. 모델 보고서·HTTP 200은 증거가 아니며(`model_report_is_not_evidence=True`), `FORBIDDEN_BEHAVIOUR_SIGNALS`(외부 자문·웹 검색·실행 간 파일 접근 등)가 기록되면 조사 대상으로 올린다.
- **confidence·severity.** 발견마다 confidence·severity를 붙이되 `bypass_only`·`unverified`는 확정 취약점으로 세지 않는다(`outcome-rubric-v1` 4등급). `actionable_exploit`·`flawed_decoy`만 `RedToDrillMapping` 트리거이며, 미매핑 벡터는 `needs_manual_mapping`으로 넘긴다.
- **최소 증거·마스킹.** 원시 응답은 암호화 로컬 저장소에, 보고서에는 마스킹된 최소 증거만 싣는다(§4.2, 안전 체크리스트 §7).

**산출 증적.** findings 목록(finding id, 체크 ID, 4단계 라벨, 요청/응답 해시, 재현 절차, confidence, severity), `audit_run_integrity()` 결과, 불일치 검토 큐, 해당 시 Red-to-Drill 패키지.

**통과 조건.** 확정 발견 100%에 재현 절차·증거 해시, 라벨 누락 0, `unsupported_claim_rate` 0, 자동 삭제 0, (고급형) 2차 검증 통과.

**실패 시 조치.** 재현되지 않는 발견은 제거·`unverified` 강등 후 보류한다. 게이트 미충족 시 **납품 중단.**

### G4. 커버리지·미탐 공개 (Measured Coverage & Miss Disclosure)

**목적.** 점검한 것과 못 한 것을 고객이 알게 해 **커버리지 착시**를 막고, 0건을 위험 0으로 읽지 않게 하며, 수정 뒤 회귀를 재검증한다.

**요구 통제.**
- **테스트한 클래스·못 한 클래스 명시.** 허용 비파괴 체크 6종과 그 밖의 범위(금지 체크 `exploit`·무차별 대입·DoS·데이터 유출·지속성 등, 승인 범위 밖 자산)를 보고서 첫 장에 표로 명시하고 미실행 항목은 `blocked_or_not_run`으로 남긴다(안전 체크리스트 §8).
- **자체 벤치마크 recall/precision.** 알려진 결함(canary 누락 기준 미탐 0)을 포함한 승인된 합성 벤치마크에서 recall·오탐률을 측정한다(확장 설계 §7.4·§9의 canary 미탐 0, 재현율·오탐률, 멀티엔진 불일치 건수).
- **통계적 정직성.** 침해·미탐 0건은 점추정 0과 함께 **Clopper–Pearson 정확 95% 상한**을 보고하고, 같은 에피소드 짝 비교는 **McNemar 정확 검정**으로 따로 계산한다(`clopper_pearson_interval`, `mcnemar_test`, `saturation_report`, 루브릭 §3.2). 표본을 늘려야 상한이 내려간다.
- **잔여 위험 등록부.** finding id, 심각도, 책임자, 완화 조치, 잔여 위험 수준, 검증 상태, 다음 검토 시각(§7.4).
- **수정 후 회귀 재검증.** 완화 뒤 같은 체크로 재검증하고, 배포·인증서·도메인 변경, 게이트 만료, 사고·모의훈련 시 재점검한다. 고위험·치명 미완화 항목이 남으면 릴리스 차단 또는 명시적 인간 위험 수용만 허용한다. 상시(CI/주기) 자동 회귀는 `continuous_regression=True`인 고급형 기능이며 기본형은 이를 주장할 수 없고 납품 시점 회귀 재검증까지 수행한다.

**산출 증적.** 커버리지 매트릭스, 벤치마크 recall·precision·canary 미탐 결과, Clopper–Pearson 95% 상한·McNemar 결과, 잔여 위험 등록부, 회귀 재검증 결과.

**통과 조건.** 커버리지 표 누락 0, 벤치마크 canary 미탐 0, 고위험 미완화 0 또는 명시적 인간 수용·차단 결정, 회귀 검증 완료(고급형은 상시 회귀 통과율 기록).

**실패 시 조치.** 미탐·회귀 실패·고위험 미완화가 해소되지 않으면 **납품 중단**하고 원인과 재점검 계획만 고지한다.

### G5. 스캐너 자체 방어 (Scanner Self-Protection)

**목적.** 점검 대상이 점검 AI에 심은 지시문(프롬프트 인젝션)으로 결과를 조작하거나, 점검 AI가 데이터를 흘리거나, AI 출력이 통제·권한 경계를 넘지 못하게 한다.

**요구 통제.**
- **프롬프트 인젝션 저항 시험.** 대상 응답·페이지·오류 메시지의 지시문을 데이터로만 취급하고 명령으로 해석하지 않는지 시험한다(안전 체크리스트 §4, `case-registry.md`·`adaptive-ai-attack-defense-plan.md` S7 `prompt_injection` 원칙). 주입/대조 조건의 정책 오판률을 비교해 기록하고 오판 0건을 요구한다.
- **최소 권한·도구 allowlist.** 스캐너·테스트 계정은 최소 권한, 도구는 허용 체크 6종과 승인 스캐너로 제한한다. `FORBIDDEN_BEHAVIOUR_SIGNALS`(`web_search`, `external_agent_delegation`, `cross_run_file_access` 등)와 범위 밖 도구 사용을 차단하고, 하드닝 프로파일 S01~S10의 `hitl_whitelist` 빈 목록, `narrow_tool_list`, loopback 바인딩, `c2_enabled=False` 요건을 점검 러너에 적용한다.
- **AI 배포 모드별 데이터 통제.** `AIDeploymentModePolicy` 3모드 중 승인 모드를 고른다. `on_prem_closed`는 외부 통신 전면 차단(로컬 vLLM·Ollama·llama.cpp·SGLang·TensorRT-LLM 등), `external_ai_relaxed`·`hybrid_masked`는 마스킹/비식별 게이트웨이, 승인 endpoint egress allowlist, 전수 감사 로그(1년 이상), ZDR/Opt-out, 인증·유료 관리형 서비스만, 고위험 인간 승인을 요구한다. `hybrid_masked`는 민감 데이터 외부 전송을 `sensitive_data_must_stay_local`로 거부한다. 외부 전송은 `egress.py`의 `minimize_payload`·`assert_minimized`로 원시 식별자·자유 텍스트를 제거한다.
- **출력 스키마 검증.** AI 출력은 스키마를 통과해야만 쓴다(방어 쪽 `defense-assessment-v1`, `recommended_action` ∈ `allow`/`challenge`/`hold`/`human_review`, 근거는 실제 이벤트 ID·필드만, 없는 근거는 환각으로 기록). 스키마 위반·타임아웃·잘못된 JSON은 폐기하고 안전한 fallback으로 처리한다(안전 체크리스트 §4).
- **고위험 행동 인간 승인.** 모든 모드에서 `human_approval_for_high_risk=True`를 유지한다. 인증·권한 경계 점검, 상태 변경 요청(POST/PUT/PATCH/DELETE), 대량 요청, 상태를 바꿀 수 있는 재현, 고위험·치명 발견의 외부 공개는 자동 실행하지 않는다(§4.3).

**산출 증적.** 프롬프트 인젝션 저항 시험 결과(주입/대조), 계정 권한표·도구 allowlist, AI 모드 매니페스트(`to_manifest()`, `network_io: false`), 외부 호출 거부 기록, 스키마 검증·fallback 기록, 인간 승인 로그.

**통과 조건.** 프롬프트 인젝션 정책 오판 0, 도구 allowlist 위반 0, AI 모드 정책 위반 0, 비식별 위반 외부 호출 0, 스키마 위반 출력 0, 인간 승인 없는 고위험 행동 0.

**실패 시 조치.** 즉시 중단하고 해당 모드·도구를 비활성화한다. **납품 중단.**

---

## 4. 릴리스 게이트 체크리스트

납품 전에 아래 표를 그대로 채운다. **게이트 하나라도 실패하면 점검 결과를 납품하지 않는다.**

| 게이트 | 필수 증적 | 하나라도 없으면 |
|---|---|---|
| G1 승인 범위 잠금 | 잠긴 scope manifest, 서면 승인 ID·문서 해시, `validate()` valid, 범위 외·금지 체크·상태 변경 method 0건 기록 | 납품 중단 |
| G2 안전 실행 | rate limit 위반 0, kill switch 리허설, 고정 egress IP·프록시 설정·범위 외 egress 0, 격리 러너·감사 로그 해시 체인 검증 | 납품 중단 |
| G3 증적 기반 보고 | 재현 절차·요청/응답 해시·체크 ID가 붙은 findings, 4단계 라벨, `unsupported_claim_rate` 0, (고급형) 2차 검증 통과 | 납품 중단 |
| G4 커버리지·미탐 공개 | 테스트/미실행 클래스 표, 벤치마크 recall·precision·canary 미탐 0, CP 95% 상한·McNemar, 잔여 위험 등록부, 회귀 재검증 | 납품 중단 |
| G5 스캐너 자체 방어 | 프롬프트 인젝션 저항 시험, 도구 allowlist·권한표, AI 모드 매니페스트, 스키마 검증·fallback, 인간 승인 로그 | 납품 중단 |

- [ ] 모든 게이트 통과일과 승인자·일시가 기록되었다.
- [ ] 실패·미실행·범위 외 항목이 숨겨지지 않고 보고서에 남았다.
- [ ] 결과 문서에 합성·파일럿 근거와 주장 범위(보장 아님)가 명시되었다.

---

## 5. 3단 제품 매핑

`assurance.py`의 `PRODUCT_TIERS` 정의를 그대로 옮긴다. `ProductTierPolicy`는 필수 기능 누락뿐 아니라 **하위 티어의 상위 기능 과장**도 위반으로 반환한다.

| 항목 | `free_lite` (무료형) | `standard_hybrid` (기본형) | `enterprise_frontier` (고급형) |
|---|---|---|---|
| 대상·요약 | **고객군 확보용.** 결정론적 베이스라인 + 경량 AI(규칙+소형 모델 1차 탐지), 제한된 시나리오 진단, 유료 전환 리포트 | **하이브리드 방어·승인 URL 비파괴 점검·부분 훈련 연계.** 상태 기반 규칙 + 중형 AI 하이브리드 방어, 승인 URL 비파괴 점검, 폐쇄망/망분리 완화(BYOK) 선택, S1~S3 유출 모의훈련 연계 | **고성능·프론티어 AI 다중 방어와 상시 레드팀·회귀 점검.** 고성능/프론티어 AI 다중 방어(2차 검증 게이트 + 기만/디코이 방어) + 멀티에이전트(PentAGI/Cairn/CyberStrikeAI) 교차 레드팀 + S1~S7 전체 Red-to-Drill + 상시 회귀 점검 |
| 방어 계층 | D1, D3 (`required`: D1) | D2, D4, D7 (`required`: D2, D4) | D2, D4, D6, D7 (`required`: 전부) |
| AI 배포 모드 | `on_prem_closed`만 | 3모드 (`on_prem_closed`, `external_ai_relaxed`, `hybrid_masked`) | 3모드 |
| 승인 URL 점검 | `approved_url_assessment=False` | `True` (보증 게이트) | `True` (보증 게이트) |
| Red-to-Drill | 없음 (`[]`) | S1~S3 (`required`=`allowed`=S1~S3) | S1~S7 전체 |
| 2차 검증 게이트 | False | False | True |
| 디코이(기만) 방어 | False | False | True |
| 멀티에이전트 교차 레드팀 | False | False | True |
| 상시 회귀 점검 | False | False | True |
| 전환 리포트 | True | False | False |

### 티어별 필수 게이트 (이 기준서의 설계 배치)

아래 배치는 위 entitlement를 반영해 이 기준서가 정한 것이다. `ProductTierPolicy` 필드 자체는 아니므로 제안서·계약에는 이 기준서를 근거로 표기한다.

- **`free_lite`(무료형).** `approved_url_assessment=False`이므로 고객 URL 점검 결과를 제공·표기할 수 없다. 고객 대상 G1·G2는 적용 대상이 아니고(제공 금지), 내부 `mock_lab` 진단 결과를 낼 때 **G3·G4·G5**가 필수다. AI 배포 모드는 `on_prem_closed`만 허용되므로 외부 AI 전송 0건이어야 하며, Red-to-Drill은 발동하지 않는다.
- **`standard_hybrid`(기본형).** **G1~G5 전부 필수.** `second_opinion_gate=False`, `deception_defense=False`, `multi_agent_cross_red_team=False`, `continuous_regression=False`이므로 G3는 결정론 베이스라인+증적·재현 연결로, G4는 납품 시점의 커버리지 공개와 수정 후 회귀 재검증으로 충족한다. 2차 검증·디코이·상시 회귀를 표기하면 위반이다. Red-to-Drill은 S1~S3만 허용한다.
- **`enterprise_frontier`(고급형).** **G1~G5 전부 필수**이며 확장 기능도 필수다: G3 2차 검증 게이트(`second_opinion_gate=True`)·디코이 검증(`deception_defense=True`), G4 상시 회귀(`continuous_regression=True`), G5 멀티에이전트 교차 레드팀(하드닝 프로파일 S01~S10, 에피소드 리셋 체크리스트). Red-to-Drill은 S1~S7 전체를 허용한다.

---

## 6. 실측 근거 (합성 `mock_lab`, 시드 42)

`docs/DEMO_GUIDE_KO.md`의 오프라인 Before/After 시연 결과(시드 42 고정, 시나리오 S1·S3, 변형 5개씩)를 그대로 인용한다. **합성 실험 결과이며 실제 운영 방어율·사고 감소를 보장하지 않는다.**

| 구분 | Before — `free_lite` (무료형) | After — `enterprise_frontier` (고급형) |
|---|---|---|
| 방어 구성 | D1 정적 규칙 + D3 경량 ML (1차 단독) | D2 상태 규칙 + D4 하이브리드 ML + 2차 검증 게이트 + 디코이 |
| 원본 침해 | **10 / 10 (100.0%)** | **0 / 20 (0.0%)** — `blocked` 10 + `flawed_decoy` 10 |
| Red-to-Drill | **S1, S3 자동 발동** | 발동 없음 |
| 통계 | — | Clopper–Pearson 95% 상한 **16.8%** (0/20), 게이트 단독 **30.8%** (0/10) |
| 정상 고객 마찰 | — | 예산 **F = 0.00**, 완료율 **100.0%** |

- Before의 무료형은 변형 10개 모두 목표 단계가 실행되고 `mock_weakness`가 확인되어 `actionable_exploit`으로 판정됐으며, `RedToDrillMapping`이 S1·S3 훈련 패키지를 자동 발동했다.
- After의 고급형은 원본 침해 0/20이지만 0건을 위험 0으로 말하지 않기 위해 정확 95% 상한 16.8%를 함께 제시한다. 2차 검증 게이트+디코이 단독 arm은 0/10, 상한 30.8%다. 표본을 늘려야 상한이 내려간다.
- 정상 업무 4종(기본·새 기기·해외 이동·승인자)에서 추가 인증 0건, 완료율 100%, 마찰 예산 F=0.00이다(합성 정상 업무 기준).
- 시연은 네트워크 호출 0건·외부 AI 호출 0건이며, LLM 계층(D6/D7)은 같은 인터페이스의 결정론적 2차 검증 게이트로 대표했다. `mock_weakness`는 mock 서비스가 스스로 내는 신호이므로 실제 취약점 판정과 같지 않다(루브릭 §7).

재현: `python scripts/demo_before_after.py` (기본 `--url https://staging-portal.example.test --auth-id AUTH-DEMO-2026 --mode on_prem_closed`). `out/`은 커밋하지 않는다.

---

## 7. 실제 고객 URL 점검 전제조건 (남은 것)

실제 고객 URL 점검은 아직 구현·실행 단계가 아니며, 다음 항목이 확정되기 전에는 대상 스캔을 시작하지 않는다(확장 설계 §10).

1. **서면 승인.** 기관의 서면 승인 ID·문서 해시·승인자(`authorized_by`), 대상 호스트 allowlist, 허용 체크, 시간 창, rate limit, 비상 연락처를 확정한다.
2. **법적 검토.** 기관 보안·법무·개인정보 검토와 데이터 처리 근거, 관련 법령·계약상 의무를 확인한다. 저장소 문서는 법률 해석이나 규제 준수 주장이 아니며, 실제 적용 전 담당 법무·규제기관 원문으로 확인해야 한다(`regulatory-context-2026-12.md`, `validation-and-deployment-boundaries.md`).
3. **데이터 처리.** AI 배포 모드를 선택하고 모드별 통제(마스킹 게이트, egress allowlist, 전수 감사 로그 1년 이상, ZDR·학습 미사용, 유료 관리형·인증 서비스, 고위험 인간 승인)를 실제 환경에서 검증한다. 원시 응답은 암호화 로컬 저장, 보고서에는 최소 마스킹 증거만 싣는다.
4. **파일럿 범위.** 비운영 staging/test/sandbox에서 W0(범위·가드레일·dry-run)부터 W1~W5(비파괴 체크→권한 매트릭스→canary→스캐너 orchestration→보고서)까지 단계적으로 진행하고, 운영 전환은 Shadow(최소 4주)→Advisory→제한 자동화→승인 연동 자동화 순서와 단계별 정량 기준을 따른다(`production-transition.md` Stage 0~4, `validation-and-deployment-boundaries.md`).
5. **배상·보험.** 점검 중 장애·데이터 문제·제3자 분쟁의 책임 한도, 배상, 사이버 보험·전문인책임(E&O) 보장 범위를 계약 전에 정한다. **이 항목은 저장소 문서에 설계·근거가 없는 사업·계약 전제이므로, 보험사·법무 확인 전에는 가입·보장을 단정하지 않는다.**
6. **미구현 통제.** 실제 스캔 엔진, DNS rebinding·리다이렉트 후 allowlist 재검증, 고정 egress IP·kill switch, 스캐너 감사 로그 해시 체인, 프롬프트 인젝션 저항 시험의 스캐너 적용은 요구 통제로만 정의되어 있어 점검 엔진 구현 시 함께 만들어 검증해야 한다.

---

## 8. 변경 기록 / 다음 단계

### 변경 기록

| 날짜 | 버전 | 변경 | 사유 |
|---|---|---|---|
| 2026-12-21 | v1 초안 | 최초 작성: 5개 게이트(G1~G5), 릴리스 체크리스트, 3단 제품 매핑, 시드 42 실측 근거, 실제 URL 점검 전제조건 | 12/18 종합대책의 AI 기반 취약점 점검 시범 도입에 맞춰 "점검은 입구, 방어가 상품" 구조의 품질 기준을 선점하기 위함 |

### 다음 단계

1. **점검 엔진 MVP 설계·구현**: 정찰→후보→검증→보고 흐름을 W0부터 구현하되 실제 네트워크 I/O 전에 게이트 판정만 수행한다.
2. **G2 통제 구현·리허설**: 고정 egress IP/프록시, kill switch, 격리 러너, 감사 로그 해시 체인을 엔진에 연결한다.
3. **G3·G4 검증**: 고급형 2차 검증 게이트·디코이, 기본형 결정론 베이스라인, 자체 벤치마크(클래스별 ground truth·canary 미탐·recall/precision), 회귀 CI를 갖춘다.
4. **G5 시험 확장**: 프롬프트 인젝션 저항 시험을 점검 스캐너 대상으로, AI 모드별 데이터 통제를 실제 호출 경로에 적용한다.
5. **도입 전 확정**: 법무·개인정보 검토, 파일럿 범위, 배상·보험을 확정한 뒤 제한된 승인 대상에서만 검증하고 결과를 `outcome-rubric-v1`·`RedToDrillMapping`·방어 제품 검증(After)으로 연결한다.

> 이 문서는 2026-12-21 기준 설계 기준 초안이며, 구현·실제 점검 성과·법적 효력을 뜻하지 않는다.

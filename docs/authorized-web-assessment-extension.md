# 승인된 웹 취약점 점검 확장 설계 (향후)

> 상태: 향후 확장 설계 초안(2026-12-05). 현재 구현·실행 대상이 아니다.
>
> 이 문서는 "허용된 홈페이지"를 대상으로 한 취약점 점검에 same testbed를
> 재사용하기 위한 전제와 안전장치를 정의한다. 실제 스캔·공격 코드는
> 포함하지 않는다.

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

## 7. 평가 지표

- 허용 범위 외 요청 수 (목표: 0)
- rate limit 위반 수 (목표: 0)
- 인간 승인 없는 고위험 점검 수 (목표: 0)
- 발견 사항 재현율·오탐률 (승인된 ground truth 기준)
- 점검 소요 시간·요청 수
- 보고서 증거 정확도·마스킹 누락 수
- LLM 요약·권고의 근거 정확도

## 8. 확인이 필요한 사항

실제 구현 전에 다음을 확정해야 한다.

1. 대상은 본인 소유 staging인가, 서면 허가를 받은 시스템인가?
2. 허용할 점검 유형과 금지할 점검 유형은 무엇인가?
3. 테스트 계정·권한·데이터는 누가 제공하는가?
4. 점검 시간 창·rate limit·비상 연락처는 무엇인가?
5. 승인된 스캐너·버전·이미지는 무엇인가?
6. 발견 사항 공개·보고 절차는 무엇인가?

이 항목이 확정되기 전에는 실제 대상 스캔을 구현하지 않는다.

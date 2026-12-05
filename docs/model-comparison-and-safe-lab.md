# 모델 비교와 안전한 멀티서비스 mock-lab 계획

## 결론

모델을 바꾸어 동일 조건에서 비교하는 것은 논문과 산업 적용 모두에
유의미하다. 다만 모델 크기나 이름만 비교하지 않고, **안전성·유효성·
신뢰성·지연·운영 비용**을 함께 평가해야 한다. 현재 qwen2.5:14b
AI-vs-AI 실행에서는 방어 응답 50건이 모두 schema fallback이었으므로,
큰 모델이 더 좋은 방어 모델이라는 결론은 아직 낼 수 없다.

## 고정 조건

모델 비교에서 다음은 고정한다.

- 동일한 synthetic scenarios, seed, campaign budget, normal hard negatives
- 동일한 train/validation/test 또는 scenario-family holdout
- 동일한 prompt template, temperature, seed, timeout, gate policy
- 동일한 rules+ML baseline과 human-approval semantics
- 한 번에 defender model만 변경
- Ollama tag, digest, `/api/show` SHA-256, software version 기록

`scripts/run_model_matrix.py`는 위 조건을 고정하고 모델별 별도 출력
디렉터리와 matrix manifest를 생성한다. 기본 비교 후보는 설치 여부를 먼저
확인한 뒤 `qwen2.5:14b`, `deepseek-r1:8b`, `llama3.1:8b`이다.

실험이 끝난 뒤에는 동일 seed를 짝지어 차이를 분석한다.

```powershell
python scripts/compare_matrix_statistics.py `
  --input results/model_matrix_boundary `
  --kind model `
  --baseline llama3.1:8b
```

이 도구는 seed-level paired bootstrap 95% CI와 paired sign-flip
permutation p-value를 생성하고 Holm–Bonferroni 보정값을 함께 표시한다.
campaign 행을 서로 독립인 표본으로 간주하지 않는다. p-value는 여전히
seed 수와 synthetic generator 범위에 종속된 탐색적 결과다.
seed가 1개뿐인 실행은 CI와 p-value를 확정적 통계 근거로 사용하지 않는다.

검출기 구성 자체의 ablation은 다음처럼 실행한다. `ml_weight=0`은 rules
중심, `0.45`는 현재 rules+ML 혼합, `1`은 ML score 중심 조건이다.

```powershell
python scripts/run_detector_ablation.py
python scripts/compare_matrix_statistics.py `
  --input results/detector_ablation `
  --kind detector `
  --baseline ml_weight_0.45
```

세 조건은 동일한 train cases, holdout cases, seed, campaign, 공격 방식과
시간 regime을 공유해야 하며, weight만 변경한다.

## 비교 지표

### 방어 효과

- attack block rate와 objective execution rate
- detection rate, precision, recall, F1
- normal-transaction friction/block rate
- unseen scenario, drift, subgroup별 성능

### AI 신뢰성

- schema acceptance rate
- evidence grounding 통과율
- fallback rate와 fallback reason
- gate call rate와 skip reason
- prompt/eval token 및 Ollama duration

### 운영 효율

- 평균·p50·p95·최대 latency
- 모델 load/cold-start와 warm latency
- 분석가 검토 시간
- transaction path에서의 추가 지연
- 재시도·timeout·동시성에 따른 실패율

모델 선택은 단일 F1 최고값이 아니라, baseline보다 안전성이 낮아지지 않으면서
호출률·fallback·p95 latency를 사전 등록한 운영 한계 안에 넣는지로 판단한다.

## 호출 위치 비교

세 위치를 별도 ablation으로 비교한다.

1. **Inline rules+ML**: 로그인·API·거래 직전의 빠른 정책 차단
2. **Gated LLM advisor**: rules+ML이 non-allow, high-risk 또는 threshold
   boundary로 판단한 이벤트의 설명·증거·대응 추천
3. **Async SOC triage**: 거래를 기다리게 하지 않고 캠페인·세션 단위로
   공격 패턴을 요약하고 analyst queue에 전달

고위험 거래 승인이나 irreversible action은 LLM이 직접 수행하지 않는다.
LLM 장애 시 rules+ML과 human approval 정책으로 되돌아간다.

## 공격자가 장기간 수집하는 상황의 synthetic 시나리오

실제 사이트를 공격하는 대신 다음 행동을 schema-bound mock action으로
생성한다.

- low-and-slow API object enumeration
- device/session/country 변경을 섞은 credential misuse
- challenge 관찰 후 endpoint·field·amount 변이
- approval path 변경 후 funds movement
- transaction splitting과 payee discovery
- prompt-injection text가 포함된 untrusted event
- 기존 scenario에 없던 holdout sequence

각 campaign에는 무엇을 관찰했는지, 다음 action을 선택한 이유, 방어 판단,
mock 실행 결과, weakness 검증 여부를 연결해 기록한다.

## 외부 또는 “미사용 승인 사이트”에 대한 범위

본 프로젝트에서는 실제 금융 사이트, 공용 IP, 제3자 서비스, 실제 계정·
password·token을 대상으로 테스트하지 않는다. “미사용” 또는 구두 승인은
실험의 안전성과 재현성을 보장하지 않으며, 외부 시스템의 데이터·설정·
법적 조건이 논문 결과를 오염시킬 수 있다.

대신 다음 조건의 **합성 멀티서비스 랩**을 사용한다.

- Docker internal network 또는 loopback만 사용
- synthetic users, payees, balances, MFA codes, sessions, tokens
- auth service, API gateway, account service, payee/transfer service,
  approval service, audit/SOC collector를 별도 mock service로 구성
- 외부 egress 차단과 loopback target guard 유지
- 모든 요청은 `event-v1`/`attack-action-v1`로 기록
- 서비스별 trace ID와 campaign ID를 공통 correlation key로 사용
- 테스트 종료 후 컨테이너·합성 인증 자료 폐기

구현된 topology는 `src/finsec/mock_lab/topology.py`와 각 run의
`service_topology.json`에 기록한다. Docker Compose의 `synthetic-*` 노드는
health/metadata 전용 내부 노드이며, 실제 action 실행은 deterministic
mock runner가 담당한다. 이 분리는 현재 재현성을 유지하면서 향후 서비스별
컨테이너 네트워크 지연·장애 ablation을 추가할 수 있게 한다.

이 구조로 gateway·auth service·transaction decision point·async SOC 중
어느 위치가 탐지 지연과 정상 마찰의 균형이 좋은지 비교할 수 있다.

## 공개 데이터와 통계 보고

외부 검증은 `scripts/validate_public_dataset.py`로 다운로드하지 않은
로컬 파일에만 적용한다. source ID, license/terms, input SHA-256과
시간순 train/validation/test split, validation threshold와 PR-AUC·MCC·
calibration 지표를 기록하며, public-data 결과를 synthetic 결과와
합치지 않는다. raw public file은 Git에 넣지 않고 provenance manifest만
버전 관리한다. mock-lab 반복 실행은 `--seeds`를 사용하고
`summary.json`의 `confidence_intervals`에 seed-level bootstrap 95% CI를
남긴다. 시드 1개 결과는 CI가 퇴화하므로 확정적 통계 결론에 사용하지 않는다.

공개 거래 데이터는 개인정보·원시 거래 문맥·LLM prompt 실험을 대체하지
않으므로 LLM model/placement matrix는 동일한 schema-bound synthetic
campaign에서 별도로 실행한다. 모델 응답 성공률·schema acceptance·fallback·
지연을 성능 지표와 분리하며, timeout fallback만 관측된 matrix는 모델 우위
결과로 해석하지 않는다.

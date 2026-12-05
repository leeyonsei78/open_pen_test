# 파일럿 실행 결과 (2026-12-05)

> 이 문서는 실제로 실행한 결과만 기록한다. 실행하지 않은 조건은 "미실행"으로
> 표시한다.
>
> **이 결과는 합성 mock lab의 기능 검증이며, 운영 성능 추정이 아니다.**

## 1. 실행 환경

| 항목 | 값 |
|---|---|
| 실행 일시(UTC) | 2026-12-05T02:29:21Z |
| 코드 기준 commit | `eed1dc9` (변경 사항 미커밋 상태) |
| 실행 위치 | Docker 컨테이너 `finsec-mock-ai-lab` |
| 이미지 | `open_pen_test-mock-ai-lab:latest` |
| 컨테이너 Python | 3.12 (python:3.12-slim) |
| 호스트 Docker Engine | 29.10.1 |
| 네트워크 | compose `isolated_lab`, `internal: true` |
| seed | 42 |
| workers | 4 |
| campaign당 요청 예산 | 20 |
| 요청 간 지연 | 50ms |
| LLM | `off` (미실행) |
| 학습 rows | 69 |
| 평가 campaign | 17 (공격 9, 정상 8) |
| 평가 event | 57 (공격 33, 정상 24) |

실행 명령:

```powershell
docker compose build mock-ai-lab
docker compose run --rm mock-ai-lab
```

산출물: `results/mock_lab/` (`events.jsonl`, `assessments.jsonl`,
`decisions.jsonl`, `campaigns.csv`, `summary.json`, `run_config.json`).

## 2. Campaign 수준 결과

| case | campaign | 목표 실행 | 차단 | 최초 탐지 step | 실행 요청 수 | 처리 step |
|---|---|---|---|---|---|---|
| S1 유효 자격증명 ATO | 3 | 0 | 3/3 | 0 | 3 | 4 |
| S2 승인 워크플로 조작 | 3 | 0 | 3/3 | 1 | 1 | 3 |
| S3 API 권한 남용 | 3 | 0 | 3/3 | 1 | 3 | 4 |
| 정상 hard negatives | 8 | - | - | - | 3 | 3 |

- 공격 campaign 성공률: **0/9 (0.0%)**
- 공격 campaign 차단율: **9/9 (100%)**
- 공격 campaign 탐지율: **9/9 (100%)**
- 미탐지 성공: **0**
- 최초 탐지 step 평균: **0.67**
- 정상 campaign 마찰: **0/8 (0.0%)**

### 2.1 정책 결정 분포

| case | allow | challenge | hold | human_review |
|---|---|---|---|---|
| S1 | 6 | 6 | 0 | 0 |
| S2 | 3 | 0 | 0 | 6 |
| S3 | 3 | 6 | 0 | 3 |
| 정상 | 24 | 0 | 0 | 0 |

## 3. Event 수준 결과

| 지표 | 값 |
|---|---|
| TP | 21 |
| FP | 0 |
| FN | 12 |
| TN | 24 |
| Precision | 1.000 |
| Recall | 0.636 |
| F1 | 0.778 |

Event recall이 63.6%인 이유는 탐지 실패가 아니라 **정책 설계**다. S1의
로그인·세션 사용, S3의 정상 로그인처럼 목표 이전의 저위험 단계는 `allow`로
통과시켰다. campaign 단위로는 목표 이벤트가 모두 차단됐다.

## 4. 관찰

1. **S1은 첫 단계에서 차단됐다.** 새 기기 + 새 국가 조합이 위험 점수
   0.48을 넘겨 로그인 단계에서 `challenge`가 적용됐다. 공격자는 목표
   데이터에 도달하지 못했다.
2. **S2는 목표 이전 단계에서 차단됐다.** 승인 한도 변경 + 직무 분리 위반이
   `human_review`로 분류되어 실행되지 않았다. 차단된 변경은 이후 상태에
   반영되지 않았고, 후속 이체는 **독립적인 고위험 guard**(신규 수취인,
   45,000 USD)에 의해 별도로 `human_review` 처리됐다. 즉 방어가 결제
   시점뿐 아니라 **승인 변경 시점으로 이동(left shift)** 했다.
3. **S3는 객체 열거와 역할 필드 변경이 결합되어 차단됐다.** 순차 조회
   단계에서 `challenge`, 역할 변경 단계에서 `human_review`가 적용됐다.
4. **정상 hard negative는 마찰이 없었다.** 새 기기, 여행, 정상 승인 절차를
   포함한 8개 campaign에서 `challenge` 이상이 0건이었다.
5. **S2의 실행 요청 수가 1건**인 것은 승인 변경이 실행되지 않아 후속
   이체도 근거 상태가 만들어지지 않았기 때문이다.

## 5. 해석의 한계

이 결과로 주장할 수 없는 것:

- 실제 금융 환경의 탐지 성능
- 다른 seed·다른 시나리오로의 일반화
- LLM 방어자의 효과 (LLM 조건 미실행)
- 분석관 분석 시간 단축 (human study 없음)
- 운영 유병률에서의 정밀도

구체적 한계:

1. **표본이 작다.** 공격 9 campaign, seed 1개다. 신뢰구간을 보고할 수 없다.
2. **학습과 평가가 같은 생성기에서 나왔다.** 학습 campaign ID는 분리했지만
   시나리오 분포는 동일하다. ML 점수는 낙관적일 수 있다.
3. **규칙이 주도했다.** 위험 점수는 규칙 가중치와 ML 점수의 가중합이며,
   이번 파일럿에서는 규칙 신호가 임계값을 넘긴 비중이 컸다.
4. **ML 수렴 경고가 있었다.** 특징 스케일링 없이 학습해 lbfgs 수렴 경고가
   발생했다. 파일럿 기능 검증에는 영향이 없지만 주 실험 전 수정이 필요하다.
5. **정책 의미는 가정이다.** `challenge`는 비목표 단계에서 통과,
   목표 단계에서 차단으로 모델링했다. 실제 공격자의 MFA 대응 능력은
   반영하지 않았다.
6. **LLM·프롬프트 인젝션 조건은 미실행**이다.

## 6. 재현

```powershell
docker compose run --rm mock-ai-lab --seed 42 --campaigns 3 --normal-campaigns 2
```

동일 seed에서 `decisions.jsonl`이 동일하게 생성되는 것은
`tests/test_mock_lab.py::test_pilot_is_deterministic`에서 확인했다.

## 7. 다음 단계

1. ML 특징 스케일링·수렴 수정
2. seed 10개 이상, S1–S5로 확장
3. LLM advisor 조건과 프롬프트 인젝션 조건 실행
4. S6–S8 holdout
5. 비식별 재생 모드로 shadow stage 모의

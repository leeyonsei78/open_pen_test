# 검증 사다리와 실제 금융사 적용 전 경계

## 결론

이 저장소의 Docker/127.0.0.1 연구실은 실제 금융사의 대체물이 아니다.
대신 동일한 이벤트·공격 action·정책·모델·seed를 반복하는 통제된
cyber-range이며, 다음 주장을 검증하는 데 사용한다.

- rules+ML과 LLM advisor의 **효과·비용·실패·fallback** 비교
- scenario-family holdout과 unseen synthetic attack에 대한 일반화
- 시간 drift, subgroup, low-and-slow(S9)에서의 성능 변화
- model, gate, placement(inline/gated advisor/async SOC) ablation
- 고위험 action에서 human approval이 유지되는지 여부

이는 “실제 은행에서 탐지율이 보장된다” 또는 “LLM이 거래를 승인한다”는
주장이 아니다.

## 검증 계층

1. **Docker synthetic multi-service lab**
   `auth`, `api_gateway`, `account`, `payee`, `approval`, `transaction`,
   `audit_soc` 경계를 사용한다. 현재 상태ful mock API는 재현성을 위해
   runner 내부에 있지만, 모든 action에는 서비스 경계와 campaign/trace key가
   기록되고 `service_topology.json`이 생성된다. Compose의 synthetic service
   node는 health/metadata만 제공하며 외부 포트를 열지 않는다.
2. **Scenario-family holdout**
   `S1,S2,S3`를 기본 학습/calibration 그룹으로 두고 `S6,S7,S8,S9`를
   holdout/robustness로 분리한다. holdout은 `--cases`와
   `--training-cases`를 명시해 실행하며, `summary.json`의
   `holdout_breakdown`·`scenario_breakdown`을 보존한다.
3. **Drift·subgroup·low-and-slow**
   `--time-regime drifted`는 정상 활동의 시간 분포를 after-hours로
   이동시키고, `actor_role`·`country`별 결과를 별도로 기록한다. S9는
   wait 사이에 분산된 API reconnaissance와 split transfer를 포함한다.
4. **Model·gate·placement**
   `scripts/run_model_matrix.py`는 모델을, `--gate-mode all|boundary`는
   호출 정책을, `scripts/run_placement_matrix.py`는
   `inline|gated_advisor|async_soc`를 비교한다. `gated_advisor`는 LLM이
   rules+ML보다 보수적인 권고만 내리도록 merge하고, `async_soc`는 현재
   거래 결정에 LLM 결과를 반영하지 않는다. 모든 matrix는 동일 seed,
   scenario, prompt, timeout, budget, training cases를 고정한다.
5. **공개 라이선스 데이터 offline 검증**
   `scripts/validate_public_dataset.py`는 다운로드/네트워크 기능 없이,
   연구 사용 권한을 확인한 로컬 CSV만 시간순 분할해 평가한다. 외부 데이터
   결과는 synthetic 결과와 합치지 않고 별도 보고한다.
6. **반복 seed와 신뢰구간**
   `--seeds 1,2,3,4,5,...`를 사용한다. `summary.json`은 seed별 결과와
   seed-level nonparametric bootstrap 95% CI를 함께 기록한다. 시드가 1개면
   CI는 퇴화 구간으로 표시되어 확정적 통계 주장에 사용하지 않는다.

## 실행 예시

```powershell
# holdout + drift + repeated seeds, LLM 없이 안전한 구조 효과 확인
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/holdout_drift `
  --cases S6,S7,S8,S9 `
  --training-cases S1,S2,S3 `
  --bypass-cases S7_BYPASS `
  --seeds 1,2,3,4,5,6,7,8,9,10 `
  --time-regime drifted `
  --attack-modes fixed,adaptive,fuzzer

# 127.0.0.1 전용 관제 화면
python -m finsec.mock_lab.portal --results-root results
# 브라우저: http://127.0.0.1:8765

# 선택적 Docker portal
docker compose --profile portal up --build portal
```

Docker portal의 개요 화면에는 `기본 공격`, `미지 공격·low-and-slow`,
`적응형 공격 탐색` 버튼이 있다. 버튼은 외부 입력을 받지 않고 사전 정의된
합성 profile 하나만 실행하며, 한 번에 하나의 profile만 허용한다. 호스트에서
직접 실행한 Python portal은 결과 모니터링 전용이고, 버튼으로 실험을 시작하려면
Docker portal을 사용한다.

LLM matrix는 위 실행에서 `--llm-mode ollama`와 사전 설치한 로컬 모델을
명시해 별도로 수행한다. 모델이 없거나 schema/fallback이 발생하면 해당
결과를 순수 LLM 성능으로 보고하지 않는다.

## 실제 금융사 적용 전 추가 검증

실험 결과가 좋아도 다음 단계 없이는 production 도입을 승인하지 않는다.

1. 기관 보안·법무·개인정보 검토와 데이터 처리 근거 확인
2. 실제 로그의 비식별화, 보존기간, 접근권한, 키/토큰 관리 검증
3. 기관별 정상 baseline과 subgroup에 대한 shadow-mode 재검증
4. 시간 drift, peak load, 장애, timeout, model replacement, rollback 시험
5. 독립 red-team과 내부 감사가 검증한 human approval·SoD 통제
6. 고위험 거래의 rules+ML fail-safe, LLM 직접 승인 금지, dry-run 후 단계적
   canary rollout
7. 운영 중 calibration, drift monitoring, incident response, model-risk
   governance와 재현 가능한 artifact 보존

## 제한사항

- synthetic event와 mock weakness는 실제 금융사의 데이터 분포·공격자·규제
  통제를 완전히 대표하지 않는다.
- Docker service node는 배치 경계를 재현하지만 실제 네트워크 지연·메시지
  broker·고가용성·권한 시스템의 완전한 성능 검증이 아니다.
- 공개 데이터 adapter는 provider license와 data dictionary를 자동 판정하지
  않는다. 연구자는 실행 전에 법적 사용 조건을 확인해야 한다.
- seed-level bootstrap은 독립 기관·시스템 간 일반화의 CI가 아니다.
- LLM 모델별 결과는 digest, prompt, fallback, timeout, accepted schema와
  함께 해석해야 하며 단일 F1 최고값만으로 모델을 선택하지 않는다.

따라서 논문의 최종 결론은 “통제된 synthetic cyber-range에서 관찰된
효과와 운영 trade-off”로 제한하고, 실제 금융사 적용은 위 추가 검증을
통과해야 한다고 명시한다.

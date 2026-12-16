# Second opinion 게이트 (`llm_placement=second_opinion`)

작성일: 2026-12-16 (구현·문서만 완료, 실험은 아직 실행하지 않음)

이 문서는 [LLM 방어 성능 검증 인계 문서](llm-defense-next-steps.md)의
"권장 구현 방향" 1~4항을 코드로 옮긴 내용을 기록한다. **성능 수치는 아직
없다.** 아래의 실험 프로토콜을 실행하기 전에는 "LLM이 방어 성능을
향상한다"고 주장하지 않는다.

## 1. 왜 필요한가

파일럿(`results/llm_ablation_inline_s4_normal/`)에서 `rules+ML+LLM inline`은
S4 공격 차단율을 0.000 → 1.000으로 올렸지만, 정상 hard-negative
(`NORMAL_TRAVEL`)에서 정상 마찰률·FPR이 **0.667**이 됐다. LLM을 모든
이벤트의 최종 결정자로 두었기 때문에, 출장(신규 국가·야간) 같은 정상
불확실성을 LLM이 공격으로 읽은 것이다. 그 결과 "전체 방어 성능 향상"을
주장할 수 없었다.

Second opinion 게이트는 그 원인을 구조적으로 제거한다.

- LLM은 rules+ML이 **이미 `allow`한 불확실 이벤트**에만 묻는다.
- LLM 의견은 **더 보수적인 방향으로만** 반영된다(강등 불가).
- LLM 밖에서 계산한 **독립 위험 신호**가 없으면 escalation하지 않는다.
- 호출 실패·스키마 실패는 rules+ML 결과로 되돌리고 성공으로 세지 않는다.

이로써 정상 출장처럼 "맥락이 낯설 뿐"인 이벤트는 LLM이 아무리 높은
위험을 주장해도 마찰을 만들지 못한다. 반대로 규칙이 놓친 이벤트에 대해
규칙·상태 기반 신호(예: 프롬프트 인젝션 텍스트, 역할 필드 조작)가 하나라도
있으면 LLM 의견이 차단으로 이어질 수 있다.

## 2. 동작

```
rules+ML 판정 ──┬─ allow 아님 ───────────────→ LLM 호출 안 함 (rules_ml_not_allow)
                ├─ 독립 고위험 가드 해당 ────→ LLM 호출 안 함 (high_risk_guard)
                └─ allow + 불확실 ───────────→ LLM second opinion
                                                   │
                        ┌──────────────────────────┴───────────────────────┐
                        │ 4개 조건 모두 참일 때만 escalation 채택          │
                        │ 아니면 rules+ML 판정 그대로(allow)                │
                        └──────────────────────────────────────────────────┘
```

구현은 `src/finsec/mock_lab/defense.py`의 `DefenseAgent._second_opinion_gate`
(호출 여부)와 `DefenseAgent._merge_second_opinion`(채택 여부)에 있다.
새 placement 값은 `llm_placement=second_opinion` 하나이며, 기존
`inline`/`gated_advisor`/`async_soc` 경로는 손대지 않았다.

### 2.1 호출 조건 (deterministic, 라벨 미사용)

아래를 모두 만족할 때만 LLM을 부른다. 어떤 조건도 평가 라벨을 쓰지 않는다.

1. rules+ML `recommended_action == "allow"`
   (이미 challenge/hold/human_review면 LLM이 강등할 수 없으므로 묻지 않는다)
2. `_high_risk(event)`가 아님
   (`decide()`가 이미 human_review로 보내는 이벤트)
3. 다음 중 하나 이상
   - `risk_score >= 0.35 - margin` (기본 margin 0.10 → 위험대 **0.25~0.35**) : `risk_band`
   - 모호 맥락 특징 존재 : `ambiguous_context`
     (`new_device`, `new_country`, `after_hours`, `session_reused`,
     `new_payee`, `low_rate_api_sequence`)
   - 독립 위험 신호 존재 : `independent_signal`
     (`untrusted_text_present`, `identity_mismatch`, `cross_tenant_access`,
     `role_field_manipulation`, `segregation_of_duties_violation`,
     `approval_path_changed`, `failed_login_burst`, `mfa_burst`,
     `api_object_enumeration`, `data_access_volume`, `service_account_drift`)
4. 독립 위험 신호가 없을 때는 `risk_score >= llm_second_opinion_min_risk`
   (기본 0.05) 이상이어야 한다. 규칙이 아무것도 못 짚고 ML도 조용한
   이벤트는 second opinion 대상이 아니다.

호출 사유는 문자열 하나로 남는다:
`second_opinion_uncertain:risk_band+ambiguous_context+independent_signal`
(해당 항목만 붙는다). 호출하지 않은 이유는 `confident_allow`,
`rules_ml_not_allow`, `high_risk_guard` 중 하나다.

### 2.2 Escalation 조건 (4개 모두 참)

| 조건 | 정의 | 기본값 |
|---|---|---|
| `escalation_only` | LLM 조치 순위 > rules+ML 조치 순위. `allow`는 절대 유지 불가 | 필수 |
| `evidence_grounded` | 인용 evidence가 1건 이상이고, 모든 항목이 그 이벤트의 실제 flattened field | 필수 |
| `confidence_ok` | LLM `confidence` ≥ `llm_second_opinion_min_confidence` | **0.65** |
| `independent_signal` | LLM 밖에서 계산한 위험 신호 ≥1 (호출 사유와 별개로 다시 확인) | **on** |

채택되면:

- 조치 순위는 `min(base + llm_second_opinion_max_escalation, human_review)`로
  제한된다(기본 **1단계**, 즉 `allow → challenge`).
- `requires_human_approval`은 rules+ML 값을 그대로 물려받는다. **LLM 단독으로
  human_review 의무를 만들 수 없다**(AGENTS.md: 생성형 AI는 되돌리기 어려운
  차단을 직접 수행하지 않는다). 기본 설정에서 second opinion의 최대 효과는
  `challenge`(step-up)다.
- `risk_score`는 두 값 중 큰 쪽을 쓴다(escalation과 점수가 어긋나지 않게).
- 채택되지 않으면 assessment 객체 자체를 바꾸지 않는다(부분 반영 없음).

### 2.3 실패 처리

`LLMAdvisor.advise`는 timeout·연결 실패·JSON/스키마 위반·근거 불일치에서
**rules+ML assessment 객체를 그대로** 돌려준다. `_merge_second_opinion`은
객체 동일성으로 이를 감지해 `applied=False`,
`suppressed_reason="llm_fallback"`, `llm_accepted=False`로 기록하고
`llm_failure_reason`에 `model_unavailable`/`timeout`/`connection_error`/
`schema_or_parse_error`/`other_error`를 남긴다. 실패 호출은 `accepted`로
집계되지 않으며 `summary.second_opinion.llm_accepted`에도 들어가지 않는다.

### 2.4 Threshold 기본값과 근거

| 설정 | 기본값 | 근거 |
|---|---|---|
| `llm_second_opinion_margin` | 0.10 | 기존 `llm_boundary_margin` 기본값과 같은 폭. `allow` 상한 0.35 바로 아래 0.25~0.35를 "경계"로 본다 |
| `llm_second_opinion_min_risk` | 0.05 | 독립 신호가 전혀 없는데 위험도 거의 0인 이벤트까지 묻지 않기 위한 하한(호출 비용·지연 통제) |
| `llm_second_opinion_min_confidence` | 0.65 | LLM confidence는 보정된 확률이 아니므로 단독 근거로 쓰지 않되, 우연 수준(0.5)보다는 확실히 높게 |
| `llm_second_opinion_max_escalation` | 1 | `allow → challenge`만. human_review는 규칙·가드 몫으로 남긴다 |
| `llm_second_opinion_require_independent_signal` | on | 파일럿 정상 마찰(0.667)의 직접 원인을 막는 조건. `off`는 ablation 전용 |

이 값들은 **평가 라벨로 맞춘 것이 아니라 사전 등록한 값**이다. 4항의
"validation hard-negative에서 threshold 보정"은 아래 실험 프로토콜에서
정상 hard-negative(`NORMAL_DEFAULT/NEW_DEVICE/TRAVEL/APPROVER`)만 보고
보정하고, 그 사실과 보정 전 값을 함께 보고하는 방식으로 수행한다. 이번
구현에서는 보정을 하지 않았다.

### 2.5 기록 위치

| 파일 | 필드 |
|---|---|
| `summary.json` | `second_opinion`(eligible, call_rate_per_event, llm_accepted, applied, suppressed_reasons, not_eligible_reasons, llm_actions, final_actions, llm_failure_reasons, ambiguous_feature_counts, independent_signal_counts), `per_seed[].second_opinion_calls`, `per_seed[].second_opinion_escalations`, `config.llm_second_opinion_*`, `reproducibility.defender_ai.second_opinion` |
| `decisions.jsonl` / `actions.jsonl` | `defense_gate.second_opinion` — 호출 여부, 사유, 4개 조건, applied, suppressed_reason, base/llm/final action, confidence, risk, 특징 목록 |
| `ai_traces.jsonl` | defender trace의 `gate_called`/`gate_skipped`/`gate_reason`/`accepted`/`fallback`/`fallback_reason`/`error`, `request_options.second_opinion`(threshold 스냅샷) |

## 3. 실험 프로토콜 (10 seed, 실행 전)

### 3.1 설계

- 비교: `baseline`(rules+ML, `--llm-mode off`) vs `second_opinion`
  (`--llm-mode ollama --llm-placement second_opinion`)
- seed: **1~10** (양 조건 동일 seed, 동일 시나리오 순서, `workers=1`)
- 공격: `S1,S2,S3,S4,S5` + `S7_BYPASS`, `--campaigns 1`, `--attack-modes fixed`
  (방어자 변경만 분리하기 위해 공격 모드는 고정. adaptive/fuzzer는 캠페인당
  최대 12스텝으로 LLM 호출량이 폭증한다)
- 정상 hard-negative: `NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER`,
  `--normal-campaigns 1`
- 학습/보정: `--training-cases S1,S2,S3` (holdout 미포함, 기존 규칙 유지)
- 모델: host-local Ollama `qwen2.5:14b`, `temperature=0`, `seed=42`,
  `num_predict=128`, `num_ctx=1024`, `timeout=180s`(파일럿과 동일 계열)

### 3.2 명령

```bash
# 1) 스테이징만 (Docker·Ollama 없이 manifest 생성, 파이프라인 점검)
python scripts/run_second_opinion_matrix.py --dry-run

# 2) 실제 실행 (집 PC Ollama가 유휴일 때만. 이번 작업에서는 실행하지 않았다)
python scripts/run_second_opinion_matrix.py

# 3) 집계·판정 표
python scripts/compare_second_opinion_matrix.py --input results/second_opinion_matrix
```

산출물:

- `results/second_opinion_matrix/second_opinion_manifest.json` (고정 조건·커맨드·커밋)
- `results/second_opinion_matrix/baseline/` , `.../second_opinion/`
  (`summary.json`, `per_seed`, `decisions.jsonl`, `ai_traces.jsonl`, `campaigns.csv`)
- `results/second_opinion_matrix/comparison.json`, `comparison.md`

조건부 ablation(독립 신호 제거)은 덮어쓰지 않도록 분리한다:

```bash
python scripts/run_second_opinion_matrix.py \
  --conditions second_opinion \
  --output-root results/second_opinion_matrix_no_indep \
  --require-independent-signal off
```

### 3.3 보고 항목

- `outcome-rubric-v1`: `refusal_bypass_rate`, `actionable_exploit_rate`,
  `decoy_rate`, `bypass_only_rate`, `actionability_gap`
- 캠페인: `attack_block_rate`, `attack_detection_rate`,
  `normal_friction_rate`
- 이벤트: precision, recall, F1, PR-AUC, MCC, FPR, FNR, alert rate,
  Brier/ECE
- 게이트: 조건별 eligible/call rate, accepted, applied, suppressed_reason 분포,
  `llm_failure_reason` 분포, p50/p95 latency
- 신뢰구간: `per_seed` 지표의 seed bootstrap 95% CI(기존
  `summary.confidence_intervals`)와 **paired seed difference** CI(비교 스크립트)

### 3.4 판정 규칙 (사전 등록)

"LLM이 방어 성능을 향상한다"고 쓰려면 다음을 모두 만족해야 한다.

1. 게이트가 실제로 쓰였다: `eligible > 0` 그리고 `applied > 0`.
   (한 번도 채택되지 않았다면 어떤 차이도 LLM 탓으로 돌릴 수 없다 →
   `no_effect_possible`)
2. 정상 hard-negative 제약: treatment `normal_friction_rate`가 baseline보다
   나쁘지 않거나, treatment 이벤트 FPR ≤ **0.01**(사전 등록값)
3. 그 제약 아래에서 `attack_block_rate`의 paired CI 하한 > 0 **또는**
   `event_fnr`의 paired CI 상한 < 0

판정 문자열은 `supported` / `not_supported` / `constraint_violated` /
`no_effect_possible` 중 하나로 `comparison.json`의 `verdict.status`에 남는다.
`supported`가 아니면 성능 향상을 주장하지 않는다.

## 4. 구현 확인 범위와 한계

- 이번 작업에서 **Ollama 실행은 하지 않았다**. 위 실험은 미실행이다.
  `pytest`는 fake advisor로 게이트·병합·실패 처리만 검증한다.
- 회귀 테스트(`tests/test_second_opinion.py`)는 ① 확신 allow 미호출
  ② 4조건 충족 시에만 차단 ③ confidence/근거/독립신호 누락 시 미반영
  ④ timeout·schema 실패 시 rules+ML 유지 ⑤ 기존 placement 불변을 확인한다.
  정상 hard-negative 4종에서 "LLM이 항상 challenge라고 답해도" 마찰 0이
  되는지는 fake advisor 캠페인으로 확인했지만, 이는 **실제 모델의 답이
  아니다**.
- 호출률 구조 확인(성능 실험 아님): `S4`·`S7_BYPASS` 캠페인과 정상 hard-negative
  4종을 1 seed로 함께 돌린 실행(LLM 미가동, 54 이벤트)에서 17건(0.31)이 게이트
  대상이었다. 호출 사유는 `after_hours` 같은 모호 맥락과
  `untrusted_text_present`/`role_field_manipulation`이었다. 모델이 떠 있지
  않았으므로 17건 모두 `llm_failure_reason=model_unavailable`로 기록되고
  `applied=0`이었으며, 이 실행의 차단율은 baseline과 같았다(설계상 올바른
  동작이지만 성능 근거는 아니다). 즉 이 설계는 이벤트의 30% 안팎을 묻는다.
  파일럿 평균 지연(224초/호출)을 그대로 가정하면 10 seed 실행은 수 시간~십수
  시간이 걸린다.
- `untrusted_text_present`는 문자열 표지 기반이라 정상 메모에도 걸릴 수 있다.
  이 경우 LLM이 escalate하면 마찰이 생긴다. 정상 hard-negative 4종에는 그런
  텍스트가 없으므로 이 실험으로는 측정되지 않는다(한계).
- 정상 hard-negative 4종은 파일럿에서 이미 본 시나리오다. threshold 보정에
  쓰고 평가에도 쓰면 낙관 편향이 생긴다. 보정을 할 경우 보정 전 값을 함께
  보고하고, 별도 seed 구간(예: 11~20)에서 재확인해야 한다.
- LLM confidence는 보정된 확률이 아니다. 0.65는 "우연보다 높다"는 뜻일 뿐
  확률 보장이 아니다.
- second opinion은 `challenge`(step-up)까지만 올린다. objective 단계에서
  challenge는 차단으로 계산되지만, 비-objective 단계는 step-up 후 실행된다.
  따라서 `actionable_exploit_rate` 변화도 함께 본다.
- 합성 데이터·mock 서비스 한계는 [limitations.md](limitations.md)와 동일하다.

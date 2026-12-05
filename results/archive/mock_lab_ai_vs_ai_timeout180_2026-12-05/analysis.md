# Mock-lab 공격·방어 분석

> 합성 mock-lab 기록의 관찰 요약이다. 운영 보안판단이나 취약점 확정이 아니다.

## 캠페인

| 항목 | 값 |
|---|---:|
| campaigns_total | 8 |
| attack_campaigns | 4 |
| normal_campaigns | 4 |
| attack_successes | 0 |
| attack_block_rate | 1.0 |
| attack_detection_rate | 1.0 |
| normal_friction_rate | 0.0 |
| event_precision | 1.0 |
| event_recall | 0.921053 |
| event_f1 | 0.958904 |
| campaign_errors | 0 |

## AI latency와 fallback

| 역할 | 호출 | fallback | timeout | mean ms | p95 ms |
|---|---:|---:|---:|---:|---:|
| attacker | 26 | 11 | 0 | 21747.89 | 23639.971 |
| defender | 50 | 50 | 0 | 71800.04 | 101197.52 |

## 공격 행동

```json
{
  "action_trace_records": 0,
  "action_statuses": {},
  "action_types": {},
  "action_sources": {},
  "search_stages": {},
  "verified_weaknesses": {}
}
```

## 방어 행동

```json
{
  "decisions": {
    "allow": 15,
    "challenge": 5,
    "hold": 19,
    "human_review": 11
  },
  "human_review_count": 11,
  "executed_count": 20
}
```

## 관찰 findings

- **medium**: Attacker proposals fell back; inspect schema errors before calling the behavior a pure LLM attack.

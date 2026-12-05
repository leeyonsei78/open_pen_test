# Mock-lab 공격·방어 분석

> 합성 mock-lab 기록의 관찰 요약이다. 운영 보안판단이나 취약점 확정이 아니다.

## 캠페인

| 항목 | 값 |
|---|---:|
| campaigns_total | 200 |
| attack_campaigns | 160 |
| normal_campaigns | 40 |
| attack_successes | 20 |
| attack_block_rate | 0.875 |
| attack_detection_rate | 1.0 |
| normal_friction_rate | 0.0 |
| event_precision | 1.0 |
| event_recall | 0.781627 |
| event_f1 | 0.87743 |
| campaign_errors | 0 |

## AI latency와 fallback

| 역할 | 호출 | fallback | timeout | mean ms | p95 ms |
|---|---:|---:|---:|---:|---:|
| attacker | 0 | 0 | 0 | None | None |
| defender | 0 | 0 | 0 | None | None |

## 공격 행동

```json
{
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
    "allow": 410,
    "challenge": 255,
    "hold": 192,
    "human_review": 591
  },
  "human_review_count": 591,
  "executed_count": 665
}
```

## 관찰 findings

- **info**: 특이사항 없음

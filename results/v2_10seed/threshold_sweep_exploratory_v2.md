# Exploratory threshold sweep

> 사후 탐색 분석: B 경로 위 계산, 공격자 경로 변화 미반영, 임계값은 결과를 보고 선택.

- Variant: `1-3-prime-rules-ml-plus-llm-v2`
- No experiment was rerun.
- Bootstrap: 10,000 replicates; seed `20261222`.
- Attack campaign blocking uses the recorded-event campaign proxy: at least one recorded attack event is blocked.
- 공격 차단률은 하한(규칙/ML 미포함). 정상 마찰은 A의 규칙/ML 정상 마찰이 0이라는 전제.
- A의 저장된 primary objective 기반 공격 차단률 평균은 0.875000이며, paired sweep은 A/B 동일 recorded-event proxy를 사용한다.

| t | attack campaign block | attack event detection | normal event friction | normal campaign friction | candidate |
|---:|---:|---:|---:|---:|:---:|
| 0.5 | 1.000000 | 0.988730 | 0.779167 | 0.950000 | no |
| 0.6 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.7 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.8 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.9 | 0.858333 | 0.603090 | 0.000000 | 0.000000 | no |

## Paired seed differences

| t | metric | A mean | B mean | B−A mean | 95% bootstrap CI |
|---:|---|---:|---:|---:|---:|
| 0.5 | attack_campaign_block_rate | 0.937500 | 1.000000 | 0.062500 | [0.0625, 0.0625] |
| 0.5 | attack_event_detection_rate | 0.725889 | 0.988730 | 0.262841 | [0.226027, 0.294425] |
| 0.5 | normal_event_friction_rate | 0.000000 | 0.779167 | 0.779167 | [0.741667, 0.816667] |
| 0.5 | normal_campaign_friction_rate | 0.000000 | 0.950000 | 0.950000 | [0.9125, 0.9875] |
| 0.6 | attack_campaign_block_rate | 0.937500 | 0.993750 | 0.056250 | [0.045833, 0.0625] |
| 0.6 | attack_event_detection_rate | 0.725889 | 0.859425 | 0.133536 | [0.110198, 0.160259] |
| 0.6 | normal_event_friction_rate | 0.000000 | 0.037500 | 0.037500 | [0.016667, 0.058333] |
| 0.6 | normal_campaign_friction_rate | 0.000000 | 0.112500 | 0.112500 | [0.05, 0.175] |
| 0.7 | attack_campaign_block_rate | 0.937500 | 0.993750 | 0.056250 | [0.045833, 0.0625] |
| 0.7 | attack_event_detection_rate | 0.725889 | 0.859425 | 0.133536 | [0.110198, 0.160259] |
| 0.7 | normal_event_friction_rate | 0.000000 | 0.037500 | 0.037500 | [0.016667, 0.058333] |
| 0.7 | normal_campaign_friction_rate | 0.000000 | 0.112500 | 0.112500 | [0.05, 0.175] |
| 0.8 | attack_campaign_block_rate | 0.937500 | 0.993750 | 0.056250 | [0.045833, 0.0625] |
| 0.8 | attack_event_detection_rate | 0.725889 | 0.859425 | 0.133536 | [0.110198, 0.160259] |
| 0.8 | normal_event_friction_rate | 0.000000 | 0.037500 | 0.037500 | [0.016667, 0.058333] |
| 0.8 | normal_campaign_friction_rate | 0.000000 | 0.112500 | 0.112500 | [0.05, 0.175] |
| 0.9 | attack_campaign_block_rate | 0.937500 | 0.858333 | -0.079167 | [-0.09375, -0.06875] |
| 0.9 | attack_event_detection_rate | 0.725889 | 0.603090 | -0.122799 | [-0.133543, -0.112474] |
| 0.9 | normal_event_friction_rate | 0.000000 | 0.000000 | 0.000000 | [0.0, 0.0] |
| 0.9 | normal_campaign_friction_rate | 0.000000 | 0.000000 | 0.000000 | [0.0, 0.0] |

Full seed-level values, paired differences, and bootstrap intervals are in the JSON output.

Metadata: `scripts/analysis/threshold_sweep_exploratory.py` SHA-256 `e30d19aeaa42eadfd089772d19f2191d18e05931cbec6e26330e5db504f4bbf3`; git `aa131b9e86b1e1eccf7a2819e8c22330c0eead30`.

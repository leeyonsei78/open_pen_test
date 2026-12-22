# Exploratory threshold sweep

> 사후 탐색 분석: B 경로 위 계산, 공격자 경로 변화 미반영, 임계값은 결과를 보고 선택.

- Variant: `1-3-prime-rules-ml-plus-llm`
- No experiment was rerun.
- Bootstrap: 10,000 replicates; seed `20261222`.
- Attack campaign blocking is evaluated at the recorded objective-index event.
- 공격 차단률은 하한(규칙/ML 미포함). 정상 마찰은 A의 규칙/ML 정상 마찰이 0이라는 전제.

| t | attack campaign block | attack event detection | normal event friction | normal campaign friction | candidate |
|---:|---:|---:|---:|---:|:---:|
| 0.5 | 1.000000 | 0.988730 | 0.779167 | 0.950000 | no |
| 0.6 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.7 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.8 | 0.993750 | 0.859425 | 0.037500 | 0.112500 | yes |
| 0.9 | 0.858333 | 0.603090 | 0.000000 | 0.000000 | no |

Full seed-level values, paired differences, and bootstrap intervals are in the JSON output.

Metadata: `scripts/analysis/threshold_sweep_exploratory.py` SHA-256 `7e1c00ebfe22b2673688e0da2d00ab05c43dc5d5dabb0c096ac22310a865d7c7`; git `aa131b9e86b1e1eccf7a2819e8c22330c0eead30`.

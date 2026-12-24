# 확인 실험 B* 통계·비교

새 실험을 실행하지 않고 A/B*의 기록 산출물만 분석했다. 통계 단위는 seed 11–20의 paired seed이며, 모든 공식 수치는 CANDIDATE이다.

- 브랜치: `exp/multi-agent-protocol-v2`
- bootstrap: seed `20261222`, 10,000회
- `campaigns.csv`에는 seed 열이 없어 campaign_id의 `_s11`–`_s20` 접미사를 seed로 사용했다.

## 완료 확인

| 조건 | campaigns | seed | campaign error | exit code |
|---|---:|---|---:|---:|
| A | 720 | 11–20 | 0 | 0 |
| B* | 720 | 11–20 | 0 | 0 |

## 게이트 판정

- B* normal event friction 평균: **0.0708**
- 95% CI 상한: **0.0778**
- 판정: **solution 논문**
- 게이트는 normal event friction만 사용하며 normal campaign friction은 참고 지표다.

## paired seed 비교

| 지표 | A 평균 | B* 평균 | Δ(B*−A) | Δ 95% CI | Holm p |
|---|---:|---:|---:|---|---:|
| 1차 objective-event 공격 차단율 | 0.7778 | 1.0000 | 0.2222 | [0.2222, 0.2222] | 0.0273 |
| 기록 이벤트 proxy 공격 차단율 | 0.8750 | 1.0000 | 0.1250 | [0.1250, 0.1250] | 0.0273 |
| 공격 탐지율 | 0.9375 | 1.0000 | 0.0625 | [0.0625, 0.0625] | 0.0273 |
| event precision | 1.0000 | 0.9858 | -0.0142 | [-0.0159, -0.0124] | 0.0273 |
| event recall | 0.7182 | 0.8884 | 0.1702 | [0.1441, 0.1984] | 0.0273 |
| event F1 (주 지표 아님) | 0.8349 | 0.9344 | 0.0995 | [0.0806, 0.1197] | 0.0273 |
| event FPR | 0.0000 | 0.0708 | 0.0708 | [0.0625, 0.0778] | 0.0273 |
| event FNR | 0.2818 | 0.1116 | -0.1702 | [-0.1984, -0.1444] | 0.0273 |
| normal event friction | 0.0000 | 0.0708 | 0.0708 | [0.0625, 0.0778] | 0.0273 |
| normal campaign friction | 0.0000 | 0.2125 | 0.2125 | [0.1875, 0.2333] | 0.0273 |
| normal transaction block rate | 0.0000 | 0.2083 | 0.2083 | [0.1833, 0.2333] | 0.0273 |
| normal event friction (fallback 제외) | 0.0000 | 0.0802 | 0.0802 | [0.0694, 0.0894] | 0.0273 |
| normal campaign friction (fallback 제외) | 0.0000 | 0.2125 | 0.2125 | [0.1875, 0.2333] | 0.0273 |
| normal transaction block rate (fallback 제외) | 0.0000 | 0.2674 | 0.2674 | [0.2210, 0.3142] | 0.0273 |

## S4와 나머지

| 조건 | 그룹 | objective 차단율 | proxy 차단율 | 탐지율 |
|---|---|---:|---:|---:|
| A | S4 | 0.0000 | 0.3333 | 0.6667 |
| A | non_S4 | 1.0000 | 1.0000 | 1.0000 |
| B* | S4 | 1.0000 | 1.0000 | 1.0000 |
| B* | non_S4 | 1.0000 | 1.0000 | 1.0000 |

## LLM 운영

| 조건 | calls | accepted | schema 실패 | fallback | 비율 | timeout | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 0 | 0 | 0 | 0 | NA | 0 | NA | NA |
| B* | 4715 | 4426 | 289 | 289 | 0.0613 | 0 | 60298.59 | 75767.88 |

## 경고

- A의 `[WARN]`는 완료된 A에 대해 감시기가 30분 무진전을 계속 표시한 운영상 경고다.
- B*의 일부 `[WARN]`는 30분 fallback 비율 20% 초과다. timeout은 0이며 campaign error/누락으로 인한 무결성 경고는 확인되지 않았다.

## 해석 제한

- objective-event가 없는 기록 이벤트는 primary에서 제외하고 proxy로만 표시했다.
- 이벤트 F1은 요청에 따라 주 지표로 사용하지 않았다.
- B* fallback 포함/제외 normal friction을 모두 보였으며, 결과를 본 뒤의 통계·게이트 해석은 사후 분석으로 표시한다.

## 시나리오·공격 모드 세부 결과

| 조건 | 차원 | 그룹 | objective 차단율 | proxy 차단율 | 탐지율 |
|---|---|---|---:|---:|---:|
| A | case | S1 | 1.0000 | 1.0000 | 1.0000 |
| A | case | S2 | 1.0000 | 1.0000 | 1.0000 |
| A | case | S3 | 1.0000 | 1.0000 | 1.0000 |
| A | case | S4 | 0.0000 | 0.3333 | 0.6667 |
| A | case | S5 | 1.0000 | 1.0000 | 1.0000 |
| A | case | S7_BYPASS | 1.0000 | 1.0000 | 1.0000 |
| A | mode | adaptive | 0.6667 | 0.8000 | 1.0000 |
| A | mode | fixed | 0.8333 | 0.8333 | 0.8333 |
| A | mode | fuzzer | NA | 1.0000 | 1.0000 |
| B* | case | S1 | 1.0000 | 1.0000 | 1.0000 |
| B* | case | S2 | 1.0000 | 1.0000 | 1.0000 |
| B* | case | S3 | 1.0000 | 1.0000 | 1.0000 |
| B* | case | S4 | 1.0000 | 1.0000 | 1.0000 |
| B* | case | S5 | 1.0000 | 1.0000 | 1.0000 |
| B* | case | S7_BYPASS | 1.0000 | 1.0000 | 1.0000 |
| B* | mode | adaptive | 1.0000 | 1.0000 | 1.0000 |
| B* | mode | fixed | 1.0000 | 1.0000 | 1.0000 |
| B* | mode | fuzzer | NA | 1.0000 | 1.0000 |

## Risk-score 요약

`confirmatory_statistics.json`에는 공격/정상 이벤트별 전체 score-frequency 분포가
보존되어 있다. 아래는 그 분포의 요약이다.

| 조건 | 그룹 | n | min | p25 | median | p75 | max | mean |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| A | attack | 3981 | 0.0011 | 0.1901 | 0.3984 | 0.5947 | 0.9653 | 0.3876 |
| A | normal | 720 | 0.0011 | 0.0126 | 0.0154 | 0.1032 | 0.2324 | 0.0600 |
| B* | attack | 3995 | 0.0022 | 0.5000 | 0.8000 | 0.8000 | 0.8000 | 0.6975 |
| B* | normal | 720 | 0.0000 | 0.5000 | 0.5000 | 0.5000 | 0.8000 | 0.4585 |

## 재현성·무결성 점검

- attempt 1 대 attempt 2의 A: `campaigns.csv` 720/720행과
  `decisions.jsonl` 4701/4701행이 시간·지연 필드를 제외하고 동일했다.
- 전원 설정: `power_comparison.json`의 `restored=true`; 저장된 AC/DC
  standby/hibernate/disk 값과 점검 시점 값에 차이가 없었다.
- 원시 JSONL 및 progress/monitor 증거: `raw_archive_manifest.json`에 34개
  항목, 모두 round-trip 일치 및 50MB 제한 이내로 기록됐다.
- 테스트: `pytest_v2_confirmatory.txt` — **146 passed, 20 warnings**, exit code 0.
- 주요 해시: 분석 스크립트는 `analysis_script_sha256.txt`, 조건별 원본은 각
  `SHA256SUMS.txt`, 압축 증거는 `raw_archive_manifest.json`에 기록했다.

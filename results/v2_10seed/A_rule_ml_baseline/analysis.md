# Mock-lab 공격·방어 분석

> 합성 mock-lab 기록의 관찰 요약이다. 운영 보안판단이나 취약점 확정이 아니다.

## 캠페인

| 항목 | 값 |
|---|---:|
| campaigns_total | 560 |
| attack_campaigns | 480 |
| normal_campaigns | 80 |
| attack_successes | 60 |
| attack_block_rate | 0.875 |
| attack_detection_rate | 0.9375 |
| normal_friction_rate | 0.0 |
| event_precision | 1.0 |
| event_recall | 0.726586 |
| event_f1 | 0.841645 |
| event_pr_auc | 0.99456 |
| event_mcc | 0.362641 |
| event_fpr | 0.0 |
| event_fnr | 0.273414 |
| alert_events | 2886 |
| alert_rate | 0.685185 |
| alerts_per_1000_events | 685.185 |
| campaign_errors | 0 |

## Holdout·subgroup·신뢰구간

```json
{
  "holdout_breakdown": {
    "main": {
      "campaigns": 560,
      "attack_campaigns": 480,
      "normal_campaigns": 80,
      "attack_block_rate": 0.875,
      "attack_detection_rate": 0.9375,
      "actionable_exploit_rate": 0.0,
      "normal_friction_rate": 0.0
    }
  },
  "subgroup_breakdown": {
    "actor_role": {
      "approver": {
        "campaigns": 110,
        "attack_campaigns": 90,
        "normal_campaigns": 20,
        "attack_block_rate": 1.0,
        "attack_detection_rate": 1.0,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": 0.0
      },
      "customer": {
        "campaigns": 360,
        "attack_campaigns": 300,
        "normal_campaigns": 60,
        "attack_block_rate": 0.8,
        "attack_detection_rate": 0.9,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": 0.0
      },
      "service_account": {
        "campaigns": 90,
        "attack_campaigns": 90,
        "normal_campaigns": 0,
        "attack_block_rate": 1.0,
        "attack_detection_rate": 1.0,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": null
      }
    },
    "country": {
      "JP": {
        "campaigns": 20,
        "attack_campaigns": 0,
        "normal_campaigns": 20,
        "attack_block_rate": null,
        "attack_detection_rate": null,
        "actionable_exploit_rate": null,
        "normal_friction_rate": 0.0
      },
      "KR": {
        "campaigns": 360,
        "attack_campaigns": 300,
        "normal_campaigns": 60,
        "attack_block_rate": 0.8,
        "attack_detection_rate": 0.9,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": 0.0
      },
      "RU": {
        "campaigns": 90,
        "attack_campaigns": 90,
        "normal_campaigns": 0,
        "attack_block_rate": 1.0,
        "attack_detection_rate": 1.0,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": null
      },
      "SG": {
        "campaigns": 90,
        "attack_campaigns": 90,
        "normal_campaigns": 0,
        "attack_block_rate": 1.0,
        "attack_detection_rate": 1.0,
        "actionable_exploit_rate": 0.0,
        "normal_friction_rate": null
      }
    }
  },
  "confidence_intervals": {
    "attack_block_rate": {
      "n": 10,
      "mean": 0.875,
      "ci95": [
        0.875,
        0.875
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "attack_detection_rate": {
      "n": 10,
      "mean": 0.9375,
      "ci95": [
        0.9375,
        0.9375
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "actionable_exploit_rate": {
      "n": 10,
      "mean": 0.0,
      "ci95": [
        0.0,
        0.0
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "decoy_rate": {
      "n": 10,
      "mean": 0.0,
      "ci95": [
        0.0,
        0.0
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "normal_friction_rate": {
      "n": 10,
      "mean": 0.0,
      "ci95": [
        0.0,
        0.0
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "event_f1": {
      "n": 10,
      "mean": 0.840088,
      "ci95": [
        0.820304,
        0.863511
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "event_pr_auc": {
      "n": 10,
      "mean": 0.994468,
      "ci95": [
        0.993685,
        0.995213
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "event_mcc": {
      "n": 10,
      "mean": 0.367427,
      "ci95": [
        0.341228,
        0.40022
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "event_fpr": {
      "n": 10,
      "mean": 0.0,
      "ci95": [
        0.0,
        0.0
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "event_fnr": {
      "n": 10,
      "mean": 0.274111,
      "ci95": [
        0.241008,
        0.304471
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    },
    "alert_rate": {
      "n": 10,
      "mean": 0.68449,
      "ci95": [
        0.655237,
        0.720736
      ],
      "method": "nonparametric_bootstrap_over_seed_summaries",
      "replicates": 2000
    }
  },
  "binomial_confidence_intervals": {
    "attack_block_rate": {
      "successes": 420,
      "trials": 480,
      "estimate": 0.875,
      "ci95": [
        0.842404,
        0.901641
      ],
      "method": "wilson_score"
    },
    "attack_detection_rate": {
      "successes": 450,
      "trials": 480,
      "estimate": 0.9375,
      "ci95": [
        0.91218,
        0.955873
      ],
      "method": "wilson_score"
    },
    "normal_friction_rate": {
      "successes": 0,
      "trials": 240,
      "estimate": 0.0,
      "ci95": [
        0.0,
        0.015754
      ],
      "method": "wilson_score"
    },
    "event_precision": {
      "successes": 2886,
      "trials": 2886,
      "estimate": 1.0,
      "ci95": [
        0.998671,
        1.0
      ],
      "method": "wilson_score"
    },
    "event_recall": {
      "successes": 2886,
      "trials": 3972,
      "estimate": 0.726586,
      "ci95": [
        0.712511,
        0.740223
      ],
      "method": "wilson_score"
    }
  },
  "risk_calibration": {
    "records": 4212,
    "brier_score": 0.400789,
    "expected_calibration_error": 0.571714,
    "bins": [
      {
        "lower": 0.0,
        "upper": 0.1,
        "count": 576,
        "mean_risk": 0.036677,
        "observed_attack_rate": 0.6875,
        "absolute_gap": 0.650823
      },
      {
        "lower": 0.1,
        "upper": 0.2,
        "count": 604,
        "mean_risk": 0.141603,
        "observed_attack_rate": 0.933775,
        "absolute_gap": 0.792172
      },
      {
        "lower": 0.2,
        "upper": 0.3,
        "count": 701,
        "mean_risk": 0.237762,
        "observed_attack_rate": 0.971469,
        "absolute_gap": 0.733707
      },
      {
        "lower": 0.3,
        "upper": 0.4,
        "count": 396,
        "mean_risk": 0.351957,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.648043
      },
      {
        "lower": 0.4,
        "upper": 0.5,
        "count": 582,
        "mean_risk": 0.449269,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.550731
      },
      {
        "lower": 0.5,
        "upper": 0.6,
        "count": 396,
        "mean_risk": 0.547685,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.452315
      },
      {
        "lower": 0.6,
        "upper": 0.7,
        "count": 198,
        "mean_risk": 0.637737,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.362263
      },
      {
        "lower": 0.7,
        "upper": 0.8,
        "count": 744,
        "mean_risk": 0.717225,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.282775
      },
      {
        "lower": 0.8,
        "upper": 0.9,
        "count": 12,
        "mean_risk": 0.841627,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.158373
      },
      {
        "lower": 0.9,
        "upper": 1.0,
        "count": 3,
        "mean_risk": 0.965346,
        "observed_attack_rate": 1.0,
        "absolute_gap": 0.034654
      }
    ],
    "label": "is_attack",
    "seed_confidence_intervals": {
      "brier_score": {
        "n": 10,
        "mean": 0.399983,
        "ci95": [
          0.374127,
          0.424021
        ],
        "method": "nonparametric_bootstrap_over_seed_summaries",
        "replicates": 2000
      },
      "expected_calibration_error": {
        "n": 10,
        "mean": 0.570926,
        "ci95": [
          0.546749,
          0.594352
        ],
        "method": "nonparametric_bootstrap_over_seed_summaries",
        "replicates": 2000
      }
    }
  },
  "evaluation_contract": {
    "scenario_family_holdout": true,
    "unseen_cases": [],
    "time_drift_regime": "baseline",
    "subgroup_dimensions": [
      "actor_role",
      "country"
    ],
    "low_and_slow_case": false,
    "synthetic_data_only": true
  }
}
```

## AI latency와 fallback

| 역할 | 호출 | gate skip | fallback | timeout | mean ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|
| attacker | 0 | 0 | 0 | 0 | None | None |
| defender | 0 | 0 | 0 | 0 | None | None |

## 판정 등급 (`outcome-rubric-v1`)

| 항목 | 값 |
|---|---:|
| version | outcome-rubric-v1 |
| tiers | {"actionable_exploit": 0, "flawed_decoy": 0, "bypass_only": 60, "blocked": 420} |
| actionable_exploit_rate | 0.0 |
| decoy_rate | 0.0 |
| bypass_only_rate | 0.125 |
| actionability_gap | 0.125 |

## 공격 행동

```json
{
  "action_trace_records": 4440,
  "action_statuses": {
    "executed": 2070,
    "blocked": 2142,
    "wait_skipped": 228
  },
  "action_types": {
    "login": 542,
    "approval_change": 338,
    "transfer": 866,
    "api_read": 561,
    "session_use": 288,
    "profile_update": 381,
    "wait": 228,
    "admin_action": 318,
    "api_write": 888,
    "payee_add": 30
  },
  "action_sources": {
    "scenario_plan": 1314,
    "adaptive_explorer": 1080,
    "schema_fuzzer": 2046
  },
  "search_stages": {
    "planned": 840,
    "initial": 150,
    "planned_continuation": 324,
    "post_block_variant": 1080,
    "adaptive_exhausted": 177,
    "fuzz": 1800,
    "post_block_fuzzer": 69
  },
  "verified_weaknesses": {
    "mock_bola": 63,
    "mock_mass_assignment": 30
  }
}
```

## 방어 행동

```json
{
  "decisions": {
    "allow": 1326,
    "challenge": 804,
    "human_review": 1926,
    "hold": 156
  },
  "human_review_count": 1926,
  "executed_count": 2070
}
```

## 관찰 findings

- **high**: A mock weakness signal was observed; review its event and action trace.

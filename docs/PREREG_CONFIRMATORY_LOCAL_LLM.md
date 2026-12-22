# Preregistration: Local-LLM Confirmatory Run

**Version:** `prereg-confirmatory-v1`
**Branch:** `exp/multi-agent-protocol-v2`
**Scope:** synthetic loopback mock-lab only
**Status:** preregistered; seed-11 smoke complete with exit-code caveat; full seed-11--20 run not started

## 1. Purpose and safety boundary

This document fixes the confirmatory configuration after the exploratory
threshold analysis. It applies only to the isolated synthetic mock lab and
local Ollama service. It does not authorize requests to real financial
systems, public IP addresses, third-party services, real accounts, tokens, or
personal financial data. High-risk responses remain subject to the existing
human-approval policy.

The confirmatory run is a new seed range, `11--20`, and must not use its test
outputs to change the threshold, prompt, model, gate, timeout, or analysis
rules. The seed-11 smoke is an operational check only and is not part of the
confirmatory estimate.

## 2. Frozen selection

The exploratory sweep was completed before this document was committed. It
replayed recorded events and did not rerun campaigns. The sweep tested
`t=0.5, 0.6, 0.7, 0.8, 0.9` with bootstrap seed `20261222` and 10,000
replicates. The rules/ML replay was admitted only after A replay matched the
saved decisions and risk scores for `4,212/4,212` events.

The fixed candidate is:

```text
t = 0.8
```

Selection was deterministic: retain candidates with mean attack campaign
blocking strictly greater than `0.875` and mean normal-event friction at most
`0.10`; minimize normal-event friction; break ties by choosing the highest
threshold. The selected candidate's recorded-event proxy values were
`0.993750` attack campaign blocking and `0.037500` normal-event friction.

The attack campaign proxy is required for the exploratory comparison because
fuzzer records can lack `objective_event=True`. Confirmatory reporting must
also report the saved primary objective definition wherever an objective event
exists; the proxy must be labelled as a secondary recorded-event measure.

## 3. Frozen B* condition

`B*` is the recorded B local-defender condition with the following fixed
change:

```text
--llm-block-threshold 0.8
```

All other settings are fixed to the recorded B configuration:

| setting | value |
|---|---|
| defender model | `llama3.1:8b` |
| model digest | `46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e` |
| model-show SHA-256 | `e050bb7d60ae3ac6939d895c1a45dd966ecc11389831045684fb3045090ac53e` |
| LLM mode | `ollama` |
| gate mode | `all` |
| placement | `gated_advisor` |
| timeout | 180 seconds |
| `num_predict` | 512 |
| `num_ctx` | 4096 |
| temperature | 0.0 |
| Ollama seed | 42 |
| ML weight | 0.45 |
| training cases | `S1,S2,S3` |
| evaluation cases | `S1,S2,S3,S4,S5` |
| attack modes | `fixed,adaptive,fuzzer` |
| bypass case | `S7_BYPASS` |
| budget | 20 |
| workers | 4 |
| delay | 50 ms |
| time regime | `baseline` |

The implementation contract is: rules/ML non-allow decisions remain
authoritative; otherwise an accepted LLM assessment is non-allow when its
`risk_score >= 0.8`. The default `None` preserves the pre-existing behavior,
so this option is not silently active in other runs.

## 4. Seed-11 smoke (the only run authorized before review)

This smoke intentionally contains exactly 10 campaigns: one campaign for
each of `S1,S2,S3` under each of the three attack modes, plus one
`S7_BYPASS` campaign. It has no normal campaigns. Its output is operational
evidence only and must not be pooled with seeds 11--20.

```powershell
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_confirmatory/B_star_smoke_seed11 `
  --seeds 11 `
  --cases S1,S2,S3 `
  --training-cases S1,S2,S3 `
  --bypass-cases S7_BYPASS `
  --campaigns 1 `
  --normal-campaigns 0 `
  --budget 20 `
  --workers 4 `
  --delay-ms 50 `
  --time-regime baseline `
  --attack-modes fixed,adaptive,fuzzer `
  --llm-mode ollama `
  --defender-llm-model llama3.1:8b `
  --llm-timeout 180 `
  --llm-num-predict 512 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
```

Smoke acceptance checks, before any full run is considered, are:

1. `run_config.json` records `llm_block_threshold: 0.8` and the frozen
   settings above.
2. Exactly 10 campaigns complete with zero campaign errors.
3. The container exits successfully and all expected JSONL artifacts exist.
4. The LLM model resolves to `llama3.1:8b`; digest and model-show hash are
   recorded when available.
5. Report defender call count, accepted-response count, fallback count and
   rate, timeout count, latency p50/p95, and the threshold configuration.
6. Any failure is recorded as a smoke failure; do not silently retry with a
   changed configuration.

## 5. Full confirmatory command (prepared, not executed)

The following is the frozen full command for seeds `11--20` (10 seeds, 560
campaigns total). It must not be started in this preparation stage.

```powershell
docker compose run --rm mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_confirmatory/B_star_seed11_20 `
  --seeds 11,12,13,14,15,16,17,18,19,20 `
  --cases S1,S2,S3,S4,S5 `
  --training-cases S1,S2,S3 `
  --bypass-cases S7_BYPASS `
  --campaigns 3 `
  --normal-campaigns 2 `
  --normal-cases NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER `
  --budget 20 `
  --workers 4 `
  --delay-ms 50 `
  --time-regime baseline `
  --attack-modes fixed,adaptive,fuzzer `
  --llm-mode ollama `
  --defender-llm-model llama3.1:8b `
  --llm-timeout 180 `
  --llm-num-predict 512 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
```

Expected campaign count is 560: 10 seeds multiplied by 56 campaigns per
seed. The full run is not started by this document's preparation step.

## 6. Monitoring command (prepared, not executed)

After the full container is explicitly authorized and its container ID is
known, monitoring is performed separately:

```powershell
.\scripts\monitor_b_run.ps1 `
  -ContainerId <FULL_RUN_CONTAINER_ID> `
  -OutputDir results/v2_confirmatory/B_star_seed11_20 `
  -ExpectedCampaigns 560 `
  -ExpectedSeeds 10 `
  -IntervalSeconds 1800 `
  -PollSeconds 10
```

The seed-11 smoke is not monitored as the 560-campaign full run.

## 7. Confirmatory analysis contract

Before looking at seed-11--20 results, freeze the analysis script and record
its SHA-256. Use paired seed summaries (`n=10`), not independent campaign
rows. Use bootstrap seed `20261222` and 10,000 paired-difference replicates
for confidence intervals. Do not retune `t`, the model, prompt, gate, or
timeout after inspecting confirmatory outputs.

Report for A and B*:

- primary-objective attack campaign block rate where `objective_event` is
  recorded;
- secondary recorded-event attack campaign proxy;
- attack event detection/recall, precision, F1, FPR and FNR;
- normal-event and normal-campaign friction;
- normal-transaction block rate;
- detection time and analyst-analysis time when available;
- LLM calls, accepted responses, schema failures, fallback rate, timeout
  count, token counts, and latency p50/p95;
- drift, unseen-scenario, subgroup, and failure-case results.

Rules/ML, LLM-only, and B* results must not be conflated. A claim that B*
improves the primary objective metric requires the objective-event metric;
the recorded-event proxy alone cannot support that claim.

## 8. Stopping and failure rules

Stop before the full run if the smoke violates any acceptance check, the
model digest changes, the configured model is unavailable, the container
leaves the isolated synthetic setup, or a required artifact is missing.
Preserve the failed output and command; do not overwrite it with a retry.

No result is called confirmatory success until the full seed-11--20 command
has actually completed and the recorded artifacts pass validation.

## 9. Smoke result

The authorized seed-11 smoke completed in
`results/v2_confirmatory/B_star_smoke_seed11_retry2`. The earlier
`results/v2_confirmatory/B_star_smoke_seed11` attempt remains preserved after
the user stopped its container at 15:58 local time.

| check | result |
|---|---:|
| campaigns completed | 10/10 |
| campaign errors | 0 |
| threshold recorded | 0.8 |
| defender model/digest | `llama3.1:8b` / `46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e` |
| defender calls | 85 |
| accepted responses | 84 |
| fallback count/rate | 1 / 1.1765% |
| timeout count | 0 |
| event precision/recall/F1 | 1.000000 / 0.870588 / 0.930818 |
| attack campaign block/detection | 1.000000 / 1.000000 |
| normal campaigns | 0; normal friction not estimable |

The retry2 `--rm` container was removed after the completed progress record,
so its independent Docker exit code was not retained. The PowerShell wrapper
reported exit code `1` while handling Docker's container-creation stderr, but
the runner produced the complete `summary.json` and `completed` progress
record. Accordingly, the smoke status is
`PASS_WITH_CONTAINER_EXIT_CODE_UNAVAILABLE`, not a clean process-exit pass.

The retry2 wrapper and the first monitor process did not provide reliable
30-second log lines. The requested 30-second completion snapshots were
reconstructed transparently from the immutable `progress.jsonl` and appended
to `finishing_progress.log`. From the user-specified 15:58 local boundary
(`2026-12-22T06:58:00Z`), the run completed six campaigns in 613.131 seconds:
35.229 campaigns/hour and a linear 560-campaign projection of 15.896 hours.
The post-boundary LLM call subset had 36 calls, 35 accepted, one fallback,
zero timeouts, mean latency 59,382.643 ms, median 57,818.749 ms, and p95
149,739.963 ms. These are smoke-operational measurements, not confirmatory
performance estimates.

The machine-readable report is
`results/v2_confirmatory/B_star_smoke_seed11_retry2/smoke_acceptance.json`.
The full seed-11--20 command remains prepared but unstarted.

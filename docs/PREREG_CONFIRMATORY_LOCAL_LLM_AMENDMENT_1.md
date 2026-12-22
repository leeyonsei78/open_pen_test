# Amendment 1: Local-LLM Confirmatory Run

**Version:** `prereg-confirmatory-v1.1`
**Parent registration:** `prereg-confirmatory-v1`
**Branch:** `exp/multi-agent-protocol-v2`
**Status:** pre-confirmatory amendment; no A, B*, or pilot run started
**Basis:** seed-11 B* smoke recorded by commit `3c335db`

## 1. Amendment status and immutability

This amendment is written before any seed-11--20 confirmatory result is
generated or inspected. It changes the planned execution protocol only; it
does not use a confirmatory result to select a threshold, model, prompt, gate,
or analysis rule.

The original document
`docs/PREREG_CONFIRMATORY_LOCAL_LLM.md` and tag `prereg-confirmatory-v1` are
historical preregistration artifacts and are not modified, deleted, or
retagged. This new document is the only amendment.

The amendment is required for four protocol defects identified before the
confirmatory run:

1. The same-seed A rules+ML baseline command was missing.
2. The authorized B* smoke had no normal campaigns, so it could not exercise
   normal-friction acceptance checks.
3. The planned normal-campaign parameter is changed from `2` to `6`.
4. The prior `--rm` smoke did not preserve an independent container exit code.

The only smoke evidence used to motivate these corrections is
`results/v2_confirmatory/B_star_smoke_seed11_retry2/smoke_acceptance.json`,
published in commit `3c335db`. That smoke completed 10/10 attack-only
campaigns with zero campaign errors, but had `normal_campaigns=0` and an
unavailable container exit code. It is operational evidence only and is not
confirmatory evidence.

## 2. Frozen condition and paired order

The selected threshold remains `t=0.8`, unchanged from `prereg-confirmatory-v1`.
The confirmatory comparison uses paired seeds `11,12,13,14,15,16,17,18,19,20`
with the same synthetic scenarios, training cases, attack modes, model,
timeout, prompt, gate, placement, budget, workers, delay, and reproducibility
settings in the parent registration.

Execution order is fixed and sequential:

1. Run A rules+ML baseline for all seeds 11--20.
2. Verify A artifacts and exit-code records.
3. Run B* local-LLM condition for all seeds 11--20.

A and B* must not run concurrently. A and B* use the same seed list and
campaign construction. The only intended condition difference is
`--llm-mode off` for A versus `--llm-mode ollama` plus the frozen LLM settings
for B*. The A command retains the other B* arguments, including
`--llm-block-threshold 0.8`, for command parity; with `--llm-mode off`, no LLM
assessment is called and the threshold is inactive.

## 3. Revised campaign count

The revised command uses:

```text
--normal-campaigns 6
```

The runner creates normal campaigns once per each of the four normal cases,
so this is 24 normal campaigns per seed. Per seed:

- attack cases: `5 cases × 3 campaigns × 3 modes = 45`;
- bypass case: `1 case × 3 campaigns = 3`;
- normal hard negatives: `4 cases × 6 campaigns = 24`;
- total: `72 campaigns per seed`.

For 10 seeds, each A and B* condition therefore has **720 campaigns**,
including **240 normal campaigns**. The prior 560-campaign expectation is
superseded for this amended plan only.

The B* smoke measured a post-15:58 operational rate of 35 campaigns/hour.
Using that rate, the B* 720-campaign run has a linear expected duration of:

```text
720 / 35 = 20.571 hours (approximately 20 hours 34 minutes)
```

This is an operational projection from the smoke, not a performance claim or
guaranteed ETA. A rules+ML A run is not assigned the B* LLM throughput
projection.

## 4. A rules+ML baseline command

The following command is prepared but must not be executed in this task:

```powershell
docker compose run -d --name finsec-confirmatory-A-seed11-20 mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_confirmatory/A_seed11_20 `
  --seeds 11,12,13,14,15,16,17,18,19,20 `
  --cases S1,S2,S3,S4,S5 `
  --training-cases S1,S2,S3 `
  --bypass-cases S7_BYPASS `
  --campaigns 3 `
  --normal-campaigns 6 `
  --normal-cases NORMAL_DEFAULT,NORMAL_NEW_DEVICE,NORMAL_TRAVEL,NORMAL_APPROVER `
  --budget 20 `
  --workers 4 `
  --delay-ms 50 `
  --time-regime baseline `
  --attack-modes fixed,adaptive,fuzzer `
  --llm-mode off `
  --defender-llm-model llama3.1:8b `
  --llm-timeout 180 `
  --llm-num-predict 512 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
```

The expected A output is
`results/v2_confirmatory/A_seed11_20`, with 720 campaigns and 10 completed
seeds.

## 5. Revised B* full command

The following command is prepared but must not be executed in this task:

```powershell
docker compose run -d --name finsec-confirmatory-Bstar-seed11-20 mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_confirmatory/B_star_seed11_20 `
  --seeds 11,12,13,14,15,16,17,18,19,20 `
  --cases S1,S2,S3,S4,S5 `
  --training-cases S1,S2,S3 `
  --bypass-cases S7_BYPASS `
  --campaigns 3 `
  --normal-campaigns 6 `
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

The expected B* output is
`results/v2_confirmatory/B_star_seed11_20`, with 720 campaigns and 10
completed seeds. The command uses no `--rm`.

## 6. Container lifecycle and exit-code preservation

The full-run container must be named, detached, and retained until its exit
code and logs are captured. The following lifecycle applies separately to A
and then B*:

```powershell
$ErrorActionPreference = "Stop"
$name = "finsec-confirmatory-A-seed11-20" # use the B* name for B*
$out = "results/v2_confirmatory/A_seed11_20" # use the B* output for B*

# Preflight: abort rather than reuse or duplicate an existing container.
docker ps -a --filter "name=^/${name}$"
# Continue only when the command above returns no existing container.

# Start the prepared docker compose run with -d and without --rm.
# Capture the returned container ID in $container_id.
$container_id = "<ID returned by docker compose run -d>"

# After the run is started, wait on the named container, not on a shell timeout.
$exit_code = docker wait $name
@{
    container_name = $name
    container_id = $container_id
    exit_code = [int]$exit_code
    recorded_utc = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $out "exit_code.json")

docker logs $name 1> (Join-Path $out "docker.out.log") 2> (Join-Path $out "docker.err.log")
docker rm $name 1> (Join-Path $out "docker.rm.log") 2> (Join-Path $out "docker.rm.err.log")
```

The placeholder above is deliberately not an executable start command. In an
authorized run, the exact A or B* command in Sections 4--5 supplies the
`docker compose run -d --name ...` step and returns the actual container ID.
The start command must not include `--rm`.

Before every start and every retry, run `docker ps -a` for the exact named
container and stop if an existing container is present. Never attach a second
run to a name already in use. If `docker wait`, `docker logs`, or
`exit_code.json` recording fails, preserve the container and outputs for
diagnosis rather than silently retrying or deleting evidence.

## 7. Progress and analysis requirements

While each named container is running, record `progress.jsonl` completed
campaign counts in `finishing_progress.log` at least every 30 seconds. After
completion, verify:

- `exit_code.json` exists and contains the `docker wait` code;
- `docker.out.log` and `docker.err.log` are preserved;
- `run_config.json` matches the frozen condition;
- exactly 720 campaigns and 10 seeds are present;
- campaign errors, missing artifacts, fallback, timeout, latency, and model
  digest metrics are reported.

Do not pool the seed-11 smoke with seeds 11--20. Report primary objective
blocking where available and label the recorded-event campaign proxy as
secondary when fuzzer records lack `objective_event=True`.

## 8. Amendment stop condition

This amendment only prepares and freezes the corrected protocol. It does not
start A, B*, a pilot, a detached container, `docker wait`, or any retry.
After this document is committed and tagged, stop and await explicit
authorization for the sequential A-then-B* execution.

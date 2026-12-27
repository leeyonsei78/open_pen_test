# E2 / E3 Runbook — 집 Windows PC(Ollama) 실행용

- **브랜치**: `exp/confirmatory-v2-ext` (base: `exp/multi-agent-protocol-v2` `3a1e6e8`)
- **대상**: 확인실험(`A` vs `B*`, seeds 11–20)의 후속 확장 실험 2건 — **E2 다중 모델 견고성**(추가 로컬 모델 2개) + **E3 시나리오 확장·holdout**(미실행 S6/S8/S9)과 **시간 drift**(`--time-regime drifted`).
- **참고 자료**: `docs/PREREG_CONFIRMATORY_LOCAL_LLM.md`, `docs/PREREG_CONFIRMATORY_LOCAL_LLM_AMENDMENT_1.md`, `scripts/run_confirmatory.ps1`(이번 확인실험의 실행 래퍼, 해시 `a30af06d…`), `scripts/monitor_b_run.ps1`, `docs/E1_REANALYSIS_REPORT.md`.
- **사전 고정 원칙**: 아래의 모델 후보·순위·모델별 예산(`--llm-timeout 300 --llm-num-predict 256`)·중단 규칙·디렉터리/컨테이너 이름은 **E2/E3 결과를 보기 전에 이 문서로 고정**한다. 결과를 본 뒤 `t`(0.8), 모델, 프롬프트, timeout, num_predict를 바꾸지 않는다. 바꿔야 하면 먼저 Amendment로 기록한 뒤 전체 조건을 다시 돌린다.

---

## 0. 실행 전 10분 사전 점검 (복사·붙여넣기)

```powershell
$ErrorActionPreference = "Stop"
Set-Location C:\open_pen_test        # <-- 실제 open_pen_test 클론 경로로 바꾸세요 (예시: C:\open_pen_test)

# 1) 저장소·브랜치 확인
git status --short
git fetch origin
git checkout exp/confirmatory-v2-ext
git pull --ff-only
git log -1 --oneline
# 기대: 브랜치가 exp/confirmatory-v2-ext, 작업트리 clean, scripts/e1_reanalysis.py·docs/E2_E3_RUNBOOK_HOME_PC.md 존재

# 2) Docker / compose / 이미지 확인
docker --version
docker compose version
docker compose config --services          # mock-ai-lab 이 보여야 함
docker images --digests | Select-String "mock-ai-lab|REPOSITORY"
docker ps -a --format "{{.Names}}\t{{.Status}}"
# 기대: 이름이 finsec-ext-* 인 기존 컨테이너가 없을 것 (있으면 §6 "중단/재개" 먼저 읽기)

# 3) Ollama 확인
ollama --version
ollama list
nvidia-smi --query-gpu=name,memory.total --format=csv,noheader
# GPU/VRAM 확인: VRAM이 6GB 미만이면 7–9B 모델은 일부 CPU로 떨어져 호출당 수 분 걸릴 수 있음 (§4.5 참조)

# 4) 컨테이너 → host Ollama 통신 확인 (컨테이너 안에서 /api/tags 200 확인, --rm 프로브)
docker compose run --rm mock-ai-lab python -c "import urllib.request; print(urllib.request.urlopen('http://host.docker.internal:11434/api/tags', timeout=5).status)"

# 5) 디스크 여유 (결과물 1조건 ≈ 수십 MB, 6개 조건 합쳐 수백 MB 수준이지만 여유 확인)
Get-PSDrive C | Select-Object Used,Free

# 6) 절전 방지 (AC 연결 상태에서). 현재 값은 먼저 적어 두고, 끝나면 원래 값으로 되돌리세요.
powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE | Select-String "현재 사용\|Current AC|Current DC"
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
powercfg /change disk-timeout-ac 0
```

> `powercfg` 출력 문구는 Windows 언어에 따라 다릅니다. 실행 전 AC/DC standby·hibernate·disk timeout 값을 되돌려 놓을 수 있도록 화면의 "현재 AC/DC 설정" 숫자만 메모해 두면 충분합니다. (확인실험처럼 `power_before.txt` 자동 복원을 쓰지 않고 **수동**으로 되돌립니다. 끝난 뒤 `powercfg /change standby-timeout-ac <원래분>`, `hibernate-timeout-ac`, `disk-timeout-ac`에 메모 값 하나씩 넣거나 설정 앱에서 되돌리세요.)

---

## 1. 공통 준비 — 폴더, 로그, 실행 헬퍼 함수

같은 PowerShell 창에서 한 번만 실행합니다. (함수 정의는 창을 닫으면 사라지므로 **새 창에서는 §1만 다시 붙여넣기**.)

```powershell
$ErrorActionPreference = "Stop"
$repoRoot = (Get-Location).Path
$extRoot  = Join-Path $repoRoot "results\v2_ext"
New-Item -ItemType Directory -Path $extRoot -Force | Out-Null
$logPath  = Join-Path $extRoot "run_ext.log"

function Invoke-Condition {
    param(
        [Parameter(Mandatory)][string]$Condition,
        [Parameter(Mandatory)][string]$ContainerName,
        [Parameter(Mandatory)][string]$OutputRelativePath,
        [Parameter(Mandatory)][string]$CommandText
    )
    $outputPath = Join-Path $repoRoot $OutputRelativePath
    if (Test-Path -LiteralPath $outputPath) { throw "Refusing to overwrite existing output directory: $OutputRelativePath" }
    $existing = @(docker ps -a --filter "name=^/${ContainerName}$" --format "{{.Names}}")
    if ($existing.Count -gt 0) { throw "Container already exists: $ContainerName" }
    New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
    $started = [DateTimeOffset]::UtcNow
    Add-Content -LiteralPath $logPath -Value ("[START {0}] utc={1} container={2}" -f $Condition, $started.ToString("o"), $ContainerName) -Encoding UTF8
    Push-Location $repoRoot
    try {
        $out  = @(Invoke-Expression $CommandText 2>&1)
        $code = $LASTEXITCODE
    } finally { Pop-Location }
    if ($code -ne 0) { throw "docker compose run failed for $Condition (exit $code): $($out -join ' | ')" }
    $containerId = @($out | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^[0-9a-f]{12,64}$' })[-1]
    Add-Content -LiteralPath $logPath -Value ("[START {0}] container_id={1}" -f $Condition, $containerId) -Encoding UTF8
    Write-Host "started $Condition ($ContainerName). 다른 창에서 진행률을 보려면:"
    Write-Host ("  Get-Content '{0}' -Tail 1 -Wait" -f (Join-Path $OutputRelativePath "progress.jsonl"))
    $waitOut  = @(docker wait $ContainerName)
    $exitCode = [int](@($waitOut | Where-Object { $_ -match '^-?\d+$' })[-1])
    $ended = [DateTimeOffset]::UtcNow
    [ordered]@{
        condition = $Condition; container_name = $ContainerName; container_id = $containerId
        exit_code = $exitCode; started_utc = $started.ToString("o"); ended_utc = $ended.ToString("o")
        duration_seconds = [math]::Round(($ended - $started).TotalSeconds, 3)
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $outputPath "exit_code.json") -Encoding UTF8
    docker logs $ContainerName 2>&1 | Set-Content -LiteralPath (Join-Path $outputPath "container.log") -Encoding UTF8
    docker rm $ContainerName 2>&1 | Set-Content -LiteralPath (Join-Path $outputPath "container.rm.log") -Encoding UTF8
    $sumPath = Join-Path $outputPath "SHA256SUMS.txt"
    Get-ChildItem -LiteralPath $outputPath -Recurse -File | Where-Object { $_.FullName -ne $sumPath } | Sort-Object FullName | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $rel  = $_.FullName.Substring($outputPath.Length).TrimStart('\','/')
        "{0} *{1}" -f $hash, ($rel -replace '\\','/')
    } | Set-Content -LiteralPath $sumPath -Encoding UTF8
    $dur = [math]::Round(($ended - $started).TotalSeconds, 3)
    Add-Content -LiteralPath $logPath -Value ("[END {0}] exit_code={1} duration_seconds={2}" -f $Condition, $exitCode, $dur) -Encoding UTF8
    if ($exitCode -ne 0) { throw "Container exited with exit code $exitCode; container/outputs preserved? - see $OutputRelativePath" }
    Write-Host "DONE $Condition exit_code=$exitCode duration_seconds=$dur"
}
```

> 이 헬퍼는 확인실험 `scripts/run_confirmatory.ps1`과 같은 순서를 따릅니다: 기존 디렉터리/컨테이너 이름 거부 → `docker compose run -d`(no `--rm`) → `docker wait` → `exit_code.json` → `docker logs` → `docker rm` → `SHA256SUMS.txt`. **어느 단계에서든 예외가 나면 컨테이너·산출물은 지우지 말고 그대로 둡니다**(§6).

---

## 2. 모델 준비 (E2 전에만 필요)

**사전 고정 후보·순위 (2026-12-27, 결과 열람 전)**

| 순위 | 모델 태그 | 크기(Q4) | 비고 |
|---|---|---:|---|
| **M1** | `qwen2.5:7b-instruct` | 4.7 GB | Ollama library 태그 확인(2026-12-27). `qwen2.5:7b`와 같은 digest(845dbda0ea48) |
| **M2** | `gemma2:9b` | 5.4 GB | Ollama library 태그 확인. 8K context라 `--llm-num-ctx 4096`과 호환 |
| 예비 1 | `llama3-groq-tool-use:8b` | ~4.9 GB | 저장소 초기 pilot에서 사용 이력 있음 |
| 예비 2 | `mistral-nemo:12b` | 7.1 GB | VRAM 8GB 이상일 때만 |
| 예비 3 | `llama3.2:3b` | ~2 GB | 3050 VRAM이 작아 7–9B가 예산(§4.1)을 못 맞출 때만 |

- **선정 규칙**: M1·M2를 먼저 시도한다. pull 실패/태그 없음 → 예비 1 → 예비 2 → 예비 3 순서로 **사전 선언된 대체**. 대체가 일어나면 어느 태그를 왜 썼는지 `results/v2_ext/run_ext.log`(또는 커밋 메시지)에 적는다. 임의의 다른 모델로 바꾸지 않는다.
- **모델별 사전 고정 예산 (두 모델 동일)**: `--llm-timeout 300 --llm-num-predict 256 --llm-num-ctx 4096`.
  - 확인실험 B\*는 `llama3.1:8b`에서 `--llm-timeout 180 --llm-num-predict 512`였다. E2는 **다른 모델 + 다른 예산**이므로 "동일 예산 재현"이 아니라 "모델별 사전 선언 예산에서의 모델 견고성"으로 해석·기술한다. 그 외 모든 설정(t=0.8, gate all, gated_advisor, temp 0, Ollama seed 42, ml_weight 0.45, seeds 11–20, 시나리오·정상 4종·campaigns 3·normal 6·budget 20·workers 4·delay 50ms·baseline)은 B\*와 동일하게 고정한다.
  - 초기 매트릭스에서 `qwen2.5:14b`, `deepseek-r1:8b`는 180초 제한에서 accepted 0(schema/timeout)이었으므로 이번 후보에서 제외한다(VRAM 8GB급에서 14B는 CPU offload가 커서 예산 초과).

```powershell
# 모델 내려받기 (M1, M2)
ollama pull qwen2.5:7b-instruct
ollama pull gemma2:9b
ollama list

# Ollama가 기록한 태그·digest를 파일로 남김 (재현성 기록)
(Invoke-RestMethod http://localhost:11434/api/tags).models |
    Where-Object { $_.name -like 'qwen2.5:7b-instruct*' -or $_.name -like 'gemma2:9b*' } |
    ConvertTo-Json -Depth 6 | Set-Content results\v2_ext\model_metadata_e2.json -Encoding UTF8
Get-Content results\v2_ext\model_metadata_e2.json
```

---

## 3. E2 — 추가 모델 2개 (설계·예상 표본)

| 항목 | 값 |
|---|---|
| 목적 | 같은 프로토콜에서 로컬 모델 2개를 더 돌려 모델 견고성 확인 (B\*는 `llama3.1:8b` 1개뿐) |
| seeds | `11,12,13,14,15,16,17,18,19,20` (paired, A 기준선과 같은 seed) |
| cases | `S1,S2,S3,S4,S5` · training `S1,S2,S3` · bypass `S7_BYPASS` |
| campaigns | `--campaigns 3` · `--normal-campaigns 6` · normal cases 4종 · `--budget 20` |
| 공격 모드 | `fixed,adaptive,fuzzer` · `--delay-ms 50` · `--workers 4` · `--time-regime baseline` |
| LLM 설정 | `--llm-mode ollama` · `--llm-gate-mode all` · `--llm-placement gated_advisor` · `--llm-block-threshold 0.8` · `--ml-weight 0.45` |
| 모델별 예산(고정) | `--llm-timeout 300 --llm-num-predict 256 --llm-num-ctx 4096` |
| 표본 | 모델당 **720 캠페인** (공격 480 + 정상 240) = 확인실험 B\*와 동일 구성 |
| 기준선 | 확인실험 `A_seed11_20`(rules+ML, 같은 seed·시나리오·정상 4종)을 그대로 paired 기준선으로 재사용 |

### 3.1 Smoke (모델당 10 캠페인, 운영 확인용 — 확인실험의 seed-11 smoke와 같은 구성)

Smoke의 목적은 "그 모델이 이 예산에서 구조화 JSON을 정상 반환하는가"와 "호출 지연 p50 실측 → 본 실행 소요 예측"이다. **confirmatory 추정치에 섞지 않는다.** 출력 디렉터리는 `results\v2_ext\E2_smoke_<slug>_seed11_20`처럼 본 실행과 분리한다.

```powershell
# M1 qwen2.5:7b-instruct — smoke (10 캠페인: S1/S2/S3 ×3모드 ×1 + S7_BYPASS ×1, 정상 0)
$cmdQwenSmoke = @'
docker compose run -d --name finsec-ext-e2-smoke-qwen25-7b-instruct mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E2_smoke_qwen2.5_7b-instruct_seed11 `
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
  --defender-llm-model qwen2.5:7b-instruct `
  --llm-timeout 300 `
  --llm-num-predict 256 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
'@
Invoke-Condition -Condition "E2_smoke_qwen" -ContainerName "finsec-ext-e2-smoke-qwen25-7b-instruct" -OutputRelativePath "results\v2_ext\E2_smoke_qwen2.5_7b-instruct_seed11" -CommandText $cmdQwenSmoke

# M2 gemma2:9b — smoke
$cmdGemmaSmoke = @'
docker compose run -d --name finsec-ext-e2-smoke-gemma2-9b mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E2_smoke_gemma2_9b_seed11 `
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
  --defender-llm-model gemma2:9b `
  --llm-timeout 300 `
  --llm-num-predict 256 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
'@
Invoke-Condition -Condition "E2_smoke_gemma" -ContainerName "finsec-ext-e2-smoke-gemma2-9b" -OutputRelativePath "results\v2_ext\E2_smoke_gemma2_9b_seed11" -CommandText $cmdGemmaSmoke
```

**Smoke 합격 기준(확인실험과 동일한 6개 + E2 게이트)** — 하나라도 어기면 그 모델은 full 실행 전에 멈춘다:

1. `run_config.json`에 `llm_block_threshold: 0.8`, `defender_llm_model` = 요청 모델, `llm_timeout: 300.0`, `llm_num_predict: 256`, `llm_num_ctx: 4096`, `llm_gate_mode: all`, `llm_placement: gated_advisor`가 기록됨.
2. 캠페인 10개 완료, `campaign_errors: 0`, `progress.jsonl`의 마지막 `completed` 이벤트와 일치.
3. 컨테이너 `exit_code: 0`, `campaigns.csv`·`summary.json`·`events/actions/decisions/assessments/ai_traces.jsonl` 존재.
4. `run_config.reproducibility.defender_ai.resolved_model_tag`가 요청 모델로 해석되고 `digest`가 기록됨(비어 있지 않음).
5. `ai_traces.jsonl`에서 defender calls / accepted / fallback 수·비율 / timeout 수 / latency p50·p95를 읽어 기록.
6. **E2 예산 게이트(사전 고정)**: `accepted ≥ 1`이고 `fallback_rate ≤ 0.50`이면 full 진행 가능. `accepted = 0` 또는 fallback 비율 > 0.50 → 그 모델은 "이 예산에서 사용 불가"로 기록하고(사후 재조정 금지), 사전 선언 순서의 **다음 후보(예비 1→2→3)**로 넘어간다. 마찬가지로 smoke의 **p50 latency > 180초**면 720캠페인 예상 시간이 60시간을 넘으므로 그 모델은 smoke-only로 남기고 다음 후보로 간다.

```powershell
# Smoke 검증 한 방 (모델별로 $dir만 바꿔 실행)
$dir = "results\v2_ext\E2_smoke_qwen2.5_7b-instruct_seed11"
$s = Get-Content "$dir\summary.json" -Raw | ConvertFrom-Json
$cfg = Get-Content "$dir\run_config.json" -Raw | ConvertFrom-Json
$p = Get-Content "$dir\progress.jsonl" | Select-Object -Last 1 | ConvertFrom-Json
$t = @(Get-Content "$dir\ai_traces.jsonl" | ConvertFrom-Json)
$lat = $t | ForEach-Object { [double]$_.latency_ms } | Sort-Object
"campaigns_total=$($s.campaigns_total) campaign_errors=$($s.campaign_errors) rows=$(((Get-Content "$dir\campaigns.csv" | Measure-Object -Line).Lines) - 1)"
"exit_code=$((Get-Content "$dir\exit_code.json" -Raw | ConvertFrom-Json).exit_code) progress=$($p.event) completed=$($p.completed_campaigns)/$($p.total_campaigns) errors=$($p.campaign_errors)"
"model=$($cfg.defender_llm_model) timeout=$($cfg.llm_timeout) num_predict=$($cfg.llm_num_predict) num_ctx=$($cfg.llm_num_ctx) threshold=$($cfg.llm_block_threshold) gate=$($cfg.llm_gate_mode) placement=$($cfg.llm_placement)"
"resolved=$($cfg.reproducibility.defender_ai.resolved_model_tag) digest=$($cfg.reproducibility.defender_ai.digest)"
"calls=$($t.Count) accepted=$(($t | Where-Object { $_.accepted }).Count) fallback=$(($t | Where-Object { $_.fallback }).Count) timeout=$(($t | Where-Object { $_.fallback_reason -match 'timeout' -or $_.error -match 'timeout' }).Count)"
if ($lat.Count -ge 2) { "latency_ms p50=$([math]::Round($lat[[int][math]::Floor(0.50*($lat.Count-1))],1)) max=$([math]::Round($lat[-1],1))" }
```

### 3.2 E2 full 실행 (모델당 720 캠페인)

Smoke 합격 후에만 실행합니다. 두 모델을 **동시에 돌리지 말고** 하나씩(같은 GPU를 두 모델이 나눠 쓰면 지연·timeout이 왜곡됨). 순서: M1 full → M2 full.

```powershell
# M1 qwen2.5:7b-instruct — full 720 campaigns (예상 소요: §3.3)
$cmdQwenFull = @'
docker compose run -d --name finsec-ext-e2-qwen25-7b-instruct mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E2_qwen2.5_7b-instruct_seed11_20 `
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
  --defender-llm-model qwen2.5:7b-instruct `
  --llm-timeout 300 `
  --llm-num-predict 256 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
'@
Invoke-Condition -Condition "E2_qwen_full" -ContainerName "finsec-ext-e2-qwen25-7b-instruct" -OutputRelativePath "results\v2_ext\E2_qwen2.5_7b-instruct_seed11_20" -CommandText $cmdQwenFull

# M2 gemma2:9b — full 720 campaigns
$cmdGemmaFull = @'
docker compose run -d --name finsec-ext-e2-gemma2-9b mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E2_gemma2_9b_seed11_20 `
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
  --defender-llm-model gemma2:9b `
  --llm-timeout 300 `
  --llm-num-predict 256 `
  --llm-num-ctx 4096 `
  --llm-gate-mode all `
  --llm-placement gated_advisor `
  --llm-block-threshold 0.8 `
  --progress-interval 1
'@
Invoke-Condition -Condition "E2_gemma_full" -ContainerName "finsec-ext-e2-gemma2-9b" -OutputRelativePath "results\v2_ext\E2_gemma2_9b_seed11_20" -CommandText $cmdGemmaFull
```

### 3.3 E2 예상 소요시간

확인실험 B\*는 720캠페인·LLM 호출 4,715회·workers 4에서 **20.07시간**(호출 p50 60.3초)이었다. 호출 지연이 p50 기준으로 일정하다고 볼 때:

```
예상 시간(h) ≈ 4,715 calls × p50_latency(초) / 4 workers / 3600 ≈ 0.327 × p50_sec
```

| smoke 실측 latency p50 | 예상 full 소요(720 캠페인, workers 4) |
|---:|---:|
| 30초 | ≈ 9.8시간 |
| 60초 | ≈ 19.6시간 |
| 90초 | ≈ 29.5시간 |
| 120초 | ≈ 39.3시간 |
| 180초 | ≈ 59시간 |
| 300초 | ≈ 98시간 (timeout 다수면 더 늘어남) |

- smoke 10캠페인 소요 ≈ `65 calls × p50 / 4 / 3600` → p50 60초면 ≈ 16분, 300초면 ≈ 82분.
- timeout이 발생하면 호출당 300초를 그대로 쓰므로 위 표보다 길어질 수 있다. smoke에서 timeout/fallback 비율이 높으면(§3.1 게이트) full을 시작하지 않는다.
- 밤에 시작해 아침까지 방치하는 일정(1모델 = 반나절~하루)을 권장한다.

---

## 4. E3 — S6/S8/S9 holdout + drifted (설계·명령)

### 4.1 사전 고정 설계

**E3a — 미실행 시나리오 holdout (`S6` 제3자·공급망 신뢰 악용, `S8` MFA 피로·세션 토큰 탈취, `S9` 저속 정찰·분할 이체)**

| 항목 | 값 |
|---|---|
| cases | `S6,S8,S9` (학습 `training-cases S1,S2,S3` 그대로 → 시나리오 패밀리 holdout) |
| bypass-cases | 비움 (`--bypass-cases=`) — S7_BYPASS는 확인실험에서 이미 본 시나리오이므로 holdout에서 제외 |
| 정상 | `--normal-campaigns 6` × normal cases 4종 (24/seed) — 새 시나리오에서의 마찰도 같은 방식으로 측정 |
| 공격모드·예산 | `fixed,adaptive,fuzzer` · `--campaigns 3` · `--budget 20` · `--workers 4` · `--delay-ms 50` · `--time-regime baseline` |
| seeds | `11,12,13,14,15,16,17,18,19,20` |
| 표본 | 공격 3케이스×3캠페인×3모드×10 = 270 + 정상 240 = **510 캠페인/arm** |
| 조건 | A(`--llm-mode off`, 그 외 frozen) / B\* (`llama3.1:8b`, `--llm-timeout 180 --llm-num-predict 512 --llm-num-ctx 4096 --llm-gate-mode all --llm-placement gated_advisor --llm-block-threshold 0.8`) |
| 해석 | S6/S8/S9는 이전 어떤 확인실험에도 없던 시나리오 → "unseen holdout"으로 보고. 3케이스×3모드×3캠페인 = 27 템플릿(공격) 단위 paired 분석 |

**E3b — 시간 drift (`--time-regime drifted`)**

| 항목 | 값 |
|---|---|
| 프로토콜 | 확인실험과 **완전히 동일** (`S1,S2,S3,S4,S5`, `S7_BYPASS`, `--campaigns 3 --normal-campaigns 6` 정상 4종, seeds 11–20, `fixed,adaptive,fuzzer`, budget 20, workers 4, delay 50ms) — 단, `--time-regime drifted` |
| 조건 | A(`--llm-mode off`) / B\* (`llama3.1:8b`, 180/512/4096, t=0.8, gate all, gated_advisor) |
| 표본 | **720 캠페인/arm** (확인실험과 동일) |
| 해석 | `drifted`는 `baseline.time_bucket == business_hours`인 시나리오의 정상 활동을 `after_hours`로 옮기는 분포 이동(라벨 불변). 확인실험 baseline 결과와 같은 지표로 비교 |

### 4.2 E3a holdout 실행 (510 캠페인/arm)

```powershell
# E3a holdout — A (rules+ML, llm-mode off)
$cmdHoldoutA = @'
docker compose run -d --name finsec-ext-e3-holdout-A mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E3_holdout_A_seed11_20 `
  --seeds 11,12,13,14,15,16,17,18,19,20 `
  --cases S6,S8,S9 `
  --training-cases S1,S2,S3 `
  --bypass-cases= `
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
'@
Invoke-Condition -Condition "E3_holdout_A" -ContainerName "finsec-ext-e3-holdout-A" -OutputRelativePath "results\v2_ext\E3_holdout_A_seed11_20" -CommandText $cmdHoldoutA

# E3a holdout — B* (llama3.1:8b, frozen 180/512/4096, t=0.8)
$cmdHoldoutB = @'
docker compose run -d --name finsec-ext-e3-holdout-Bstar mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E3_holdout_B_star_seed11_20 `
  --seeds 11,12,13,14,15,16,17,18,19,20 `
  --cases S6,S8,S9 `
  --training-cases S1,S2,S3 `
  --bypass-cases= `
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
'@
Invoke-Condition -Condition "E3_holdout_Bstar" -ContainerName "finsec-ext-e3-holdout-Bstar" -OutputRelativePath "results\v2_ext\E3_holdout_B_star_seed11_20" -CommandText $cmdHoldoutB
```

> `--bypass-cases=`(빈 값)는 argparse에서 빈 목록으로 읽히는 것을 로컬에서 확인했다(`build_parser().parse_args(["--bypass-cases="])` → `''` → `()`). Windows PowerShell 5.1에서 `--bypass-cases ""`처럼 별도 인자로 넘기면 빈 문자열이 사라질 수 있으니 **반드시 `--bypass-cases=` 한 토큰**으로 쓴다. 실행 후 `run_config.json`의 `bypass_cases`가 `[]`인지 확인(§5 체크리스트).

### 4.3 E3b drift 실행 (720 캠페인/arm)

```powershell
# E3b drifted — A (llm-mode off, time-regime drifted)
$cmdDriftA = @'
docker compose run -d --name finsec-ext-e3-drift-A mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E3_drifted_A_seed11_20 `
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
  --time-regime drifted `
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
'@
Invoke-Condition -Condition "E3_drift_A" -ContainerName "finsec-ext-e3-drift-A" -OutputRelativePath "results\v2_ext\E3_drifted_A_seed11_20" -CommandText $cmdDriftA

# E3b drifted — B* (llama3.1:8b, frozen, time-regime drifted)
$cmdDriftB = @'
docker compose run -d --name finsec-ext-e3-drift-Bstar mock-ai-lab python -m finsec.mock_lab `
  --output results/v2_ext/E3_drifted_B_star_seed11_20 `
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
  --time-regime drifted `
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
'@
Invoke-Condition -Condition "E3_drift_Bstar" -ContainerName "finsec-ext-e3-drift-Bstar" -OutputRelativePath "results\v2_ext\E3_drifted_B_star_seed11_20" -CommandText $cmdDriftB
```

### 4.4 E3 예상 소요시간

| 조건 | 캠페인 | 예상 소요 | 근거 |
|---|---:|---:|---|
| E3a holdout A | 510 | ≈ 2분 | 확인실험 A 720캠페인 136.5초 → 136.5×510/720 ≈ 97초 (LLM 0) |
| E3a holdout B\* | 510 | **≈ 14.2시간** | 20.07h × 510/720 (호출 수 ≈ 510×6.55 ≈ 3,340회, 4 workers, p50 60초) |
| E3b drift A | 720 | ≈ 2.3분 | 확인실험 A와 동일 규모 |
| E3b drift B\* | 720 | **≈ 20.1시간** | 확인실험 B\* 실측 20.07시간 — 단, drifted에서 LLM 호출 수·schema 실패가 달라지면 ±수 시간 |
| **합계(B\* 2조건)** | | **≈ 34~36시간 (약 1.5일)** | 밤 2번 또는 주말 하루 종일 |

### 4.5 권장 실행 순서 (총 ≈ 2~3일, 야간 위주)

1. 사전 점검(§0) → 모델 pull(§2) → smoke 2개(§3.1) — 낮 시간(2~3시간 이내)
2. `E2 M1 full` (밤 1) → 다음 날 검증(§5)
3. `E2 M2 full` (밤 2) → 검증
4. `E3a holdout A`(2분) → `E3a holdout B*`(밤 3, ≈14h) → 검증
5. `E3b drift A`(2분) → `E3b drift B*`(밤 4, ≈20h) → 검증
- 확인실험과 달리 A는 매번 B\* 전에 먼저 끝낸다(비용이 거의 0). **두 조건을 동시에 돌리지 않는다.**

---

## 5. 실행 후 검증 체크리스트 (조건마다 1회)

```powershell
# $dir만 바꿔 각 조건에 실행. 기대: rows=720(또는 holdout=510), exit_code=0, errors=0
$dir = "results\v2_ext\E2_qwen2.5_7b-instruct_seed11_20"
$s   = Get-Content "$dir\summary.json" -Raw | ConvertFrom-Json
$cfg = Get-Content "$dir\run_config.json" -Raw | ConvertFrom-Json
$p   = Get-Content "$dir\progress.jsonl" | Select-Object -Last 1 | ConvertFrom-Json
$t   = @(Get-Content "$dir\ai_traces.jsonl" | ConvertFrom-Json)
"rows=$(((Get-Content "$dir\campaigns.csv" | Measure-Object -Line).Lines) - 1) campaigns_total=$($s.campaigns_total) campaign_errors=$($s.campaign_errors)"
"exit_code=$((Get-Content "$dir\exit_code.json" -Raw | ConvertFrom-Json).exit_code) duration_s=$((Get-Content "$dir\exit_code.json" -Raw | ConvertFrom-Json).duration_seconds)"
"progress=$($p.event) completed=$($p.completed_campaigns)/$($p.total_campaigns) seeds=$($p.completed_seeds)/$($p.total_seeds) errors=$($p.campaign_errors)"
"seeds=$($cfg.seeds -join ',') cases=$($cfg.cases -join ',') bypass=[$($cfg.bypass_cases -join ',')] normal_campaigns=$($cfg.normal_campaigns) regime=$($cfg.time_regime)"
"model=$($cfg.defender_llm_model) digest=$($cfg.reproducibility.defender_ai.digest)"
"timeout=$($cfg.llm_timeout) num_predict=$($cfg.llm_num_predict) num_ctx=$($cfg.llm_num_ctx) threshold=$($cfg.llm_block_threshold) gate=$($cfg.llm_gate_mode) placement=$($cfg.llm_placement) ml_weight=$($cfg.ml_weight)"
"block=$($s.attack_block_rate) detect=$($s.attack_detection_rate) normal_friction=$($s.normal_friction_rate) precision=$($s.event_precision) recall=$($s.event_recall) f1=$($s.event_f1) fpr=$($s.event_fpr)"
"llm_calls=$($t.Count) accepted=$(($t | Where-Object { $_.accepted }).Count) fallback=$(($t | Where-Object { $_.fallback }).Count) timeout=$(($t | Where-Object { $_.fallback_reason -match 'timeout' -or $_.error -match 'timeout' }).Count)"
Test-Path "$dir\SHA256SUMS.txt"; Get-Content "$dir\SHA256SUMS.txt" | Measure-Object -Line
```

**체크리스트 (모든 항목 ✅이어야 그 조건을 "완료"로 기록)**

- [ ] `exit_code.json`의 `exit_code == 0`, `duration_seconds` 기록됨
- [ ] `progress.jsonl` 마지막 줄이 `"event":"completed"`, `completed_campaigns == total_campaigns == 720`(E2·E3b) 또는 `510`(E3a), `completed_seeds == 10`, `campaign_errors == 0`
- [ ] `campaigns.csv` 행 수 = 720 (E2·E3b) / 510 (E3a) + 헤더, `summary.json.campaigns_total`·`campaign_errors == 0`
- [ ] `run_config.json`: `seeds == [11..20]`, `cases`·`bypass_cases`가 표대로(holdout은 `cases=[S6,S8,S9]`, `bypass_cases=[]`), `time_regime`(baseline/drifted), `llm_block_threshold == 0.8`, `llm_gate_mode == all`, `llm_placement == gated_advisor`, `ml_weight == 0.45`
- [ ] 모델·예산: E2는 `defender_llm_model == 요청 태그`, `llm_timeout == 300`, `llm_num_predict == 256`, `llm_num_ctx == 4096`; E3는 `llama3.1:8b`, `180/512/4096`; `reproducibility.defender_ai.digest` 비어 있지 않음
- [ ] `ai_traces.jsonl` 존재 (B\*/E2 full은 4,715회 근처; E3a B\*는 ~3,300회 근처), timeout·fallback 비율 기록
- [ ] `SHA256SUMS.txt` 존재(13~14줄), `container.log`·`container.rm.log` 보존
- [ ] 결과를 커밋: `git add results/v2_ext && git commit -m "Record E2/E3 extension run ..." && git push origin exp/confirmatory-v2-ext` (또는 메인 에이전트가 지정한 브랜치). **확인실험 `results/v2_confirmatory/`는 건드리지 않는다.**

---

## 6. 중단·재개 방법

- **진행률 보기** (별도 PowerShell 창, 컨테이너가 도는 동안 아무 때나):
  ```powershell
  $dir = "results\v2_ext\E2_qwen2.5_7b-instruct_seed11_20"
  $p = Get-Content "$dir\progress.jsonl" -Tail 1 | ConvertFrom-Json
  "$p.event completed=$($p.completed_campaigns)/$($p.total_campaigns) seeds=$($p.completed_seeds)/$($p.total_seeds) errors=$($p.campaign_errors) recorded_at=$($p.recorded_at)"
  # 30초마다 자동 갱신:
  while ($true) { $p = Get-Content "$dir\progress.jsonl" -Tail 1 | ConvertFrom-Json; "$(Get-Date -Format o) $($p.event) $($p.completed_campaigns)/$($p.total_campaigns) seeds=$($p.completed_seeds)/$($p.total_seeds) errors=$($p.campaign_errors)"; Start-Sleep -Seconds 30 }
  ```
- **정상 중단(그만두고 싶을 때)**: 다른 창에서 `docker stop finsec-ext-e2-qwen25-7b-instruct` → `Invoke-Condition`이 `docker wait`에서 종료 코드를 받아 `exit_code.json`을 쓰고 **예외를 던진다**(0이 아니므로). 컨테이너·산출물은 보존된다. 그 창에서 예외로 멈췄으면 `docker ps -a`로 컨테이너 확인 후 `docker logs <name> > <dir>\container.log`로 로그를 남기고 `docker rm <name>`.
- **재개(resume)는 없다**: `finsec.mock_lab`은 진행 상태를 이어서 재개하는 기능이 없다. 중단된 디렉터리는 **실패 시도로 그대로 보존**하고(덮어쓰기 금지), 같은 조건을 처음부터 다시 돌릴 때는 **새 디렉터리·새 컨테이너 이름에 `_retry1` 접미사**를 붙인다(예: `E2_qwen2.5_7b-instruct_seed11_20_retry1`, `finsec-ext-e2-qwen25-7b-instruct-retry1`). 실패 원인과 원래 시도는 `results/v2_ext/run_ext.log`에 남긴다.
- **장애로 컨테이너가 비정상 종료(exit≠0)**: 산출물을 지우지 않는다 → `summary.json`/`progress.jsonl`/`container.log`를 확인 → 같은 조건을 `_retry1`로 재실행. 같은 이름·같은 디렉터리로 재실행하지 않는다.
- **전원 차단·절전으로 끊김**: `docker ps -a`로 상태 확인, 남은 컨테이너가 있으면 `docker wait`/`docker logs`로 마무리하고 실패 시도로 보존. 절전 방지(§0)를 다시 설정하고 `_retry1`로 재시작.
- **절대 하지 말 것**: `results\v2_ext\...` 기존 디렉터리 삭제·덮어쓰기, 같은 이름의 컨테이너 재사용, `--rm` 사용, 실패 시도 지우기, 확인실험 디렉터리(`results\v2_confirmatory`) 수정.

---

## 7. 모든 실행이 끝난 뒤 (집계·보고)

1. `results/v2_ext/run_ext.log`(START/END 줄들)와 위 §5 검증 출력을 이미지/텍스트로 보내 주거나 커밋·푸시한다.
2. **E2 해석에 필요한 것**: 모델별 vs 확인실험 A(같은 seeds 11–20의 paired 비교) — 공통분모 차단율(480), objective-denominator 차단율, 정상 마찰, precision/recall/F1, fallback/latency. `E2_*_seed11_20`의 `run_config.json`이 확정 settings를 갖고 있으므로 확인실험과 같은 방식(E1 script 계열)으로 재분석한다.
3. **E3 해석에 필요한 것**: (a) holdout S6/S8/S9: 조건별·케이스별 차단율(공통분모·objective-denominator)·마찰, (b) drifted: 확인실험 baseline과의 비교(차단율·마찰·정상 거래 차단율·LLM 호출/fallback). 결과가 나오기 전에는 어떤 주장도 하지 않는다.
4. 결과를 보고 커밋·푸시하면 E1처럼 새 브랜치에서 결정적 재분석(표·봉인)을 이어간다. **`main`·`exp/multi-agent-protocol-v2`는 건드리지 않는다.**
5. 끝난 뒤 §0에서 바꾼 `powercfg` 값을 원래 값으로 되돌린다.

---

## 8. 사전 고정 파라미터 요약 (한눈에)

| 파라미터 | 확인실험 B\* (기존) | E2 모델 2개 (신규) | E3a holdout A | E3a holdout B\* | E3b drift A | E3b drift B\* |
|---|---:|---:|---:|---:|---:|---:|
| seeds | 11–20 | 11–20 | 11–20 | 11–20 | 11–20 | 11–20 |
| cases | S1–S5 | S1–S5 | **S6,S8,S9** | S6,S8,S9 | S1–S5 | S1–S5 |
| training-cases | S1,S2,S3 | S1,S2,S3 | S1,S2,S3 | S1,S2,S3 | S1,S2,S3 | S1,S2,S3 |
| bypass-cases | S7_BYPASS | S7_BYPASS | **(없음)** | (없음) | S7_BYPASS | S7_BYPASS |
| campaigns | 3 | 3 | 3 | 3 | 3 | 3 |
| normal-campaigns | 6 | 6 | 6 | 6 | 6 | 6 |
| normal-cases | 4종 | 4종 | 4종 | 4종 | 4종 | 4종 |
| attack-modes | fixed,adaptive,fuzzer | 동일 | 동일 | 동일 | 동일 | 동일 |
| budget / workers / delay | 20 / 4 / 50ms | 동일 | 동일 | 동일 | 동일 | 동일 |
| time-regime | baseline | baseline | baseline | baseline | **drifted** | **drifted** |
| llm-mode | ollama | ollama | **off** | ollama | **off** | ollama |
| defender model | llama3.1:8b | **qwen2.5:7b-instruct / gemma2:9b**(순위대로) | — | llama3.1:8b | — | llama3.1:8b |
| llm-timeout | 180 | **300** | 180 | 180 | 180 | 180 |
| llm-num-predict | 512 | **256** | 512 | 512 | 512 | 512 |
| llm-num-ctx | 4096 | 4096 | 4096 | 4096 | 4096 | 4096 |
| gate-mode / placement | all / gated_advisor | 동일 | all / gated_advisor | 동일 | all / gated_advisor | 동일 |
| llm-block-threshold | 0.8 | 0.8 | 0.8 | 0.8 | 0.8 | 0.8 |
| ml-weight | 0.45 | 0.45 | 0.45 | 0.45 | 0.45 | 0.45 |
| 캠페인 수 | 720 | 720/모델 | **510** | **510** | 720 | 720 |
| 예상 소요(B\*류) | (실측 20.07h) | 0.327×p50 h | ≈2분 | ≈14.2h | ≈2.3분 | ≈20.1h |

- E2는 "예산이 다른 모델 견고성"(B\* 180/512 vs E2 300/256)이므로 논문 표에는 모델별 예산 열을 반드시 붙인다.
- timeout/num_predict는 **모델별 결과를 보기 전에** 이 표 값으로 고정됐다. smoke 게이트(§3.1)로 탈락한 모델은 결과를 바꿔서가 아니라 "이 예산에서 사용 불가"로 기록하고 사전 순서의 예비 후보로 넘어간다.

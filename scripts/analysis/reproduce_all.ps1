param(
    [string]$Root = (Get-Location).Path,
    [string]$TempRoot = "C:\Users\user\AppData\Local\Temp\opencode\v2_10seed_reproduce",
    [string]$Report = "results/v2_10seed/reproduction_check.json",
    [int]$BootstrapSeed = 20261222
)

$ErrorActionPreference = "Stop"
Set-Location $Root
New-Item -ItemType Directory -Force $TempRoot | Out-Null
$aReplay = Join-Path $TempRoot "rules_ml_replay_A.json"
$bReplay = Join-Path $TempRoot "rules_ml_replay_B.json"
$threshold = Join-Path $TempRoot "threshold_sweep_exploratory_v2.json"
$thresholdMd = Join-Path $TempRoot "threshold_sweep_exploratory_v2.md"
$paired = Join-Path $TempRoot "paired_statistics.json"
$pairedMd = Join-Path $TempRoot "paired_statistics.md"

function Invoke-Python {
    param([string[]]$Arguments)
    & python -X utf8 @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Python command failed with exit code ${LASTEXITCODE}: $($Arguments -join ' ')"
    }
}

Invoke-Python @(
    "scripts/analysis/replay_rules_ml.py",
    "--condition-dir", "results/v2_10seed/A_rule_ml_baseline",
    "--output", $aReplay,
    "--training-cases", "S1,S2,S3",
    "--ml-weight", "0.45",
    "--fpr-target", "0.01"
)
Invoke-Python @(
    "scripts/analysis/replay_rules_ml.py",
    "--condition-dir", "results/v2_10seed/B_ollama_llama3.1_8b",
    "--output", $bReplay,
    "--training-cases", "S1,S2,S3",
    "--ml-weight", "0.45",
    "--fpr-target", "0.01"
)
Invoke-Python @(
    "scripts/analysis/threshold_sweep_exploratory.py",
    "--a-dir", "results/v2_10seed/A_rule_ml_baseline",
    "--b-dir", "results/v2_10seed/B_ollama_llama3.1_8b",
    "--b-traces", "results/v2_10seed/B_ollama_llama3.1_8b/ai_traces.jsonl",
    "--replay-b", $bReplay,
    "--output-json", $threshold,
    "--output-md", $thresholdMd,
    "--bootstrap-seed", "$BootstrapSeed",
    "--variant-name", "1-3-prime-rules-ml-plus-llm-v2"
)
Invoke-Python @(
    "scripts/compare_matrix_statistics.py",
    "--input", "results/v2_10seed",
    "--kind", "model",
    "--replicates", "10000",
    "--output", $paired
)

Invoke-Python @(
    "scripts/analysis/compare_reproduction.py",
    "--saved-threshold", "results/v2_10seed/threshold_sweep_exploratory_v2.json",
    "--new-threshold", $threshold,
    "--saved-replay-a", "results/v2_10seed/rules_ml_replay_A.json",
    "--new-replay-a", $aReplay,
    "--saved-replay-b", "results/v2_10seed/rules_ml_replay_B.json",
    "--new-replay-b", $bReplay,
    "--saved-paired", "results/v2_10seed/paired_statistics.json",
    "--new-paired", $paired,
    "--output", $Report
)
Write-Output "REPRODUCTION_COMPLETE report=$Report"

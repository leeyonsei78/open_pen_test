[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ContainerId,

    [string]$OutputDir = "results/v2_10seed/B_ollama_llama3.1_8b",
    [int]$ExpectedCampaigns = 560,
    [int]$ExpectedSeeds = 10,
    [int]$IntervalSeconds = 1800,
    [int]$PollSeconds = 10,
    [datetime]$WarnAfter = (Get-Date).Date.AddDays(1).AddHours(18)
)

$ErrorActionPreference = "Continue"
$outputPath = [IO.Path]::GetFullPath($OutputDir)
$progressPath = Join-Path $outputPath "progress.jsonl"
$monitorPath = Join-Path $outputPath "monitor.log"
New-Item -ItemType Directory -Force $outputPath | Out-Null

$seenRunning = $false
$nextLogAt = Get-Date

function Read-ProgressRows {
    if (-not (Test-Path $progressPath)) {
        return @()
    }

    $rows = @()
    foreach ($line in Get-Content -LiteralPath $progressPath -ErrorAction SilentlyContinue) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        try {
            $rows += ($line | ConvertFrom-Json)
        } catch {
            # Ignore a line while the runner is still flushing it.
        }
    }
    return $rows
}

function Convert-ToUtcDateTime([object]$Value) {
    if ($null -eq $Value) {
        return $null
    }
    try {
        return ([datetime]::Parse([string]$Value)).ToUniversalTime()
    } catch {
        return $null
    }
}

function Get-ContainerState {
    $raw = docker inspect --format '{{json .State}}' $ContainerId 2>$null | Out-String
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [pscustomobject]@{
            Status   = "missing"
            ExitCode = $null
        }
    }
    try {
        $state = $raw | ConvertFrom-Json
        return [pscustomobject]@{
            Status   = [string]$state.Status
            ExitCode = $state.ExitCode
        }
    } catch {
        return [pscustomobject]@{
            Status   = "unknown"
            ExitCode = $null
        }
    }
}

function Get-OllamaSummary {
    $lines = @(ollama ps 2>$null)
    foreach ($line in $lines) {
        if ($line -match '^(?<model>\S+)\s+.*?(?<cpu>\d+)%/(?<gpu>\d+)%\s+CPU/GPU') {
            return "$($Matches['model']) $($Matches['cpu'])% CPU/$($Matches['gpu'])% GPU"
        }
    }
    return "none"
}

function Write-MonitorRecord([switch]$FinalRecord) {
    $now = Get-Date
    $nowUtc = $now.ToUniversalTime()
    $rows = @(Read-ProgressRows)
    $started = @($rows | Where-Object { $_.event -eq "started" } | Select-Object -First 1)
    $campaignRows = @($rows | Where-Object { $_.event -eq "campaign_completed" })
    $latestCampaign = $null
    if ($campaignRows.Count -gt 0) {
        $latestCampaign = $campaignRows[$campaignRows.Count - 1]
    }

    $completedCampaigns = 0
    $completedSeeds = 0
    $calls = 0
    $fallbacks = 0
    $timeouts = 0
    if ($null -ne $latestCampaign) {
        $completedCampaigns = [int]$latestCampaign.completed_campaigns
        $calls = [int]$latestCampaign.llm.defender_calls
        $fallbacks = [int]$latestCampaign.llm.defender_fallbacks
        $timeouts = [int]$latestCampaign.llm.defender_timeouts
    }
    $seedRows = @($rows | Where-Object { $_.event -eq "seed_completed" })
    if ($seedRows.Count -gt 0) {
        $completedSeeds = [int]$seedRows[$seedRows.Count - 1].completed_seeds
    }

    $startUtc = $null
    if ($started.Count -gt 0) {
        $startUtc = Convert-ToUtcDateTime $started[0].started_utc
    }
    if ($null -eq $startUtc) {
        $startUtc = $nowUtc
    }
    $elapsed = $nowUtc - $startUtc
    $elapsedText = "{0:00}:{1:00}:{2:00}" -f [math]::Floor($elapsed.TotalHours), $elapsed.Minutes, $elapsed.Seconds

    $cutoffUtc = $nowUtc.AddSeconds(-1 * $IntervalSeconds)
    $baselineCampaigns = @(
        $campaignRows |
            Where-Object {
                $recorded = Convert-ToUtcDateTime $_.recorded_at
                $null -ne $recorded -and $recorded -le $cutoffUtc
            } |
            Select-Object -Last 1
    )
    $baseline = $null
    if ($baselineCampaigns.Count -gt 0) {
        $baseline = $baselineCampaigns[0]
    }

    $windowSeconds = $IntervalSeconds
    if ($null -eq $baseline) {
        $windowSeconds = [math]::Max(1, [int]$elapsed.TotalSeconds)
        $baselineCampaignCount = 0
        $baselineCalls = 0
        $baselineFallbacks = 0
    } else {
        $baselineRecorded = Convert-ToUtcDateTime $baseline.recorded_at
        $windowSeconds = [math]::Max(1, [int]($nowUtc - $baselineRecorded).TotalSeconds)
        $baselineCampaignCount = [int]$baseline.completed_campaigns
        $baselineCalls = [int]$baseline.llm.defender_calls
        $baselineFallbacks = [int]$baseline.llm.defender_fallbacks
    }

    $windowCampaigns = [math]::Max(0, $completedCampaigns - $baselineCampaignCount)
    $windowCalls = [math]::Max(0, $calls - $baselineCalls)
    $windowFallbacks = [math]::Max(0, $fallbacks - $baselineFallbacks)
    $fallbackRate = 0.0
    if ($windowCalls -gt 0) {
        $fallbackRate = 100.0 * $windowFallbacks / $windowCalls
    }
    $campaignsPerHour = 0.0
    if ($windowSeconds -gt 0) {
        $campaignsPerHour = 3600.0 * $windowCampaigns / $windowSeconds
    }
    $remainingCampaigns = [math]::Max(0, $ExpectedCampaigns - $completedCampaigns)
    $etaText = "unknown"
    $eta = $null
    if ($campaignsPerHour -gt 0 -and $remainingCampaigns -gt 0) {
        $eta = $now.AddHours($remainingCampaigns / $campaignsPerHour)
        $etaText = $eta.ToString("yyyy-MM-dd HH:mm:ss zzz")
    } elseif ($remainingCampaigns -eq 0) {
        $etaText = "complete"
    }

    $container = Get-ContainerState
    if ($container.Status -eq "running") {
        $script:seenRunning = $true
    }
    $ollama = Get-OllamaSummary
    $warnings = @()
    if ($fallbackRate -gt 5.0) {
        $warnings += "fallback_rate_gt_5pct"
    }
    if ($windowSeconds -ge $IntervalSeconds -and $windowCampaigns -eq 0) {
        $warnings += "no_campaign_progress_30m"
    }
    if ($script:seenRunning -and $container.Status -ne "running") {
        $warnings += "container_ended"
    }
    if ($null -ne $eta -and $eta -gt $WarnAfter) {
        $warnings += "eta_after_tomorrow_18_00"
    }
    if ($FinalRecord) {
        $warnings += "monitor_stopped_exit_code_$($container.ExitCode)"
    }

    $prefix = ""
    if ($warnings.Count -gt 0) {
        $prefix = "[WARN] "
    }
    $format = "{0}[{1}] elapsed={2} campaigns={3}/{4} seeds={5}/{6} " +
        "llm_calls={7} fallback={8} timeout={9} fallback_30m={10:N2}% " +
        "campaigns_30m={11} rate_30m={12:N2}/h remaining={13} eta={14} " +
        "ollama='{15}' docker={16} exit={17}"
    $line = $format -f @(
        $prefix
        $now.ToString("yyyy-MM-dd HH:mm:ss zzz")
        $elapsedText
        $completedCampaigns
        $ExpectedCampaigns
        $completedSeeds
        $ExpectedSeeds
        $calls
        $fallbacks
        $timeouts
        $fallbackRate
        $windowCampaigns
        $campaignsPerHour
        $remainingCampaigns
        $etaText
        $ollama
        $container.Status
        $container.ExitCode
    )
    Add-Content -LiteralPath $monitorPath -Value $line -Encoding UTF8
}

while ($true) {
    $now = Get-Date
    $state = Get-ContainerState
    if ($now -ge $nextLogAt) {
        Write-MonitorRecord
        $nextLogAt = $now.AddSeconds($IntervalSeconds)
    }
    if (
        $seenRunning -and
        $state.Status -ne "running" -and
        $state.Status -ne "created"
    ) {
        Write-MonitorRecord -FinalRecord
        break
    }
    Start-Sleep -Seconds ([math]::Max(1, $PollSeconds))
}

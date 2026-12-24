[CmdletBinding()]
param(
    [string]$ResultRoot = "results/v2_confirmatory",
    [int]$ProgressIntervalSeconds = 600,
    [int]$MonitorIntervalSeconds = 1800,
    [int]$PollSeconds = 30
)

$ErrorActionPreference = "Continue"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$rootPath = [IO.Path]::GetFullPath((Join-Path $repoRoot $ResultRoot))
$progressLog = Join-Path $rootPath "progress.log"
$monitorLog = Join-Path $rootPath "monitor.log"
New-Item -ItemType Directory -Force $rootPath | Out-Null

$conditions = @(
    [pscustomobject]@{
        Name = "A"
        Directory = "A_seed11_20"
        Container = "finsec-confirmatory-A-seed11-20"
        ExpectedCampaigns = 720
        ExpectedSeeds = 10
    }
    [pscustomobject]@{
        Name = "B*"
        Directory = "B_star_seed11_20"
        Container = "finsec-confirmatory-Bstar-seed11-20"
        ExpectedCampaigns = 720
        ExpectedSeeds = 10
    }
)

function Get-KstNow {
    return [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId(
        [DateTimeOffset]::UtcNow,
        "Korea Standard Time"
    )
}

function Convert-ToUtc([object]$Value) {
    if ($null -eq $Value) {
        return $null
    }
    try {
        return ([DateTimeOffset]::Parse([string]$Value)).ToUniversalTime()
    } catch {
        return $null
    }
}

function Read-ProgressRows([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }
    $rows = @()
    foreach ($line in Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        try {
            $rows += ($line | ConvertFrom-Json)
        } catch {
            # Ignore a partially flushed JSON line.
        }
    }
    return $rows
}

function Get-ContainerState([string]$ContainerName) {
    $status = @(docker ps -a --filter "name=^/$ContainerName$" --format "{{.Status}}" 2>$null)
    if ($status.Count -eq 0) {
        return "missing"
    }
    return [string]$status[0]
}

function Get-LatestCounter([object]$Row, [string]$Property) {
    if ($null -eq $Row -or $null -eq $Row.llm) {
        return 0
    }
    $value = $Row.llm.$Property
    if ($null -eq $value) {
        return 0
    }
    return [int]$value
}

function Get-ConditionSnapshot([object]$Condition, [DateTimeOffset]$NowUtc) {
    $directory = Join-Path $rootPath $Condition.Directory
    $progressPath = Join-Path $directory "progress.jsonl"
    $rows = @(Read-ProgressRows $progressPath)
    $campaignRows = @($rows | Where-Object { $_.event -eq "campaign_completed" })
    $latest = $null
    if ($campaignRows.Count -gt 0) {
        $latest = $campaignRows[$campaignRows.Count - 1]
    }
    $started = @($rows | Where-Object { $_.event -eq "started" } | Select-Object -First 1)
    $startUtc = $null
    if ($started.Count -gt 0) {
        $startUtc = Convert-ToUtc $started[0].started_utc
    }
    $completed = 0
    $total = $Condition.ExpectedCampaigns
    $seed = "unknown"
    $completedSeeds = 0
    $calls = 0
    $fallbacks = 0
    $timeouts = 0
    if ($null -ne $latest) {
        $completed = [int]$latest.completed_campaigns
        if ($null -ne $latest.total_campaigns) {
            $total = [int]$latest.total_campaigns
        }
        $seed = [string]$latest.seed
        $calls = Get-LatestCounter $latest "defender_calls"
        $fallbacks = Get-LatestCounter $latest "defender_fallbacks"
        $timeouts = Get-LatestCounter $latest "defender_timeouts"
    }
    $seedRows = @($rows | Where-Object { $_.event -eq "seed_completed" })
    if ($seedRows.Count -gt 0) {
        $completedSeeds = [int]$seedRows[$seedRows.Count - 1].completed_seeds
    }

    $cutoff = $NowUtc.AddSeconds(-1800)
    $baseline = @(
        $campaignRows |
            Where-Object {
                $recorded = Convert-ToUtc $_.recorded_at
                $null -ne $recorded -and $recorded -le $cutoff
            } |
            Select-Object -Last 1
    )
    $baselineCampaigns = 0
    $baselineCalls = 0
    $baselineFallbacks = 0
    $windowSeconds = 1800
    if ($baseline.Count -gt 0) {
        $baselineCampaigns = [int]$baseline[0].completed_campaigns
        $baselineCalls = Get-LatestCounter $baseline[0] "defender_calls"
        $baselineFallbacks = Get-LatestCounter $baseline[0] "defender_fallbacks"
        $baselineTime = Convert-ToUtc $baseline[0].recorded_at
        $windowSeconds = [math]::Max(1, [int]($NowUtc - $baselineTime).TotalSeconds)
    } elseif ($null -ne $startUtc) {
        $windowSeconds = [math]::Max(1, [int]($NowUtc - $startUtc).TotalSeconds)
    }
    $windowCampaigns = [math]::Max(0, $completed - $baselineCampaigns)
    $windowCalls = [math]::Max(0, $calls - $baselineCalls)
    $windowFallbacks = [math]::Max(0, $fallbacks - $baselineFallbacks)
    $recentFallbackRate = $null
    if ($windowCalls -gt 0) {
        $recentFallbackRate = 100.0 * $windowFallbacks / $windowCalls
    }
    $windowRate = 3600.0 * $windowCampaigns / [math]::Max(1, $windowSeconds)
    $overallRate = 0.0
    if ($null -ne $startUtc -and $completed -gt 0) {
        $overallRate = 3600.0 * $completed / [math]::Max(1, [int]($NowUtc - $startUtc).TotalSeconds)
    }
    $rate = if ($windowRate -gt 0) { $windowRate } else { $overallRate }
    $remaining = [math]::Max(0, $total - $completed)
    $eta = "unknown"
    if ($remaining -eq 0 -and $completed -gt 0) {
        $eta = "complete"
    } elseif ($rate -gt 0) {
        $eta = (Get-KstNow).AddSeconds($remaining * 3600.0 / $rate).ToString("o")
    }
    $state = Get-ContainerState $Condition.Container
    $exitPath = Join-Path $directory "exit_code.json"
    if (Test-Path -LiteralPath $exitPath) {
        try {
            $exit = Get-Content -LiteralPath $exitPath -Raw | ConvertFrom-Json
            $state = "exited($($exit.exit_code))"
        } catch {
            $state = "exit_record_present"
        }
    }
    $warnings = @()
    $hasThirtyMinuteWindow = ($null -ne $startUtc -and ($NowUtc - $startUtc).TotalSeconds -ge 1800)
    if ($hasThirtyMinuteWindow -and $null -ne $recentFallbackRate -and $recentFallbackRate -gt 20.0) {
        $warnings += "fallback_30m_gt_20pct"
    }
    if ($hasThirtyMinuteWindow -and $windowCampaigns -eq 0) {
        $warnings += "no_campaign_progress_30m"
    }
    [pscustomobject]@{
        Name = $Condition.Name
        Seed = $seed
        Completed = $completed
        Total = $total
        CompletedSeeds = $completedSeeds
        ExpectedSeeds = $Condition.ExpectedSeeds
        Rate = $rate
        Calls = $calls
        Fallbacks = $fallbacks
        RecentFallbackRate = $recentFallbackRate
        Timeouts = $timeouts
        Eta = $eta
        State = $state
        Warnings = $warnings
        Done = (Test-Path -LiteralPath $exitPath)
    }
}

function Format-Snapshot([object]$Snapshot, [DateTimeOffset]$NowKst) {
    $warningPrefix = ""
    if ($Snapshot.Warnings.Count -gt 0) {
        $warningPrefix = "[WARN] "
    }
    $fallbackRateText = if ($null -eq $Snapshot.RecentFallbackRate) { "NA" } else { "{0:N2}%" -f $Snapshot.RecentFallbackRate }
    return "{0}{1} | 조건={2} | 현재 seed={3} | 완료 campaigns={4}/{5} | 시간당 처리량={6:N2}/h | LLM 호출 수={7} | fallback 누적={8} | 최근 30분 비율={9} | timeout 수={10} | 예상 종료 시각={11} | 상태={12}" -f @(
        $warningPrefix
        $NowKst.ToString("o")
        $Snapshot.Name
        $Snapshot.Seed
        $Snapshot.Completed
        $Snapshot.Total
        $Snapshot.Rate
        $Snapshot.Calls
        $Snapshot.Fallbacks
        $fallbackRateText
        $Snapshot.Timeouts
        $Snapshot.Eta
        $Snapshot.State
    )
}

$nextProgress = [DateTimeOffset]::UtcNow
$nextMonitor = [DateTimeOffset]::UtcNow
$startedSeen = $false

while ($true) {
    $nowUtc = [DateTimeOffset]::UtcNow
    $snapshots = @($conditions | ForEach-Object { Get-ConditionSnapshot $_ $nowUtc })
    if ($snapshots | Where-Object { $_.State -notin @("missing", "exited(0)") }) {
        $startedSeen = $true
    }
    if ($nowUtc -ge $nextProgress) {
        $nowKst = Get-KstNow
        foreach ($snapshot in $snapshots) {
            Add-Content -LiteralPath $progressLog -Value (Format-Snapshot $snapshot $nowKst) -Encoding UTF8
        }
        $nextProgress = $nowUtc.AddSeconds($ProgressIntervalSeconds)
    }
    if ($nowUtc -ge $nextMonitor) {
        $nowKst = Get-KstNow
        foreach ($snapshot in $snapshots) {
            Add-Content -LiteralPath $monitorLog -Value (Format-Snapshot $snapshot $nowKst) -Encoding UTF8
        }
        $nextMonitor = $nowUtc.AddSeconds($MonitorIntervalSeconds)
    }
    $completePath = Join-Path $rootPath "run_complete.json"
    if (Test-Path -LiteralPath $completePath) {
        $nowKst = Get-KstNow
        foreach ($snapshot in $snapshots) {
            Add-Content -LiteralPath $monitorLog -Value (Format-Snapshot $snapshot $nowKst) -Encoding UTF8
        }
        break
    }
    Start-Sleep -Seconds ([math]::Max(1, $PollSeconds))
}

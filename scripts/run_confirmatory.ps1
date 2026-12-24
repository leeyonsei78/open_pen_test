[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$resultRoot = Join-Path $repoRoot "results\v2_confirmatory"
$logPath = Join-Path $resultRoot "run_confirmatory.log"
$manifestPath = Join-Path $resultRoot "run_manifest.json"
$powerBeforePath = Join-Path $resultRoot "power_before.txt"
$monitorPath = Join-Path $repoRoot "scripts\monitor_b_run.ps1"
$runCompletePath = Join-Path $resultRoot "run_complete.json"

$aCommand = @'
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
'@

$bStarCommand = @'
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
'@

function Get-KstNow {
    return [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId(
        [DateTimeOffset]::UtcNow,
        "Korea Standard Time"
    )
}

function Write-RunLog([string]$Message) {
    Add-Content -LiteralPath $logPath -Value $Message -Encoding UTF8
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-NativeText([string]$CommandText) {
    $previousErrorActionPreference = $ErrorActionPreference
    $previousNativePreference = $PSNativeCommandUseErrorActionPreference
    $ErrorActionPreference = "Continue"
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        $output = @(Invoke-Expression $CommandText 2>&1)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
        $PSNativeCommandUseErrorActionPreference = $previousNativePreference
    }
    return [pscustomobject]@{
        Output = $output
        ExitCode = $exitCode
    }
}

function Invoke-PowerChange([string]$Setting, [int]$Minutes) {
    $native = Invoke-NativeText ("powercfg /change {0} {1}" -f $Setting, $Minutes)
    $output = $native.Output
    $code = $native.ExitCode
    Write-RunLog ("[POWER] powercfg /change {0} {1}; exit_code={2}" -f $Setting, $Minutes, $code)
    foreach ($line in $output) {
        if (-not [string]::IsNullOrWhiteSpace([string]$line)) {
            Write-RunLog ("[POWER] {0}" -f [string]$line)
        }
    }
    if ($code -ne 0) {
        throw "powercfg /change failed for $Setting with exit code $code"
    }
}

function Write-Sha256Sums([string]$Directory) {
    $sumPath = Join-Path $Directory "SHA256SUMS.txt"
    $lines = @(
        Get-ChildItem -LiteralPath $Directory -Recurse -File |
            Where-Object { $_.FullName -ne $sumPath } |
            Sort-Object FullName |
            ForEach-Object {
                $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                $relative = $_.FullName.Substring($Directory.Length).TrimStart("\", "/")
                "{0} *{1}" -f $hash, ($relative -replace "\\", "/")
            }
    )
    Set-Content -LiteralPath $sumPath -Value $lines -Encoding UTF8
    Write-RunLog ("[HASH] {0} written; files_hashed={1}" -f $sumPath, $lines.Count)
}

function Get-PowerBeforeValues {
    if (-not (Test-Path -LiteralPath $powerBeforePath)) {
        throw "Missing power_before.txt; refusing to change power settings"
    }
    $values = @{}
    foreach ($line in Get-Content -LiteralPath $powerBeforePath) {
        if ($line -match "^(standby_timeout_ac_minutes|standby_timeout_dc_minutes|hibernate_timeout_ac_minutes|hibernate_timeout_dc_minutes|disk_timeout_ac_minutes|disk_timeout_dc_minutes)=(\d+)$") {
            $values[$Matches[1]] = [int]$Matches[2]
        }
    }
    $required = @(
        "standby_timeout_ac_minutes", "standby_timeout_dc_minutes",
        "hibernate_timeout_ac_minutes", "hibernate_timeout_dc_minutes",
        "disk_timeout_ac_minutes", "disk_timeout_dc_minutes"
    )
    foreach ($key in $required) {
        if (-not $values.ContainsKey($key)) {
            throw "Missing $key in power_before.txt"
        }
    }
    return $values
}

function Get-ExactContainerId([object[]]$Output) {
    $ids = @(
        $Output |
            ForEach-Object { [string]$_ } |
            Where-Object { $_ -match "^[0-9a-f]{12,64}$" }
    )
    if ($ids.Count -eq 0) {
        throw "docker compose run did not return a container ID. Output: $($Output -join ' | ')"
    }
    return $ids[$ids.Count - 1]
}

function Invoke-Condition(
    [string]$Condition,
    [string]$ContainerName,
    [string]$OutputRelativePath,
    [string]$CommandText,
    [string]$CommandHash
) {
    $outputPath = Join-Path $repoRoot $OutputRelativePath
    if (Test-Path -LiteralPath $outputPath) {
        throw "Refusing to overwrite existing condition directory: $OutputRelativePath"
    }
    New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

    $existingResult = Invoke-NativeText ("docker ps -a --filter `"name=^/{0}$`" --format `"{{.Names}}`"" -f $ContainerName)
    if ($existingResult.ExitCode -ne 0) {
        throw "docker ps -a preflight failed for $ContainerName with exit code $($existingResult.ExitCode)"
    }
    $existing = @($existingResult.Output | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($existing.Count -gt 0) {
        throw "Container already exists: $ContainerName"
    }

    $started = Get-KstNow
    Write-RunLog ("[START {0}] started_kst={1} container={2} command_sha256={3}" -f $Condition, $started.ToString("o"), $ContainerName, $CommandHash)

    Push-Location $repoRoot
    try {
        $composeResult = Invoke-NativeText $CommandText
        $composeOutput = $composeResult.Output
        $composeCode = $composeResult.ExitCode
    } finally {
        Pop-Location
    }
    if ($composeCode -ne 0) {
        Write-RunLog ("[START {0}] docker compose exit_code={1}" -f $Condition, $composeCode)
        foreach ($line in $composeOutput) {
            Write-RunLog ("[START {0}] {1}" -f $Condition, [string]$line)
        }
        throw "docker compose run failed for $Condition with exit code $composeCode"
    }
    $containerId = Get-ExactContainerId $composeOutput
    Write-RunLog ("[START {0}] container_id={1}" -f $Condition, $containerId)

    $waitResult = Invoke-NativeText ("docker wait {0}" -f $ContainerName)
    $waitOutput = $waitResult.Output
    $waitCommandCode = $waitResult.ExitCode
    if ($waitCommandCode -ne 0) {
        Write-RunLog ("[END {0}] docker wait command failed with exit_code={1}; container preserved" -f $Condition, $waitCommandCode)
        throw "docker wait failed for $Condition; preserving container and output"
    }
    $exitValues = @(
        $waitOutput |
            ForEach-Object { [string]$_ } |
            Where-Object { $_ -match "^-?\d+$" }
    )
    if ($exitValues.Count -eq 0) {
        Write-RunLog ("[END {0}] docker wait returned no numeric exit code; container preserved" -f $Condition)
        throw "docker wait returned no numeric exit code for $Condition"
    }
    $exitCode = [int]$exitValues[$exitValues.Count - 1]
    $ended = Get-KstNow
    $durationSeconds = [math]::Round(($ended - $started).TotalSeconds, 3)
    $exitRecord = [ordered]@{
        condition = $Condition
        container_name = $ContainerName
        container_id = $containerId
        exit_code = $exitCode
        docker_wait_command_exit_code = $waitCommandCode
        started_kst = $started.ToString("o")
        ended_kst = $ended.ToString("o")
        duration_seconds = $durationSeconds
        recorded_utc = [DateTimeOffset]::UtcNow.ToString("o")
    }
    $exitRecord | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $outputPath "exit_code.json") -Encoding UTF8

    $logsResult = Invoke-NativeText ("docker logs {0}" -f $ContainerName)
    $logsCode = $logsResult.ExitCode
    Set-Content -LiteralPath (Join-Path $outputPath "container.log") -Value $logsResult.Output -Encoding UTF8
    if ($logsCode -ne 0) {
        Write-RunLog ("[END {0}] docker logs failed with exit_code={1}; container preserved" -f $Condition, $logsCode)
        throw "docker logs failed for $Condition; preserving container and outputs"
    }

    $rmResult = Invoke-NativeText ("docker rm {0}" -f $ContainerName)
    $rmCode = $rmResult.ExitCode
    Set-Content -LiteralPath (Join-Path $outputPath "container.rm.log") -Value $rmResult.Output -Encoding UTF8
    if ($rmCode -ne 0) {
        Write-RunLog ("[END {0}] docker rm failed with exit_code={1}; container preserved" -f $Condition, $rmCode)
        throw "docker rm failed for $Condition; preserving container and outputs"
    }

    Write-Sha256Sums $outputPath
    Write-RunLog ("[END {0}] ended_kst={1} exit_code={2} duration_seconds={3}" -f $Condition, $ended.ToString("o"), $exitCode, $durationSeconds)
    Add-Content -LiteralPath (Join-Path $resultRoot "progress.log") -Value ("[DONE {0}] exit_code={1}" -f $Condition, $exitCode) -Encoding UTF8
    return $exitCode
}

$runStatus = "RUNNING"
$runError = $null
$locationPushed = $false

try {
    New-Item -ItemType Directory -Path $resultRoot -Force | Out-Null
    $runHash = Get-Sha256 $PSCommandPath
    $monitorHash = Get-Sha256 $monitorPath
    $startKst = Get-KstNow
    if (Test-Path -LiteralPath $logPath) {
        Add-Content -LiteralPath $logPath -Value @(
            ("[ATTEMPT2] run_confirmatory.ps1_sha256={0}" -f $runHash)
            ("[ATTEMPT2] monitor_b_run.ps1_sha256={0}" -f $monitorHash)
            ("[ATTEMPT2] run_started_kst={0}" -f $startKst.ToString("o"))
        ) -Encoding UTF8
    } else {
        Set-Content -LiteralPath $logPath -Value @(
            ("run_confirmatory.ps1_sha256={0}" -f $runHash)
            ("monitor_b_run.ps1_sha256={0}" -f $monitorHash)
            ("run_started_kst={0}" -f $startKst.ToString("o"))
        ) -Encoding UTF8
    }
    Write-RunLog "[INFO] monitor_b_run.ps1 was updated to monitor both A and B*; experiment code was not changed."
    Write-RunLog "[INFO] Commands are executed sequentially from AMENDMENT_1; no --rm is used."

    if (-not (Test-Path -LiteralPath $manifestPath)) {
        throw "Missing run_manifest.json; refusing to start"
    }
    $powerValues = Get-PowerBeforeValues
    foreach ($conditionDir in @(
        (Join-Path $resultRoot "A_seed11_20"),
        (Join-Path $resultRoot "B_star_seed11_20")
    )) {
        if (Test-Path -LiteralPath $conditionDir) {
            throw "Refusing to overwrite existing condition directory: $conditionDir"
        }
    }

    Write-RunLog "[INFO] Applying interruption-prevention AC power settings."
    Invoke-PowerChange "standby-timeout-ac" 0
    Invoke-PowerChange "hibernate-timeout-ac" 0
    Invoke-PowerChange "disk-timeout-ac" 0

    $aHash = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($aCommand.TrimEnd("`r", "`n")))) -Algorithm SHA256).Hash.ToLowerInvariant()
    $bHash = (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($bStarCommand.TrimEnd("`r", "`n")))) -Algorithm SHA256).Hash.ToLowerInvariant()
    $exitA = Invoke-Condition "A" "finsec-confirmatory-A-seed11-20" "results\v2_confirmatory\A_seed11_20" $aCommand.TrimEnd("`r", "`n") $aHash
    if ($exitA -ne 0) {
        throw "A exited with code $exitA; B* was not started"
    }

    $exitB = Invoke-Condition "B*" "finsec-confirmatory-Bstar-seed11-20" "results\v2_confirmatory\B_star_seed11_20" $bStarCommand.TrimEnd("`r", "`n") $bHash
    $runStatus = if ($exitB -eq 0) { "COMPLETED" } else { "FAILED" }
    if ($exitB -ne 0) {
        throw "B* exited with code $exitB"
    }
}
catch {
    $runStatus = "FAILED"
    $runError = $_.Exception.ToString()
    if (Test-Path -LiteralPath $logPath) {
        Write-RunLog ("[ERROR] {0}" -f $runError)
    }
    throw
}
finally {
    try {
        if (Test-Path -LiteralPath $logPath) {
            Write-RunLog "[INFO] Restoring power settings from power_before.txt."
            $restore = Get-PowerBeforeValues
            Invoke-PowerChange "standby-timeout-ac" $restore["standby_timeout_ac_minutes"]
            Invoke-PowerChange "standby-timeout-dc" $restore["standby_timeout_dc_minutes"]
            Invoke-PowerChange "hibernate-timeout-ac" $restore["hibernate_timeout_ac_minutes"]
            Invoke-PowerChange "hibernate-timeout-dc" $restore["hibernate_timeout_dc_minutes"]
            Invoke-PowerChange "disk-timeout-ac" $restore["disk_timeout_ac_minutes"]
            Invoke-PowerChange "disk-timeout-dc" $restore["disk_timeout_dc_minutes"]
            $afterQueryResult = Invoke-NativeText "powercfg /query"
            $afterQuery = ($afterQueryResult.Output -join "`r`n").TrimEnd()
            Write-RunLog "[POWER] powercfg /query after restore:"
            foreach ($line in ($afterQuery -split "`r?`n")) {
                Write-RunLog ("[POWER] {0}" -f $line)
            }
            $endKst = Get-KstNow
            $complete = [ordered]@{
                status = $runStatus
                started_kst = $startKst.ToString("o")
                ended_kst = $endKst.ToString("o")
                error = $runError
            }
            $complete | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $runCompletePath -Encoding UTF8
            Write-RunLog ("[RUN {0}] ended_kst={1}" -f $runStatus, $endKst.ToString("o"))
        }
    }
    catch {
        if (Test-Path -LiteralPath $logPath) {
            Write-RunLog ("[ERROR] Power restoration failed: {0}" -f $_.Exception.ToString())
        }
        $global:LASTEXITCODE = 1
    }
}

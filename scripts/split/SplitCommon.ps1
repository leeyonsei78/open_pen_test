# Shared helpers for the split-deployment scripts (dot-source this file).
Set-StrictMode -Version 2.0

$script:SplitRulePrefix = "FinSec Split"

function Test-PrivateIPv4([string]$Address) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $ip.GetAddressBytes()
    if ($b[3] -eq 0 -or $b[3] -eq 255) { return $false }
    if ($b[0] -eq 10) { return $true }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
    return $false
}

function Assert-PrivateIPv4([string]$Address, [string]$Name) {
    if (-not (Test-PrivateIPv4 $Address)) {
        throw "$Name must be one private IPv4 host address (10/8, 172.16/12, 192.168/16): '$Address'"
    }
}

function Assert-SplitPort([int]$Port) {
    if ($Port -lt 1024 -or $Port -gt 65535) { throw "Port must be 1024-65535: $Port" }
}

function ConvertTo-UInt32IP([string]$Address) {
    $b = ([System.Net.IPAddress]::Parse($Address)).GetAddressBytes()
    return ([uint32]$b[0] -shl 24) + ([uint32]$b[1] -shl 16) + ([uint32]$b[2] -shl 8) + [uint32]$b[3]
}

function ConvertFrom-UInt32IP([uint32]$Value) {
    return "{0}.{1}.{2}.{3}" -f (($Value -shr 24) -band 255), (($Value -shr 16) -band 255), (($Value -shr 8) -band 255), ($Value -band 255)
}

# Every IPv4 address except $Address, as two ranges (for a block rule).
function Get-AllExceptRanges([string]$Address) {
    $v = ConvertTo-UInt32IP $Address
    return @(
        ("0.0.0.0-" + (ConvertFrom-UInt32IP ([uint32]($v - 1)))),
        ((ConvertFrom-UInt32IP ([uint32]($v + 1))) + "-255.255.255.255")
    )
}

function Read-SplitEnv([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing $Path. Run New-SplitConfig.ps1 on the PC first." }
    $values = @{}
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
        $key, $value = $line -split '=', 2
        $values[$key.Trim()] = $value.Trim()
    }
    return $values
}

function Test-TcpPort([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 3000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($TargetHost, $Port)
        if (-not $task.Wait($TimeoutMs)) { return $false }
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-Sha256Text([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Invoke-Quiet([scriptblock]$Block) {
    try { return (& $Block 2>$null | Out-String).Trim() } catch { return $null }
}

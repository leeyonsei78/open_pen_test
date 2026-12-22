<#
.SYNOPSIS
  Create split.env (run token + the two addresses + the one port).
  Run once on the PC, then copy split.env to the laptop by hand (USB).
  split.env is git-ignored. Make a new one for every experiment run.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PcIp,
    [Parameter(Mandatory = $true)][string]$LaptopIp,
    [int]$Port = 18080,
    [string]$NatPeerIp = "",
    [string]$Path = "split.env"
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "SplitCommon.ps1")

Assert-PrivateIPv4 $PcIp "PcIp"
Assert-PrivateIPv4 $LaptopIp "LaptopIp"
if ($PcIp -eq $LaptopIp) { throw "PcIp and LaptopIp must differ" }
if ($NatPeerIp) { Assert-PrivateIPv4 $NatPeerIp "NatPeerIp" }
Assert-SplitPort $Port

$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$token = ([BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()

$lines = @(
    "# FinSec split deployment. Synthetic lab only. Do not commit.",
    "# Created $(Get-Date -Format o)",
    "FINSEC_SPLIT_TOKEN=$token",
    "SPLIT_PC_IP=$PcIp",
    "SPLIT_LAPTOP_IP=$LaptopIp",
    "SPLIT_PORT=$Port",
    "SPLIT_NAT_PEER_IP=$NatPeerIp"
)
Set-Content -LiteralPath $Path -Value $lines -Encoding ASCII
Write-Host "Wrote $Path (token SHA-256 prefix: $((Get-Sha256Text $token).Substring(0, 12)))."
Write-Host "Copy this same file to the laptop's repo folder. Both machines must show the same prefix in preflight."

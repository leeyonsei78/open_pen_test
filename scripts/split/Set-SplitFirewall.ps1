<#
.SYNOPSIS
  Add or remove the Windows Firewall rules for the split deployment.
  Run in an elevated (Administrator) PowerShell.

  PC:     allow inbound TCP <Port> from <LaptopIp> only, on <PcIp> only;
          block inbound TCP <Port> from every other address.
          (Ollama stays bound to 127.0.0.1, which the preflight checks; no
          firewall rule is added for it, so the container keeps reaching it.)
  Laptop: allow outbound TCP to <PcIp>:<Port>.

  -StrictOutbound additionally sets the default outbound action to Block on
  all profiles (previous values are saved and restored by -Action Remove).
  It can stop Docker Desktop or WSL from working; test it before a long run.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet("PC", "Laptop")][string]$Role,
    [Parameter(Mandatory = $true)][ValidateSet("Add", "Remove", "Show")][string]$Action,
    [string]$EnvFile = "split.env",
    [switch]$StrictOutbound
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "SplitCommon.ps1")

$envValues = Read-SplitEnv $EnvFile
$PcIp = $envValues["SPLIT_PC_IP"]
$LaptopIp = $envValues["SPLIT_LAPTOP_IP"]
$Port = [int]$envValues["SPLIT_PORT"]
Assert-PrivateIPv4 $PcIp "SPLIT_PC_IP"
Assert-PrivateIPv4 $LaptopIp "SPLIT_LAPTOP_IP"
Assert-SplitPort $Port

$group = "$script:SplitRulePrefix"
$stateFile = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $EnvFile)) "split_firewall_state_$Role.json"

function Show-SplitRules {
    $rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
    foreach ($rule in $rules) {
        $addr = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        "{0} | {1} {2} | local {3}:{4} | remote {5}:{6} | enabled={7}" -f $rule.DisplayName, $rule.Direction, $rule.Action, ($addr.LocalAddress -join ","), $port.LocalPort, ($addr.RemoteAddress -join ","), $port.RemotePort, $rule.Enabled
    }
    Get-NetFirewallProfile | ForEach-Object { "profile {0}: inbound={1} outbound={2} enabled={3}" -f $_.Name, $_.DefaultInboundAction, $_.DefaultOutboundAction, $_.Enabled }
}

if ($Action -eq "Show") { Show-SplitRules; return }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this in an Administrator PowerShell."
}

if ($Action -eq "Remove") {
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path -LiteralPath $stateFile) {
        $saved = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        foreach ($p in $saved) {
            Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.DefaultOutboundAction
        }
        Remove-Item -LiteralPath $stateFile
        Write-Host "Restored default outbound actions."
    }
    Write-Host "Removed all '$group' rules."
    Show-SplitRules
    return
}

# Add: start clean so re-running never stacks rules.
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Role -eq "PC") {
    New-NetFirewallRule -Group $group -DisplayName "$group PC allow $LaptopIp to ${PcIp}:$Port" `
        -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $PcIp -LocalPort $Port `
        -RemoteAddress $LaptopIp -Profile Any | Out-Null
    # Block rules win over allow rules (including Docker Desktop's own), so the
    # port stays closed to every other address.
    New-NetFirewallRule -Group $group -DisplayName "$group PC block others to port $Port" `
        -Direction Inbound -Action Block -Protocol TCP -LocalPort $Port `
        -RemoteAddress (Get-AllExceptRanges $LaptopIp) -Profile Any | Out-Null
} else {
    New-NetFirewallRule -Group $group -DisplayName "$group Laptop allow to ${PcIp}:$Port" `
        -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress $PcIp -RemotePort $Port `
        -Profile Any | Out-Null
}

if ($StrictOutbound) {
    if (-not (Test-Path -LiteralPath $stateFile)) {
        Get-NetFirewallProfile | Select-Object Name, @{n = "DefaultOutboundAction"; e = { [string]$_.DefaultOutboundAction } } |
            ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
    }
    if ($Role -eq "PC") {
        New-NetFirewallRule -Group $group -DisplayName "$group PC allow replies to $LaptopIp" `
            -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress $LaptopIp -Profile Any | Out-Null
    }
    Set-NetFirewallProfile -All -DefaultOutboundAction Block
    Write-Warning "Default outbound is now Block on all profiles. Check that Docker Desktop and Ollama still start."
}
Write-Host "Added '$group' rules for role $Role."
Show-SplitRules

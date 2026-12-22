<#
.SYNOPSIS
  Preflight check and environment record for one machine of the split
  deployment. Run before (and again after) every split run, on BOTH machines.

  Checks (FAIL stops the run):
    - this machine owns its split address; the peer address differs
    - no internet: public DNS name does not resolve, and (unless
      -SkipPublicProbe) a TCP connect to 1.1.1.1:443 fails
    - PC: Ollama listens on loopback only; the gateway port, when running,
      listens on SPLIT_PC_IP only
    - Laptop: PC gateway port is reachable and answers health with the token;
      the PC's Ollama port and common service ports are NOT reachable
    - the split firewall rules exist
  Records (JSON + .sha256 in -OutputDir): git commit/branch/dirty state,
  Docker version and image id, Ollama version and model digests, OS, CPU,
  RAM, GPU, IPv4 addresses, default routes, adapters, firewall profiles and
  split rules, check results. The token itself is never written; only the
  first 12 characters of its SHA-256.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet("PC", "Laptop")][string]$Role,
    [string]$EnvFile = "split.env",
    [string]$OutputDir = "results/split/env",
    [string]$Image = "finsec-mock-lab:split",
    [string[]]$OllamaModels = @(),
    [switch]$ExpectGatewayRunning,
    [switch]$SkipPublicProbe
)
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "SplitCommon.ps1")

$envValues = Read-SplitEnv $EnvFile
$PcIp = $envValues["SPLIT_PC_IP"]
$LaptopIp = $envValues["SPLIT_LAPTOP_IP"]
$Port = [int]$envValues["SPLIT_PORT"]
$Token = $envValues["FINSEC_SPLIT_TOKEN"]
Assert-PrivateIPv4 $PcIp "SPLIT_PC_IP"
Assert-PrivateIPv4 $LaptopIp "SPLIT_LAPTOP_IP"
Assert-SplitPort $Port
if ($Role -eq "PC") { $SelfIp = $PcIp; $PeerIp = $LaptopIp } else { $SelfIp = $LaptopIp; $PeerIp = $PcIp }

$checks = New-Object System.Collections.ArrayList
function Add-Check([string]$Name, [bool]$Pass, [string]$Detail, [string]$Level = "FAIL") {
    $status = "PASS"
    if (-not $Pass) { $status = $Level }
    [void]$checks.Add([ordered]@{ name = $Name; status = $status; detail = $Detail })
    $color = "Green"
    if ($status -eq "FAIL") { $color = "Red" } elseif ($status -eq "WARN") { $color = "Yellow" }
    Write-Host ("[{0}] {1}: {2}" -f $status, $Name, $Detail) -ForegroundColor $color
}

# --- addresses ---------------------------------------------------------
$ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Select-Object InterfaceAlias, IPAddress, PrefixLength, PrefixOrigin)
$ownsSelf = @($ipv4 | Where-Object { $_.IPAddress -eq $SelfIp }).Count -gt 0
Add-Check "self_address" $ownsSelf "this machine has $SelfIp"
Add-Check "peer_differs" ($PeerIp -ne $SelfIp) "peer $PeerIp"

# --- internet must be off ------------------------------------------------
$dnsResolved = $false
try { $null = [System.Net.Dns]::GetHostAddresses("example.com"); $dnsResolved = $true } catch { $dnsResolved = $false }
Add-Check "no_public_dns" (-not $dnsResolved) "example.com must not resolve"
if (-not $SkipPublicProbe) {
    # A single TCP connect attempt (no payload) to prove there is no route out.
    $publicOpen = Test-TcpPort "1.1.1.1" 443 3000
    Add-Check "no_public_tcp" (-not $publicOpen) "TCP 1.1.1.1:443 must fail"
}
$defaultRoutes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Select-Object InterfaceAlias, NextHop, RouteMetric)
Add-Check "default_routes" ($defaultRoutes.Count -eq 0) ("{0} default route(s); with a direct cable there should be none" -f $defaultRoutes.Count) "WARN"

# --- role-specific reachability -----------------------------------------
$listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, OwningProcess)
$health = $null
if ($Role -eq "PC") {
    $ollamaListen = @($listening | Where-Object { $_.LocalPort -eq 11434 })
    $ollamaLoopbackOnly = ($ollamaListen.Count -gt 0) -and (@($ollamaListen | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") }).Count -eq 0)
    Add-Check "ollama_loopback_only" $ollamaLoopbackOnly (($ollamaListen | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ", ")
    $ollamaHostEnv = [Environment]::GetEnvironmentVariable("OLLAMA_HOST", "Machine") + [Environment]::GetEnvironmentVariable("OLLAMA_HOST", "User")
    Add-Check "ollama_host_env" (-not ($ollamaHostEnv -match "0\.0\.0\.0")) "OLLAMA_HOST='$ollamaHostEnv'"
    $gw = @($listening | Where-Object { $_.LocalPort -eq $Port })
    if ($ExpectGatewayRunning) {
        $onlyPc = ($gw.Count -gt 0) -and (@($gw | Where-Object { $_.LocalAddress -notin @($PcIp, "127.0.0.1", "::1") }).Count -eq 0)
        Add-Check "gateway_port_bound_to_pc_ip" $onlyPc (($gw | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ", ")
    } else {
        Add-Check "gateway_port_free" ($gw.Count -eq 0) "port $Port before start" "WARN"
    }
} else {
    $gwOpen = Test-TcpPort $PcIp $Port 3000
    Add-Check "pc_gateway_reachable" $gwOpen "${PcIp}:$Port"
    if ($gwOpen) {
        try {
            $req = [System.Net.HttpWebRequest]::Create("http://${PcIp}:$Port/split/v1/health")
            $req.Proxy = $null
            $req.Timeout = 5000
            $req.Headers.Add("X-FinSec-Run-Token", $Token)
            $resp = $req.GetResponse()
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $health = $reader.ReadToEnd() | ConvertFrom-Json
            $resp.Close()
            Add-Check "pc_gateway_health" ($health.protocol -eq "finsec-split-v1") ("protocol={0} peer_seen={1}" -f $health.protocol, $health.peer_seen)
        } catch {
            Add-Check "pc_gateway_health" $false ("{0}. If the PC shows this laptop in results/split/gateway/rejected_peers.jsonl under another address, set SPLIT_NAT_PEER_IP (runbook step 6)." -f $_.Exception.Message)
        }
    }
    foreach ($p in @(11434, 22, 80, 135, 139, 443, 445, 3389, 5985, 8765)) {
        $open = Test-TcpPort $PcIp $p 1500
        Add-Check "pc_port_${p}_closed" (-not $open) "${PcIp}:$p must not be reachable"
    }
}

# --- firewall -------------------------------------------------------------
$rules = @(Get-NetFirewallRule -Group "FinSec Split" -ErrorAction SilentlyContinue | ForEach-Object {
    $a = $_ | Get-NetFirewallAddressFilter
    $pf = $_ | Get-NetFirewallPortFilter
    [ordered]@{
        name = $_.DisplayName; direction = [string]$_.Direction; action = [string]$_.Action
        enabled = [string]$_.Enabled; local_address = ($a.LocalAddress -join ",")
        remote_address = ($a.RemoteAddress -join ","); local_port = ($pf.LocalPort -join ",")
        remote_port = ($pf.RemotePort -join ",")
    }
})
Add-Check "split_firewall_rules" ($rules.Count -gt 0) ("{0} rule(s)" -f $rules.Count)
$profiles = @(Get-NetFirewallProfile | ForEach-Object {
    [ordered]@{ name = $_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction; outbound = [string]$_.DefaultOutboundAction }
})
Add-Check "firewall_enabled" (@($profiles | Where-Object { $_.enabled -ne "True" }).Count -eq 0) "all profiles enabled"

# --- environment record ---------------------------------------------------
$gitHead = Invoke-Quiet { git rev-parse HEAD }
$gitBranch = Invoke-Quiet { git rev-parse --abbrev-ref HEAD }
$gitDirty = Invoke-Quiet { git status --porcelain }
Add-Check "git_clean" ([string]::IsNullOrEmpty($gitDirty)) "working tree must be clean" "WARN"
$imageId = Invoke-Quiet { docker image inspect --format "{{.Id}}" $Image }
Add-Check "docker_image_present" (-not [string]::IsNullOrEmpty($imageId)) "$Image $imageId"
$modelRecords = @()
foreach ($m in $OllamaModels) {
    $show = Invoke-Quiet { ollama show $m --modelfile }
    $modelRecords += [ordered]@{ model = $m; modelfile_sha256 = $(if ($show) { Get-Sha256Text $show } else { $null }) }
    Add-Check "ollama_model_$m" (-not [string]::IsNullOrEmpty($show)) "ollama show $m"
}
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$gpuSmi = Invoke-Quiet { nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader }
$gpuWmi = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })

$record = [ordered]@{
    schema_version = "finsec-split-env-v1"
    role = $Role
    recorded_at = (Get-Date).ToString("o")
    split = [ordered]@{
        pc_ip = $PcIp; laptop_ip = $LaptopIp; port = $Port
        nat_peer_ip = $envValues["SPLIT_NAT_PEER_IP"]
        token_sha256_prefix = (Get-Sha256Text $Token).Substring(0, 12)
    }
    git = [ordered]@{ head = $gitHead; branch = $gitBranch; dirty_files = $gitDirty }
    docker = [ordered]@{
        version = Invoke-Quiet { docker version --format "{{.Server.Version}}" }
        image = $Image; image_id = $imageId
    }
    ollama = [ordered]@{
        version = Invoke-Quiet { ollama --version }
        list = Invoke-Quiet { ollama list }
        models = $modelRecords
    }
    host = [ordered]@{
        os = $(if ($os) { "$($os.Caption) $($os.Version)" } else { $null })
        cpu = $(if ($cpu) { $cpu.Name } else { $null })
        ram_gb = $(if ($os) { [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) } else { $null })
        gpu_nvidia_smi = $gpuSmi
        gpu_adapters = $gpuWmi
        powershell = $PSVersionTable.PSVersion.ToString()
    }
    network = [ordered]@{
        ipv4 = $ipv4
        default_routes = $defaultRoutes
        adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, Status, MacAddress)
        listening_tcp = $listening
        firewall_profiles = $profiles
        firewall_split_rules = $rules
        gateway_health = $health
    }
    checks = $checks
    result = $(if (@($checks | Where-Object { $_.status -eq "FAIL" }).Count -eq 0) { "PASS" } else { "FAIL" })
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$stamp = Get-Date -Format "yyyyMMddTHHmmss"
$path = Join-Path $OutputDir ("split_env_{0}_{1}.json" -f $Role.ToLowerInvariant(), $stamp)
$json = $record | ConvertTo-Json -Depth 8
Set-Content -LiteralPath $path -Value $json -Encoding UTF8
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
Set-Content -LiteralPath ($path + ".sha256") -Value ("{0}  {1}" -f $hash, (Split-Path -Leaf $path)) -Encoding ASCII
Write-Host ""
Write-Host ("Result: {0}. Record: {1}" -f $record.result, $path)
if ($record.result -ne "PASS") { exit 1 }

<#
 ocspy Windows agent - no Python needed (PowerShell 5.1+). Same JSON schema as agent.py.
 .\ocspy-agent.ps1 -Server https://inv:8443 -Token SECRET [-PinSha256 HEX] [-Scan C:\apps,D:\srv] [-DryRun]
 -PinSha256: trust only a server certificate with this SHA-256 (self-signed servers); get it with `ocspy fingerprint`.
 TLS 1.3 needs Windows 11 / Server 2022+; older Windows falls back to 1.2, so set tls_min_version = "1.2" on the server for them.
 Schedule:  schtasks /Create /TN ocspy /SC HOURLY /RU SYSTEM /TR "powershell -NoProfile -ExecutionPolicy Bypass -File C:\ocspy\ocspy-agent.ps1 -Server ... -Token ..."
#>
param([string]$Server, [string]$Token = $env:OCSPY_TOKEN, [string[]]$Scan = @(), [string]$PinSha256 = $env:OCSPY_PIN, [switch]$DryRun, [string]$ConfigFile)
if ($ConfigFile) {   # written by the MSI / ocspy-configure.ps1 (JSON: server, token, pin, scan); explicit parameters still win
  $c = Get-Content -Raw -LiteralPath $ConfigFile | ConvertFrom-Json
  if (-not $Server) { $Server = $c.server }
  if (-not $Token -or $Token -eq $env:OCSPY_TOKEN) { if ($c.token) { $Token = $c.token } }
  if (-not $PinSha256) { $PinSha256 = $c.pin }
  if (-not $Scan.Count -and $c.scan) { $Scan = @($c.scan) }
}
$ErrorActionPreference = 'SilentlyContinue'
$pk = New-Object System.Collections.Generic.List[object]
function Add-Pkg($n, $v, $src, $loc = '', $pub = '') { if ($n -and $v) { $pk.Add([ordered]@{name = "$n"; version = "$v"; source = $src; location = $loc; publisher = "$pub" }) } }

# Installed programs (machine 64/32-bit + current user), skipping hidden system components and updates
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach ($p in Get-ItemProperty $keys) {
  if ($p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }
  Add-Pkg $p.DisplayName $p.DisplayVersion 'win' '' $p.Publisher
}

# Python / npm globals if present
if (Get-Command python -ErrorAction SilentlyContinue) {
  $j = python -m pip list --format=json --disable-pip-version-check 2>$null | ConvertFrom-Json
  foreach ($x in $j) { Add-Pkg $x.name $x.version 'pip' 'global' }
}
if (Get-Command npm -ErrorAction SilentlyContinue) {
  $root = (npm root -g 2>$null)
  $j = npm ls -g --json --depth=0 2>$null | ConvertFrom-Json
  if ($j.dependencies) { foreach ($n in $j.dependencies.PSObject.Properties) { Add-Pkg $n.Name $n.Value.version 'npm' $root } }
}

# Application-bundled libraries
foreach ($dir in $Scan) {
  foreach ($d in Get-ChildItem $dir -Recurse -Directory -Force -Include '*.dist-info') {
    if ($d.Name -match '^(?<n>.+?)-(?<v>\d[^-]*)\.dist-info$') { Add-Pkg $Matches.n $Matches.v 'pip' $d.Parent.FullName }
  }
  foreach ($nm in Get-ChildItem $dir -Recurse -Directory -Force -Filter node_modules) {
    foreach ($f in Get-ChildItem $nm.FullName -Directory -Force) {
      $cands = if ($f.Name.StartsWith('@')) { Get-ChildItem $f.FullName -Directory } else { ,$f }
      foreach ($c in $cands) {
        $pj = Join-Path $c.FullName 'package.json'
        if (Test-Path $pj) { $o = Get-Content $pj -Raw | ConvertFrom-Json; Add-Pkg $o.name $o.version 'npm' $nm.FullName }
      }
    }
  }
}

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } | Select-Object -First 1).IPAddress
$fqdn = if ($cs.PartOfDomain) { "$($cs.DNSHostName).$($cs.Domain)" } else { $env:COMPUTERNAME }
$report = [ordered]@{
  host = [ordered]@{ hostname = $fqdn; os_id = 'windows'; os_version = "$($os.Version)"; os_pretty = "$($os.Caption) $($os.Version)";
                     kernel = "$($os.BuildNumber)"; arch = $env:PROCESSOR_ARCHITECTURE; ip = "$ip";
                     cpus = [int]$cs.NumberOfLogicalProcessors; mem_mb = [int]($cs.TotalPhysicalMemory / 1MB) }
  packages = @($pk | Sort-Object { $_.name }, { $_.version }, { $_.source }, { $_.location } -Unique)
}
$json = $report | ConvertTo-Json -Depth 5 -Compress
if ($DryRun -or -not $Server) { $json; return }
if ($Server -notmatch '^https://') { Write-Warning 'plain http: token and inventory are sent unencrypted' }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288 } catch { }   # 12288 = Tls13
if ($PinSha256) {
  $script:pin = ($PinSha256 -replace '[:\s]', '' -replace '^sha256', '').ToLower()
  # runs during the handshake, i.e. before the token is sent
  [Net.ServicePointManager]::ServerCertificateValidationCallback = {
    param($sender, $cert, $chain, $errors)
    $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($cert.GetRawCertData())).Replace('-', '').ToLower()
    return ($h -eq $script:pin)
  }
}
$ErrorActionPreference = 'Stop'
try {
  Invoke-RestMethod -Method Post -Uri ($Server.TrimEnd('/') + '/api/inventory') -Body ([Text.Encoding]::UTF8.GetBytes($json)) `
    -ContentType 'application/json' -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 120
} catch {
  [Console]::Error.WriteLine("ocspy-agent: report failed: $($_.Exception.Message)")   # non-zero exit shows in Task Scheduler
  exit 1
}

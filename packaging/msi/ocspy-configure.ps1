<#
 Enrol this Windows machine: stores the settings in %ProgramData%\ocspy\agent.json (SYSTEM + Administrators only)
 and registers an hourly scheduled task that runs ocspy-agent.ps1 as SYSTEM, then sends the first report.
 Run by the MSI (settings come from HKLM:\SOFTWARE\ocspy, which is cleared afterwards); can also be run by hand:
   .\ocspy-configure.ps1 -Server https://inv:8443 -Token SECRET [-PinSha256 HEX] [-Scan C:\apps]
   .\ocspy-configure.ps1 -Remove
#>
param([string]$Server, [string]$Token, [string]$PinSha256, [string[]]$Scan = @(), [switch]$Remove, [switch]$NoRun)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$data = Join-Path $env:ProgramData 'ocspy'
$cfg = Join-Path $data 'agent.json'
$task = 'ocspy-agent'
$reg = 'HKLM:\SOFTWARE\ocspy'

if ($Remove) {
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $data -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $reg -ErrorAction SilentlyContinue
  return
}

if (-not $Server -and (Test-Path $reg)) {            # the MSI passes its properties through the registry
  $r = Get-ItemProperty $reg
  $Server, $Token, $PinSha256 = $r.Server, $r.Token, $r.Pin
  if ($r.Scan) { $Scan = @($r.Scan -split ';' | Where-Object { $_ }) }
  foreach ($n in 'Server', 'Token', 'Pin', 'Scan') { Remove-ItemProperty $reg -Name $n -ErrorAction SilentlyContinue }   # no secrets left behind
}
if (-not $Server) {
  Write-Output 'ocspy: no server given, installed but not enrolled. Run: ocspy-configure.ps1 -Server https://HOST:8443 -Token TOKEN -PinSha256 PIN'
  return
}
if ($Server -notmatch '^https?://[^/\s]+') { throw "server must start with http:// or https:// (got '$Server')" }
if (-not $Token) { throw 'token is required' }
if ($PinSha256) {
  $PinSha256 = ($PinSha256 -replace '[:\s]', '' -replace '^sha256', '').ToLower()
  if ($PinSha256 -notmatch '^[0-9a-f]{64}$') { throw 'pin must be a SHA-256 fingerprint (64 hex digits)' }
}
if ($Server -notmatch '^https://') { Write-Warning 'plain http: token and inventory will be sent unencrypted' }

New-Item -ItemType Directory -Force -Path $data | Out-Null
@{ server = $Server; token = $Token; pin = $PinSha256; scan = @($Scan) } | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath $cfg
# only SYSTEM and Administrators may read it (S-1-5-18 / S-1-5-32-544)
& icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -ConfigFile "{1}"' -f (Join-Path $here 'ocspy-agent.ps1'), $cfg)
$trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours 1)
$set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
if (-not $NoRun) { Start-ScheduledTask -TaskName $task }      # first report now; the task then repeats hourly (StartWhenAvailable catches up after sleep)
Write-Output "ocspy: enrolled with $Server, hourly task '$task' registered"

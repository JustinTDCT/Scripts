#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Regenerates ASP.NET AutoGenerate machine keys (validation + decryption) on this IIS server.

.DESCRIPTION
  With <machineKey ... AutoGenerate>, ASP.NET stores the generated master key in the registry,
  per app-pool identity. Deleting those values and recycling the app pools makes ASP.NET create
  brand-new random keys on the next request. Any key an attacker read is then useless.

  Set $Apply below: $true = back up, delete keys, recycle app pools; $false = dry run only.
  A registry backup (.reg) is written first. It contains the OLD (compromised) key:
  keep it only as evidence, protect it, and delete it when the incident is closed.

.EXAMPLE
  .\Rotate-MachineKey.ps1
#>

# ---- Settings ----
$Apply = $true    # $false = dry run (report only, change nothing)
# ------------------

$ErrorActionPreference = 'Stop'
$backupDir  = "C:\tab\machinekey-backup-$(Get-Date -Format yyyyMMdd-HHmmss)"
$valueNames = 'AutoGenKey','AutoGenKeyV4','AutoGenKeyCreationTime','AutoGenKeyCreationTimeV4','AutoGenKeyFormat'

function Get-IdentityName([string]$sid) {
    try { ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value }
    catch { '(unresolved)' }
}

# 1. Find every place an AutoGenerate key is stored
$targets = New-Object System.Collections.Generic.List[object]

# App pool identities (ApplicationPoolIdentity etc.): HKLM\...\AutoGenKeys\<SID>
$hklmRoots = @(
    'SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
    'SOFTWARE\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys',
    'SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
    'SOFTWARE\WOW6432Node\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
)
foreach ($r in $hklmRoots) {
    $p = "Registry::HKEY_LOCAL_MACHINE\$r"
    if (Test-Path $p) {
        foreach ($k in Get-ChildItem $p) {
            $targets.Add([pscustomobject]@{ RegPath = "HKEY_LOCAL_MACHINE\$r\$($k.PSChildName)"; Sid = $k.PSChildName })
        }
    }
}

# Identities with a loaded user profile (NetworkService, custom accounts): HKU\<SID>\Software\Microsoft\ASP.NET\<ver>
foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
    foreach ($ver in '4.0.30319.0','2.0.50727.0') {
        $rel = "$($u.PSChildName)\Software\Microsoft\ASP.NET\$ver"
        if (Test-Path "Registry::HKEY_USERS\$rel") {
            $targets.Add([pscustomobject]@{ RegPath = "HKEY_USERS\$rel"; Sid = $u.PSChildName })
        }
    }
}

# Keep only locations that actually hold a key
$found = foreach ($t in $targets) {
    $props = Get-ItemProperty "Registry::$($t.RegPath)" -ErrorAction SilentlyContinue
    $vals  = $valueNames | Where-Object { $props -and $props.PSObject.Properties.Name -contains $_ }
    if ($vals) {
        [pscustomobject]@{
            Identity = Get-IdentityName $t.Sid
            Sid      = $t.Sid
            RegPath  = $t.RegPath
            Values   = $vals -join ', '
        }
    }
}

if (-not $found) {
    Write-Host 'No AutoGenerate keys found in the registry. Nothing to rotate.' -ForegroundColor Yellow
    Write-Host 'If web.config or machine.config sets an explicit validationKey, rotate that instead.'
    return
}

Write-Host "`nAutoGenerate keys found:" -ForegroundColor Cyan
$found | Format-Table Identity, Sid, Values -AutoSize | Out-String -Width 300 | Write-Host

# Warn about explicit keys, which this script does NOT change
$explicit = @()
try {
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($site in Get-Website) {
        $wc = Join-Path ([Environment]::ExpandEnvironmentVariables($site.physicalPath)) 'web.config'
        if ((Test-Path $wc) -and (Select-String -Path $wc -Pattern '<machineKey[^>]*validationKey\s*=\s*"(?!AutoGenerate)' -Quiet)) {
            $explicit += $wc
        }
    }
} catch { Write-Host 'WebAdministration module not available; skipped web.config check.' -ForegroundColor Yellow }
if ($explicit) {
    Write-Host 'WARNING: these web.config files set an explicit machineKey, which this script does not rotate:' -ForegroundColor Red
    $explicit | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
}

if (-not $Apply) {
    Write-Host "`nDry run only. Set `$Apply = `$true in the script to back up, delete these keys and recycle app pools." -ForegroundColor Yellow
    return
}

# 2. Backup (evidence)
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$i = 0
foreach ($f in $found) {
    $i++
    $file = Join-Path $backupDir ("key{0}_{1}.reg" -f $i, $f.Sid)
    & reg.exe export $f.RegPath $file /y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Backup failed for $($f.RegPath). Stopping, nothing deleted." }
}
Write-Host "Backup written to $backupDir (contains the OLD key; protect it)." -ForegroundColor Green

# 3. Delete the key values
foreach ($f in $found) {
    foreach ($v in $f.Values -split ', ') {
        Remove-ItemProperty -Path "Registry::$($f.RegPath)" -Name $v
    }
    Write-Host "Removed key for $($f.Identity)" -ForegroundColor Green
}

# 4. Recycle running app pools so ASP.NET drops the cached key and generates a new one
try {
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($pool in Get-ChildItem IIS:\AppPools) {
        if ($pool.State -eq 'Started') {
            Restart-WebAppPool -Name $pool.Name
            Write-Host "Recycled app pool: $($pool.Name)" -ForegroundColor Green
        }
    }
} catch {
    Write-Host 'Could not recycle app pools via WebAdministration; running iisreset instead.' -ForegroundColor Yellow
    & iisreset /restart
}

Write-Host "`nDone. New keys are created on the first request to each app." -ForegroundColor Cyan
Write-Host 'To confirm: browse each site once, then run this script with $Apply = $false. The values should be back'
Write-Host 'with a new AutoGenKeyCreationTimeV4, and the NemesIIS check should show the new key, not the old one.'

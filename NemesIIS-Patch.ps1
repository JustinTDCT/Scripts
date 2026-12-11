#!ps
#timeout=3600000
#maxlength=100000
# NemesIIS-Patch: check whether this server is exposed to NemesIIS (CVE-2026-142748) and whether the
# December 2026 .NET Framework update is installed / available - then install THAT update ONLY.
# Nothing else from Windows Update is installed. Run as Administrator or SYSTEM (not over WinRM).

# ---------------- Settings ----------------
$Apply              = $true    # $false = review only (report eligibility, change nothing)
$PatchIfNotExposed  = $false   # $true = install the .NET update even on servers without IIS / classic ASP.NET
$UseWindowsUpdate   = $true    # $true = get it straight from Microsoft (bypasses WSUS); $false = configured source
$AutoReboot         = $true    # $true = reboot 60 seconds after a successful install that needs it
# ------------------------------------------

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    if ($PSCommandPath) { & "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit }
    "RESULT: $env:COMPUTERNAME | ERROR: 32-bit PowerShell - run as a .ps1 file or in 64-bit PowerShell"; exit
}
$ErrorActionPreference = 'SilentlyContinue'
$log = "$env:windir\Temp\NemesIIS-Patch_$env:COMPUTERNAME.log"
function W($m) { $t = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $m"; $t; Add-Content -Path $log -Value $t }
function Done($status) { W "RESULT: $env:COMPUTERNAME | EXPOSED: $exposedTxt | NemesIIS patch: $status"; W "Log: $log"; exit }
$codes = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'FAILED'; 5 = 'Aborted' }
$match = '2026-12.*\.NET Framework'

# ---------- 1. Review (read-only) ----------
$cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ndp = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$netVer = switch ($ndp) { { $_ -ge 533320 } { '4.8.1'; break } { $_ -ge 528040 } { '4.8'; break } { $_ -ge 461808 } { '4.7.2'; break } { $_ -ge 394802 } { '4.6.2+'; break } { $_ } { "4.x (release $ndp)"; break } default { 'none' } }
$ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
$w3  = Get-Service W3SVC
$iis = $null -ne $w3
$asp = $iis -and (Select-String $ahc -Pattern 'webengine4|aspnet_isapi' -Quiet)
$exposed = $iis -and $asp
$exposedTxt = if ($exposed) { 'YES' } elseif ($iis) { 'NO (IIS without classic ASP.NET)' } else { 'NO (no IIS)' }
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

W "=== $env:COMPUTERNAME - $($cv.ProductName) build $($cv.CurrentBuildNumber).$($cv.UBR) - .NET Framework $netVer ==="
W "IIS: $(if ($iis) { "installed (W3SVC $($w3.Status), startup $($w3.StartType))" } else { 'not installed' })   Classic ASP.NET: $asp   Exposed: $exposedTxt"
W "Reboot pending: $pending"

$session  = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'NemesIIS-Patch'
$searcher = $session.CreateUpdateSearcher()

# Already installed? (update history first, then the installed list - works even if the history was wiped)
$hist = @()
try { $n = $searcher.GetTotalHistoryCount(); if ($n) { $hist = @($searcher.QueryHistory(0, $n) | Where-Object { $_.Title -match $match -and $_.ResultCode -eq 2 }) } } catch {}
$installed = @()
try { $searcher.Online = $false; $installed = @($searcher.Search("IsInstalled=1 and Type='Software'").Updates | Where-Object { $_.Title -match $match }) } catch {}
if ($hist -or $installed) {
    $t = if ($installed) { $installed[0].Title } else { $hist[0].Title }
    W "Already installed: $t"
    if ($pending) { W "A reboot is pending - the fix may not be active until the server restarts." }
    Done $(if ($pending) { 'ALREADY INSTALLED - REBOOT PENDING' } else { 'ALREADY INSTALLED' })
}
if (-not $exposed -and -not $PatchIfNotExposed) {
    W "Not exposed to NemesIIS, so not patching (set `$PatchIfNotExposed = `$true to patch anyway)."
    Done 'NOT NEEDED (not exposed)'
}
if ($ndp -eq $null) { W "WARNING: .NET Framework 4.x not detected - the update may not apply." }

# Available? (online search, then keep ONLY the December .NET Framework update)
W "Searching $(if ($UseWindowsUpdate) { 'Microsoft Windows Update' } else { 'the configured update source' }) for the December .NET Framework update..."
try {
    $searcher.Online = $true
    if ($UseWindowsUpdate) { $searcher.ServerSelection = 2 }
    $all = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
} catch {
    W ("SEARCH FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message)
    Done 'SEARCH FAILED (try WU-Repair-And-Update.ps1 first)'
}
$cands = @($all | Where-Object { $_.Title -match $match -and $_.Title -notmatch 'Preview' })
if ($cands | Where-Object { $_.Title -notmatch 'Security Only' }) { $cands = @($cands | Where-Object { $_.Title -notmatch 'Security Only' }) }
if (-not $cands) {
    W "No December 2026 .NET Framework update is offered for this server."
    W "($($all.Count) other update(s) are pending - not touched by this script.)"
    Done 'NOT AVAILABLE (not offered - check OS support / WSUS policy, or install the KB from the Microsoft Update Catalog)'
}
$cands | ForEach-Object { W "ELIGIBLE: $($_.Title)" }
$others = $all.Count - $cands.Count
if ($others -gt 0) { W "($others other pending update(s) will NOT be installed.)" }
if ($pending) { W "Note: a reboot is already pending - install will be attempted anyway." }

if (-not $Apply) { Done 'ELIGIBLE - review only, nothing installed' }

# ---------- 2. Apply (the December .NET update only) ----------
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $cands) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
W "Downloading..."
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
try { $dr = $dl.Download(); W "Download: $($codes[[int]$dr.ResultCode])" }
catch { W ("DOWNLOAD FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message); Done 'DOWNLOAD FAILED' }

W "Installing (can take 10-30 minutes)..."
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
try { $ir = $inst.Install() }
catch { W ("INSTALL FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message); Done 'INSTALL FAILED' }
$allOk = $true
for ($i = 0; $i -lt $coll.Count; $i++) {
    $r = $ir.GetUpdateResult($i)
    if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) { $allOk = $false }
    W ("  {0}: {1}{2}" -f $codes[[int]$r.ResultCode], $coll.Item($i).Title, $(if ($r.HResult) { "  (0x{0:X8})" -f $r.HResult } else { '' }))
}
$reboot = $ir.RebootRequired
if ($iis -and $w3.StartType -eq 'Disabled') { W "Reminder: IIS (W3SVC) is DISABLED - re-enable WAS and W3SVC once patched and rebooted." }
if ($allOk -and $reboot -and $AutoReboot) { W "Rebooting in 60 seconds..."; shutdown.exe /r /t 60 /c "Rebooting to finish the .NET Framework security update" | Out-Null }
Done $(if (-not $allOk) { 'INSTALL FAILED' } elseif ($reboot -and $AutoReboot) { 'INSTALLED - REBOOTING IN 60 SECONDS' } elseif ($reboot) { 'INSTALLED - REBOOT REQUIRED (not active until reboot)' } else { 'INSTALLED' })

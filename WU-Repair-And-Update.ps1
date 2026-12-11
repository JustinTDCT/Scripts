#!ps
#timeout=7200000
#maxlength=200000
# Repair Windows Update, then search, download and install all pending software updates.
# Run as Administrator or SYSTEM (ScreenConnect / Automate / elevated PowerShell). Not over WinRM: the
# Windows Update API refuses installs from remote sessions.

# ---------------- Settings ----------------
$ResetComponents  = $true    # stop WU services and rename the SoftwareDistribution + catroot2 caches
$RunDism          = $false   # $true = also run DISM /RestoreHealth (slow, 15-30 min) - use if updates keep failing
$UseWindowsUpdate = $true    # $true = get updates straight from Microsoft (bypasses WSUS); $false = use the configured source
$AutoReboot       = $false   # $true = reboot 2 minutes after install if needed
$ForceWithPendingReboot = $false  # $true = carry on even if a reboot is already pending (not recommended)
# ------------------------------------------

# Relaunch in 64-bit PowerShell if started 32-bit (Automate agent)
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    if ($PSCommandPath) { & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit }
    "ERROR: running in 32-bit PowerShell and cannot relaunch - run as a .ps1 file or in 64-bit PowerShell"; exit
}

$log = "$env:windir\Temp\WU-Repair_$env:COMPUTERNAME.log"
function W($m) { $t = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $m"; $t; Add-Content -Path $log -Value $t }
$codes = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'FAILED'; 5 = 'Aborted' }

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
W "=== $env:COMPUTERNAME - $($cv.ProductName) build $($cv.CurrentBuildNumber).$($cv.UBR) ==="

# ---------- 1. Pending reboot check ----------
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pending -and -not $ForceWithPendingReboot) {
    W "STOPPED: a reboot is already pending. Reboot first, then run this again (resetting mid-install can break updates)."
    W "RESULT: $env:COMPUTERNAME | REBOOT PENDING - nothing done"
    exit
}

# ---------- 2. Reset Windows Update components ----------
if ($ResetComponents) {
    W "Stopping update services..."
    $svcs = 'UsoSvc', 'wuauserv', 'bits', 'cryptsvc', 'msiserver'
    foreach ($s in $svcs) { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Service -Name $svcs -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Stopped' })) { break }
        Start-Sleep -Seconds 2
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($dir in "$env:windir\SoftwareDistribution", "$env:windir\System32\catroot2") {
        if (Test-Path $dir) {
            try { Rename-Item -Path $dir -NewName "$(Split-Path $dir -Leaf).old-$stamp" -ErrorAction Stop; W "Renamed $dir" }
            catch { W "WARNING: could not rename $dir ($($_.Exception.Message)) - a service may still hold it; continuing" }
        }
    }
    W "Starting update services..."
    foreach ($s in 'cryptsvc', 'bits', 'wuauserv', 'UsoSvc') { Start-Service -Name $s -ErrorAction SilentlyContinue }
    Get-Service wuauserv, bits, cryptsvc | ForEach-Object { W "  $($_.Name): $($_.Status)" }
}

# ---------- 3. Optional component store repair ----------
if ($RunDism) {
    W "Running DISM /RestoreHealth (this can take 15-30 minutes)..."
    $d = & dism.exe /Online /Cleanup-Image /RestoreHealth 2>&1 | Out-String
    W ((($d.Trim() -split "`r?`n") | Select-Object -Last 3) -join ' | ')
}

# ---------- 4. Search ----------
try {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'WU-Repair-And-Update'
    $searcher = $session.CreateUpdateSearcher()
    if ($UseWindowsUpdate) { $searcher.ServerSelection = 2 }   # 2 = Windows Update (online)
    W "Searching for updates ($(if ($UseWindowsUpdate) { 'Microsoft Windows Update' } else { 'configured source' }))..."
    $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
} catch {
    W ("SEARCH FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message)
    W "RESULT: $env:COMPUTERNAME | SEARCH FAILED - try `$RunDism = `$true, or check proxy/firewall/WSUS policy"
    exit
}
if ($found.Updates.Count -eq 0) {
    W "No updates available."
    W "RESULT: $env:COMPUTERNAME | UP TO DATE | build $($cv.CurrentBuildNumber).$($cv.UBR)"
    exit
}
$toGet = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $found.Updates) {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$toGet.Add($u)
    W "  Found: $($u.Title)"
}

# ---------- 5. Download ----------
W "Downloading $($toGet.Count) update(s)..."
$dl = $session.CreateUpdateDownloader()
$dl.Updates = $toGet
try { $dr = $dl.Download(); W "Download: $($codes[[int]$dr.ResultCode])" }
catch { W ("DOWNLOAD FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message) }

$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $toGet) { if ($u.IsDownloaded) { [void]$toInstall.Add($u) } else { W "  NOT downloaded: $($u.Title)" } }
if ($toInstall.Count -eq 0) { W "RESULT: $env:COMPUTERNAME | DOWNLOAD FAILED - nothing to install"; exit }

# ---------- 6. Install ----------
W "Installing $($toInstall.Count) update(s)... (CUs and .NET updates can take a long time)"
$inst = $session.CreateUpdateInstaller()
$inst.Updates = $toInstall
try { $ir = $inst.Install() }
catch { W ("INSTALL FAILED: 0x{0:X8} {1}" -f $_.Exception.HResult, $_.Exception.Message); W "RESULT: $env:COMPUTERNAME | INSTALL FAILED"; exit }

$ok = 0; $bad = 0
for ($i = 0; $i -lt $toInstall.Count; $i++) {
    $r = $ir.GetUpdateResult($i)
    if ($r.ResultCode -eq 2 -or $r.ResultCode -eq 3) { $ok++ } else { $bad++ }
    W ("  {0,-22} {1}{2}" -f $codes[[int]$r.ResultCode], $toInstall.Item($i).Title, $(if ($r.HResult) { "  (0x{0:X8})" -f $r.HResult } else { '' }))
}
$reboot = $ir.RebootRequired
W "Installed OK: $ok   Failed: $bad   Reboot required: $reboot"
W "RESULT: $env:COMPUTERNAME | INSTALLED $ok FAILED $bad | REBOOT REQUIRED: $reboot"

if ($reboot -and $AutoReboot) {
    W "Rebooting in 2 minutes..."
    shutdown.exe /r /t 120 /c "Rebooting to finish installing Windows updates" | Out-Null
} elseif ($reboot) {
    W "Reboot needed to finish - updates (incl. NemesIIS/iis2bleed fixes) are not active until then."
}
W "Log: $log"

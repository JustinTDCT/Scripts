#!ps
#timeout=10800000
#maxlength=200000
<#
  IIS-Patch.ps1  -  TAB Computer Systems
  Checks, patches and verifies three December 2026 Microsoft IIS / ASP.NET vulnerabilities:
     1. NemesIIS      CVE-2026-142748  (fixed by the December .NET Framework update)
     2. IIS2Bleed     CVE-2026-145705  (fixed by the December Windows update)
     3. IIS 0-day     CVE-2026-105519  (fixed by the December 10 out-of-band Windows update)
  Then, once everything is patched, checks the IIS logs for signs that an attacker's code ran.

  HOW TO USE (for the patching technician)
    - Run as SYSTEM or an elevated administrator (ScreenConnect Backstage or Commands, Automate, or console).
    - The script tells you, in plain words, what it found and what it is doing.
    - If it reboots the server, WAIT for the server to come back, then RUN THIS SCRIPT AGAIN.
      Repeat until the summary says every item is PATCHED or NOT APPLICABLE.
    - If the summary says "SIGNS OF COMPROMISE FOUND" or "ESCALATE TO TAB", finish patching, then send the
      summary to TAB Computer Systems. Do not try to clean anything up yourself.

  Works on Windows 7 / Server 2008 R2 and newer (PowerShell 2.0 or later). Read-only when nothing needs fixing.
  Log file: C:\ProgramData\TAB-IIS-Patch\IIS-Patch.log
#>

# ============================== Settings ==============================
$RebootDelaySec  = 60      # countdown before an automatic restart
$LogDays         = 21      # how many days of IIS logs to check for signs of compromise
$UseMicrosoftWU  = $true   # $true = get updates straight from Microsoft (skips WSUS); falls back to WSUS if that fails
# ======================================================================

# ---------- Run as 64-bit (32-bit PowerShell sees the wrong IIS and .NET folders) ----------
if ([IntPtr]::Size -eq 4 -and (Test-Path "$env:windir\Sysnative")) {
    $self = $MyInvocation.MyCommand.Path
    if ($self) { & "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $self; exit }
    Write-Host "ERROR: this is 32-bit PowerShell. Save the script as a .ps1 file and run it, or use 64-bit PowerShell." -ForegroundColor Red
    exit
}
$ErrorActionPreference = 'SilentlyContinue'

# ---------- Output helpers ----------
$base = "$env:ProgramData\TAB-IIS-Patch"
if (-not (Test-Path $base)) { New-Item -ItemType Directory -Path $base -Force | Out-Null }
$log = "$base\IIS-Patch.log"
function Say($text, $color) {
    if (-not $color) { $color = 'Gray' }
    $line = "{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $text
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $log -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd'), $line)
}
function Step($n, $title) {
    Write-Host ''
    Say ("=" * 78) 'Cyan'
    Say ("STEP {0}: {1}" -f $n, $title) 'Cyan'
    Say ("=" * 78) 'Cyan'
}
function Item($label, $status, $why) {
    $color = 'Gray'
    if ($status -like 'PATCHED*' -or $status -like 'NOT APPLICABLE*') { $color = 'Green' }
    elseif ($status -like 'NEEDS*' -or $status -like 'REBOOT*' -or $status -like 'NOT LISTED*') { $color = 'Yellow' }
    elseif ($status -like 'NO FIX*' -or $status -like 'CHECK*') { $color = 'Red' }
    Say ("  {0,-30} {1}" -f $label, $status) $color
    if ($why) { Say ("  {0,-30} {1}" -f '', $why) 'DarkGray' }
}

# ---------- Only one copy at a time ----------
$mutex = New-Object System.Threading.Mutex($false, 'Global\TAB-IIS-Patch')
if (-not $mutex.WaitOne(0)) { Say "Another copy of this script is already running on this server. Wait for it to finish." 'Red'; exit }

$round = 1
if (Test-Path "$base\runs.txt") { $round = @(Get-Content "$base\runs.txt").Count + 1 }
Add-Content -Path "$base\runs.txt" -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

Write-Host ''
Say "TAB Computer Systems - IIS vulnerability check and patch" 'White'
Say ("Server: {0}     Run number on this server: {1}" -f $env:COMPUTERNAME, $round) 'White'
Say "This script checks three Microsoft IIS / ASP.NET security problems, installs what is missing," 'White'
Say "and then looks for signs that an attacker got in. Read the messages as it goes." 'White'

# ======================================================================
Step 1 "Where is this script running, and who is logged on?"
# ======================================================================
$chain = @(); $p = Get-WmiObject Win32_Process -Filter "ProcessId=$PID"
for ($i = 0; $i -lt 8 -and $p; $i++) {
    $p = Get-WmiObject Win32_Process -Filter ("ProcessId={0}" -f $p.ParentProcessId)
    if ($p) { $chain += $p.Name }
}
$where = 'console or remote desktop'
if ($chain -contains 'ScreenConnect.WindowsBackstageShell.exe') { $where = 'ScreenConnect BACKSTAGE' }
elseif ($chain -contains 'ScreenConnect.ClientService.exe') { $where = 'ScreenConnect COMMANDS / toolbox (background)' }
elseif ($chain -contains 'LTSVC.exe') { $where = 'ConnectWise Automate (background)' }
Say "Running from: $where"
if ($where -ne 'console or remote desktop') {
    Say "IMPORTANT: from here you CANNOT see the server's screen." 'Yellow'
    Say "  Open a normal ScreenConnect session to this server as well and keep an eye on the console." 'Yellow'
    Say "  Things you would only see there: Windows Update already installing, 'Restart required' or" 'Yellow'
    Say "  'Preparing Windows / Shutting down' screens, other people working on the server." 'Yellow'
    Say "  Do NOT let this script install updates or restart while something like that is happening." 'Yellow'
}
$users = @(& quser 2>$null | Select-Object -Skip 1)
if ($users.Count) {
    Say ("People logged on to this server right now: {0}" -f $users.Count) 'Yellow'
    foreach ($u in $users) { Say ("    {0}" -f $u.Trim()) 'Yellow' }
    Say "  If this script restarts the server, these people will be disconnected." 'Yellow'
} else { Say "Nobody is logged on to this server's desktop." }

# ======================================================================
Step 2 "Checking this server (this takes under a minute)"
# ======================================================================
$os   = Get-WmiObject Win32_OperatingSystem
$cv   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$b    = [int]$cv.CurrentBuildNumber
$u    = [int]$cv.UBR
$srv  = $os.ProductType -ne 1
$lastBoot = $os.ConvertToDateTime($os.LastBootUpTime)
$pending  = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
Say ("Windows: {0} (build {1}.{2})   Last restart: {3}" -f $os.Caption.Trim(), $b, $u, $lastBoot.ToString('yyyy-MM-dd HH:mm'))
Say ("Restart already pending: {0}" -f $(if ($pending) { 'YES' } else { 'no' }))

$w3    = Get-Service -Name W3SVC
$ahc   = "$env:windir\System32\inetsrv\config\applicationHost.config"
$iis   = ($w3 -ne $null) -and (Test-Path $ahc)
$asp   = $iis -and (Select-String -Path $ahc -Pattern 'webengine4\.dll|aspnet_isapi\.dll' -Quiet)
$clr2  = $iis -and (Select-String -Path $ahc -Pattern 'managedRuntimeVersion="v2\.0"' -Quiet)
if ($iis) { Say ("IIS web server: INSTALLED (service is {0}, startup {1})" -f $w3.Status, (Get-WmiObject Win32_Service -Filter "Name='W3SVC'").StartMode) }
else { Say "IIS web server: not installed" }
if ($iis) { Say ("Classic ASP.NET enabled in IIS: {0}" -f $(if ($asp) { 'YES' } else { 'no' })) }

$hotfix = @(Get-HotFix | ForEach-Object { $_.HotFixID })
$netRel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$swFile = Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if (-not $swFile) { $swFile = Get-Item "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
$sw = $null
if ($swFile) { $vi = $swFile.VersionInfo; $sw = New-Object Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, 0 }

# Windows Update history (newest 300 entries): what installed since the last restart
$recent = @()
try {
    $sess = New-Object -ComObject Microsoft.Update.Session
    $srch = $sess.CreateUpdateSearcher()
    $n = $srch.GetTotalHistoryCount()
    if ($n -gt 0) {
        $recent = @($srch.QueryHistory(0, [Math]::Min($n, 300)) | Where-Object { $_.ResultCode -eq 2 -and $_.Date.ToLocalTime() -gt $lastBoot -and $_.Title -match '2026-12' })
    }
} catch {}
$netWaiting = @($recent | Where-Object { $_.Title -match '\.NET Framework' }).Count -gt 0
$osWaiting  = @($recent | Where-Object { $_.Title -notmatch '\.NET Framework' -and $_.Title -match 'Cumulative|Security Update|Monthly' }).Count -gt 0

# ---------------------------------------------------------------------------------------------
# The rules below come from Microsoft's December 2026 advisories (current as of December 11, 2026).
#  NemesIIS : fixed System.Web.dll builds 4.8.9366 (.NET 4.8.1), 4.8.4813 (.NET 4.8), 4.7.4152 (.NET 4.6.2-4.7.2).
#             Server 2016 / 2019 running their built-in .NET (below 4.8) get the fix inside the Windows update.
#             No fix exists for Windows 7, Server 2008, 2008 R2, 2012 or 2012 R2.
#  IIS2Bleed: HTTP.sys HTTP/2 flaw. Fixed by the Dec 8 Windows update builds below. Server 2016 is not listed
#             by Microsoft. Windows versions older than Windows 10 / Server 2016 have no HTTP/2, so do not apply.
#  0-day    : CVE-2026-105519. Fixed by the Dec 10 out-of-band Windows update (which also contains Dec 8's).
# ---------------------------------------------------------------------------------------------
$bleedFix = @{ 17763 = 9623; 20348 = 6016; 26200 = 10248; 26300 = 10248; 28000 = 3779; 19044 = 7940; 19045 = 7940 }
if ($b -eq 26100) { if ($srv) { $bleedFix[26100] = 34029 } else { $bleedFix[26100] = 10248 } }
$oobFix = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 28000 = 3782 }
if ($b -eq 26100 -and $srv) { $oobFix[26100] = 34034 }
$oobKB = @{ 14393 = 'KB5143581'; 17763 = 'KB5143582'; 20348 = 'KB5143584'; 28000 = 'KB5143578'; 19044 = 'KB5143583'; 19045 = 'KB5143583'; 26200 = 'KB5143579' }
if ($b -eq 26100) { if ($srv) { $oobKB[26100] = 'KB5143580' } else { $oobKB[26100] = 'KB5143579' } }
$allOobKBs = @('KB5143578', 'KB5143579', 'KB5143580', 'KB5143581', 'KB5143582', 'KB5143583', 'KB5143584', 'KB5143588')
$haveOob   = @($allOobKBs | Where-Object { $hotfix -contains $_ })
$oldOS     = $b -lt 14393        # Windows 7 / 8.1, Server 2008 / 2008 R2 / 2012 / 2012 R2

# ---- 1. NemesIIS ----
$nem = @{ Status = ''; Why = ''; Via = $null }
if (-not $iis) { $nem.Status = 'NOT APPLICABLE'; $nem.Why = 'IIS is not installed.' }
elseif (-not $asp) { $nem.Status = 'NOT APPLICABLE'; $nem.Why = 'IIS is installed, but classic ASP.NET is not enabled.' }
elseif ($oldOS) { $nem.Status = 'NO FIX AVAILABLE'; $nem.Why = 'Microsoft released no fix for this Windows version. ESCALATE TO TAB.' }
elseif (-not $sw) { $nem.Status = 'CHECK MANUALLY'; $nem.Why = '.NET Framework 4 ASP.NET files not found (only .NET 3.5?). ESCALATE TO TAB.' }
else {
    if ($sw.Minor -eq 8 -and $sw.Build -ge 9000) { $fixed = New-Object Version 4, 8, 9366, 0 }
    elseif ($sw.Minor -eq 8) { $fixed = New-Object Version 4, 8, 4813, 0 }
    else { $fixed = New-Object Version 4, 7, 4152, 0 }
    $viaOS = (($b -eq 14393) -or ($b -eq 17763)) -and $netRel -and ($netRel -lt 528040)
    $osOk  = $viaOS -and ((($b -eq 14393) -and $u -ge 9784) -or (($b -eq 17763) -and $u -ge 9623))
    if ($sw -ge $fixed -or $osOk) { $nem.Status = 'PATCHED'; $nem.Why = "ASP.NET (System.Web) version $sw is fixed." }
    elseif ($viaOS) {
        $nem.Via = 'OS'
        if ($osWaiting -and $pending) { $nem.Status = 'REBOOT NEEDED'; $nem.Why = 'The Windows update is installed but only takes effect after a restart.' }
        else { $nem.Status = 'NEEDS PATCH'; $nem.Why = 'On this server the fix comes inside the December Windows update.' }
    } else {
        $nem.Via = 'NET'
        if ($netWaiting -and $pending) { $nem.Status = 'REBOOT NEEDED'; $nem.Why = 'The .NET update is installed but only takes effect after a restart.' }
        else { $nem.Status = 'NEEDS PATCH'; $nem.Why = "ASP.NET (System.Web) version $sw is not fixed. Needs the December .NET Framework update." }
    }
    if ($clr2) { $nem.Why += ' NOTE: some sites use .NET 3.5 - the full Windows/.NET update covers it.' }
}

# ---- 2. IIS2Bleed ----
$bleed = @{ Status = ''; Why = ''; Via = $null }
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2off = ($hp.EnableHttp2Tls -eq 0) -and ($hp.EnableHttp2Cleartext -eq 0)
if (-not $iis) { $bleed.Status = 'NOT APPLICABLE'; $bleed.Why = 'IIS is not installed.' }
elseif ($b -lt 10240) { $bleed.Status = 'NOT APPLICABLE'; $bleed.Why = 'This Windows version has no HTTP/2 support, which this flaw needs.' }
elseif ($bleedFix.ContainsKey($b)) {
    if ($u -ge $bleedFix[$b] -or ($b -eq 26100 -and $srv -and (($hotfix -contains 'KB5134633') -or ($hotfix -contains 'KB5143588')))) { $bleed.Status = 'PATCHED'; $bleed.Why = "Windows build $b.$u is fixed." }
    elseif (($osWaiting -or $haveOob.Count) -and $pending) { $bleed.Status = 'REBOOT NEEDED'; $bleed.Why = 'The Windows update is installed but only takes effect after a restart.'; $bleed.Via = 'OS' }
    else { $bleed.Status = 'NEEDS PATCH'; $bleed.Why = ("Windows build {0}.{1} is older than the fixed build {0}.{2}." -f $b, $u, $bleedFix[$b]); $bleed.Via = 'OS' }
}
else {
    $bleed.Status = 'NOT LISTED'
    $bleed.Why = 'Microsoft lists no fix for this Windows version. ' + $(if ($h2off) { 'HTTP/2 is turned off (good).' } else { 'HTTP/2 is ON - TAB may ask to turn it off.' })
}

# ---- 3. 0-day CVE-2026-105519 ----
$oob = @{ Status = ''; Why = ''; Via = $null }
if (-not $iis) { $oob.Status = 'NOT APPLICABLE'; $oob.Why = 'IIS is not installed.' }
elseif ($oldOS) { $oob.Status = 'NO FIX AVAILABLE'; $oob.Why = 'Microsoft released no fix for this Windows version. ESCALATE TO TAB.' }
elseif (($oobFix.ContainsKey($b) -and $u -ge $oobFix[$b]) -or ($hotfix -contains 'KB5143588') -or (-not $oobFix.ContainsKey($b) -and $haveOob.Count)) {
    $oob.Status = 'PATCHED'; $oob.Why = $(if ($haveOob.Count) { "Out-of-band update $($haveOob -join ', ') is installed." } else { "Windows build $b.$u is fixed." })
}
elseif ($haveOob.Count) { $oob.Status = 'REBOOT NEEDED'; $oob.Why = "Update $($haveOob -join ', ') is installed but only takes effect after a restart."; $oob.Via = 'OS' }
elseif ($oobKB.ContainsKey($b)) { $oob.Status = 'NEEDS PATCH'; $oob.Why = "Needs the December 10 out-of-band Windows update $($oobKB[$b])."; $oob.Via = 'OS' }
else { $oob.Status = 'CHECK MANUALLY'; $oob.Why = "Windows build $b is not in Microsoft's list for this update. ESCALATE TO TAB." }

Write-Host ''
Say "RESULTS OF THE CHECK:" 'White'
Item 'NemesIIS (CVE-2026-142748)'   $nem.Status   $nem.Why
Item 'IIS2Bleed (CVE-2026-145705)'  $bleed.Status $bleed.Why
Item 'IIS 0-day (CVE-2026-105519)'  $oob.Status   $oob.Why

$items    = @($nem, $bleed, $oob)
$needNet  = @($items | Where-Object { $_.Status -eq 'NEEDS PATCH' -and $_.Via -eq 'NET' }).Count -gt 0
$needOS   = @($items | Where-Object { $_.Status -eq 'NEEDS PATCH' -and $_.Via -eq 'OS' }).Count -gt 0
$needBoot = @($items | Where-Object { $_.Status -eq 'REBOOT NEEDED' }).Count -gt 0
$noFix    = @($items | Where-Object { $_.Status -eq 'NO FIX AVAILABLE' -or $_.Status -eq 'CHECK MANUALLY' }).Count -gt 0
$unsafe   = $needNet -or $needOS -or $needBoot

# ======================================================================
Step 3 "Deciding what to do"
# ======================================================================
$plan = 'NONE'
$justBooted = $lastBoot -gt (Get-Date).AddMinutes(-30)
if (($needBoot -or ($pending -and ($needNet -or $needOS))) -and $justBooted -and ($needNet -or $needOS)) {
    Say "Windows still reports a pending restart, but the server restarted less than 30 minutes ago." 'Yellow'
    Say "  Not restarting again (that could loop). Continuing with the updates." 'Yellow'
    $pending = $false; $needBoot = $false
}
if ($needBoot -and $justBooted -and -not ($needNet -or $needOS)) {
    Say "An installed update still waits for a restart, but the server restarted less than 30 minutes ago." 'Yellow'
    Say "  Windows may still be finishing. Wait 15 minutes and run this script again. If this repeats, tell TAB." 'Yellow'
    $needBoot = $false
}
if ($needBoot -or ($pending -and ($needNet -or $needOS))) {
    $plan = 'REBOOT'
    Say "A restart is needed first: updates already installed only take effect after a restart," 'Yellow'
    Say "and Windows will not install new updates properly while a restart is pending." 'Yellow'
}
elseif ($needNet -and $needOS) { $plan = 'FULL'; Say "More than one update is needed. Plan: install ALL available Windows updates in one go (FULL update)." 'Yellow' }
elseif ($needNet) { $plan = 'NET'; Say "Only NemesIIS needs fixing. Plan: install ONLY the December .NET Framework update (targeted)." 'Yellow' }
elseif ($needOS) {
    $plan = 'OS'
    $kbText = $(if ($oobKB.ContainsKey($b)) { " ($($oobKB[$b]))" } else { '' })
    Say ("Plan: install ONLY the December 10 Windows update{0} (targeted). One update fixes every Windows-side item." -f $kbText) 'Yellow'
}
else { Say "Nothing needs to be installed." 'Green' }
if ($noFix) {
    Say "ESCALATE TO TAB: at least one item has no Microsoft fix for this server (see above)." 'Red'
    Say "  This script will not change anything for that item. TAB Computer Systems will decide what to do." 'Red'
}

# ---------- Protect the server while it is not fully patched ----------
function Set-IisOff {
    $was = Get-Service -Name W3SVC
    if (-not $was) { return 'not installed' }
    $svc = Get-WmiObject Win32_Service -Filter "Name='W3SVC'"
    if ($svc.StartMode -eq 'Disabled' -and $was.Status -eq 'Stopped') { return 'already OFF' }
    Say "Turning the IIS website service OFF so it cannot be attacked while it is not fully patched..." 'Yellow'
    foreach ($s in 'W3SVC', 'WAS') { Set-Service -Name $s -StartupType Disabled; Stop-Service -Name $s -Force }
    Start-Sleep 3
    'turned OFF until patched'
}
function Set-IisOn {
    $svc = Get-WmiObject Win32_Service -Filter "Name='W3SVC'"
    if (-not $svc) { return 'not installed' }
    $was = Get-WmiObject Win32_Service -Filter "Name='WAS'"
    if ($was.StartMode -eq 'Disabled') { Set-Service -Name WAS -StartupType Manual }
    Set-Service -Name W3SVC -StartupType Automatic
    Start-Service -Name WAS; Start-Service -Name W3SVC
    Start-Sleep 3
    $now = Get-Service -Name W3SVC
    if ($now.Status -eq 'Running') { 'ON (patched - website service running)' } else { "COULD NOT START (status $($now.Status)) - tell TAB" }
}

$iisMsg = 'unchanged'
if ($iis -and $unsafe -and -not $oldOS) {
    $iisMsg = Set-IisOff
    Say ("IIS website service: {0}" -f $iisMsg) 'Yellow'
}

# ---------- Restart helper ----------
function Restart-Now($why) {
    Write-Host ''
    Say ("RESTARTING THIS SERVER IN {0} SECONDS: {1}" -f $RebootDelaySec, $why) 'Magenta'
    Say "  To cancel, run:  shutdown /a" 'Magenta'
    Say "  NEXT STEP FOR YOU: wait for the server to come back (usually 5-15 minutes, longer while" 'Magenta'
    Say "  Windows finishes installing), then RUN THIS SCRIPT AGAIN." 'Magenta'
    if ($where -ne 'console or remote desktop') { Say "  Watch the console in a normal ScreenConnect session while it restarts." 'Magenta' }
    & shutdown.exe /r /t $RebootDelaySec /c "TAB Computer Systems: restarting to finish IIS security updates" | Out-Null
}

# ---------- Windows Update worker (runs in the background so we can show progress) ----------
$WuJob = {
    param($Plan, $Oob, $UseMS)
    $codes = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'Failed'; 5 = 'Aborted' }
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'TAB IIS-Patch'
    $sr = $session.CreateUpdateSearcher()
    if ($UseMS) { $sr.ServerSelection = 2 }
    "LOG:Asking Windows Update which updates are available$(if ($UseMS) { ' (directly from Microsoft)' })..."
    try { $pend = @($sr.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates) }
    catch { "RESULT:SEARCHFAIL:" + ('0x{0:X8}' -f $_.Exception.HResult); return }
    $usable = @($pend | Where-Object { $_.Title -notmatch 'Preview|Defender|Security Intelligence|Malicious Software Removal' })
    "LOG:Windows Update offers $($usable.Count) update(s):"
    foreach ($x in $usable) { "LOG:    - $($x.Title)" }
    $net = @($usable | Where-Object { $_.Title -match '2026-12' -and $_.Title -match '\.NET Framework' })
    $oobC = @($usable | Where-Object { $t = $_.Title; @($Oob | Where-Object { $t -match $_ }).Count -gt 0 })
    $ssu = @($usable | Where-Object { $_.Title -match 'Servicing Stack' })
    $targets = @(); $missing = @()
    if ($Plan -eq 'NET') { $targets = $net; if (-not $net) { $missing += 'the December .NET Framework update' } }
    elseif ($Plan -eq 'OS') { $targets = @($ssu) + @($oobC); if (-not $oobC) { $missing += 'the December 10 Windows update' } }
    else {
        $targets = $usable
        if (-not $net) { $missing += 'the December .NET Framework update' }
        if (-not $oobC) { $missing += 'the December 10 Windows update' }
    }
    $multi = $false
    if ($missing.Count) {
        $multi = $true
        "LOG:NOT OFFERED YET: $($missing -join ', ')."
        "LOG:This is normal on a server that is behind: Windows must install older updates first."
        "LOG:Installing everything that IS available now, so the needed update is offered on the next round."
        $targets = $usable
    }
    if (-not $targets.Count) { "RESULT:NOTHING:$($missing -join ', ')"; return }
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($x in $targets) { if (-not $x.EulaAccepted) { $x.AcceptEula() }; [void]$coll.Add($x) }
    $k = 0
    foreach ($x in $coll) {
        $k++
        if ($x.IsDownloaded) { "LOG:[$k/$($coll.Count)] Already downloaded: $($x.Title)"; continue }
        "LOG:[$k/$($coll.Count)] Downloading: $($x.Title)"
        $one = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$one.Add($x)
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $one
        try { $r = $dl.Download(); "LOG:      download: $($codes[[int]$r.ResultCode])" } catch { "LOG:      DOWNLOAD FAILED: " + ('0x{0:X8}' -f $_.Exception.HResult) }
    }
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($x in $coll) { if ($x.IsDownloaded) { [void]$ready.Add($x) } }
    if ($ready.Count -eq 0) { "RESULT:DONE:0:$($coll.Count):False:$multi"; return }
    "LOG:Installing $($ready.Count) update(s). This is the slow part (often 10-60 minutes). Please wait..."
    $in = $session.CreateUpdateInstaller(); $in.Updates = $ready
    try { $ir = $in.Install() } catch { "LOG:INSTALL FAILED: " + ('0x{0:X8}' -f $_.Exception.HResult); "RESULT:DONE:0:$($ready.Count):False:$multi"; return }
    $ok = 0; $bad = $coll.Count - $ready.Count
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $res = $ir.GetUpdateResult($i)
        if ($res.ResultCode -eq 2 -or $res.ResultCode -eq 3) { $ok++ } else { $bad++ }
        "LOG:    $($codes[[int]$res.ResultCode]): $($ready.Item($i).Title)"
    }
    "RESULT:DONE:${ok}:${bad}:$([bool]$ir.RebootRequired):$multi"
}
function Run-WU($plan, $useMS) {
    $job = Start-Job -ScriptBlock $WuJob -ArgumentList $plan, $allOobKBs, $useMS
    $result = $null; $t0 = Get-Date; $beat = 0
    while ($true) {
        foreach ($line in @(Receive-Job $job)) {
            if ("$line" -like 'LOG:*') { Say ("  " + "$line".Substring(4)) }
            elseif ("$line" -like 'RESULT:*') { $result = "$line".Substring(7) }
        }
        if ($job.State -ne 'Running') { foreach ($line in @(Receive-Job $job)) { if ("$line" -like 'LOG:*') { Say ("  " + "$line".Substring(4)) } elseif ("$line" -like 'RESULT:*') { $result = "$line".Substring(7) } }; break }
        $mins = [int]((Get-Date) - $t0).TotalMinutes
        if ($mins -gt $beat) { $beat = $mins; Say ("  ...still working ({0} min). Windows Update is busy - this is normal, do not close this window." -f $mins) 'DarkGray' }
        Start-Sleep 5
    }
    Remove-Job $job -Force
    $result
}

# ======================================================================
Step 4 "Patching"
# ======================================================================
$action = 'none needed'; $rebooting = $false
if ($plan -eq 'NONE') { Say "No updates to install." 'Green' }
elseif ($plan -eq 'REBOOT') {
    $action = 'restart to finish installed updates'
    $rebooting = $true
}
else {
    $busy = $false
    try { $busy = (New-Object -ComObject Microsoft.Update.Installer).IsBusy } catch {}
    if ($busy) {
        Say "Windows is ALREADY installing updates right now (from someone or something else)." 'Red'
        Say "  NEXT STEP FOR YOU: wait until that finishes (check the console), then run this script again." 'Red'
        $action = 'skipped - Windows Update already busy'
    } else {
        $res = Run-WU $plan $UseMicrosoftWU
        if ($res -like 'SEARCHFAIL*' -and $UseMicrosoftWU) {
            Say ("Could not reach Microsoft Windows Update (error {0})." -f $res.Split(':')[1]) 'Yellow'
            Say "  Trying the server's normal update source (WSUS or Automate) instead..." 'Yellow'
            $res = Run-WU $plan $false
        }
        if (-not $res) { Say "Windows Update stopped without an answer. Run this script again; if it repeats, tell TAB." 'Red'; $action = 'Windows Update gave no answer' }
        elseif ($res -like 'SEARCHFAIL*') {
            Say ("Windows Update search FAILED (error {0})." -f $res.Split(':')[1]) 'Red'
            Say "  Usually this means the server cannot reach the internet or its WSUS server. Check:" 'Red'
            Say "  is it isolated by an EDR tool? Is a firewall or proxy blocking Windows Update? Is DNS working?" 'Red'
            Say "  NEXT STEP FOR YOU: fix connectivity and run again, or tell TAB so the update can be installed by hand." 'Red'
            $action = "update search failed ($($res.Split(':')[1]))"
        }
        elseif ($res -like 'NOTHING*') {
            Say "Windows Update offers NOTHING to install, but this server still needs an update." 'Red'
            Say "  NEXT STEP FOR YOU: tell TAB - the update will need to be installed manually from the Microsoft Update Catalog." 'Red'
            if ($oobKB.ContainsKey($b) -and $needOS) { Say ("  Windows update needed: {0}" -f $oobKB[$b]) 'Red' }
            $action = 'needed update not offered - manual install required'
        }
        else {
            $p = $res.Split(':')   # DONE:ok:bad:reboot:multi
            $action = "installed $($p[1]) update(s), $($p[2]) failed"
            Say ("Finished: {0} installed, {1} failed." -f $p[1], $p[2]) $(if ([int]$p[2] -gt 0) { 'Yellow' } else { 'Green' })
            if ($p[4] -eq 'True') {
                Write-Host ''
                Say "MORE THAN ONE ROUND OF UPDATES WILL LIKELY BE NEEDED." 'Magenta'
                Say "  The exact update this server needs was not offered yet. After the restart, run this script again;" 'Magenta'
                Say "  repeat until the summary shows PATCHED. Two or three rounds is normal on servers that are behind." 'Magenta'
                $action += ' (more rounds needed)'
            }
            $stillPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
            if ($p[3] -eq 'True' -or $stillPending -or [int]$p[1] -gt 0) { $rebooting = $true }
        }
    }
}

# ======================================================================
Step 5 "Signs of compromise"
# ======================================================================
$comp = 'not checked yet - finish patching first'
$keyTheft = $false
if ($unsafe) {
    Say "Skipped for now: the server is not fully patched yet. This check runs on the round where everything is PATCHED." 'Yellow'
}
elseif (-not $iis) { $comp = 'not applicable (no IIS)'; Say "IIS is not installed - nothing to check." 'Green' }
else {
    Say "The server is patched. Now checking the IIS logs from the last $LogDays days for signs that an attacker's code ran..." 'White'
    Say "(Attempts that were blocked or failed do not count - only attacks that actually ran.)" 'DarkGray'
    $dirs = @('%SystemDrive%\inetpub\logs\LogFiles')
    try {
        [xml]$x = Get-Content $ahc
        $sites = $x.configuration.'system.applicationHost'.sites
        $dirs += $sites.siteDefaults.logFile.directory
        foreach ($s in $sites.site) { $dirs += $s.logFile.directory }
        $dirs += $x.configuration.'system.applicationHost'.log.centralW3CLogFile.directory
    } catch {}
    $dirs = @($dirs | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Sort-Object -Unique | Where-Object { Test-Path $_ })
    $since = (Get-Date).AddDays(-$LogDays)
    $files = @(foreach ($d in $dirs) { Get-ChildItem -Path $d -Recurse -Filter *.log | Where-Object { $_.LastWriteTime -gt $since -and $_.FullName -notmatch '\\FTPSVC' } })
    if (-not $files.Count) {
        $comp = 'COULD NOT CHECK - no IIS logs found'
        Say "No IIS log files from the last $LogDays days were found. Logging may be turned off. Tell TAB." 'Red'
    } else {
        Say ("Reading {0} log file(s)..." -f $files.Count)
        $ran = 0; $tried = 0; $ips = @{}; $first = $null; $last = $null
        foreach ($f in $files) {
            $fields = $null
            foreach ($m in (Select-String -Path $f.FullName -Pattern '^#Fields:|aspnet_webadmin|Shared\+Sub\+New')) {
                $line = $m.Line
                if ($line -like '#Fields:*') { $fields = $line.Substring(8).Trim().Split(' '); continue }
                if (-not $fields) { continue }
                $w = $line.Trim().Split(' ')
                $si = [Array]::IndexOf($fields, 'sc-status'); $ci = [Array]::IndexOf($fields, 'c-ip')
                if ($si -lt 0) { continue }
                $status = $w[$w.Count - ($fields.Count - $si)]
                $tried++
                if ($status -eq '200') {
                    $ran++
                    $when = "$($w[0]) $($w[1])"
                    if (-not $first -or $when -lt $first) { $first = $when }
                    if (-not $last -or $when -gt $last) { $last = $when }
                    if ($ci -ge 0) { $ip = $w[$w.Count - ($fields.Count - $ci)]; $ips[$ip] = 1 }
                    if ($line -match 'GetApplicationConfig|MachineKeySection|ValidationKey|DecryptionKey') { $keyTheft = $true }
                }
            }
        }
        if ($ran -gt 0) {
            $comp = "FOUND - attacker code ran $ran time(s), $first to $last UTC, from $(@($ips.Keys) -join ', ')"
            Write-Host ''
            Say "SIGNS OF COMPROMISE FOUND: an attacker's code ran on this server $ran time(s)." 'Red'
            Say ("  First: {0} UTC   Last: {1} UTC   From: {2}" -f $first, $last, (@($ips.Keys) -join ', ')) 'Red'
            if ($keyTheft) { Say "  The attacker read the website's machine keys. The website must stay OFF until TAB rotates them." 'Red' }
            Say "  NEXT STEP FOR YOU: send this summary to TAB Computer Systems. Do not clean anything up yourself." 'Red'
        } else {
            $comp = "NONE FOUND ($tried blocked or failed attempt(s) - knocking only)"
            Say ("No signs of compromise. {0} attack attempt(s) were found, and all of them failed or were blocked." -f $tried) 'Green'
        }
    }
}

# ======================================================================
Step 6 "IIS website service"
# ======================================================================
if (-not $iis) { $iisMsg = 'not installed' }
elseif ($rebooting -or $unsafe) {
    if ($iisMsg -eq 'unchanged') { $iisMsg = 'OFF until patched' }
    Say "The IIS website service stays OFF until a later run confirms everything is PATCHED." 'Yellow'
}
elseif ($noFix) { Say "No changes: at least one item has no Microsoft fix. TAB will decide about this server." 'Red' }
elseif ($keyTheft) { $iisMsg = 'kept OFF - machine keys stolen, TAB must rotate them first'; Set-IisOff | Out-Null; Say "IIS website service kept OFF: machine keys must be rotated by TAB first." 'Red' }
else {
    $svc = Get-WmiObject Win32_Service -Filter "Name='W3SVC'"
    if ($svc.StartMode -eq 'Disabled' -or (Get-Service -Name W3SVC).Status -ne 'Running') {
        Say "Everything is patched - turning the IIS website service back ON..." 'Green'
        $iisMsg = Set-IisOn
    } else { $iisMsg = 'ON (running normally)' }
    Say ("IIS website service: {0}" -f $iisMsg) $(if ($iisMsg -like 'COULD NOT*') { 'Red' } else { 'Green' })
}

# ======================================================================
Step 7 "Summary"
# ======================================================================
$next = 'Nothing - this server is done.'
if ($rebooting) { $next = 'Wait for the restart, then RUN THIS SCRIPT AGAIN.' }
elseif ($comp -like 'FOUND*') { $next = 'Send this summary to TAB Computer Systems (signs of compromise).' }
elseif ($noFix) { $next = 'ESCALATE TO TAB: no Microsoft fix exists for this server.' }
elseif ($unsafe) { $next = 'Read the red/yellow messages above, fix the cause, then run this script again.' }
elseif ($comp -like 'COULD NOT*') { $next = 'Tell TAB: IIS logs could not be checked.' }

Write-Host ''
Say ("#" * 78) 'White'
Say ("  SUMMARY FOR {0}   (run {1}, {2})" -f $env:COMPUTERNAME, $round, (Get-Date -Format 'yyyy-MM-dd HH:mm')) 'White'
Say ("#" * 78) 'White'
Item 'NemesIIS (CVE-2026-142748)'   $nem.Status
Item 'IIS2Bleed (CVE-2026-145705)'  $bleed.Status
Item 'IIS 0-day (CVE-2026-105519)'  $oob.Status
Say ("  {0,-30} {1}" -f 'What this run did', $action)
Say ("  {0,-30} {1}" -f 'Signs of compromise', $comp) $(if ($comp -like 'FOUND*') { 'Red' } elseif ($comp -like 'NONE*') { 'Green' } else { 'Yellow' })
Say ("  {0,-30} {1}" -f 'IIS website service', $iisMsg)
Say ("  {0,-30} {1}" -f 'NEXT STEP FOR YOU', $next) 'Magenta'
Say ("#" * 78) 'White'
$result = "RESULT: $env:COMPUTERNAME | NemesIIS: $($nem.Status) | IIS2Bleed: $($bleed.Status) | 0Day: $($oob.Status) | ACTION: $action | COMPROMISE: $comp | IIS: $iisMsg | RUN: $round"
Say $result 'White'
Say "Full log: $log" 'DarkGray'

$mutex.ReleaseMutex()
if ($rebooting) { Restart-Now $(if ($plan -eq 'REBOOT') { 'finishing updates that are already installed' } else { 'finishing the updates just installed' }) }

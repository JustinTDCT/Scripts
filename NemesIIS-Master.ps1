#!ps
#timeout=10800000
#maxlength=200000
<#
  NemesIIS-Master.ps1 - one script for NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705)
                        and the Dec 10 out-of-band IIS fix "IIS-OOB" (CVE-2026-105519, Forms-auth bypass, exploited)

  Every run:
    1. NemesIIS   : exposed? December .NET Framework update installed?
    2. iis2bleed  : OS build fixed? HTTP/2 on? explicit machine keys?
    3. IIS-OOB    : Dec 10 out-of-band OS update installed? any app using ASP.NET Forms authentication (needed to exploit)?
    4. Reports    : decoded NemesIIS executions + iis2bleed signs (short-name 404s + 206s, http.sys crashes)
                    + IIS-OOB signs (path-equivalence tricks / Forms-protected pages served without login - heuristic)
    5. Remediates (if $Remediate):
         - reboot first if a reboot is already pending
         - install ONLY the December .NET update (if NemesIIS-vulnerable) and/or ONLY the December OS CU (iis2bleed / IIS-OOB)
           (the Dec 10 out-of-band CU contains the Dec 8 CU, so it fixes iis2bleed too)
         - if a needed update is not offered: full update (all pending software updates), resetting Windows Update if the search fails
         - reboot if needed, and register a one-time startup task that re-runs this script to re-check (survives reboot)
         - once both fixes are active: rotate machine keys if they may have been exposed
  Safe to run again any time: it only does what is still needed. State, logs and reports: C:\ProgramData\NemesIIS
  Run as SYSTEM or elevated admin (Automate, ScreenConnect, console). Not over WinRM.
#>

# ======================= Settings =======================
$Remediate          = $true    # $false = report only, change nothing
$AutoReboot         = $true    # reboot automatically when an update needs it (or one is already pending)
$ClearReboot        = $true    # reboot already pending when patching is needed:
                               #   $true  = clear the common pending-reboot flags and patch now (reboot afterwards)
                               #   $false = reboot first, patch on the follow-up run
$RebootDelaySec     = 60
$UseWindowsUpdate   = $true    # $true = get updates straight from Microsoft (bypasses WSUS)
$FullUpdateFallback = $true    # if the targeted update is not offered, install ALL pending software updates
$RotateKeys         = $true    # rotate machine keys once patched, if they may have been exposed (logs users out of the sites)
$ScheduleFollowUp   = $false   # after a reboot, re-run this script automatically (startup task, 5 min delay)
$BleedMode          = 'Select' # iis2bleed OS patch: 'None'   = report only, never patch
                               #                    'Select' = patch only if there is evidence of key use or compromise
                               #                    'Apply'  = patch whenever vulnerable
$OobMode            = 'Apply'  # IIS-OOB (CVE-2026-105519) out-of-band OS update: 'None' = report only, never patch
                               #                    'Select' = patch only if an app uses Forms auth or signs were found
                               #                    'Apply'  = patch whenever not installed (recommended: actively exploited)
$DisableIisWhenVulnerable = $true  # NemesIIS-vulnerable: stop + disable IIS (W3SVC/WAS) BEFORE patching / rebooting
$EnsureIisRunning   = $true    # NemesIIS patched/not exposed: make sure IIS is set to start and is running (not on 2012 R2 or older)
$KnownNetKBs        = @('KB5139772')   # December .NET update KBs (from MSRC) - found via Get-HotFix even when installed offline
                                    # (wusa/.msu) or the update history was wiped. KB5139772 = Server 2019. Add your other OS KBs.
$WuCheckTimeoutMin  = 20       # give up waiting for Windows Update to report the .NET patch status after this many minutes
$MaxRuns            = 4        # safety stop for the reboot/re-run loop
$Days               = 7        # how far back to read the IIS logs
# ========================================================

if ($BleedMode -notin 'None', 'Select', 'Apply') { "RESULT: $env:COMPUTERNAME | ERROR: `$BleedMode must be None, Select or Apply"; exit }
if ($OobMode   -notin 'None', 'Select', 'Apply') { "RESULT: $env:COMPUTERNAME | ERROR: `$OobMode must be None, Select or Apply"; exit }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    if ($PSCommandPath) { & "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit }
    "RESULT: $env:COMPUTERNAME | ERROR: 32-bit PowerShell - run as a .ps1 file or in 64-bit PowerShell"; exit
}
$ErrorActionPreference = 'SilentlyContinue'
$PSDefaultParameterValues['*:ErrorAction'] = 'SilentlyContinue'   # also silences CIM-based cmdlets (scheduled tasks etc.)

# ---------- Working folder (locked to SYSTEM + Administrators: may hold web.config backups) ----------
$base = "$env:ProgramData\NemesIIS"
if (-not (Test-Path $base)) {
    New-Item -ItemType Directory -Path $base -Force | Out-Null
    & icacls.exe $base /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}
$log = "$base\NemesIIS-Master.log"
$runClock = [System.Diagnostics.Stopwatch]::StartNew()
function W($m, $color = 'Gray') {
    $t = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [+{0:hh\:mm\:ss}] {1}" -f $runClock.Elapsed, $m
    Write-Host $t -ForegroundColor $color; Add-Content -Path $log -Value $t
}
function Section($m) { W '' ; W "---------- $m ----------" 'Cyan' }

$mutex = New-Object System.Threading.Mutex($false, 'Global\NemesIIS-Master')
if (-not $mutex.WaitOne(0)) { "RESULT: $env:COMPUTERNAME | ALREADY RUNNING - another copy of this script is in progress"; exit }

# ---------- State (survives reboots) ----------
$stateFile = "$base\state.json"
$st = @{ Runs = 0; FollowUpPending = $false; ExplicitKeysExposed = $false; Rotated = ''; LastAction = '' }
if (Test-Path $stateFile) { $j = Get-Content $stateFile -Raw | ConvertFrom-Json; foreach ($pr in $j.PSObject.Properties) { $st[$pr.Name] = $pr.Value } }
$st.Runs = [int]$st.Runs + 1
function Save-State { $st | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8 }
if ($st.FollowUpPending -or (Get-ScheduledTask -TaskName 'NemesIIS-FollowUp')) { Unregister-ScheduledTask -TaskName 'NemesIIS-FollowUp' -Confirm:$false; $st.FollowUpPending = $false }
W "===== NemesIIS-Master - run $($st.Runs) on $env:COMPUTERNAME =====" 'Cyan'
W "Settings: Remediate=$Remediate AutoReboot=$AutoReboot (${RebootDelaySec}s) ClearReboot=$ClearReboot UseWindowsUpdate=$UseWindowsUpdate FullUpdateFallback=$FullUpdateFallback"
W "          BleedMode=$BleedMode OobMode=$OobMode RotateKeys=$RotateKeys DisableIisWhenVulnerable=$DisableIisWhenVulnerable EnsureIisRunning=$EnsureIisRunning ScheduleFollowUp=$ScheduleFollowUp Days=$Days"
W "Working folder: $base   (log: $log)"

# ======================= Helper functions =======================
$NetMatch = '2026-12.*\.NET Framework'
$OsMatch  = '^2026-12 (Cumulative Update for (Windows|Microsoft server)|Security Update \(KB|Servicing Stack Update|Security Monthly Quality Rollup)'   # 2025 = 'Security Update (KBxxxx)'
$codes    = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'FAILED'; 5 = 'Aborted' }
$ahc      = "$env:windir\System32\inetsrv\config\applicationHost.config"
# Dec 10, 2026 out-of-band KBs for CVE-2026-105519 (all cumulative, all include the Dec 8 CU)
#   2016 KB5143581 | 2019 KB5143582 | 2022 KB5143584 | 2025 KB5143580 (hotpatch KB5143588) | Win11 KB5143579 / 26H1 KB5143578 | Win10 KB5143583
$OobKBs   = @('KB5143578', 'KB5143579', 'KB5143580', 'KB5143581', 'KB5143582', 'KB5143583', 'KB5143584', 'KB5143588')
# Path-equivalence tricks in the URL path (heuristic for CVE-2026-105519 - Microsoft has not published indicators)
$PbTrick  = '(?i)::\$data|%3a%3a%24|%5c|\\|%2e|%252e|%2f|/\./|/\.\./|//|\.$|\./|(%20|\+)$|;|~[0-9]'
$PbPre    = '::\$|%3a%3a|%5c|\\|%2e|%252e|%2f|\./|[^:]//|\. |\.\+ |%20 '

function Test-PendingReboot {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}
function Get-Field($fields, $words, $name) {
    $ix = [array]::IndexOf($fields, $name)
    if ($ix -ge 0) { $words[$words.Count - ($fields.Count - $ix)] }
}
function Decode-Payload($raw) {
    $q  = '[\u201C\u201D\uFF02"]'
    $i1 = $raw.IndexOf('Shared+Sub+New')
    $i2 = if ($i1 -ge 0) { $raw.IndexOf('End+Sub', $i1 + 1) } else { -1 }
    $p  = if ($i1 -ge 0 -and $i2 -gt $i1) { $raw.Substring($i1 + 14, $i2 - $i1 - 14) } else { $raw }
    $p  = ($p -replace '\+', ' ') -replace $q, '"'
    $p  = $p -replace 'ChrW?\(47\)', '"/"' -replace 'ChrW?\(92\)', '"\"' -replace 'ChrW?\(34\)', '"''"' -replace '"/"\.Substring\(0,0\)', '""' -replace '"\s*&\s*"', ''
    $p.Trim()
}

function Get-Action($p) {
    $note = if ($p -match 'Request\.Headers\("([^"]+)"\)') { "   [uses '$($matches[1])' request header - value NOT logged]" } else { '' }
    if ($p -match 'Exec\("([^"]*)"\)')            { return "CMD: $($matches[1])" }
    if ($p -match 'Arguments="([^"]*)"')          { $ar = $matches[1]; $fn = if ($p -match 'FileName="([^"]*)"') { $matches[1] } else { '?' }; return "CMD: $fn $ar" }
    # Lenient fallback for ProcessStartInfo payloads whose string concatenation did not collapse cleanly
    if ($p -match 'Arguments\s*=\s*(.+?)\s+(psi\.|Dim\s|\w+\.UseShellExecute)') { $ar = ($matches[1] -replace '["&]', '' -replace '\s+', ' ').Trim(); $fn = if ($p -match 'FileName\s*=\s*(.+?)\s+\w+\.') { ($matches[1] -replace '["&]', '' -replace '\s+', ' ').Trim() } else { '?' }; return "CMD: $fn $ar$note" }
    if ($p -match 'Process\.Start\(([^)]*)\)')    { $arg = $matches[1]; if ($arg -match '^\s*\w+\s*$') { return "CMD (unparsed) : $p" } return "CMD: $arg$note" }
    if ($p -match 'WriteAll(Text|Bytes)')         { return "WRITE FILE$note : $p" }
    if ($p -match 'ReadAll(Text|Bytes)')          { return "READ FILE$note" }
    if ($p -match 'WebClient|HttpClient|Download') { return "DOWNLOAD$note : $p" }
    if ($p -match 'Assembly\.Load')               { return "LOAD CODE IN MEMORY : $p" }
    if ($p -match 'MachineKey|ValidationKey|DecryptionKey|AppDomainApp|GetApplicationConfig|HttpRuntime\.Cache|\.Validation\b|\.Decryption\b|CompatibilityMode') { return "MACHINE KEY ACCESS : $p" }
    # WScript.Shell.Run / Exec fed from a request parameter, e.g. .Run(Request("c"),0,False) - blind, command not in the payload
    if ($p -match '\.(Run|Exec)\((.*?Request(\.QueryString|\.Form|\.Cookies|\.Params)?\("([^"]+)"\).*?)[,)]') { return "CMD (blind) from request parameter '$($matches[4])' - see query/body below" }
    if ($p -match '\.Run\("([^"]*)"') { return "CMD: $($matches[1])" }
    if ($p -match 'WScript|cmd\.exe|powershell|ProcessStartInfo') { return "CMD (unparsed) : $p" }
    return 'CHECK ONLY'
}

# ---- Windows Update work runs in a background job so the script can show "still working" every minute ----
# The job streams "LOG:" lines (shown live) and finishes with one result object.
$WuJob = {
    param($Task, $NetMatch, $OsMatch, $needNet, $needOS, $UseWU, $FullFallback, $NetKBs, $OobWant)
    $codes = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'FAILED'; 5 = 'Aborted' }
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'NemesIIS-Master'
    $sr = $session.CreateUpdateSearcher()

    if ($Task -eq 'status') {
        # December .NET update installed? History first, then the installed list (works even after a WU reset)
        $r = @{ Result = 'STATUS'; Installed = $false; Title = ''; When = $null }
        # Fast path: known KB numbers via Get-HotFix (also catches offline .msu installs)
        foreach ($kb in @($NetKBs)) {
            $hf = Get-HotFix -Id $kb -ErrorAction SilentlyContinue
            if ($hf) { "LOG:$kb found installed (Get-HotFix)"; $r.Installed = $true; $r.Title = "$kb (December .NET update)"; $r.When = if ($hf.InstalledOn) { $hf.InstalledOn.Date.ToUniversalTime() } else { [datetime]'2026-12-08' }; return [pscustomobject]$r }
        }
        "LOG:reading Windows Update history..."
        $oldest = $null; $n = 0
        try {
            $n = $sr.GetTotalHistoryCount()
            if ($n) {
                $all = @($sr.QueryHistory(0, $n))
                $oldest = ($all | Sort-Object Date | Select-Object -First 1).Date
                $h = @($all | Where-Object { $_.Title -match $NetMatch -and $_.ResultCode -eq 2 } | Sort-Object Date)
                if ($h) { $r.Installed = $true; $r.Title = $h[0].Title; $r.When = $h[0].Date }
            }
        } catch {}
        "LOG:history has $n entries$(if ($oldest) { ", going back to $(([datetime]$oldest).ToString('yyyy-MM-dd'))" })"
        # History that predates the Dec 8 release and has no .NET entry = genuinely not installed: skip the slow search.
        # Only a missing/wiped history (e.g. after a Windows Update reset) needs the slow installed-list search.
        if (-not $r.Installed -and $oldest -and ([datetime]$oldest -lt [datetime]'2026-12-08')) {
            "LOG:history covers the release date and has no December .NET update - NOT installed (slow installed-list search skipped)"
        }
        elseif (-not $r.Installed) {
            "LOG:not in history - asking Windows Update for the list of installed updates..."
            try {
                $sr.Online = $false
                $i = @($sr.Search("IsInstalled=1 and Type='Software'").Updates | Where-Object { $_.Title -match $NetMatch })
                if ($i) {
                    $r.Installed = $true; $r.Title = $i[0].Title
                    $kb = if ($r.Title -match '(KB\d+)') { $matches[1] } else { $null }
                    $hf = if ($kb) { Get-HotFix -Id $kb -ErrorAction SilentlyContinue } else { $null }
                    $r.When = if ($hf -and $hf.InstalledOn) { $hf.InstalledOn.Date.ToUniversalTime() } else { [datetime]'2026-12-08' }
                }
            } catch {}
        }
        [pscustomobject]$r
        return
    }

    # ---- Task 'patch': search, pick, download, install ----
    if ($UseWU) { $sr.ServerSelection = 2 }
    "LOG:searching $(if ($UseWU) { 'Microsoft Windows Update' } else { 'the configured update source' })..."
    try { $pend = @($sr.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates) }
    catch { [pscustomobject]@{ Result = 'SEARCHFAIL'; Code = ('0x{0:X8}' -f $_.Exception.HResult) }; return }
    $netCand = @($pend | Where-Object { $_.Title -match $NetMatch -and $_.Title -notmatch 'Preview' })
    if ($netCand | Where-Object { $_.Title -notmatch 'Security Only' }) { $netCand = @($netCand | Where-Object { $_.Title -notmatch 'Security Only' }) }
    $osCand  = @($pend | Where-Object { $_.Title -match $OsMatch -and $_.Title -notmatch '\.NET|Preview' })
    $missing = @(); if ($needNet -and -not $netCand) { $missing += '.NET update' }; if ($needOS -and -not $osCand) { $missing += 'OS cumulative update' }
    if ($OobWant) {
        # IIS-OOB needed: take the Dec 10 out-of-band CU (it contains the Dec 8 CU) instead of the Dec 8 CU
        $oobCand = @($pend | Where-Object { $t = $_.Title; @($OobWant | Where-Object { $t -match $_ }).Count -gt 0 })
        "LOG:IIS out-of-band update (CVE-2026-105519) offered: $([bool]$oobCand)"
        if ($oobCand) {
            $osCand  = @($oobCand + @($osCand | Where-Object { $_.Title -match 'Servicing Stack' }))
            $missing = @($missing | Where-Object { $_ -ne 'OS cumulative update' })   # found by KB - no full update needed
        }
        elseif ($osCand -or -not ($missing -contains 'OS cumulative update')) { $missing += 'IIS out-of-band update (CVE-2026-105519)' }
    }
    $targets = @(); if ($needNet) { $targets += $netCand }; if ($needOS) { $targets += $osCand }
    $mode = 'TARGETED'
    if ($missing -and $FullFallback) { $targets = @($pend | Where-Object { $_.Title -notmatch 'Preview' }); $mode = "FULL UPDATE (not offered: $($missing -join ', '))" }
    "LOG:search done: $($pend.Count) update(s) pending - .NET update offered: $([bool]$netCand), OS cumulative update offered: $([bool]$osCand)"
    "LOG:$mode - $($targets.Count) update(s) to install"
    if (-not $targets) { [pscustomobject]@{ Result = 'NOTOFFERED'; Missing = ($missing -join ', '); Mode = $mode }; return }

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $targets) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
    $k = 0
    foreach ($u in $coll) {
        $k++
        if ($u.IsDownloaded) { "LOG:[$k/$($coll.Count)] already downloaded: $($u.Title)"; continue }
        "LOG:[$k/$($coll.Count)] downloading (~$([math]::Round($u.MaxDownloadSize / 1MB, 0)) MB): $($u.Title)"
        $one = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$one.Add($u)
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $one
        $t0 = Get-Date
        try { $d = $dl.Download(); "LOG:    $($codes[[int]$d.ResultCode]) in $([int]((Get-Date) - $t0).TotalSeconds)s" } catch { "LOG:    DOWNLOAD FAILED: 0x{0:X8}" -f $_.Exception.HResult }
    }
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) { if ($u.IsDownloaded) { [void]$ready.Add($u) } else { "LOG:not downloaded, skipped: $($u.Title)" } }
    if ($ready.Count -eq 0) { [pscustomobject]@{ Result = 'DONE'; Mode = $mode; Ok = 0; Bad = $coll.Count; Reboot = $false }; return }
    "LOG:installing $($ready.Count) update(s) - the slow part (.NET 5-20 min, OS cumulative update 15-60 min)..."
    $in = $session.CreateUpdateInstaller(); $in.Updates = $ready
    try { $ir = $in.Install() } catch { "LOG:INSTALL FAILED: 0x{0:X8}" -f $_.Exception.HResult; [pscustomobject]@{ Result = 'DONE'; Mode = $mode; Ok = 0; Bad = $ready.Count; Reboot = $false }; return }
    $ok = 0; $bad = $coll.Count - $ready.Count
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $res = $ir.GetUpdateResult($i)
        if ($res.ResultCode -eq 2 -or $res.ResultCode -eq 3) { $ok++ } else { $bad++ }
        "LOG:  {0}: {1}{2}" -f $codes[[int]$res.ResultCode], $ready.Item($i).Title, $(if ($res.HResult) { "  (0x{0:X8})" -f $res.HResult } else { '' })
    }
    [pscustomobject]@{ Result = 'DONE'; Mode = $mode; Ok = $ok; Bad = $bad; Reboot = [bool]$ir.RebootRequired }
}

function Run-WuJob($label, $timeoutMin, $jobArgs) {
    W "$label - running in the background, progress below (a 'still working' line every minute)..." 'Yellow'
    $job = Start-Job -ScriptBlock $WuJob -ArgumentList $jobArgs
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $result = $null; $beat = 0
    while ($true) {
        $finished = Wait-Job $job -Timeout 15
        foreach ($o in @(Receive-Job $job)) { if ($o -is [string] -and $o.StartsWith('LOG:')) { W ('  ' + $o.Substring(4)) } elseif ($o) { $result = $o } }
        if ($finished) { break }
        if ($sw.Elapsed.TotalSeconds - $beat -ge 60) { $beat = $sw.Elapsed.TotalSeconds; W ("  ...still {0} ({1:hh\:mm\:ss}) - Windows Update is working, not hung" -f $label.ToLower(), $sw.Elapsed) 'DarkGray' }
        if ($timeoutMin -and $sw.Elapsed.TotalMinutes -ge $timeoutMin) { W "  TIMED OUT after $timeoutMin minutes: $label" 'Red'; Stop-Job $job; break }
    }
    Remove-Job $job -Force
    $result
}

# iis2bleed: OS build vs. Microsoft's fixed builds (hotpatch builds are lower but count if the hotpatch KB is in)
function Get-BleedOS {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $b = [int]$cv.CurrentBuildNumber; $u = [int]$cv.UBR
    $srv = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
    $fix = switch ($b) { 26100 { if ($srv) { 34029 } else { 10248 } } 20348 { 6016 } 17763 { 9623 } 26200 { 10248 } 26300 { 10248 } 28000 { 3779 } 19044 { 7940 } 19045 { 7940 } default { $null } }
    $hot = switch ($b) { 26100 { if ($srv) { 33917 } else { 10185 } } 26200 { 10185 } 26300 { 10185 } default { $null } }
    $status = if (-not $fix) { 'UNKNOWN (OS not in Microsoft list)' } elseif ($u -ge $fix) { 'PATCHED' } elseif ($hot -and $u -ge $hot) { 'CHECK HOTPATCH' } else { 'NOT PATCHED' }
    @{ Name = $cv.ProductName; Build = "$b.$u"; BuildNum = $b; Fix = $fix; Status = $status }
}

# IIS-OOB (CVE-2026-105519): fixed by the Dec 10 out-of-band CU. Build check where known, KB check otherwise.
function Get-OobOS($bleedInfo) {
    $b = $bleedInfo.BuildNum; $u = [int]($bleedInfo.Build -split '\.')[1]
    $srv = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
    $fix = switch ($b) { 14393 { 9784 } 17763 { 9625 } 20348 { 6019 } 26100 { if ($srv) { 34034 } else { $null } } 28000 { 3782 } default { $null } }
    $kb  = @(Get-HotFix | Where-Object { $OobKBs -contains $_.HotFixID } | ForEach-Object { $_.HotFixID })
    $status = if ($b -le 9600) { 'NO FIX (unsupported OS - 2012 R2 or older)' }
              elseif ($fix -and $u -ge $fix) { 'PATCHED' }
              elseif ($kb -contains 'KB5143588') { 'PATCHED (hotpatch)' }
              elseif ($kb -and $fix) { 'PATCHED - REBOOT NEEDED TO ACTIVATE' }
              elseif ($kb) { 'PATCHED' }
              elseif ($b -in 19044, 19045, 22631, 26100, 26200, 26300, 28000) { 'NOT PATCHED' }
              elseif ($fix) { 'NOT PATCHED' }
              else { 'UNKNOWN (OS not in Microsoft list)' }
    @{ Fix = $fix; KBs = $kb; Status = $status }
}

# ASP.NET Forms authentication (required to exploit CVE-2026-105519) + the paths it protects (deny users="?")
function Get-FormsAuth($paths) {
    $r = @{ Files = @(); Protected = @() }
    $gci = @{ Filter = 'web.config'; Recurse = $true; File = $true }
    if ($PSVersionTable.PSVersion.Major -ge 5) { $gci.Depth = 4 }
    foreach ($p in $paths) {
        foreach ($f in @(Get-ChildItem -Path $p @gci)) {
            $t = Get-Content $f.FullName -Raw
            if ($t -match '<authentication[^>]*mode\s*=\s*"Forms"') { $r.Files += $f.FullName }
            if ($t -notmatch 'users\s*=\s*"\?"') { continue }
            $rel = $f.DirectoryName.Substring([Math]::Min($p.Length, $f.DirectoryName.Length)).Replace('\', '/').Trim('/')
            try {
                [xml]$x = $t
                if (@($x.configuration.'system.web'.authorization.deny | Where-Object { $_.users -match '\?' }).Count -and $rel) { $r.Protected += $rel }
                foreach ($l in @($x.configuration.location)) {
                    if ($l.path -and $l.path.Trim('/') -notin '', '.' -and @($l.'system.web'.authorization.deny | Where-Object { $_.users -match '\?' }).Count) {
                        $r.Protected += (@($rel, $l.path.Trim('/')) | Where-Object { $_ }) -join '/'
                    }
                }
            } catch {}
        }
    }
    $r.Files = @($r.Files | Sort-Object -Unique); $r.Protected = @($r.Protected | Where-Object { $_ } | Sort-Object -Unique)
    $r
}

# IIS config: site/app physical paths and log folders, read straight from applicationHost.config
function Get-IisConfig {
    $r = @{ Paths = @(); LogDirs = @('%SystemDrive%\inetpub\logs\LogFiles') }
    if (-not (Test-Path $ahc)) { return $r }
    [xml]$x = Get-Content $ahc -Raw
    $sites = $x.configuration.'system.applicationHost'.sites
    $r.LogDirs += $sites.siteDefaults.logFile.directory
    foreach ($s in $sites.site) {
        $r.LogDirs += $s.logFile.directory
        foreach ($a in $s.application) { foreach ($v in $a.virtualDirectory) { if ($v.path -eq '/') { $r.Paths += $v.physicalPath } } }
    }
    $r.LogDirs += $x.configuration.'system.applicationHost'.log.centralW3CLogFile.directory
    $r.Paths   = @($r.Paths   | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Sort-Object -Unique)
    $r.LogDirs = @($r.LogDirs | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Sort-Object -Unique)
    $r
}

# Config files holding an explicit (hex) machineKey - the condition that turns iis2bleed into RCE. Values never printed.
function Get-ExplicitKeyFiles($paths) {
    $files = @($paths | ForEach-Object { Join-Path $_ 'web.config' })
    $files += Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Config\*" -Include web.config, machine.config | ForEach-Object { $_.FullName }
    @($files | Sort-Object -Unique | Where-Object { (Test-Path $_) -and (Select-String $_ -Pattern '<machineKey[^>]*validationKey\s*=\s*"[0-9A-Fa-f]{16,}' -Quiet) })
}

function Reset-WUComponents {
    W "Resetting Windows Update components..."
    $svcs = 'UsoSvc', 'wuauserv', 'bits', 'cryptsvc', 'msiserver'
    foreach ($s in $svcs) { Stop-Service -Name $s -Force }
    for ($i = 0; $i -lt 20; $i++) { if (-not (Get-Service -Name $svcs | Where-Object { $_.Status -ne 'Stopped' })) { break }; Start-Sleep 2 }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($d in "$env:windir\SoftwareDistribution", "$env:windir\System32\catroot2") {
        if (Test-Path $d) { try { Rename-Item $d "$(Split-Path $d -Leaf).old-$stamp" -ErrorAction Stop; W "  renamed $d" } catch { W "  could not rename $d" } }
    }
    foreach ($s in 'cryptsvc', 'bits', 'wuauserv', 'UsoSvc') { Start-Service -Name $s }
}



function Register-FollowUp {
    if (-not $ScheduleFollowUp) { return 'not scheduled - RUN THIS SCRIPT AGAIN after the reboot to confirm the patch, rotate keys and restore IIS' }
    if ($st.Runs -ge $MaxRuns) { return "max runs ($MaxRuns) reached - no follow-up scheduled" }
    $self = "$base\NemesIIS-Master.ps1"
    if ($PSCommandPath -and $PSCommandPath -ne $self) { Copy-Item $PSCommandPath $self -Force; Unblock-File $self }   # drop any 'downloaded from internet' mark so RemoteSigned allows it
    if (-not $PSCommandPath -or -not (Test-Path $self)) { return 'NOT scheduled (script was not run from a .ps1 file) - re-run it after the reboot' }
    $act  = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$self`""
    $trg  = New-ScheduledTaskTrigger -AtStartup; $trg.Delay = 'PT5M'
    $prn  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -StartWhenAvailable
    Register-ScheduledTask -TaskName 'NemesIIS-FollowUp' -Action $act -Trigger $trg -Principal $prn -Settings $set -Force | Out-Null
    if (Get-ScheduledTask -TaskName 'NemesIIS-FollowUp') { $st.FollowUpPending = $true; return 'scheduled (runs 5 min after startup)' }
    'FAILED to schedule - re-run after the reboot'
}

function New-HexKey($bytes) {
    $b = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    ($b | ForEach-Object { $_.ToString('X2') }) -join ''
}

# Replace explicit hex keys in place (backup first). Same key lengths as before. Values never printed.
function Rotate-ExplicitKeys($files) {
    $done = 0
    foreach ($f in $files) {
        $bak = "$base\backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$((($f -replace '[:\\]', '_')).Trim('_'))"
        Copy-Item $f $bak -Force
        $doc = New-Object System.Xml.XmlDocument; $doc.PreserveWhitespace = $true; $doc.Load($f)
        $changed = $false
        foreach ($mk in $doc.SelectNodes('//machineKey')) {
            foreach ($attr in 'validationKey', 'decryptionKey') {
                $v = $mk.GetAttribute($attr)
                if ($v -match '^([0-9A-Fa-f]{16,})(,IsolateApps)?$') { $mk.SetAttribute($attr, (New-HexKey ($matches[1].Length / 2)) + $matches[2]); $changed = $true }
            }
        }
        if ($changed) { $doc.Save($f); $done++; W "  rotated keys in $f (old copy: $bak)" } else { Remove-Item $bak -Force }
    }
    $done
}

# Throw away auto-generated keys so ASP.NET makes new ones (per app pool identity), then recycle the pools.
function Reset-AutoGenKeys {
    [xml]$x = Get-Content $ahc -Raw
    $n = 0
    foreach ($pool in $x.configuration.'system.applicationHost'.applicationPools.add) {
        $idType = $pool.processModel.identityType
        $acct = switch ($idType) { 'LocalSystem' { 'NT AUTHORITY\SYSTEM' } 'LocalService' { 'NT AUTHORITY\LOCAL SERVICE' } 'NetworkService' { 'NT AUTHORITY\NETWORK SERVICE' } 'SpecificUser' { $pool.processModel.userName } default { "IIS APPPOOL\$($pool.name)" } }
        $sid = try { (New-Object System.Security.Principal.NTAccount($acct)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
        if (-not $sid) { continue }
        foreach ($k in "HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\$sid", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\$sid", "Registry::HKEY_USERS\$sid\Software\Microsoft\ASP.NET\4.0.30319.0") {
            if (Get-ItemProperty $k -Name AutoGenKeyV4) { Remove-ItemProperty $k -Name AutoGenKeyV4, AutoGenKeyCreationTime, AutoGenKeyFormat; $n++; W "  reset auto-generated key for $acct" }
        }
    }
    if ((Get-Service W3SVC).Status -eq 'Running') { & "$env:windir\System32\inetsrv\appcmd.exe" list apppool /xml | & "$env:windir\System32\inetsrv\appcmd.exe" recycle apppool /in | Out-Null }
    $n
}

# Clear the common, safe-to-clear pending-reboot flags (backed up first). The servicing-stack (CBS) flag is NOT
# cleared - deleting it can corrupt Windows servicing - the install is simply attempted on top of it.
function Clear-PendingReboot {
    $done = @(); $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $wuKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    if (Test-Path "HKLM:\$wuKey") {
        & reg.exe export "HKLM\$wuKey" "$base\backup-$stamp-WU-RebootRequired.reg" /y | Out-Null
        Remove-Item "HKLM:\$wuKey" -Recurse -Force
        $done += 'Windows Update RebootRequired flag cleared'
    }
    if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Updates').UpdateExeVolatile -gt 0) {
        Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Updates' -Name UpdateExeVolatile -Value 0
        $done += 'UpdateExeVolatile cleared'
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $done += 'servicing-stack (CBS) reboot still pending - NOT cleared (unsafe), installing anyway'
    }
    $msg = if ($done) { $done -join '; ' } else { 'nothing to clear' }
    W "Clear pending reboot: $msg"
    $msg
}

# NemesIIS-vulnerable: stop IIS and stop it starting again until patched (remembered in state)
function Disable-Iis {
    $svc = Get-Service W3SVC, WAS
    if (-not ($svc | Where-Object { $_.Status -ne 'Stopped' -or $_.StartType -ne 'Disabled' })) { return 'already stopped + disabled' }
    Set-Service W3SVC -StartupType Disabled; Set-Service WAS -StartupType Disabled
    Stop-Service W3SVC -Force; Stop-Service WAS -Force
    $st.IisDisabledByScript = $true
    $now = Get-Service W3SVC, WAS | ForEach-Object { "$($_.Name)=$($_.Status)/$($_.StartType)" }
    W "IIS stopped and disabled until patched ($($now -join ', '))"
    "STOPPED + DISABLED until patched ($($now -join ', '))"
}
# Patched / not exposed: back to normal - W3SVC Automatic + running, WAS at its default (Manual, started by W3SVC)
function Enable-Iis {
    $w = Get-Service W3SVC; $a = Get-Service WAS
    if ($w.Status -eq 'Running' -and $w.StartType -eq 'Automatic' -and $a.StartType -ne 'Disabled') { return 'running normally' }
    if ($a.StartType -eq 'Disabled') { Set-Service WAS -StartupType Manual }
    if ($w.StartType -ne 'Automatic') { Set-Service W3SVC -StartupType Automatic }
    Start-Service WAS; Start-Service W3SVC
    $st.IisDisabledByScript = $false
    $now = Get-Service W3SVC, WAS | ForEach-Object { "$($_.Name)=$($_.Status)/$($_.StartType)" }
    W "IIS re-enabled ($($now -join ', '))"
    "RE-ENABLED ($($now -join ', '))"
}

# ======================= 1. Assess =======================
Section 'STEP 1/5: Checking this server'
W "Checking IIS..."
$w3      = Get-Service W3SVC
$iis     = $null -ne $w3
$asp     = $iis -and (Select-String $ahc -Pattern 'webengine4|aspnet_isapi' -Quiet)
$exposed = $iis -and $asp
W "  IIS installed: $iis$(if ($iis) { " (W3SVC $($w3.Status), startup $($w3.StartType))" })   Classic ASP.NET: $asp   => NemesIIS exposed: $exposed"
$lastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$pendingStart = Test-PendingReboot
W "  Last boot: $($lastBoot.ToString('yyyy-MM-dd HH:mm')) UTC   Reboot pending: $pendingStart"
$ns = Run-WuJob 'Checking for the December .NET Framework update' $WuCheckTimeoutMin @('status', $NetMatch, $OsMatch, $false, $false, $UseWindowsUpdate, $FullUpdateFallback, $KnownNetKBs, $null)
$net = @{ Installed = $false; Title = ''; When = $null; Unknown = $true }
if ($ns) { $net = @{ Installed = [bool]$ns.Installed; Title = $ns.Title; When = $ns.When; Unknown = $false } }
# The .NET fix is only active once the server has restarted after it was installed
$netActive = $net.Installed -and $net.When -and ([datetime]$net.When -le $lastBoot)
W "  $(if ($net.Unknown) { 'UNKNOWN - Windows Update did not answer in time (treated as not installed)' } elseif ($net.Installed) { "Installed: $($net.Title) on $(([datetime]$net.When).ToString('yyyy-MM-dd HH:mm')) UTC - active: $netActive" } else { 'NOT installed' })"
W "Checking OS build for iis2bleed..."
$bleed   = Get-BleedOS
# Server 2016 / 2019 with only the built-in .NET (4.6.2-4.7.2, below 4.8): the .NET fix ships INSIDE the Windows
# cumulative update - there is no separate .NET update. Judge NemesIIS by the OS build instead.
$ndpRel   = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
$netOsFix = switch ($bleed.BuildNum) { 14393 { 9784 } 17763 { 9623 } default { $null } }   # 2016: Dec 10 OOB build (contains Dec 8); 2019: Dec 8 CU
$netViaOS = $netOsFix -and $ndpRel -and $ndpRel -lt 528040
if ($netViaOS) {
    $ubr = [int]($bleed.Build -split '\.')[1]
    $net = @{ Installed = ($ubr -ge $netOsFix); Title = ".NET $ndpRel (below 4.8) - fixed by the Windows cumulative update (build .$netOsFix+)"; When = $lastBoot; Unknown = $false }
    $netActive = $net.Installed
    W "  .NET release $ndpRel is below 4.8: its fix comes with the Windows update, not a separate .NET update - OS build .$ubr$(if ($net.Installed) { ' has it' } else { " is below .$netOsFix - Windows update needed" })" $(if ($net.Installed) { 'Green' } else { 'Yellow' })
}
W "  $($bleed.Name) build $($bleed.Build) -> $($bleed.Status)$(if ($bleed.Fix) { " (fixed at .$($bleed.Fix))" })"
W "Reading IIS configuration (sites, log folders, HTTP.sys, machine keys)..."
$cfg     = Get-IisConfig
$hp      = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2Off   = ($hp.EnableHttp2Tls -eq 0) -and ($hp.EnableHttp2Cleartext -eq 0) -and ($hp.EnableHttp3 -eq 0)
$explicit = @(if ($iis) { Get-ExplicitKeyFiles $cfg.Paths })
W "  Site/app folders: $($cfg.Paths.Count)   Log folders: $($cfg.LogDirs -join '; ')"
W "  HTTP/2+3 disabled: $h2Off   Config files with an explicit machine key: $($explicit.Count)"
W "Checking the IIS out-of-band update (CVE-2026-105519) and ASP.NET Forms authentication..."
$oob   = Get-OobOS $bleed
$forms = if ($iis) { Get-FormsAuth $cfg.Paths } else { @{ Files = @(); Protected = @() } }
W "  Out-of-band update: $($oob.Status)$(if ($oob.Fix) { " (fixed at .$($oob.Fix))" })$(if ($oob.KBs) { " - found $($oob.KBs -join ', ')" })"
W "  web.config files with Forms authentication: $($forms.Files.Count)   Forms-protected paths: $($forms.Protected.Count)$(if ($forms.Protected) { " ($(($forms.Protected | Select-Object -First 8) -join ', '))" })"
# Remember if explicit keys were ever sitting on an unpatched, HTTP/2-enabled server (they may have leaked)
if ($iis -and $explicit -and -not $h2Off -and $bleed.Status -in 'NOT PATCHED', 'CHECK HOTPATCH') { $st.ExplicitKeysExposed = $true }

$nemStatus = if (-not $iis) { 'NOT EXPOSED (no IIS)' } elseif (-not $asp) { 'NOT EXPOSED (no classic ASP.NET)' }
             elseif ($netActive) { 'PATCHED' } elseif ($net.Installed) { 'PATCHED - REBOOT NEEDED TO ACTIVATE' } else { 'VULNERABLE' }
$bleedStatus = if (-not $iis) { 'NOT EXPOSED (no IIS)' } elseif ($bleed.Status -eq 'PATCHED') { 'PATCHED' }
               elseif ($bleed.Status -like 'UNKNOWN*') { $bleed.Status } elseif ($h2Off) { "$($bleed.Status) (mitigated: HTTP/2+3 off)" }
               elseif ($explicit) { "$($bleed.Status) + EXPLICIT MACHINE KEY (RCE possible)" } else { "$($bleed.Status) (memory leak)" }
$oobStatus = if (-not $iis) { 'NOT EXPOSED (no IIS)' } elseif ($oob.Status -notlike 'NOT PATCHED*') { $oob.Status }
             elseif ($forms.Files) { 'NOT PATCHED + FORMS AUTH IN USE (exploitable)' } else { 'NOT PATCHED (no Forms auth found - lower risk)' }
W "=> NemesIIS: $nemStatus | iis2bleed: $bleedStatus | IIS-OOB: $oobStatus" 'Yellow'

# ======================= 2. Read the IIS logs =======================
Section 'STEP 2/5: Reading IIS logs'
$logs = @(if ($iis) { Get-ChildItem $cfg.LogDirs -Recurse -Filter *.log | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$Days) } | Sort-Object LastWriteTime })
$fieldsByFile = @{}; $hits = New-Object System.Collections.Generic.List[object]; $tilde404 = @{}; $got206 = @{}
$pbHits = New-Object System.Collections.Generic.List[object]
$protRx = if ($forms.Protected) { '(?i)/(' + (($forms.Protected | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(/|\.|~|%|::|$)' } else { $null }
$scanRx = '^#Fields:|aspnet_webadmin|WinSxS|Shared\+Sub\+New|nemesiis|preflight|~[0-9]| 206 [0-9]+ [0-9]+ |' + $PbPre
if ($protRx) { $scanRx += '|/(' + (($forms.Protected | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' }
if (-not $iis) { W "No IIS - skipping." } elseif (-not $logs) { W "No IIS log files from the last $Days days found." 'Yellow' }
else { W "$($logs.Count) log file(s), $([math]::Round((($logs | Measure-Object Length -Sum).Sum) / 1MB, 1)) MB in total - scanning each one..." }
$fileNo = 0
foreach ($lf in $logs) {
    $fileNo++; $before = $hits.Count
    W ("  [{0}/{1}] {2} ({3:N1} MB)..." -f $fileNo, $logs.Count, $lf.FullName, ($lf.Length / 1MB))
    $lf | Select-String -Pattern $scanRx -Encoding UTF8 | ForEach-Object {
        $line = $_.Line
        if ($line -like '#Fields:*') { $pp = $line.Trim() -split ' '; $fieldsByFile[$_.Path] = $pp[1..($pp.Count - 1)]; return }
        $flds = @($fieldsByFile[$_.Path]); $wd = $line.Trim() -split ' '
        $ip = Get-Field $flds $wd 'c-ip'; $sc = Get-Field $flds $wd 'sc-status'
        if ($line -notmatch 'aspnet_webadmin|WinSxS|Shared\+Sub\+New|nemesiis|preflight') {
            $stem = Get-Field $flds $wd 'cs-uri-stem'
            # IIS-OOB (CVE-2026-105519) heuristic: path-equivalence tricks, or a Forms-protected path served to an anonymous client
            $trick = $stem -match $PbTrick
            $prot  = $protRx -and ($stem -match $protRx)
            if ($trick -or $prot) {
                $usr = Get-Field $flds $wd 'cs-username'; $anon = (-not $usr) -or $usr -eq '-'
                if ($trick -or ($anon -and $sc -eq '200')) {
                    $pbHits.Add([pscustomobject]@{ Time = [datetime]($wd[0] + ' ' + $wd[1]); Ip = $ip; Status = $sc; Stem = $stem; Anon = $anon; Trick = $trick; Prot = [bool]$prot })
                }
            }
            if ($sc -eq '404' -and $stem -match '~[0-9]') { $tilde404[$ip] = 1 + [int]$tilde404[$ip] }
            elseif ($sc -eq '206') { $got206[$ip] = 1 + [int]$got206[$ip] }
            return
        }
        $hits.Add([pscustomobject]@{ Time = [datetime]($wd[0] + ' ' + $wd[1]); Ip = $ip; Status = $sc; Bytes = Get-Field $flds $wd 'sc-bytes'
                                     Query = Get-Field $flds $wd 'cs-uri-query'; Exploit = ($line -match 'aspnet_webadmin|Shared\+Sub\+New'); Line = $line })
    }
    if ($hits.Count -gt $before) { W "      $($hits.Count - $before) exploit-related request(s) in this file" 'Yellow' }
}
$patchEff = if ($netActive) { [datetime]$net.When } else { $null }   # hits at/after install time count as post-patch
$ran  = @($hits | Where-Object { $_.Exploit -and $_.Status -eq '200' })
$acts = @($ran | ForEach-Object {
    $a = Get-Action (Decode-Payload $_.Line)
    if ($a -like '*request parameter*') { $a += " | query=[$($_.Query)]" }
    [pscustomobject]@{ 'Time (UTC)' = $_.Time.ToString('yyyy-MM-dd HH:mm:ss'); Src = $_.Ip; Bytes = $_.Bytes
                       Phase = $(if ($patchEff -and $_.Time -ge $patchEff) { 'POST-PATCH' } else { 'pre-patch' }); Action = $a }
})
$serious   = @($acts | Where-Object { $_.Action -ne 'CHECK ONLY' })
$keyAccess = @($serious | Where-Object { $_.Action -like 'MACHINE KEY*' })
$ranPost   = @($acts | Where-Object { $_.Phase -eq 'POST-PATCH' })
$logVerdict = if (-not $iis) { 'NO IIS' } elseif (-not $logs) { 'NO IIS LOGS IN LAST 7 DAYS (check logging)' } elseif ($ranPost) { 'COMPROMISED AFTER PATCH' }
              elseif ($ran) { 'COMPROMISED' } elseif ($hits.Count) { 'PROBED' } else { 'CLEAN' }
$bleedIps  = @($tilde404.Keys | Where-Object { $got206.ContainsKey($_) })
$bugchecks = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = (Get-Date).AddDays(-$Days) } | Where-Object { $_.Message -match '0x0000003b|0x0000012e' })
W "Log scan done: $($hits.Count) exploit-related request(s), $($ran.Count) ran code, $($serious.Count) command/key/file action(s), $($ranPost.Count) after the patch" $(if ($serious) { 'Red' } elseif ($ran) { 'Yellow' } else { 'Green' })
foreach ($x in $serious) { W "  RAN $($x.'Time (UTC)') from $($x.Src): $($x.Action)" 'Red' }
W "iis2bleed signs: short-name 404 + 206 clients: $($bleedIps.Count), http.sys crashes (0x3B/0x12E): $($bugchecks.Count)"
$pbOk    = @($pbHits | Where-Object { $_.Trick -and $_.Anon -and $_.Status -eq '200' -and ($_.Prot -or $_.Stem -notmatch '~[0-9]') })
$pbProt  = @($pbHits | Where-Object { -not $_.Trick -and $_.Prot })
$pbProbe = @($pbHits | Where-Object { $_.Trick -and $_.Status -ne '200' })
$pbIps   = @($pbOk | ForEach-Object { $_.Ip } | Where-Object { $_ } | Sort-Object -Unique)
$oobSigns = if (-not $iis) { 'n/a' }
            elseif ($pbOk) { "SUSPICIOUS ($($pbOk.Count) path-trick request(s) served without login from $($pbIps.Count) IP(s))" }
            elseif ($pbProt) { "REVIEW ($($pbProt.Count) Forms-protected request(s) served without a logged user)" }
            elseif ($pbProbe) { "PROBED ($($pbProbe.Count) path-trick request(s), none served)" } else { 'none found' }
W "IIS-OOB signs (heuristic): $oobSigns" $(if ($pbOk) { 'Red' } elseif ($pbProt -or $pbProbe) { 'Yellow' } else { 'Gray' })
foreach ($x in ($pbOk | Select-Object -First 15)) { W "  SERVED $($x.Time.ToString('yyyy-MM-dd HH:mm:ss')) from $($x.Ip): $($x.Stem)" 'Red' }
$bleedSigns = if (-not $iis) { 'n/a' } elseif ($bleedIps -or $bugchecks) { "SUSPICIOUS (short-name+206 clients: $($bleedIps.Count), http.sys crashes: $($bugchecks.Count))" } else { 'none found' }

# Key rotation needed?  explicit keys that sat exposed to iis2bleed, or any NemesIIS command/key/file action (code ran in w3wp)
# Evidence of key use or compromise (drives $BleedMode = 'Select')
$bleedEvidence = ($bleedIps.Count -gt 0) -or ($bugchecks.Count -gt 0) -or ($keyAccess.Count -gt 0) -or ($serious.Count -gt 0)
$rotExplicit = ($explicit.Count -gt 0) -and ($st.ExplicitKeysExposed -or $serious.Count -gt 0 -or ($pbOk.Count -gt 0 -and $forms.Files))
$rotAuto     = $exposed -and ($serious.Count -gt 0 -or ($pbOk.Count -gt 0 -and $forms.Files))

# ======================= 3. Remediate =======================
Section 'STEP 3/5: Patching'
if (-not $Remediate) { W "Remediate is off - report only, nothing will be changed." 'Yellow' }
$needNet = $exposed -and -not $net.Installed
$netNeedsOS = $false
if ($netViaOS -and $needNet) { $needNet = $false; $netNeedsOS = $true }   # .NET fix comes with the OS cumulative update
$oobPendingBoot = $oob.Status -like '*REBOOT NEEDED*'   # out-of-band CU installed, waiting for restart (it also carries the iis2bleed fix)
$bleedVuln = $iis -and $bleed.Status -eq 'NOT PATCHED' -and -not $oobPendingBoot
$oobVuln = $iis -and $oob.Status -eq 'NOT PATCHED'
$oobEvidence = ($forms.Files.Count -gt 0) -or ($pbOk.Count -gt 0) -or ($pbProt.Count -gt 0)
$needOob = $oobVuln -and ($OobMode -eq 'Apply' -or ($OobMode -eq 'Select' -and $oobEvidence))
$needOS  = $netNeedsOS -or ($bleedVuln -and ($BleedMode -eq 'Apply' -or ($BleedMode -eq 'Select' -and $bleedEvidence))) -or $needOob
$oobPlan = if (-not $oobVuln) { 'not needed' } elseif ($needOob) { "patching (mode $OobMode$(if ($OobMode -eq 'Select') { ': Forms auth or signs found' }))" }
           elseif ($OobMode -eq 'None') { 'NOT patching (mode None - report only)' } else { 'NOT patching (mode Select - no Forms auth, no signs)' }
$bleedPlan = if (-not $bleedVuln) { 'not needed' } elseif ($needOob) { 'patching (included in the IIS out-of-band update)' } elseif ($needOS) { "patching (mode $BleedMode$(if ($BleedMode -eq 'Select') { ': evidence found' }))" }
             elseif ($BleedMode -eq 'None') { 'NOT patching (mode None - report only)' } else { 'NOT patching (mode Select - no evidence of key use or compromise)' }
$unsupported = $bleed.BuildNum -le 9600   # Server 2012 R2 / Windows 8.1 and older
W "NemesIIS .NET update needed: $needNet$(if ($netNeedsOS) { ' (fix is in the Windows update - installing that)' })   iis2bleed OS update: $bleedPlan   IIS-OOB update: $oobPlan"
$iisMsg = if (-not $iis) { 'not installed' } else { 'unchanged' }
$actionTaken = 'report only'; $rebootNow = $false; $followMsg = ''
if ($Remediate) {
    if ($iis -and $exposed -and -not $netActive -and $DisableIisWhenVulnerable) { $iisMsg = Disable-Iis }
    $rebootFirst = $pendingStart -and ($needNet -or $needOS -or ($exposed -and $net.Installed -and -not $netActive) -or ($iis -and $oobPendingBoot))
    $clearMsg = ''
    if ($rebootFirst -and $ClearReboot -and ($needNet -or $needOS)) { $clearMsg = Clear-PendingReboot; $rebootFirst = $false }
    if ($rebootFirst) {
        W "A reboot is already pending - rebooting before patching$(if (-not $ClearReboot) { ' (ClearReboot is off)' })." 'Yellow'
        if ($AutoReboot) { $followMsg = Register-FollowUp; $rebootNow = $true; $actionTaken = 'REBOOTING - a reboot was already pending (patch after it)' }
        else { $actionTaken = 'REBOOT PENDING - reboot, then run again' }
    }
    elseif ($needNet -or $needOS) {
        $jobArgs = @('patch', $NetMatch, $OsMatch, $needNet, $needOS, $UseWindowsUpdate, $FullUpdateFallback, $KnownNetKBs, $(if ($needOob) { $OobKBs } else { $null }))
        $res = Run-WuJob 'Searching for and installing updates' 0 $jobArgs
        $netErrors = '0x80072EFD|0x80072EE2|0x80072EE7|0x80072F8F|0x8024402C|0x8024401C|0x80244022|0x8024402F|0x80072F76'
        if ($res -and $res.Result -eq 'SEARCHFAIL' -and $res.Code -match $netErrors) {
            # Cannot reach the update source - resetting Windows Update would not help. Diagnose, then try the other source.
            W "Search failed ($($res.Code)): cannot connect to the update source - a network problem, not a broken Windows Update" 'Red'
            $proxy = ((& netsh.exe winhttp show proxy) -join ' ' -replace '\s+', ' ').Trim()
            W "  WinHTTP proxy: $proxy"
            foreach ($h in 'fe2.update.microsoft.com', 'download.windowsupdate.com') {
                $ok = $false; try { $tc = New-Object Net.Sockets.TcpClient; $ok = $tc.ConnectAsync($h, 443).Wait(5000) -and $tc.Connected; $tc.Close() } catch {}
                W "  $h port 443: $(if ($ok) { 'reachable' } else { 'NOT reachable' })" $(if ($ok) { 'Gray' } else { 'Red' })
            }
            $wsus = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate').WUServer
            if ($UseWindowsUpdate -and $wsus) {
                W "  WSUS server configured ($wsus) - retrying through WSUS instead of Microsoft" 'Yellow'
                $jobArgs[5] = $false
                $res = Run-WuJob 'Searching for and installing updates (via WSUS)' 0 $jobArgs
            } else {
                W "  Check: is this server isolated (Huntress/EDR)? firewall/proxy allowing Windows Update? DNS working?" 'Yellow'
            }
            if (-not $res -or $res.Result -eq 'SEARCHFAIL') { $res = [pscustomobject]@{ Result = 'SEARCHFAIL'; Code = "$($res.Code) - NO CONNECTION to the update source (isolated? firewall/proxy/DNS?)" } }
        }
        elseif ($res -and $res.Result -eq 'SEARCHFAIL') {
            W "Search failed ($($res.Code)) - resetting Windows Update and retrying" 'Yellow'
            Reset-WUComponents
            $res = Run-WuJob 'Searching for and installing updates (retry)' 0 $jobArgs
        }
        if (-not $res -or $res.Result -eq 'SEARCHFAIL') { $actionTaken = "UPDATE SEARCH FAILED$(if ($res) { " ($($res.Code))" }) - fix connectivity/WSUS, or try DISM /RestoreHealth" }
        elseif ($res.Result -eq 'NOTOFFERED') { $actionTaken = "NOT OFFERED: $($res.Missing) and nothing else pending - install the KB from the Microsoft Update Catalog$(if ($needOob) { ' (IIS-OOB: 2016 KB5143581, 2019 KB5143582, 2022 KB5143584, 2025 KB5143580)' })" }
        else {
            $actionTaken = "$(if ($clearMsg) { "pending reboot cleared ($clearMsg) - " })$($res.Mode) - installed $($res.Ok), failed $($res.Bad)"
            W "Patching result: $actionTaken" $(if ($res.Bad) { 'Red' } else { 'Green' })
            if ($res.Reboot -or (Test-PendingReboot)) {
                if ($AutoReboot) { $followMsg = Register-FollowUp; $rebootNow = $true; $actionTaken += ' - REBOOTING' } else { $actionTaken += ' - REBOOT REQUIRED, then run again' }
            } else { $followMsg = 'no reboot needed - run again to confirm' }
        }
    }
    else { $actionTaken = 'no patching needed'; W "No patching needed." 'Green' }
}

# ======================= 4. Keys (only once both fixes are active) =======================
Section 'STEP 4/5: Machine keys and IIS'
$fixesActive = -not $needNet -and -not $needOS -and -not $rebootNow -and ($netActive -or -not $exposed) -and -not $oobPendingBoot
$bleedClosed = (-not $bleedVuln) -or $h2Off      # a new explicit key would just leak again while iis2bleed is open
if ($rotExplicit -and -not $bleedClosed) { $rotExplicit = $false; $explicitHeld = $true } else { $explicitHeld = $false }
$keysMsg = if (-not ($rotExplicit -or $rotAuto) -and $explicitHeld) { 'NEEDED - explicit keys held until iis2bleed is patched (see BleedMode)' }
           elseif (-not ($rotExplicit -or $rotAuto)) { 'not needed' }
           elseif ($st.Rotated) { "rotated $($st.Rotated)" }
           elseif (-not ($Remediate -and $RotateKeys)) { 'NEEDED (rotation off in settings)' }
           elseif (-not $fixesActive) { 'NEEDED - will rotate once both fixes are active (next run)' }
           else {
               W "Rotating machine keys..."
               $c1 = if ($rotExplicit) { Rotate-ExplicitKeys $explicit } else { 0 }
               $c2 = if ($rotAuto) { Reset-AutoGenKeys } else { 0 }
               $st.Rotated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
               "ROTATED now (explicit config files: $c1, auto-generated keys reset: $c2)$(if ($rotAuto -and $c2 -eq 0) { ' - no auto keys found in registry, check manually' })"
           }

# ======================= 4b. IIS back to normal when safe =======================
if ($Remediate -and $iis -and $EnsureIisRunning -and ($netActive -or -not $exposed) -and -not $rebootNow) {
    $why = if ($unsupported) { 'unsupported OS (2012 R2 or older) - left as is' }
           elseif ($logVerdict -eq 'COMPROMISED AFTER PATCH') { 'NOT re-enabled - code ran after the patch, investigate first' }
           elseif ($pbOk -and $oob.Status -notlike 'PATCHED*') { 'NOT re-enabled - IIS-OOB bypass signs and the out-of-band update is not active yet' }
           elseif ($keysMsg -like 'NEEDED*') { 'NOT re-enabled - machine keys still need rotating' }
           elseif ($bleedStatus -like '*RCE possible*') { 'NOT re-enabled - iis2bleed unpatched with an explicit machine key (RCE possible)' }
           else { $null }
    $iisMsg = if ($why) { $why } else { Enable-Iis }
}
elseif ($Remediate -and $iis -and $EnsureIisRunning -and $rebootNow -and $iisMsg -eq 'unchanged') { $iisMsg = 'unchanged (rebooting - checked on the follow-up run)' }

W "Machine keys: $keysMsg"
W "IIS: $iisMsg"
# ======================= 5. Report =======================
Section 'STEP 5/5: Report'
$fmt = { param($t) if ($t) { ([datetime]$t).ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'n/a' } }
$cmdFlag = if ($serious) { 'YES' } else { 'NO' }
$out = New-Object System.Collections.Generic.List[string]
$out.Add("RESULT: $env:COMPUTERNAME | NemesIIS: $nemStatus | CMD: $cmdFlag | LOGS: $logVerdict || iis2bleed: $bleedStatus | signs: $bleedSigns || IIS-OOB: $oobStatus | signs: $oobSigns || ACTION: $actionTaken | IIS: $iisMsg | KEYS: $keysMsg | RUN: $($st.Runs)")
$out.Add('')
$out.Add("=== Server ===")
$out.Add("OS            : $($bleed.Name) build $($bleed.Build)   Last boot: $(& $fmt $lastBoot)   Reboot pending (at start): $pendingStart")
$w3now = Get-Service W3SVC
$out.Add("IIS           : $(if ($iis) { "W3SVC now $($w3now.Status), startup $($w3now.StartType) (at start: $($w3.Status)/$($w3.StartType))" } else { 'not installed' })   Classic ASP.NET: $asp")
$out.Add('')
$out.Add("=== NemesIIS (CVE-2026-142748) ===")
$out.Add("Status        : $nemStatus")
$out.Add("Dec .NET patch: $(if ($net.Installed) { "$($net.Title) - installed $(& $fmt $net.When)" } else { 'not installed' })")
$out.Add("Logs          : $logVerdict ($($logs.Count) files, last $Days days, folders: $($cfg.LogDirs -join '; '))")
$out.Add("Exploit hits  : $($hits.Count) requests, code ran: $($ran.Count) ($($ranPost.Count) post-patch), commands/key/file actions: $($serious.Count)")
$out.Add("Source IPs    : $((($hits | ForEach-Object { $_.Ip } | Where-Object { $_ }) | Sort-Object -Unique) -join ', ')")
$out.Add("Ran from      : $((($ran | ForEach-Object { $_.Ip } | Where-Object { $_ }) | Sort-Object -Unique) -join ', ')")
$out.Add('')
$out.Add("=== iis2bleed (CVE-2026-145705) ===")
$out.Add("Status        : $bleedStatus$(if ($bleed.Fix) { "  (fixed at .$($bleed.Fix))" })")
$out.Add("HTTP.sys      : EnableHttp2Tls=$($hp.EnableHttp2Tls) EnableHttp2Cleartext=$($hp.EnableHttp2Cleartext) EnableHttp3=$($hp.EnableHttp3) (blank = Windows default, HTTP/2 on)")
$out.Add("Explicit keys : $(if ($explicit) { "$($explicit.Count) file(s): $($explicit -join '; ')$(if ($st.ExplicitKeysExposed) { ' - were exposed while unpatched' })" } else { 'none (AutoGenerate)' })")
$out.Add("Signs         : $bleedSigns$(if ($bleedIps) { " - clients: $($bleedIps -join ', ')" })")
$out.Add('')
$out.Add("=== IIS-OOB (CVE-2026-105519, Dec 10 out-of-band update, Forms-auth bypass) ===")
$out.Add("Status        : $oobStatus$(if ($oob.Fix) { "  (fixed at .$($oob.Fix))" })$(if ($oob.KBs) { "  KB found: $($oob.KBs -join ', ')" })")
$out.Add("Forms auth    : $(if ($forms.Files) { "$($forms.Files.Count) file(s): $($forms.Files -join '; ')" } else { 'none found (needed to exploit)' })")
$out.Add("Protected     : $(if ($forms.Protected) { $forms.Protected -join ', ' } else { 'none found' })")
$out.Add("Signs         : $oobSigns  (heuristic - Microsoft has not published indicators)")
if ($pbIps) { $out.Add("Served to     : $($pbIps -join ', ')") }
$out.Add('')
$out.Add("=== Actions ===")
$out.Add("Patching      : $actionTaken")
if ($followMsg) { $out.Add("Follow-up run : $followMsg") }
$out.Add("iis2bleed fix : $bleedPlan")
$out.Add("IIS-OOB fix   : $oobPlan")
$out.Add("IIS service   : $iisMsg")
$out.Add("Machine keys  : $keysMsg")
if ($serious) {
    $out.Add('')
    $out.Add("=== NemesIIS: what the attacker did (successful requests) ===")
    $out.Add(($serious | Format-Table -AutoSize -Wrap | Out-String -Width 400).TrimEnd())
}
if ($pbOk -or $pbProt) {
    $out.Add('')
    $out.Add("=== IIS-OOB: suspicious requests (served, no logged user) ===")
    $sel = @($pbOk) + @($pbProt) | Sort-Object Time | Select-Object -First 50 @{ n = 'Time (UTC)'; e = { $_.Time.ToString('yyyy-MM-dd HH:mm:ss') } }, @{ n = 'Src'; e = { $_.Ip } }, Status,
        @{ n = 'Why'; e = { if ($_.Trick) { 'path trick' } else { 'protected path' } } }, Stem
    $out.Add(($sel | Format-Table -AutoSize -Wrap | Out-String -Width 400).TrimEnd())
}
if ($pbProbe) { $out.Add("IIS-OOB: plus $($pbProbe.Count) path-trick request(s) that were refused, from: $((($pbProbe.Ip) | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 20) -join ', ')") }
$chk = @($acts | Where-Object { $_.Action -eq 'CHECK ONLY' })
if ($chk) { $out.Add("Plus $($chk.Count) scanner check(s) that ran, from: $((($chk.Src) | Sort-Object -Unique) -join ', ')") }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out | Set-Content -Path "$base\report-$stamp.txt" -Encoding UTF8
$out | Set-Content -Path "$base\last-report.txt" -Encoding UTF8
$out[0] | Set-Content -Path "$base\last-result.txt" -Encoding UTF8
$out
"Report saved: $base\last-report.txt   Log: $log"

$st.LastAction = "$(Get-Date -Format 'yyyy-MM-dd HH:mm') $actionTaken"
Save-State
$mutex.ReleaseMutex()

if ($rebootNow) {
    W "Rebooting in $RebootDelaySec seconds (cancel with: shutdown /a)"
    shutdown.exe /r /t $RebootDelaySec /c "Restarting to finish NemesIIS / iis2bleed / IIS out-of-band security updates" | Out-Null
}

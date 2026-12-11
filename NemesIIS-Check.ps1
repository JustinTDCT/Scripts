#!ps
#timeout=900000
#maxlength=200000
# NemesIIS (CVE-2026-142748) check: exposure + patch status, IIS log sweep, and decoded attacker actions if compromised.
# Read-only. Run as SYSTEM. IIS log times are UTC; Windows Update history times are UTC.
# Automate/LabTech runs scripts in 32-bit PowerShell. In 32-bit, System32\inetsrv (applicationHost.config) and the
# WebAdministration module are invisible, which gives false "NOT EXPOSED" results - so relaunch in 64-bit PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    if ($PSCommandPath) { & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit }
    "RESULT: $env:COMPUTERNAME | ERROR: running in 32-bit PowerShell and cannot relaunch - run this script as a .ps1 file or in 64-bit PowerShell"
    exit
}
$ErrorActionPreference = 'SilentlyContinue'
$Days  = 7
$since = (Get-Date).AddDays(-$Days)

# ---------- 1. Exposure and patch status ----------
$ahc  = "$env:windir\System32\inetsrv\config\applicationHost.config"
$iis  = $null -ne (Get-Service W3SVC)
$asp  = $iis -and (Select-String $ahc -Pattern 'webengine4|aspnet_isapi' -Quiet)
$mitig = $iis -and (Select-String $ahc -Pattern 'sequence="(aspnet_webadmin|WinSxS)"' -Quiet)
$wuHits = @()
try {
    $srch = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $cnt  = $srch.GetTotalHistoryCount()
    if ($cnt) { $wuHits = @($srch.QueryHistory(0, $cnt) | Where-Object { $_.Title -match '2026-12.*\.NET' -and $_.ResultCode -eq 2 } | Sort-Object Date) }
} catch {}
$patchTime     = if ($wuHits) { $wuHits[0].Date } else { $null }
$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$lastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$exposure = if (-not $iis) { 'NOT EXPOSED (no IIS)' }
            elseif (-not $asp) { 'NOT EXPOSED (no classic ASP.NET)' }
            elseif ($patchTime -and -not $rebootPending) { 'PATCHED' }
            elseif ($patchTime) { 'VULNERABLE (patched, REBOOT PENDING)' }
            elseif ($mitig) { 'UNPATCHED (mitigated by request filtering)' }
            else { 'VULNERABLE' }
# Findings at or after this time count as post-patch. Null = patch not active.
$patchEff = if ($patchTime -and -not $rebootPending) { $patchTime } else { $null }

# ---------- 1b. iis2bleed (CVE-2026-145705, http.sys) - fixed in the Windows cumulative update, NOT the .NET update ----------
$cv    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osB   = [int]$cv.CurrentBuildNumber; $osU = [int]$cv.UBR
$isSrv = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
# Fixed builds (UBR) per published table; hotpatch builds are lower but also fixed if the hotpatch KB is installed
$fixU = switch ($osB) { 26100 { if ($isSrv) { 34029 } else { 10248 } } 20348 { 6016 } 17763 { 9623 } 26200 { 10248 } 26300 { 10248 } 28000 { 3779 } 19044 { 7940 } 19045 { 7940 } default { $null } }
$hotU = switch ($osB) { 26100 { if ($isSrv) { 33917 } else { 10185 } } 26200 { 10185 } 26300 { 10185 } default { $null } }
$osPatch = if (-not $fixU) { 'NOT LISTED (e.g. Server 2016 - check manually)' }
           elseif ($osU -ge $fixU) { 'PATCHED' }
           elseif ($hotU -and $osU -ge $hotU) { 'CHECK HOTPATCH' }
           else { 'NOT PATCHED' }
$httpP = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2v = foreach ($nm in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') { $val = (Get-ItemProperty $httpP -Name $nm).$nm; "$nm=$(if ($null -eq $val) { 'default' } else { $val })" }
$hp2 = Get-ItemProperty $httpP
$h2Off = ($hp2.EnableHttp2Tls -eq 0) -and ($hp2.EnableHttp2Cleartext -eq 0) -and ($hp2.EnableHttp3 -eq 0)
# Explicit machineKey (hex keys, not AutoGenerate) in site or framework config = what turns the leak into RCE. Presence only, values never printed.
$cfgs = @()
try { $cfgs += Get-Website | ForEach-Object { Join-Path ([Environment]::ExpandEnvironmentVariables($_.physicalPath)) 'web.config' } } catch {}
$cfgs += Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Config\*" -Include web.config, machine.config | ForEach-Object { $_.FullName }
$explicitKeys = @($cfgs | Sort-Object -Unique | Where-Object { (Test-Path $_) -and (Select-String $_ -Pattern '<machineKey[^>]*validationKey\s*=\s*"[0-9A-Fa-f]{16,}' -Quiet) })
$bugchecks = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $since } | Where-Object { $_.Message -match '0x0000003b|0x0000012e' })
$bleedExposure = if (-not $iis) { 'NOT EXPOSED (no IIS)' }
                 elseif ($osPatch -eq 'PATCHED') { 'PATCHED' }
                 elseif ($osPatch -like 'NOT LISTED*') { "UNKNOWN (OS $osB not in Microsoft's list)$(if ($h2Off) { ' - HTTP/2+3 disabled' } elseif ($explicitKeys) { ' - HAS EXPLICIT MACHINE KEY' })" }
                 elseif ($h2Off) { "UNPATCHED (mitigated: HTTP/2+3 disabled) - OS $osPatch" }
                 elseif ($explicitKeys) { "VULNERABLE + EXPLICIT MACHINE KEY (RCE possible) - OS $osPatch" }
                 else { "VULNERABLE (memory leak; no explicit machine key found) - OS $osPatch" }

# ---------- 2. IIS log sweep ----------
function Get-Field($fields, $words, $name) {
    $ix = [array]::IndexOf($fields, $name)
    if ($ix -ge 0) { $words[$words.Count - ($fields.Count - $ix)] }
}
$dirs = @("$env:SystemDrive\inetpub\logs\LogFiles")
try { Import-Module WebAdministration -ErrorAction Stop; $dirs += Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.logFile.directory) } } catch {}
$logs = @(Get-ChildItem ($dirs | Sort-Object -Unique) -Recurse -Filter *.log | Where-Object { $_.LastWriteTime -gt $since })
$fieldsByFile = @{}
$hits = New-Object System.Collections.Generic.List[object]
$tilde404 = @{}; $got206 = @{}
if ($logs) {
    $logs | Select-String -Pattern '^#Fields:|aspnet_webadmin|WinSxS|Shared\+Sub\+New|nemesiis|preflight|~[0-9]| 206 [0-9]+ [0-9]+ ' -Encoding UTF8 | ForEach-Object {
        $line = $_.Line
        if ($line -like '#Fields:*') { $parts = $line.Trim() -split ' '; $fieldsByFile[$_.Path] = $parts[1..($parts.Count - 1)]; return }
        $flds = @($fieldsByFile[$_.Path]); $wd = $line.Trim() -split ' '
        if ($line -notmatch 'aspnet_webadmin|WinSxS|Shared\+Sub\+New|nemesiis|preflight') {
            # iis2bleed heuristic: 8.3 short-name probes (404) and 206 Partial Content replies to the same client
            $st = Get-Field $flds $wd 'sc-status'; $ip = Get-Field $flds $wd 'c-ip'
            if ($st -eq '404' -and (Get-Field $flds $wd 'cs-uri-stem') -match '~[0-9]') { $tilde404[$ip] = 1 + [int]$tilde404[$ip] }
            elseif ($st -eq '206') { $got206[$ip] = 1 + [int]$got206[$ip] }
            return
        }
        $hits.Add([pscustomobject]@{
            Time    = [datetime]($wd[0] + ' ' + $wd[1])
            Ip      = Get-Field $flds $wd 'c-ip'
            Status  = Get-Field $flds $wd 'sc-status'
            Bytes   = Get-Field $flds $wd 'sc-bytes'
            Method  = Get-Field $flds $wd 'cs-method'
            Query   = Get-Field $flds $wd 'cs-uri-query'
            CsBytes = Get-Field $flds $wd 'cs-bytes'
            Exploit = ($line -match 'aspnet_webadmin|Shared\+Sub\+New')
            Line    = $line
        })
    }
}

# ---------- 3. Payload decoding ----------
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

# ---------- 4. Verdicts ----------
$ran      = @($hits | Where-Object { $_.Exploit -and $_.Status -eq '200' })
$probPost = @($hits | Where-Object { $patchEff -and $_.Time -ge $patchEff })
$ranPost  = @($ran  | Where-Object { $patchEff -and $_.Time -ge $patchEff })
$acts = @($ran | ForEach-Object {
    [pscustomobject]@{
        'Time (UTC)' = $_.Time.ToString('yyyy-MM-dd HH:mm:ss')
        Src          = $_.Ip
        Bytes        = $_.Bytes
        Phase        = if ($patchEff -and $_.Time -ge $patchEff) { 'POST-PATCH' } else { 'pre-patch' }
        Action       = $(
            $act = Get-Action (Decode-Payload $_.Line)
            if ($act -like '*request parameter*') { $act += " | $($_.Method) query=[$($_.Query)] request-body-bytes=$($_.CsBytes)" }
            $act
        )
    }
})
$serious = @($acts | Where-Object { $_.Action -ne 'CHECK ONLY' })
$logVerdict = if (-not $logs) { if ($iis) { 'NO IIS LOGS IN LAST 7 DAYS (IIS present - logging off, custom path or no traffic: check)' } else { 'NO IIS LOGS' } } elseif ($ranPost) { 'COMPROMISED AFTER PATCH' } elseif ($ran) { 'COMPROMISED' } elseif ($hits.Count) { 'PROBED' } else { 'CLEAN' }
$action = if ($ranPost) { 'ISOLATE NOW - code ran after the patch was installed; check last boot vs patch time' }
          elseif ($serious) { 'ISOLATE - attacker ran commands/accessed files or keys; review below, patch, replace machine key, reset exposed creds' }
          elseif ($ran) { 'Patch now - scanner confirmed code execution; check for follow-up activity' }
          elseif ($exposure -like 'VULNERABLE*') { 'Patch / reboot now' }
          elseif ($exposure -like 'UNPATCHED*') { 'Patch (request-filtering block is only a stopgap)' }
          else { 'None' }
$fmt = { param($t) if ($t) { $t.ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'n/a' } }
$ipsAll = (($hits | ForEach-Object { $_.Ip } | Where-Object { $_ }) | Sort-Object -Unique) -join ', '
$ipsRan = (($ran  | ForEach-Object { $_.Ip } | Where-Object { $_ }) | Sort-Object -Unique) -join ', '

$bleedIps = @($tilde404.Keys | Where-Object { $got206.ContainsKey($_) })
$bleedLog = if (-not $logs) { 'NO IIS LOGS' } elseif ($bleedIps) { 'SUSPICIOUS' } else { 'nothing found' }

# ---------- 5. Output (also saved to C:\Windows\Temp\NemesIIS-Check_<host>.txt, since Automate may truncate long output) ----------
$reportFile = "$env:windir\Temp\NemesIIS-Check_$env:COMPUTERNAME.txt"
$report = & {
"RESULT: $env:COMPUTERNAME | NemesIIS: $exposure | CMD: $(if ($serious) { 'YES' } else { 'NO' }) | LOGS: $logVerdict | ran=$($ran.Count) serious=$($serious.Count) post-patch=$($ranPost.Count) || iis2bleed: $bleedExposure | log pattern: $bleedLog"
""
"=== iis2bleed (CVE-2026-145705, http.sys) ==="
"OS build      : 10.0.$osB.$osU ($($cv.ProductName)) -> $osPatch$(if ($fixU) { " (fixed at .$fixU)" })"
"HTTP.sys      : $($h2v -join ', ')$(if ($h2Off) { '  -> HTTP/2 and HTTP/3 off (mitigated)' })"
"Explicit keys : $(if ($explicitKeys) { "$($explicitKeys.Count) config file(s) with an explicit machineKey: $($explicitKeys -join '; ')" } else { 'none found (AutoGenerate) - leak cannot be turned into RCE by the published method' })"
"Crashes       : $($bugchecks.Count) http.sys-type bugchecks (0x3B/0x12E) in last $Days days"
"Log pattern   : $bleedLog$(if ($bleedIps) { " - clients with short-name 404s AND 206 replies: $($bleedIps -join ', ') (weak signal: check those IPs' requests)" })"
""
"=== NemesIIS (CVE-2026-142748, ASP.NET) ==="
"Exposure      : $exposure"
"Patch (Dec)   : $(if ($wuHits) { "$($wuHits[0].Title) - installed $(& $fmt $patchTime)" } else { 'no successful 2026-12 .NET update in Windows Update history' })"
"Reboot pending: $rebootPending   Last boot: $(& $fmt $lastBoot)"
"Logs          : $logVerdict  ($($logs.Count) log files, last $Days days)"
"Probed        : $(if ($hits.Count) { "$($hits.Count) requests ($($hits.Count - $probPost.Count) pre-patch, $($probPost.Count) post-patch)" } else { 'NO' })"
"Code ran      : $(if ($ran) { "$($ran.Count) requests ($($ran.Count - $ranPost.Count) pre-patch, $($ranPost.Count) post-patch)" } else { 'NO' })"
"Source IPs    : $ipsAll"
"Ran from      : $ipsRan"
if ($hits.Count) { "Window        : $((& $fmt ($hits.Time | Sort-Object)[0])) to $((& $fmt ($hits.Time | Sort-Object)[-1]))" }
"ACTION        : $action"
$bleedAction = if ($bleedExposure -like 'VULNERABLE + EXPLICIT*') { 'URGENT - install the Windows cumulative update (or disable HTTP/2+3) NOW; machine key may already be leaked - replace it after patching' }
               elseif ($bleedExposure -like 'VULNERABLE*') { 'Install the Windows cumulative update (or disable HTTP/2+3 until then)' }
               elseif ($bleedExposure -like 'UNPATCHED*') { 'Install the Windows cumulative update, then re-enable HTTP/2 if needed' }
               elseif ($bleedExposure -like 'UNKNOWN*') { 'Check MSRC for this OS; install all December updates anyway' }
               else { 'None' }
"ACTION (bleed): $bleedAction"

if ($ran) {
    ""
    "=== What the attacker did (successful exploit requests) ==="
    if ($serious) { $serious | Format-Table -AutoSize -Wrap | Out-String -Width 400 }
    else { "No commands, file access or key access - scanner checks only." }
    $checks = @($acts | Where-Object { $_.Action -eq 'CHECK ONLY' })
    if ($checks) { "Plus $($checks.Count) check-only request(s) (scanner confirming the bug) from: $((($checks.Src) | Sort-Object -Unique) -join ', ')" }
    $failedCmds = @($hits | Where-Object { $_.Exploit -and $_.Status -ne '200' -and (Get-Action (Decode-Payload $_.Line)) -ne 'CHECK ONLY' })
    if ($failedCmds) { "Failed command attempts (did not run): $($failedCmds.Count)" }
}
}
$report | Out-File -FilePath $reportFile -Encoding UTF8 -Width 400
$report
"Full report saved on this machine: $reportFile"

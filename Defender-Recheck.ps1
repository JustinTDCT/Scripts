<#
.SYNOPSIS
  Defender-Recheck.ps1 - UNIVERSAL, READ-ONLY triage for "is this Defender alert old data or new activity?"

  Use it whenever a client gets a Defender detection/block. It:
    1. Pulls recent detections straight from Defender (no paths/IPs to type in).
    2. For every flagged file: timestamps, hash, folder neighbours, and a verdict:
         OLD    = file existed well before the detection (likely re-detected after a signature update)
         RECENT = file written shortly before the detection -> investigate
         NEW    = file written after the patch/cleanup time you supply -> investigate
         GONE   = file already removed/quarantined
    3. Correlates with Defender signature updates (event 2000) - "file is old, signature is new" = re-detection.
    4. If IIS is present: finds web-shell style requests + requests to the flagged pages, auto-derives
       suspicious client IPs, and shows first/last seen per IP.
    5. Processes spawned by web/app servers (w3wp, sqlservr, java, ...) - shows what an attacker actually ran.
    6. Persistence: new accounts, group changes, services, scheduled tasks, dropped executables. AD checks on DCs.
    7. Writes a .log, CSVs, and a .sha256 of the log for your ticket. Changes NOTHING on the system.

.EXAMPLES
  .\Defender-Recheck.ps1                                   # detections from last 3 days, evidence from last 30 days
  .\Defender-Recheck.ps1 -PatchTime '2026-12-09 18:00'     # flag anything after the patch/cleanup as NEW
  .\Defender-Recheck.ps1 -ThreatName '*IISNemes*' -DetectionDays 7
  .\Defender-Recheck.ps1 -ExtraIPs 1.2.3.4,5.6.7.8 -LookbackDays 60
  .\Defender-Recheck.ps1 -Full                             # run every section even if no detections found

.SCREENCONNECT / RMM
  When run non-interactively the console prints only the summary (full detail is in the log file).
  If no Defender detections are found in the window, the heavy evidence sections are skipped (use -Full to force).
  In ScreenConnect's Commands tab, raise the time/output limits at the top of the command:
      #!ps
      #timeout=900000
      #maxlength=100000
      & 'C:\path\Defender-Recheck.ps1' -DetectionDays 7
#>
[CmdletBinding()]
param(
    [int]$DetectionDays   = 3,          # which Defender detections to triage
    [int]$LookbackDays    = 30,         # how far back to look for evidence (logs, files, events)
    [string]$ThreatName   = '*',        # wildcard filter on threat name
    [datetime]$PatchTime,               # LOCAL time of patch/cleanup. Activity after this = NEW.
    [int]$RecentHours     = 48,         # file written within this many hours before detection = RECENT
    [string[]]$ExtraIPs   = @(),        # known-bad IPs to include in IIS search
    [string[]]$WatchParents = @('w3wp.exe','sqlservr.exe','httpd.exe','nginx.exe','php-cgi.exe','java.exe',
                                'tomcat*.exe','umworkerprocess.exe','node.exe','iisexpress.exe'),
    [string]$OutDir       = "$env:SystemDrive\IR-Logs",
    [int]$MaxLines        = 500,
    [switch]$Full,                      # run all evidence sections even if Defender has no detections in the window
    [switch]$Quiet,                     # console shows only the summary (auto-on when run non-interactively, e.g. ScreenConnect/RMM)
    [int]$DropScanDepth   = 4           # folder depth for the drop-location file scan (keeps runtime down)
)

$ErrorActionPreference = 'Continue'
$QuietMode = $Quiet -or -not [Environment]::UserInteractive
$Clock     = [Diagnostics.Stopwatch]::StartNew()
$Now      = Get-Date
$DetSince = $Now.AddDays(-$DetectionDays)
$Since    = $Now.AddDays(-$LookbackDays)
$HasPatch = $PSBoundParameters.ContainsKey('PatchTime')

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$Base  = Join-Path $OutDir ("Defender-Recheck_{0}_{1}" -f $env:COMPUTERNAME, $stamp)
$Log   = "$Base.log"
$Findings = New-Object System.Collections.Generic.List[string]

# ================= helpers =================
function Section([string]$Title) {
    $t = "`r`n==================== $Title  [t+{0:N0}s] ====================" -f $Clock.Elapsed.TotalSeconds
    Add-Content -Path $Log -Value $t -Encoding UTF8
    if (-not $QuietMode) { Write-Host $t -ForegroundColor Cyan }
}
function Write-Log {
    param([Parameter(ValueFromPipeline)]$InputObject, [switch]$List)
    begin   { $items = New-Object System.Collections.ArrayList }
    process { if ($null -ne $InputObject) { [void]$items.Add($InputObject) } }
    end {
        if ($items.Count -eq 0)         { $text = '  (none found)' }
        elseif ($items[0] -is [string]) { $text = ($items -join "`r`n") }
        elseif ($List)                  { $text = ($items | Format-List * | Out-String -Width 4096).TrimEnd() }
        else                            { $text = ($items | Format-Table -AutoSize -Wrap | Out-String -Width 4096).TrimEnd() }
        Add-Content -Path $Log -Value $text -Encoding UTF8
        if (-not $QuietMode) { Write-Host $text }
    }
}
function Add-Finding([string]$Text) {
    $Findings.Add($Text)
}
function Get-Ev($LogName, $Ids, $Start, $End, [int]$Max = 20000) {
    # Skip logs that don't exist on this host (e.g. Sysmon not installed) instead of throwing.
    $li = Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue
    if (-not $li -or -not $li.IsEnabled) {
        "  [skip] Event log '$LogName' not present/enabled on this host." | Write-Log
        return
    }
    $fh = @{ LogName = $LogName; Id = $Ids; StartTime = $Start }
    if ($End) { $fh.EndTime = $End }
    try { Get-WinEvent -FilterHashtable $fh -MaxEvents $Max -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            "  [warn] ${LogName}: $($_.Exception.Message)" | Write-Log
        }
    }
}
function Get-Field([string]$Msg, [string]$Name) {
    if ($Msg -match "(?mi)^\s*$([regex]::Escape($Name)):\s*(.+)$") { $Matches[1].Trim() }
}
function Convert-DefenderResource([string]$Res) {
    # file:_C:\x  |  containerfile:_C:\x  |  file:_C:\x->(UTF-8)  |  process:_pid:123,...
    if ($Res -match '^(?<type>[a-z]+):_(?<path>[A-Za-z]:\\.+?)(?:->.*)?$') {
        [pscustomobject]@{ Type = $Matches.type; Path = $Matches.path }
    }
}
function Get-Short([string]$s, [int]$n = 300) {
    if (-not $s) { return $s }
    $s = $s -replace '\s+', ' '
    if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s }
}
$DetSourceMap = @{ 0='Unknown'; 1='User'; 2='System'; 3='Real-time'; 4='IOAV(download)'; 5='NRI(network)';
                   6='IDS'; 7='ELAM'; 8='LocalAttestation'; 9='RemoteAttestation'; 10='AMSI'; 11='UAC' }

# ================= 0. run info =================
Section 'RUN INFO'
$cs   = Get-CimInstance Win32_ComputerSystem
$isDC = $cs.DomainRole -ge 4
$iis  = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
@(
  "Host           : $env:COMPUTERNAME  (DomainRole $($cs.DomainRole), DC=$isDC, IIS=$iis)"
  "OS             : $((Get-CimInstance Win32_OperatingSystem).Caption)"
  "Run by         : $env:USERDOMAIN\$env:USERNAME"
  "Run at         : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')  [$((Get-TimeZone).Id)]"
  "Detections from: $DetSince  (last $DetectionDays days, ThreatName '$ThreatName')"
  "Evidence from  : $Since  (last $LookbackDays days)"
  "Patch/cleanup  : $(if ($HasPatch) { $PatchTime } else { 'not supplied - verdicts use file age vs detection time' })"
) | Write-Log

# ================= 1. Defender status & signature history =================
Section '1. DEFENDER STATUS'
try {
    Get-MpComputerStatus -ErrorAction Stop | Select-Object AMProductVersion, AMEngineVersion,
        AntivirusSignatureVersion, AntivirusSignatureLastUpdated, RealTimeProtectionEnabled,
        QuickScanEndTime, FullScanEndTime | Write-Log -List
} catch { "Get-MpComputerStatus failed: $($_.Exception.Message)" | Write-Log }

Section '1a. SIGNATURE UPDATES (event 2000) in lookback'
$sigUpd = @(Get-Ev 'Microsoft-Windows-Windows Defender/Operational' 2000 $Since | ForEach-Object {
    [pscustomobject]@{
        TimeCreated = $_.TimeCreated
        Type        = Get-Field $_.Message 'Security intelligence Type'
        Previous    = Get-Field $_.Message 'Previous security intelligence Version'
        Current     = Get-Field $_.Message 'Current security intelligence Version'
    } } | Sort-Object TimeCreated)
$sigUpd | Select-Object -Last 40 | Write-Log
"(showing last 40 of $($sigUpd.Count))" | Write-Log

# ================= 2. Detections =================
Section '2. DEFENDER DETECTIONS TO TRIAGE'
$threatNames = @{}
try { Get-MpThreat -ErrorAction Stop | ForEach-Object { $threatNames[[string]$_.ThreatID] = $_ } } catch {}

$dets = @()
try {
    $dets = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $DetSince } |
        ForEach-Object {
            $t = $threatNames[[string]$_.ThreatID]
            [pscustomobject]@{
                InitialDetectionTime = $_.InitialDetectionTime
                ThreatID             = $_.ThreatID
                ThreatName           = $(if ($t) { $t.ThreatName } else { '?' })
                DidThreatExecute     = $(if ($t) { $t.DidThreatExecute } else { $null })
                IsActive             = $(if ($t) { $t.IsActive } else { $null })
                Source               = $DetSourceMap[[int]$_.DetectionSourceTypeID]
                ProcessName          = $_.ProcessName
                User                 = $_.DomainUser
                ActionSuccess        = $_.ActionSuccess
                Resources            = @($_.Resources)
            } } | Where-Object { $_.ThreatName -like $ThreatName } | Sort-Object InitialDetectionTime)
} catch { "Get-MpThreatDetection failed: $($_.Exception.Message)" | Write-Log }

$dets | Select-Object InitialDetectionTime, ThreatName, Source, ProcessName, User, ActionSuccess, IsActive, DidThreatExecute,
    @{ n = 'Resources'; e = { $_.Resources -join '; ' } } | Write-Log -List

if (-not $dets) { Add-Finding "[i] No Defender detections matching '$ThreatName' in the last $DetectionDays day(s)." }
if ($dets | Where-Object { $_.IsActive })         { Add-Finding "[!] Defender reports threat(s) still ACTIVE." }
if ($dets | Where-Object { $_.DidThreatExecute }) { Add-Finding "[!] Defender reports DidThreatExecute=True for at least one threat." }
if ($dets | Where-Object { $_.Source -eq 'Real-time' -and $_.ProcessName -and $_.ProcessName -ne 'Unknown' }) {
    Add-Finding "[i] Some detections were real-time with a writing/accessing process - see ProcessName in section 2 (a process touched the file at detection time)."
}

$RunDeep = [bool]($dets -or $Full -or $HasPatch -or $ExtraIPs)
if (-not $RunDeep) {
    Add-Finding "[i] Skipped evidence sections (no detections). Wrong host, or alert older than $DetectionDays days? Re-run with -DetectionDays 14, or -Full to run everything anyway."
}
if ($RunDeep) {   # ---------- evidence sections 3-6 ----------

# Earlier detections of the same paths (before the triage window) => known artifact being re-detected
$olderDets = @()
try { $olderDets = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -lt $DetSince }) } catch {}

# ================= 3. Per-file verdicts =================
Section '3. FLAGGED FILES - OLD vs NEW VERDICT'
$fileRows = New-Object System.Collections.ArrayList
$folders  = @{}
foreach ($d in $dets) {
    foreach ($r in $d.Resources) {
        $res = Convert-DefenderResource $r
        if (-not $res) { continue }
        $p = $res.Path
        $folders[(Split-Path $p -Parent)] = $true

        $exists = Test-Path -LiteralPath $p
        $fi = if ($exists) { Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
        $hash = if ($fi -and -not $fi.PSIsContainer) { try { (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash } catch { 'LOCKED/ERR' } }

        $sigBefore = $sigUpd | Where-Object { $_.TimeCreated -le $d.InitialDetectionTime } | Select-Object -Last 1
        $prevSeen  = $olderDets | Where-Object { ($_.Resources -join ';') -like "*$p*" } |
                     Sort-Object InitialDetectionTime | Select-Object -First 1

        $verdict = ''; $why = ''
        if (-not $fi) {
            $verdict = 'GONE'; $why = 'File no longer present (quarantined/removed). Judge by IIS/process sections.'
        } else {
            $ageH = ($d.InitialDetectionTime - $fi.LastWriteTime).TotalHours
            if ($HasPatch -and ($fi.LastWriteTime -gt $PatchTime -or $fi.CreationTime -gt $PatchTime)) {
                $verdict = 'NEW'; $why = "Written/created after patch time $PatchTime."
            } elseif ($ageH -gt $RecentHours) {
                $verdict = 'OLD'; $why = ('File last written {0:N1} days before detection.' -f ($ageH / 24))
                if ($sigBefore -and $fi.LastWriteTime -lt $sigBefore.TimeCreated) {
                    $why += (' Signature updated {0} ({1:N1}h before detection) -> likely newly detectable old file.' -f
                             $sigBefore.TimeCreated, ($d.InitialDetectionTime - $sigBefore.TimeCreated).TotalHours)
                }
            } else {
                $verdict = 'RECENT'; $why = ('File written only {0:N1}h before detection - investigate.' -f $ageH)
            }
        }
        if ($prevSeen) { $why += " Previously detected $($prevSeen.InitialDetectionTime) (known artifact)." }

        [void]$fileRows.Add([pscustomobject]@{
            Verdict        = $verdict
            DetectedAt     = $d.InitialDetectionTime
            Threat         = $d.ThreatName
            Path           = $p
            CreationTime   = $(if ($fi) { $fi.CreationTime })
            LastWriteTime  = $(if ($fi) { $fi.LastWriteTime })
            SHA256         = $hash
            SigUpdateBefore= $(if ($sigBefore) { "$($sigBefore.TimeCreated) v$($sigBefore.Current)" })
            Reason         = $why
        })
    }
}
$fileRows = @($fileRows | Sort-Object Path, DetectedAt -Unique)
$fileRows | Write-Log -List
if ($fileRows) { $fileRows | Export-Csv "$Base-files.csv" -NoTypeInformation -Encoding UTF8 }

foreach ($v in 'NEW','RECENT','OLD','GONE') {
    $n = @($fileRows | Where-Object Verdict -eq $v | Select-Object -ExpandProperty Path -Unique).Count
    if ($n) {
        $tag = if ($v -in 'NEW','RECENT') { '[!]' } else { '[i]' }
        Add-Finding "$tag $n flagged file(s) verdict $v"
    }
}

Section '3a. CONTENTS OF FLAGGED FOLDERS (newest first)'
foreach ($f in $folders.Keys) {
    "-- $f --" | Write-Log
    if (Test-Path -LiteralPath $f) {
        Get-ChildItem -LiteralPath $f -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending |
            Select-Object -First 50 Name, CreationTime, LastWriteTime, Length | Write-Log
    } else { '  (folder gone)' | Write-Log }
}

# ================= 4. Web / IIS =================
$pageNames = @($fileRows | ForEach-Object { $_.Path } | Where-Object { $_ } | ForEach-Object {
    $n = Split-Path $_ -Leaf
    if ($n -match '^(?<p>.+?\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp))(\.|$)') { $Matches.p }
} | Select-Object -Unique)

$ipSummary = @()
if ($iis) {
    Section '4. IIS - SITES'
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    $sites = @(Get-Website -ErrorAction SilentlyContinue)
    $sites | Select-Object Name, State, PhysicalPath, @{ n = 'LogDir'; e = { $_.logFile.directory } } | Write-Log
    "Flagged page names used in log search: $(if ($pageNames) { $pageNames -join ', ' } else { '(none)' })" | Write-Log

    $webRoots = @($sites | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } |
                  Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
    $webExt   = '*.aspx','*.ashx','*.asmx','*.asax','*.ascx','*.asp','*.config','*.cshtml','*.svc','*.php','*.jsp','*.dll'
    $webFiles = @(foreach ($r in $webRoots) { Get-ChildItem $r -Recurse -File -Force -Include $webExt -ErrorAction SilentlyContinue })

    Section '4a. WEB-ROOT FILES CHANGED IN LOOKBACK'
    $recentWeb = @($webFiles | Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since })
    $recentWeb | Sort-Object LastWriteTime -Descending | Select-Object -First $MaxLines LastWriteTime, CreationTime, Length, FullName | Write-Log
    if ($HasPatch) {
        $afterP = @($recentWeb | Where-Object { $_.LastWriteTime -gt $PatchTime -or $_.CreationTime -gt $PatchTime })
        if ($afterP.Count) { Add-Finding "[!] $($afterP.Count) web-root file(s) changed after patch time - see 4a." }
    }
    if ($recentWeb.Count) { Add-Finding "[i] $($recentWeb.Count) web-root file(s) changed in last $LookbackDays days - confirm they were legit deployments (4a)." }

    Section '4b. WEB-SHELL STYLE CODE IN WEB ROOT'
    $sus = 'Process\.Start|ProcessStartInfo|cmd\.exe|powershell|Assembly\.Load|FromBase64String|System\.Reflection\.Assembly|eval\s*\(|Request\.(Form|QueryString)?\s*\[\s*"(c|cmd|exec|command)"|WScript\.Shell'
    $susHits = @($webFiles | Where-Object { $_.Extension -notin '.dll','.config' } | Select-String -Pattern $sus -ErrorAction SilentlyContinue)
    $susHits | Select-Object -First $MaxLines Path, LineNumber, @{ n = 'Text'; e = { Get-Short $_.Line 200 } } | Write-Log
    if ($susHits.Count) { Add-Finding "[!] $($susHits.Count) web-shell style code hit(s) in web root - review 4b (some may be legit)." }

    Section '4c. machineKey'
    $cfg = @($webFiles | Where-Object Name -ieq 'web.config' | ForEach-Object FullName) +
           @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\web.config",
             "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config") | Where-Object { Test-Path $_ }
    $mk = @($cfg | Select-String '<machineKey' -ErrorAction SilentlyContinue)
    $mk | Select-Object Path, LineNumber, @{ n = 'Static'; e = { $_.Line -match 'validationKey="(?!AutoGenerate)[^"]+' } } | Write-Log
    if ($mk | Where-Object { $_.Line -match 'validationKey="(?!AutoGenerate)[^"]+' }) {
        Add-Finding "[!] Static machineKey present - rotate if attacker had code execution."
    }

    Section '4d. IIS LOGS - suspicious requests (times UTC)'
    $logDirs = @("$env:SystemDrive\inetpub\logs\LogFiles") + @($sites | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.logFile.directory) }) |
               Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    $logFiles = @(Get-ChildItem $logDirs -Recurse -Filter *.log -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $Since)
    "Log files scanned: $($logFiles.Count)" | Write-Log

    $shellPat = '(?i)(\.\.(\\|/|%5c|%2f)|%2e%2e|%5c\.\.|\.(aspx|ashx|asmx)\S*\.\.|(^|[\s&?])(c|cmd|exec|command)=|whoami|powershell|cmd\.exe|certutil|%3cscript)'
    $pagePat  = if ($pageNames) { '(?i)(' + (($pageNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' }

    function Get-IisRows($Pattern, $Reason) {
        foreach ($lf in $logFiles) {
            $fieldsLine = Select-String -LiteralPath $lf.FullName -Pattern '^#Fields:' -List -ErrorAction SilentlyContinue
            if (-not $fieldsLine) { continue }
            $fields = ($fieldsLine.Line -replace '^#Fields:\s*', '') -split ' '
            Select-String -LiteralPath $lf.FullName -Pattern $Pattern -ErrorAction SilentlyContinue |
              Where-Object { $_.Line -notmatch '^#' } | ForEach-Object {
                $v = $_.Line -split ' '; $h = @{}
                for ($i = 0; $i -lt [Math]::Min($fields.Count, $v.Count); $i++) { $h[$fields[$i]] = $v[$i] }
                $utc = $null
                try { $utc = [datetime]::SpecifyKind([datetime]::ParseExact("$($h['date']) $($h['time'])", 'yyyy-MM-dd HH:mm:ss',
                             [Globalization.CultureInfo]::InvariantCulture), 'Utc') } catch {}
                $loc = if ($utc) { $utc.ToLocalTime() }
                [pscustomobject]@{
                    UtcTime = $utc; LocalTime = $loc
                    AfterPatch = [bool]($HasPatch -and $loc -and $loc -gt $PatchTime)
                    ClientIP = $h['c-ip']; Method = $h['cs-method']; Uri = $h['cs-uri-stem']; Query = $h['cs-uri-query']
                    Status = $h['sc-status']; Bytes = $h['sc-bytes']; UA = $h['cs(User-Agent)']
                    Reason = $Reason; File = $lf.Name
                }
            }
        }
    }

    $hits = @()
    if ($logFiles.Count) {
        $hits += @(Get-IisRows $shellPat 'shell/traversal pattern')
        if ($pagePat) { $hits += @(Get-IisRows $pagePat 'request to flagged page') }
    }
    $suspIPs = @(@($hits | Where-Object { $_.Reason -eq 'shell/traversal pattern' -and $_.Status -eq '200' } | ForEach-Object ClientIP) + $ExtraIPs |
                 Where-Object { $_ } | Select-Object -Unique)
    if ($suspIPs.Count -and $logFiles.Count) {
        $ipPat = '(^|\s)(' + (($suspIPs | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(\s|$)'
        $hits += @(Get-IisRows $ipPat 'from suspicious IP')
    }
    $hits = @($hits | Sort-Object UtcTime, ClientIP, Uri, Query -Unique)

    $hits | Select-Object -First $MaxLines UtcTime, LocalTime, AfterPatch, ClientIP, Method, Uri, Query, Status, Bytes, Reason | Write-Log
    if ($hits) { $hits | Export-Csv "$Base-iis.csv" -NoTypeInformation -Encoding UTF8 }

    Section '4e. SUSPICIOUS IPs - first/last seen'
    $ipSummary = @($hits | Where-Object { $_.ClientIP -in $suspIPs } | Group-Object ClientIP | ForEach-Object {
        $g = @($_.Group | Sort-Object UtcTime)
        [pscustomobject]@{
            ClientIP = $_.Name; Requests = $_.Count
            Status200 = @($g | Where-Object Status -eq '200').Count
            FirstSeenLocal = $g[0].LocalTime; LastSeenLocal = $g[-1].LocalTime
            AnyAfterPatch = [bool]($g | Where-Object AfterPatch)
        } } | Sort-Object FirstSeenLocal)
    $ipSummary | Write-Log
    if ($ipSummary) {
        $last = ($ipSummary | Sort-Object LastSeenLocal | Select-Object -Last 1).LastSeenLocal
        Add-Finding "[i] Suspicious IPs: $($ipSummary.ClientIP -join ', ') - last activity $last (local)."
        if ($ipSummary | Where-Object AnyAfterPatch) { Add-Finding "[!] Suspicious IP activity AFTER patch time - see 4e." }
        elseif ($HasPatch) { Add-Finding "[OK] No suspicious IP activity after patch time." }
    } else { Add-Finding "[OK] No web-shell style successful requests found in IIS logs (last $LookbackDays days)." }
}

# ================= 5. Process execution by server processes =================
Section '5. PROCESS CREATION AUDIT POLICY'
(auditpol /get /subcategory:"Process Creation" 2>&1 | Out-String).Trim() | Write-Log
$parentPat = '(?i)\\(' + (($WatchParents | ForEach-Object { [regex]::Escape($_) -replace '\\\*', '[^\\]*' }) -join '|') + ')\s*$'

Section '5a. Security 4688 - children of web/app server processes'
$p4688 = @(Get-Ev 'Security' 4688 $Since | ForEach-Object {
    $par = Get-Field $_.Message 'Creator Process Name'
    if ($par -and $par -match $parentPat) {
        [pscustomobject]@{ TimeCreated = $_.TimeCreated; Parent = $par
            NewProcess = Get-Field $_.Message 'New Process Name'; CommandLine = Get-Field $_.Message 'Process Command Line' }
    } })
$p4688 | Sort-Object TimeCreated | Select-Object -First $MaxLines | Write-Log

Section '5b. Sysmon 1 - children of web/app server processes'
$psys = @(Get-Ev 'Microsoft-Windows-Sysmon/Operational' 1 $Since | ForEach-Object {
    $par = Get-Field $_.Message 'ParentImage'
    if ($par -and $par -match $parentPat) {
        [pscustomobject]@{ TimeCreated = $_.TimeCreated; Parent = $par; Image = Get-Field $_.Message 'Image'
            CommandLine = Get-Field $_.Message 'CommandLine'; User = Get-Field $_.Message 'User' }
    } })
$psys | Sort-Object TimeCreated | Select-Object -First $MaxLines | Write-Log

$kids = @($p4688) + @($psys)
if ($kids.Count) {
    $lastKid = ($kids | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated
    Add-Finding "[!] $($kids.Count) process(es) spawned by web/app servers (last: $lastKid) - see 5a/5b. Benign ones exist (e.g. csc.exe compiling pages) - review command lines."
    if ($HasPatch -and ($kids | Where-Object { $_.TimeCreated -gt $PatchTime })) { Add-Finding "[!] Server-process child processes AFTER patch time." }
} else {
    Add-Finding "[i] No server-process children logged. If 4688 cmdline auditing/Sysmon is off this is NOT proof nothing ran - check EDR."
}
$auditTxt = (auditpol /get /subcategory:"Process Creation" 2>&1 | Out-String)
$hasSysmon = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)
if ($auditTxt -match 'No Auditing' -and -not $hasSysmon) {
    Add-Finding "[i] Process Creation auditing is OFF and Sysmon is not installed - this host cannot show what commands ran. Use EDR/MDE timeline, and consider enabling 4688 + command-line logging."
}

# ================= 6. Persistence =================
Section '6a. Security - accounts/groups/tasks/services (4720,4722,4724,4728,4732,4738,4756,4698,4697)'
$acct = @(Get-Ev 'Security' @(4720,4722,4724,4728,4732,4738,4756,4698,4697) $Since)
$acct | Sort-Object TimeCreated | Select-Object -First $MaxLines TimeCreated, Id,
    @{ n = 'Summary'; e = { (($_.Message -split "`r?`n")[0]).Trim() } },
    @{ n = 'Detail';  e = { Get-Short $_.Message 300 } } | Write-Log
if ($acct.Count) { Add-Finding "[i] $($acct.Count) account/group/task/service security event(s) - confirm all were admin activity (6a)." }

Section '6b. System 7045 - services installed'
$svc = @(Get-Ev 'System' 7045 $Since)
$svc | Select-Object TimeCreated, @{ n = 'Service'; e = { Get-Field $_.Message 'Service Name' } },
    @{ n = 'ImagePath'; e = { Get-Field $_.Message 'Service File Name' } },
    @{ n = 'Account'; e = { Get-Field $_.Message 'Service Account' } } | Write-Log
if ($svc.Count) { Add-Finding "[i] $($svc.Count) service install(s) - review 6b." }

Section '6c. Scheduled tasks registered in lookback'
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $d = $null; if ($_.Date) { try { $d = [datetime]$_.Date } catch {} }; $d -and $d -ge $Since })
$tasks | Select-Object TaskPath, TaskName, Date, Author, State,
    @{ n = 'Actions'; e = { ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ' } } | Write-Log
if ($tasks.Count) { Add-Finding "[i] $($tasks.Count) scheduled task(s) registered - review 6c." }

Section '6d. New executables/scripts/archives in drop locations'
$dropDirs = @('C:\Users\Public','C:\ProgramData','C:\Windows\Temp','C:\PerfLogs',"$env:SystemDrive\inetpub") | Where-Object { Test-Path $_ }
$dropExt  = '.exe','.dll','.ps1','.bat','.cmd','.vbs','.js','.hta','.aspx','.ashx','.asmx','.php','.jsp','.zip','.7z','.rar'
$dropSkip = '(?i)\\(Microsoft\\Windows Defender|Package Cache|Microsoft\\Windows\\WER|Microsoft\\Search|chocolatey\\lib|ScreenConnect)\\'
$drops = @(Get-ChildItem $dropDirs -Recurse -Depth $DropScanDepth -File -Force -ErrorAction SilentlyContinue |
           Where-Object { $_.CreationTime -ge $Since -and $dropExt -contains $_.Extension.ToLower() -and $_.FullName -notmatch $dropSkip })
$drops | Sort-Object CreationTime -Descending | Select-Object -First $MaxLines CreationTime, Length, FullName | Write-Log
if ($drops.Count) { Add-Finding "[i] $($drops.Count) new exe/script/archive file(s) in drop locations - review 6d (updates/installers show up here too)." }

Section '6e. Privileged groups'
if ($isDC -and (Get-Module -ListAvailable ActiveDirectory)) {
    Import-Module ActiveDirectory
    foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators') {
        "-- $g --" | Write-Log
        Get-ADGroupMember $g -Recursive -ErrorAction SilentlyContinue | Select-Object Name, SamAccountName, objectClass | Write-Log
    }
    Section '6f. AD users created / groups changed in lookback'
    $newUsers = @(Get-ADUser -Filter 'whenCreated -ge $Since' -Properties whenCreated, Enabled -ErrorAction SilentlyContinue)
    $newUsers | Select-Object whenCreated, SamAccountName, Enabled, DistinguishedName | Write-Log
    Get-ADGroup -Filter 'whenChanged -ge $Since' -Properties whenChanged -ErrorAction SilentlyContinue |
        Select-Object whenChanged, Name | Write-Log
    if ($newUsers.Count) { Add-Finding "[!] $($newUsers.Count) AD user(s) created in lookback - see 6f." }
} else {
    Get-LocalGroupMember Administrators -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource | Write-Log
}
if ($isDC -and ($fileRows | Where-Object Verdict -in 'NEW','RECENT')) {
    Add-Finding "[!] DOMAIN CONTROLLER with NEW/RECENT detections - escalate as domain-level incident."
}

}   # ---------- end evidence sections ----------

# ================= 7. Summary =================
Section 'SUMMARY'
$bad = @($Findings | Where-Object { $_.StartsWith('[!]') })
$overall = if (-not $dets) { 'NO DETECTIONS IN WINDOW' }
           elseif ($bad.Count) { 'INVESTIGATE - see [!] items' }
           else { 'LIKELY OLD ARTIFACT RE-DETECTED - no signs of new activity' }
"OVERALL: $overall" | Write-Log
"" | Write-Log
$sorted = @($Findings | Sort-Object { if ($_.StartsWith('[!]')) { 0 } elseif ($_.StartsWith('[i]')) { 1 } else { 2 } })
$sorted | Write-Log
"" | Write-Log
"Runtime: {0:N0}s" -f $Clock.Elapsed.TotalSeconds | Write-Log
"Outputs: $Log" | Write-Log
if (Test-Path "$Base-files.csv") { "         $Base-files.csv" | Write-Log }
if (Test-Path "$Base-iis.csv")   { "         $Base-iis.csv"   | Write-Log }

$h = (Get-FileHash $Log -Algorithm SHA256).Hash
Set-Content -Path "$Log.sha256" -Value "$h  $(Split-Path $Log -Leaf)" -Encoding ASCII

# Console summary (always shown - this is all RMM/ScreenConnect output needs)
Write-Host ""
Write-Host "HOST: $env:COMPUTERNAME   OVERALL: $overall" -ForegroundColor $(if ($bad.Count) { 'Yellow' } else { 'Green' })
if ($QuietMode) { $sorted | ForEach-Object { Write-Host $_ } }
Write-Host ("Runtime {0:N0}s   Log: {1}" -f $Clock.Elapsed.TotalSeconds, $Log)
Write-Host "Log SHA256: $h"

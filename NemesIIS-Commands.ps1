#!ps
#timeout=900000
#maxlength=100000
# NemesIIS-Commands: find every IIS log folder on this server and list what attackers ran through NemesIIS.
# Read-only. Times are UTC (IIS log time).
$Days = 7

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    if ($PSCommandPath) { & "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit }
    "ERROR: 32-bit PowerShell - run as a .ps1 file or in 64-bit PowerShell"; exit
}
$ErrorActionPreference = 'SilentlyContinue'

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

# ---- 1. Where are the IIS logs? Read applicationHost.config directly (no IIS module needed) ----
$dirs = @('%SystemDrive%\inetpub\logs\LogFiles')
$ahc  = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path $ahc) {
    [xml]$x = Get-Content $ahc -Raw
    $dirs += $x.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
    $dirs += $x.configuration.'system.applicationHost'.sites.site | ForEach-Object { $_.logFile.directory }
    $dirs += $x.configuration.'system.applicationHost'.log.centralW3CLogFile.directory
} else { "No IIS on $env:COMPUTERNAME"; exit }
$dirs = $dirs | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Sort-Object -Unique
$logs = @(Get-ChildItem $dirs -Recurse -Filter *.log | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$Days) })
"IIS log folders: $($dirs -join '; ')"
"Log files (last $Days days): $($logs.Count)"
if (-not $logs) { "RESULT: $env:COMPUTERNAME | NO IIS LOGS FOUND - check that logging is on"; exit }

# ---- 2. Find exploit requests, decode them, keep the ones that ran (HTTP 200) and did something ----
$fieldsByFile = @{}
$rows = @($logs | Select-String -Pattern '^#Fields:|Shared\+Sub\+New' -Encoding UTF8 | ForEach-Object {
    $line = $_.Line
    if ($line -like '#Fields:*') { $p = $line.Trim() -split ' '; $fieldsByFile[$_.Path] = $p[1..($p.Count - 1)]; return }
    $f = @($fieldsByFile[$_.Path]); $w = $line.Trim() -split ' '
    $act = Get-Action (Decode-Payload $line)
    if ($act -like '*request parameter*') { $act += " | query=[$(Get-Field $f $w 'cs-uri-query')]" }
    [pscustomobject]@{
        'Time (UTC)' = "$($w[0]) $($w[1])"
        Src          = Get-Field $f $w 'c-ip'
        Status       = Get-Field $f $w 'sc-status'
        Bytes        = Get-Field $f $w 'sc-bytes'
        Action       = $act
    }
})
$ran    = @($rows | Where-Object { $_.Status -eq '200' -and $_.Action -ne 'CHECK ONLY' })
$failed = @($rows | Where-Object { $_.Status -ne '200' -and $_.Action -ne 'CHECK ONLY' })
$checks = @($rows | Where-Object { $_.Status -eq '200' -and $_.Action -eq 'CHECK ONLY' })

"RESULT: $env:COMPUTERNAME | CMD: $(if ($ran) { 'YES' } else { 'NO' }) | commands/actions ran=$($ran.Count) failed=$($failed.Count) | scanner checks that ran=$($checks.Count)"
if ($ran) {
    ""
    "=== Commands / actions that RAN ==="
    $ran | Format-Table -AutoSize -Wrap | Out-String -Width 400
    "Source IPs: $(($ran.Src | Sort-Object -Unique) -join ', ')"
}

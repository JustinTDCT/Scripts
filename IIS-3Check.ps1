# IIS-3Check.ps1 - read-only. NemesIIS / IIS2Bleed / 0Day (CVE-2026-105519): NA / VULNERABLE / PATCHED
# Safe in 32-bit Automate: reads the 64-bit registry and System32 directly, no relaunch needed.
$ErrorActionPreference = 'SilentlyContinue'
$win = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:windir\Sysnative" } else { "$env:windir\System32" }
$hk  = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$cv  = $hk.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
$b   = [int]$cv.GetValue('CurrentBuildNumber'); $u = [int]$cv.GetValue('UBR')
$srv = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
$hf  = @(Get-HotFix | ForEach-Object { $_.HotFixID })
$ahc = "$win\inetsrv\config\applicationHost.config"
$iis = (Get-Service W3SVC) -and (Test-Path $ahc)

# ---------- NemesIIS (CVE-2026-142748): fixed System.Web.dll, or OS build on 2016/2019 with built-in .NET ----------
$nem = 'NA'
if ($iis -and (Select-String $ahc -Pattern 'webengine4|aspnet_isapi' -Quiet)) {
    $rel = [int]$hk.OpenSubKey('SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').GetValue('Release')
    $fv  = (Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo
    $sw  = [version]("{0}.{1}.{2}.0" -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart)
    # first fixed builds (Dec 8 2026): 4.8.1 = 4.8.9366, 4.8 = 4.8.4813, 4.6.2-4.7.2 = 4.7.4152
    $fixed = if ($sw.Minor -eq 8 -and $sw.Build -ge 9000) { [version]'4.8.9366.0' } elseif ($sw.Minor -eq 8) { [version]'4.8.4813.0' } else { [version]'4.7.4152.0' }
    $osFix = @{ 14393 = 9784; 17763 = 9623 }[$b]          # 2016/2019 below .NET 4.8: fix ships in the OS update
    $nem = if ($b -le 9600) { 'VULNERABLE (no fix for 2012 R2 or older)' }
           elseif ($sw -ge $fixed -or ($osFix -and $rel -lt 528040 -and $u -ge $osFix)) { 'PATCHED' }
           else { "VULNERABLE (System.Web $sw)" }
}

# ---------- IIS2Bleed (CVE-2026-145705): Dec 8 Windows update ----------
$bleed = 'NA'
if ($iis) {
    $fix = @{ 17763 = 9623; 20348 = 6016; 26100 = $(if ($srv) { 34029 } else { 10248 }); 26200 = 10248; 26300 = 10248; 28000 = 3779; 19044 = 7940; 19045 = 7940 }[$b]
    $h   = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Services\HTTP\Parameters')
    $off = $h -and $h.GetValue('EnableHttp2Tls') -eq 0 -and $h.GetValue('EnableHttp2Cleartext') -eq 0
    $bleed = if (-not $fix) { "NA (build $b not listed by Microsoft$(if (-not $off) { ', HTTP/2 on' }))" }
             elseif ($u -ge $fix -or ($b -eq 26100 -and $srv -and ($hf -contains 'KB5134633' -or $hf -contains 'KB5143588'))) { 'PATCHED' }
             elseif ($off) { 'VULNERABLE (mitigated: HTTP/2 off)' } else { 'VULNERABLE' }
}

# ---------- 0Day (CVE-2026-105519): Dec 10 out-of-band Windows update ----------
$oob = 'NA'
if ($iis) {
    $kbs = 'KB5143578', 'KB5143579', 'KB5143580', 'KB5143581', 'KB5143582', 'KB5143583', 'KB5143584', 'KB5143588'
    $has = @($kbs | Where-Object { $hf -contains $_ })
    $fix = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 28000 = 3782 }[$b]; if ($b -eq 26100 -and $srv) { $fix = 34034 }
    $oob = if ($b -le 9600) { 'VULNERABLE (no fix for 2012 R2 or older)' }
           elseif (($fix -and $u -ge $fix) -or $has -contains 'KB5143588' -or (-not $fix -and $has)) { 'PATCHED' }
           elseif ($has) { 'VULNERABLE (patch installed - REBOOT NEEDED)' } else { 'VULNERABLE' }
}

"NemesIIS: $nem"
"IIS2Bleed: $bleed"
"0Day (CVE-2026-105519): $oob"

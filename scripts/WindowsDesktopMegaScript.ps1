# HOW TO RUN (single file): save this file on the image as WindowsDesktopMegaScript.ps1 (any name ending in .ps1), then
#   right-click it > "Run with PowerShell". It re-launches itself as Administrator (approve the UAC
#   prompt) in a 64-bit Windows PowerShell window that stays open after the run.
#   Or, from an Administrator PowerShell window:  powershell -ExecutionPolicy Bypass -File .\WindowsDesktopMegaScript.ps1
#   Leave managed policies and antivirus protection enabled. Review any block before proceeding.
# Target: Windows 10 / Windows 11 workstations. For Windows Server images use WindowsServerMegaScript-Combined.ps1.
<#
.SYNOPSIS
    CyberPatriot Base Windows (Windows 10 / Windows 11 Workstation) All-in-One Hardening MegaScript.
.DESCRIPTION
    Comprehensive, competition-grade Windows 10/11 workstation hardening script tailored for CyberPatriot.
    Combines automated CIS L1/L2 & CyberPatriot security baselines with a few terminal prompts strictly
    for README-variable items (authorized users/admins, new passwords, groups, critical services such as
    RDP/SMB/Printing/IIS/FTP/SSH, shares to keep, required software). Other README details (ports,
    prohibited programs, password policy, time zone, files to keep) are asked only when you say so.

    Features:
      - Levenshtein typo guard on entered usernames before touching existing accounts
      - Password complexity pre-check + protection for service accounts and current auto-login user
      - Timestamped Rollback Bundle (secedit, auditpol, netsh firewall, users, shares, services, icacls ACLs)
      - Forensics baseline snapshot + CCS scoring client health check (baseline & post-hardening verification)
      - Local SAM hygiene, password/lockout policy, secedit SID user rights, advanced auditpol, 192MB logs
      - Workstation CIS/STIG registry hardening (LSA, UAC, CredUI, SmartScreen, AutoRun, SMB signing, PrintNightmare)
      - Windows 10/11 privacy/attack-surface hardening (Copilot, Recall, Widgets, Cortana, Telemetry, Teredo/6to4/ISATAP)
      - Offline user hive hardening (NTUSER.DAT: screen saver lock, Explorer extensions/hidden files, Installer, Run keys)
      - Windows Defender (ASR rules, Network Protection, PUA, CCS exclusions) + Process Mitigations + netsh Firewall
      - Persistence sweep (IFEO, AppInit/AppCertDLLs, Winlogon Shell/Userinit, WMI, Tasks, Run keys, BITS, Proxies, Root CAs, Hosts)
      - Optional Windows features cleanup (SMBv1, Telnet, TFTP, PowerShell v2), risky desktop services, Edge/Chrome/Firefox
      - Appx bloatware & prohibited software uninstall + single-pass fixed-drive tool/media sweep (SHA-256 deletion log)
      - SCHANNEL / TLS 1.2+ & .NET StrongCrypto + read-back verification against live OS state
      - Extension Pack (Section 11X): GPO/SYSVOL conflict repair, full ASR set, firewall/service-ACL hygiene, WMI/task/cert cleanup
.EXAMPLE
    .\WindowsDesktopMegaScript.ps1
.EXAMPLE
    .\WindowsDesktopMegaScript.ps1 -Force -Users alice,bob -Admins charlie -Keep Spooler -RDPRequired -SkipWindowsUpdateInstall
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$SelfTest,
    [switch]$AuditOnly,
    [switch]$StepByStep,
    [switch]$Conservative,
    [switch]$RDPRequired,
    [switch]$SmbRequired,
    [switch]$PrintingRequired,
    [switch]$IISRequired,
    [switch]$FTPRequired,
    [switch]$SSHRequired,
    [switch]$KeepIPv6,
    [switch]$DisableAdminShares,
    [switch]$KeepAdminShares,
    [switch]$KeepBuiltinAdministrator,
    [switch]$RestrictNTLM,
    [switch]$RestrictDCOM,
    [switch]$InstallChrome,
    [switch]$SetChromeDefault,
    [switch]$NoDefaultBrowser,
    [switch]$SkipAppUpdates,
    [switch]$SkipWindowsUpdateInstall,
    [switch]$KeepPasswords,
    [switch]$WaitForUpdates,
    [string[]]$Users,
    [string[]]$Admins,
    [string[]]$Keep,
    [string[]]$KeepShares,
    [string[]]$KeepFiles,
    [string[]]$Ports,
    [string]$Password,
    [string[]]$ResetPasswordUsers,
    [string[]]$GroupMemberships,
    [string[]]$RequiredSoftware,
    [string[]]$Prohibited,
    [string]$TimeZone,
    [switch]$CpRelaunched    # internal: set by the launch guard when it re-launches this script
)

# =====================================================================
# ONE-FILE LAUNCH GUARD - runs before anything else:
#   * re-launches as Administrator (UAC prompt) and in 64-bit Windows
#     PowerShell 5.1 when needed, in a window that stays open,
#   * checks that this script matches the kind of Windows it runs on.
# =====================================================================
if ($SelfTest -and $AuditOnly) { throw 'Run -SelfTest and -AuditOnly separately.' }
if ($KeepPasswords -and ($Password -or $ResetPasswordUsers)) {
    throw '-KeepPasswords conflicts with -Password or -ResetPasswordUsers.'
}
$cpxGAdmin = $false
try { $cpxGAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $cpxGAdmin = $false }
$cpxGPsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$cpxGNative = Join-Path $env:SystemRoot 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
$cpxG64 = $false
try { $cpxG64 = ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and (Test-Path -LiteralPath $cpxGNative)) } catch { $cpxG64 = $false }
$cpxGCore = ($PSVersionTable.PSEdition -eq 'Core')
$cpxGVerb = $false
try { $cpxGVerb = ([Environment]::CommandLine -match 'Set-ExecutionPolicy\s+-Scope\s+Process\s+Bypass') } catch { $cpxGVerb = $false }
if (-not $SelfTest -and -not $cpxGAdmin -and ($CpRelaunched -or -not $PSCommandPath)) {
    Write-Host 'This script must run as Administrator.' -ForegroundColor Red
    Write-Host 'Open PowerShell with "Run as administrator", then run:  powershell -ExecutionPolicy Bypass -File <path to this .ps1>' -ForegroundColor Red
    if ($PSCommandPath) { exit 1 } else { return }
}
if (-not $SelfTest -and $PSCommandPath -and (-not $cpxGAdmin -or $cpxG64 -or (-not $CpRelaunched -and ($cpxGCore -or $cpxGVerb)))) {
    if ($Password) {
        throw 'A password cannot be passed to a new window. Run in elevated 64-bit Windows PowerShell or use the password prompt.'
    }
    $cpxGArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', ('"{0}"' -f $PSCommandPath))
    foreach ($cpxGKey in @($PSBoundParameters.Keys)) {
        if ($cpxGKey -eq 'CpRelaunched') { continue }
        $cpxGVal = $PSBoundParameters[$cpxGKey]
        if ($cpxGVal -is [System.Management.Automation.SwitchParameter]) {
            if ($cpxGVal.IsPresent) { $cpxGArgs += ('-{0}' -f $cpxGKey) }
        } elseif ($null -ne $cpxGVal) {
            $cpxGText = (@($cpxGVal) | ForEach-Object { [string]$_ }) -join ','
            if ($cpxGText.Contains('"')) {
                throw "Cannot pass -$cpxGKey containing double quotes to the new window. Use the interactive prompts."
            } else {
                $cpxGArgs += ('-{0}' -f $cpxGKey)
                $cpxGArgs += ('"{0}"' -f ($cpxGText -replace '(\\+)$', '$1$1'))
            }
        }
    }
    $cpxGArgs += '-CpRelaunched'
    if (-not (Test-Path -LiteralPath $cpxGPsExe)) { $cpxGPsExe = 'powershell.exe' }
    if (-not $cpxGAdmin) {
        Write-Host 'Administrator rights are required - re-launching as Administrator (approve the UAC prompt)...' -ForegroundColor Yellow
        try {
            Start-Process -FilePath $cpxGPsExe -ArgumentList $cpxGArgs -Verb RunAs -ErrorAction Stop | Out-Null
            exit 0
        } catch {
            Write-Host ('Could not re-launch as Administrator: {0}' -f $_.Exception.Message) -ForegroundColor Red
            Write-Host ('Open PowerShell with "Run as administrator" and run:  powershell -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath) -ForegroundColor Red
            try { $null = Read-Host 'Press Enter to close' } catch { }
            exit 1
        }
    }
    if ($cpxG64) { $cpxGPsExe = $cpxGNative }
    try {
        Write-Host 'Re-launching in a 64-bit Windows PowerShell window that stays open after the run...' -ForegroundColor Yellow
        Start-Process -FilePath $cpxGPsExe -ArgumentList $cpxGArgs -ErrorAction Stop | Out-Null
        exit 0
    } catch {
        Write-Host ('Re-launch failed ({0}); continuing in this window.' -f $_.Exception.Message) -ForegroundColor Yellow
        if ($cpxG64) { Write-Host 'WARNING: this is 32-bit PowerShell; some 64-bit registry settings may not apply. Prefer the normal (64-bit) Windows PowerShell.' -ForegroundColor Red }
    }
}
$cpxGType = 0
$cpxGCaption = 'Windows'
try {
    $cpxGOs = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cpxGType = [int]$cpxGOs.ProductType
    $cpxGCaption = [string]$cpxGOs.Caption
} catch { $cpxGType = 0 }
$cpxGBits = if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
Write-Host ('Launch check: {0} PowerShell {1}, {2}' -f $cpxGBits, $PSVersionTable.PSVersion, $cpxGCaption) -ForegroundColor Green
if ($cpxGType -ge 2) {
    $cpxGKind = if ($cpxGType -eq 2) { 'a Domain Controller' } else { 'Windows Server' }
    Write-Host ''
    Write-Host ('[!] This is the Windows 10/11 DESKTOP script, but this machine is {0}.' -f $cpxGKind) -ForegroundColor Yellow
    Write-Host '    Use WindowsServerMegaScript-Combined.ps1 on Windows Server images.' -ForegroundColor Yellow
    if (-not $Force -and -not $SelfTest -and -not $AuditOnly) {
        $cpxGResp = Read-Host 'Continue with the DESKTOP script anyway? [y/N]'
        if (-not ($cpxGResp -and $cpxGResp.Trim() -match '^(y|yes)$')) { Write-Host 'Stopped - no changes were made.' -ForegroundColor Yellow; return }
    }
}

# Strict mode stays OFF: under it, reading a registry value or property that is absent (very common:
# uninstall entries without DisplayName, policy values not set yet) aborts that statement and leaves the
# previous loop value in place, which made sweeps act on the wrong item.
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

$script:FAST_MODE = $false
if ($Force) { $script:FAST_MODE = $true }
$script:SkipRunLogs = [bool]($SelfTest -or $AuditOnly)
$current = $env:USERNAME
$builtin = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount')
$script:FailList = @()
$script:TypoProtected = @()
$script:CpProcBefore = @()
$script:CpSvcBefore = @()
$script:RollbackDir = 'C:\CP-Notes\rollback'
$script:DeletedCsv = 'C:\CP-Notes\deleted-files.csv'

# =====================================================================
# HELPERS
# =====================================================================
function Split-CsvList([object]$Raw) {
    if ($null -eq $Raw) { return @() }
    $items = @()
    foreach ($entry in @($Raw)) {
        if ($null -eq $entry) { continue }
        foreach ($part in ([string]$entry -split '[,;]')) {
            $t = $part.Trim()
            if (-not [string]::IsNullOrWhiteSpace($t)) { $items += $t }
        }
    }
    return @($items | Select-Object -Unique)
}

function Split-PortList([object]$Raw) {
    $out = @()
    $text = (@($Raw) -join ',')
    foreach ($entry in ($text -split '[,;\s]+')) {
        $t = $entry.Trim()
        if ($t -notmatch '^(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$') { continue }
        $start = [int]$Matches[1]
        $end = if ($Matches[2]) { [int]$Matches[2] } else { $start }
        if ($start -lt 1 -or $end -gt 65535 -or $start -gt $end) { continue }
        $proto = if ($Matches[3]) { $Matches[3].ToLowerInvariant() } else { '' }
        $range = if ($Matches[2]) { "$start-$end" } else { "$start" }
        if ($proto) { $out += "$range/$proto" } else { $out += $range }
    }
    return @($out | Select-Object -Unique)
}

function Normalize-Sam([string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $t = $Name.Trim()
    if ($t -match '^[^\\]+\\([^\\]+)$') { $t = $Matches[1] }
    if ($t -match '^([^@]+)@') { $t = $Matches[1] }
    return $t.Trim()
}

# Reads one answer. A pasted block (for example the account list out of the README) has several lines:
# the lines after the first one already wait in the keyboard buffer and are read as well.
function Read-CpLines([string]$Prompt) {
    $got = @("$(Read-Host $Prompt)" -split '\r?\n')
    for ($round = 0; $round -lt 20; $round++) {
        $n = 0
        try {
            while ($n -lt 400) {
                for ($w = 0; $w -lt 6 -and -not [Console]::KeyAvailable; $w++) { Start-Sleep -Milliseconds 50 }
                if (-not [Console]::KeyAvailable) { break }
                $got += "$(Read-Host)"
                $n++
            }
        } catch {}
        # The Enter pressed after a paste must not answer the next question, nor may the rest of a list
        # that a slow clipboard sends in pieces
        if (($round -eq 0 -and $got.Count -le 1) -or ($round -gt 0 -and $n -eq 0)) { break }
        $got += "$(Read-Host '   List received - press Enter to continue')"
    }
    return $got
}

# Turns the answer to an accounts question into two lists. One line is just names with commas. A pasted
# README block may hold headings (Authorized Administrators: / Authorized Users:), bullets, "(you)" and
# password lines.
function ConvertFrom-CpReadme([string[]]$Lines, [string]$Default = 'user') {
    $res = @{ Admins = @(); Users = @(); Pasted = $false }
    $text = @($Lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $res.Pasted = ($text.Count -gt 1)
    $known = @()
    if ($res.Pasted) { try { $known = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) } catch {} }
    $headRx = '(?i)^(?:the\s+)?(?<pre>(?:(?:authori[sz]ed|approved|allowed|standard|regular|normal|non-admin|local|domain|system)\s+)*)(?<kind>administrators?|admins?|users?)(?:\s+(?:accounts?|list))?(?:\s*\([^)]*\))?\s*(?<colon>:)?\s*(?<rest>.*)$'
    $pwRx = '(password|passwd|pass|pw|pwd)'
    $mode = $Default
    foreach ($t in $text) {
        $t = ($t -replace '^(?:[\s*\-+>\u2022\u00b7\u25cf\u25aa]|\d+[.)]\s)+', '').Trim()
        if (-not $t) { continue }
        if ($t -match "(?i)^(account\s+)?$pwRx\s*(is\b|[:=-])") { continue }
        $h = [regex]::Match($t, $headRx)
        $rest = $h.Groups['rest'].Value.Trim()
        if ($h.Success -and ($h.Groups['pre'].Value -or $h.Groups['kind'].Value -like '*s') -and ($h.Groups['colon'].Value -or ($res.Pasted -and -not $rest))) {
            $mode = if ($h.Groups['kind'].Value -like 'admin*') { 'admin' } else { 'user' }
            $t = $rest
            if (-not $t) { continue }
        } elseif ($res.Pasted -and $t -match '^[A-Za-z][^,;:]*:$' -and ($t -match '\s' -or $t -match '(?i)^(services|software|programs|groups|forensics|notes?)\b')) {
            # Another heading (Critical Services: ...): its lines are not accounts
            $mode = 'skip'
            continue
        }
        if ($mode -eq 'skip') { continue }
        $t = $t -replace '\([^)]*\)', ' ' -replace "(?i)[\s,;:-]*\b$pwRx\s*[:=].*$", ''
        foreach ($p in ($t -split '[,;]')) {
            $p = $p.Trim(" `t'`"").TrimEnd(':').Trim()
            if ($res.Pasted -and $p -match '\s' -and $p -notin $known) {
                $words = @($p -split '\s+')
                if ($words.Count -gt 3 -and $words[0] -notin $known) { continue }
                $p = $words[0]
            }
            if (-not $p -or $p -match '(?i)^(none|n/a|username|and|or|the|authori[sz]ed|approved|allowed|following|notes?|list|accounts?)$') { continue }
            if ($mode -eq 'admin') { if ($p -notin $res.Admins) { $res.Admins += $p } }
            elseif ($p -notin $res.Users) { $res.Users += $p }
        }
    }
    if ($res.Pasted) {
        Write-Host "   Understood - administrators: $(if ($res.Admins.Count) { $res.Admins -join ', ' } else { '(none)' })" -ForegroundColor Green
        Write-Host "   Understood - standard users: $(if ($res.Users.Count) { $res.Users -join ', ' } else { '(none)' })" -ForegroundColor Green
    }
    return $res
}

# Shows the installed programs that are not part of Windows and asks which ones the README does not allow.
function Read-CpUnwantedPrograms([string]$Label, [string[]]$KeepList) {
    $skipRx = '(?i)^(Microsoft\b|Windows\b|Update for|Security Update|Hotfix|VMware|Oracle VM|VirtualBox|QEMU|SPICE|Intel|AMD\b|NVIDIA|Realtek|Java Auto Updater|Mozilla Maintenance|Google Update|vs_|vcpp_)|Visual C\+\+|\.NET\b|Redistributable|Language Pack|CyberPatriot|\bCCS\b|Scoring'
    $names = @(Get-ItemProperty @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') -ErrorAction SilentlyContinue |
        Where-Object { "$($_.DisplayName)".Trim() -and "$($_.SystemComponent)" -ne '1' -and -not $_.ParentKeyName -and "$($_.DisplayName)" -notmatch $skipRx } |
        ForEach-Object { "$($_.DisplayName)".Trim() } | Sort-Object -Unique)
    $names = @($names | Where-Object { $pn = $_; @($KeepList | Where-Object { "$_".Trim() -and $pn.IndexOf("$_".Trim(), [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0 } | Select-Object -First 60)
    if ($names.Count -eq 0) { return @() }
    Write-Host "Installed programs that are not part of Windows:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $names.Count; $i++) { Write-Host ("  {0,2}) {1}" -f ($i + 1), $names[$i]) }
    $ans = "$(Read-Host "$Label Numbers of the programs the README does NOT allow (e.g. '2,5-7'; Enter = none. Hacking tools, games and remote-control programs are removed anyway)")"
    $pick = @()
    foreach ($m in [regex]::Matches($ans, '(\d{1,3})(?:\s*-\s*(\d{1,3}))?')) {
        $a = [int]$m.Groups[1].Value
        $b = if ($m.Groups[2].Success) { [int]$m.Groups[2].Value } else { $a }
        for ($i = $a; $i -le $b; $i++) { if ($i -ge 1 -and $i -le $names.Count -and $names[$i - 1] -notin $pick) { $pick += $names[$i - 1] } }
    }
    if ($pick.Count -gt 0) { Write-Host "   Will be removed: $($pick -join '; ')" -ForegroundColor Green }
    return $pick
}

function Merge-List([string[]]$Existing, [string[]]$ToAdd) {
    $res = @()
    foreach ($x in @($Existing) + @($ToAdd)) {
        if (-not [string]::IsNullOrWhiteSpace($x)) { $res += $x.Trim() }
    }
    return @($res | Select-Object -Unique)
}

$script:RunStart = Get-Date
$script:StepIndex = 0
$script:TickActive = $false
$script:TickWidth = 100
$script:InteractiveConsole = $true
try { $script:InteractiveConsole = -not [Console]::IsOutputRedirected } catch {}

if (-not $AuditOnly -and -not $SelfTest -and -not (Test-Path 'C:\CP-Notes')) {
    New-Item -Path 'C:\CP-Notes' -ItemType Directory -Force | Out-Null
}
$LogFile = 'C:\CP-Notes\MegaScript_Desktop.log'
$SummaryFile = 'C:\CP-Notes\MegaScript_Desktop_Summary.txt'
if (-not $AuditOnly -and -not $SelfTest) {
    $runBanner = "`r`n===== Desktop MegaScript Run Started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') (User: $current) ====="
    Add-Content -Path $LogFile -Value $runBanner -ErrorAction SilentlyContinue
    Add-Content -Path $SummaryFile -Value $runBanner -ErrorAction SilentlyContinue
}

function Get-ConsoleWidth {
    try {
        $w = $Host.UI.RawUI.WindowSize.Width
        if ($w -gt 20) { return ($w - 1) }
    } catch {}
    return 100
}

function Section([string]$t) {
    $script:StepIndex++
    $elapsedText = '{0:hh\:mm\:ss}' -f ((Get-Date) - $script:RunStart)
    Write-Host "`n=== [Step $($script:StepIndex)] $t === (elapsed $elapsedText)" -ForegroundColor Cyan
    if (-not $script:SkipRunLogs) {
        try { "$((Get-Date).ToString('T')) [STEP $($script:StepIndex)] $t" | Out-File $LogFile -Append -ErrorAction SilentlyContinue } catch {}
    }
}

function Show-Tick([string]$t) {
    if ($script:InteractiveConsole) {
        $width = Get-ConsoleWidth
        $script:TickWidth = $width
        $display = if ($t.Length -gt ($width - 5)) { $t.Substring(0, $width - 8) + '...' } else { $t }
        $line = "[~] $display"
        Write-Host ("`r" + $line.PadRight($width)) -NoNewline -ForegroundColor DarkCyan
        $script:TickActive = $true
    } else {
        Write-Host "[~] $t" -ForegroundColor DarkCyan
    }
}

function Clear-Tick {
    if ($script:TickActive) {
        Write-Host ("`r" + (' ' * $script:TickWidth) + "`r") -NoNewline
        $script:TickActive = $false
    }
}

function Invoke-Busy {
    param(
        [Parameter(Mandatory = $true)][string]$Activity,
        [Parameter(Mandatory = $true)][scriptblock]$JobAction,
        [object[]]$ArgumentList = @()
    )
    $job = $null
    try {
        $job = Start-Job -ScriptBlock $JobAction -ArgumentList $ArgumentList -ErrorAction Stop
    } catch {
        Show-Tick "$Activity ..."
        try { & $JobAction @ArgumentList } finally { Clear-Tick }
        return
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $frames = @('|', '/', '-', '\')
    $i = 0
    try {
        while ($job.State -eq 'NotStarted' -or $job.State -eq 'Running') {
            if ($script:InteractiveConsole) {
                Show-Tick ("{0} {1}  ({2}s elapsed)" -f $Activity, $frames[$i % 4], [int]$sw.Elapsed.TotalSeconds)
            } elseif ($i -eq 0) {
                Show-Tick "$Activity ..."
            }
            Start-Sleep -Milliseconds 400
            $i++
        }
        Clear-Tick
        $result = @(Receive-Job -Job $job -ErrorAction SilentlyContinue)
        $jobErrors = @($job.ChildJobs | ForEach-Object { $_.Error } | Where-Object { $_ })
        $reason = if ($job.ChildJobs.Count -gt 0) { $job.ChildJobs[0].JobStateInfo.Reason } else { $null }
        if ($job.State -eq 'Failed' -or $jobErrors.Count -gt 0) {
            if ($jobErrors.Count -gt 0) { throw $jobErrors[0].ToString() }
            elseif ($reason) { throw $reason.Message }
            else { throw 'Background operation failed' }
        }
        return $result
    } finally {
        $sw.Stop()
        Clear-Tick
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Info([string]$t) {
    Write-Host "[+] $t" -ForegroundColor Green
    if (-not $script:SkipRunLogs) {
        try {
            "$((Get-Date).ToString('T')) [INFO] $t" | Out-File $LogFile -Append -ErrorAction SilentlyContinue
            "$((Get-Date).ToString('T')) [SCORE-LOG] $t" | Out-File $SummaryFile -Append -ErrorAction SilentlyContinue
        } catch {}
    }
}

function Warn([string]$t) {
    Write-Host "[!] $t" -ForegroundColor Yellow
    if (-not $script:SkipRunLogs) {
        try { "$((Get-Date).ToString('T')) [WARN] $t" | Out-File $LogFile -Append -ErrorAction SilentlyContinue } catch {}
    }
}

function Confirm-Prompt([string]$msg, [bool]$DefaultYes = $true) {
    if ($SelfTest -or $AuditOnly) { return $false }
    if ($script:FAST_MODE) { return $true }
    $suffix = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $r = Read-Host "$msg $suffix"
    if ([string]::IsNullOrWhiteSpace($r)) { return $DefaultYes }
    return ($r.Trim() -match '^(y|yes)$')
}

function Set-RegProperty {
    param(
        [string]$Path,
        [string]$Name,
        [object]$Value,
        [string]$Type = 'DWord'
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        Info "$Path\$Name = $Value"
    } catch {
        Warn "Failed setting $Path\$Name : $($_.Exception.Message)"
    }
}

function Set-RegMultiEmpty {
    param([string]$RegPath, [string]$Name)
    try {
        if (-not (Test-Path -LiteralPath $RegPath)) { New-Item -Path $RegPath -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -Path $RegPath -Name $Name -Value ([string[]]@()) -PropertyType MultiString -Force -ErrorAction Stop | Out-Null
        Info "$RegPath\$Name = (blank)"
    } catch {
        Warn "Failed MultiEmpty $RegPath\$Name : $($_.Exception.Message)"
    }
}

function Get-Levenshtein {
    param([string]$A, [string]$B)
    $a1 = $A.ToLowerInvariant(); $b1 = $B.ToLowerInvariant()
    if ($a1 -eq $b1) { return 0 }
    if ($a1.Length -eq 0) { return $b1.Length }
    if ($b1.Length -eq 0) { return $a1.Length }
    $prev = New-Object 'int[]' ($b1.Length + 1)
    $cur = New-Object 'int[]' ($b1.Length + 1)
    for ($j = 0; $j -le $b1.Length; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $a1.Length; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $b1.Length; $j++) {
            $cost = if ($a1[$i - 1] -eq $b1[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($cur[$j - 1] + 1, $prev[$j] + 1), $prev[$j - 1] + $cost)
        }
        $t = $prev; $prev = $cur; $cur = $t
    }
    return $prev[$b1.Length]
}

function Test-PasswordStrength {
    param([securestring]$Secure, [int]$MinLength = 14, [string[]]$Names = @())
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $problems = @()
    if ($plain.Length -lt $MinLength) { $problems += "shorter than $MinLength characters" }
    $classes = 0
    if ($plain -cmatch '[a-z]') { $classes++ }
    if ($plain -cmatch '[A-Z]') { $classes++ }
    if ($plain -cmatch '[0-9]') { $classes++ }
    if ($plain -cmatch '[^A-Za-z0-9]') { $classes++ }
    if ($classes -lt 3) { $problems += "needs at least 3 character classes (upper/lower/digit/symbol; has $classes)" }
    foreach ($n in $Names) {
        if ($n -and $n.Length -ge 3 -and $plain -match [regex]::Escape($n)) {
            $problems += "contains account name '$n'"
            break
        }
    }
    $plain = $null
    return $problems
}

function Set-LocalPasswordChecked {
    param([string]$User, [securestring]$Secure)
    try {
        Set-LocalUser -Name $User -Password $Secure -ErrorAction Stop
        Info "Set password for local account $User"
        return $true
    } catch {
        Warn "Could not set password for local account $User : $($_.Exception.Message)"
        return $false
    }
}

# Random per-user passwords (used when no README password is typed). Each one is written to
# C:\CP-Notes\generated-passwords.txt (Administrators only) BEFORE it is applied, so none is lost.
$script:CpPwFile = 'C:\CP-Notes\generated-passwords.txt'
$script:CpRandomPasswords = $false
$script:CpAppUpdatesBg = $false
$script:TypoEntries = @()
$script:CpCreatedUsers = @()
function New-CpRandomPassword([int]$Length = 20) {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+=?@_-')
    $all = -join $sets
    $bytes = New-Object byte[] ($Length + 8)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $chars = New-Object 'System.Collections.Generic.List[char]'
    for ($i = 0; $i -lt 4; $i++) { $set = $sets[$i]; $chars.Add($set[[int]$bytes[$i] % $set.Length]) }
    for ($i = 4; $i -lt $Length; $i++) { $chars.Add($all[[int]$bytes[$i] % $all.Length]) }
    return (-join ($chars | Sort-Object { Get-Random }))
}

function Save-CpRandomPassword([string]$User, [string]$Plain) {
    try {
        $pwDir = Split-Path -Parent $script:CpPwFile
        if (-not (Test-Path -LiteralPath $pwDir)) { New-Item -ItemType Directory -Path $pwDir -Force -ErrorAction Stop | Out-Null }
        if ((Get-Item -LiteralPath $pwDir -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'The password directory is a link.'
        }
        if (-not (Test-Path -LiteralPath $script:CpPwFile)) {
            New-Item -ItemType File -Path $script:CpPwFile -ErrorAction Stop | Out-Null
        }
        $file = Get-Item -LiteralPath $script:CpPwFile -Force -ErrorAction Stop
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe password file.' }
        # Apply the Administrators and SYSTEM ACL before writing any secret.
        $acl = Get-Acl -LiteralPath $script:CpPwFile -ErrorAction Stop
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)')
        Set-Acl -LiteralPath $script:CpPwFile -AclObject $acl -ErrorAction Stop
        Add-Content -LiteralPath $script:CpPwFile -Value ("{0}  {1}  {2}" -f (Get-Date -Format 's'), $User, $Plain) -Encoding ASCII -ErrorAction Stop
        return $true
    } catch {
        Warn "Could not record a new password for $User (left unchanged): $($_.Exception.Message)"
        return $false
    }
}

function Get-CpAutoLogonUser {
    try {
        $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
        if ("$($wl.AutoAdminLogon)" -eq '1' -and $wl.DefaultUserName) { return ([string]$wl.DefaultUserName).Split('\')[-1] }
    } catch {}
    return ''
}

function Invoke-UserHives {
    param([scriptblock]$Action, [switch]$IncludeDefault)
    $profileRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    if (-not (Test-Path $profileRoot)) { return }
    $targets = @()
    foreach ($prof in @(Get-ChildItem $profileRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-' })) {
        $pPath = (Get-ItemProperty -LiteralPath $prof.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
        if ($pPath) { $targets += [pscustomobject]@{ Name = $prof.PSChildName; Dat = (Join-Path $pPath 'NTUSER.DAT') } }
    }
    if ($IncludeDefault) { $targets += [pscustomobject]@{ Name = 'CP_DEFAULT'; Dat = "$env:SystemDrive\Users\Default\NTUSER.DAT" } }
    foreach ($t in $targets) {
        $sid = $t.Name
        $loadedPath = "Registry::HKEY_USERS\$sid"
        if (Test-Path $loadedPath) {
            try { & $Action $loadedPath $sid } catch { Warn "User hive action failed on loaded SID ${sid}: $($_.Exception.Message)" }
            continue
        }
        if (-not (Test-Path -LiteralPath $t.Dat)) { continue }
        $tempMount = "CP_HIVE_$($sid.Split('-')[-1])"
        & reg.exe load "HKU\$tempMount" "$($t.Dat)" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            try {
                & $Action "Registry::HKEY_USERS\$tempMount" $sid
            } catch {
                Warn "Offline hive action failed for ${sid}: $($_.Exception.Message)"
            } finally {
                [gc]::Collect(); [gc]::WaitForPendingFinalizers()
                Start-Sleep -Milliseconds 150
                & reg.exe unload "HKU\$tempMount" 2>&1 | Out-Null
            }
        }
    }
}

function Get-FilesFast {
    param([string]$Root, [string]$SkipDirRegex = '', [scriptblock]$OnFile)
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            foreach ($f in [System.IO.Directory]::EnumerateFiles($dir)) {
                if ($OnFile) {
                    try { $null = & $OnFile $f } catch { $script:SweepErrors++ }
                } else { $f }
            }
        } catch {}
        try {
            foreach ($d in [System.IO.Directory]::EnumerateDirectories($dir)) {
                if ($SkipDirRegex -and ($d -match $SkipDirRegex)) { continue }
                try { if ([System.IO.File]::GetAttributes($d) -band [System.IO.FileAttributes]::ReparsePoint) { continue } } catch { continue }
                $stack.Push($d)
            }
        } catch {}
    }
}

function Remove-FileLogged {
    param([string]$Path, [string]$Reason)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $hash = ''
        if ($item.Length -lt 200MB) { try { $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {} }
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        $line = '"{0}","{1}","{2}","{3}","{4}"' -f (Get-Date -Format 's'), ($Path -replace '"', '""'), $item.Length, $hash, $Reason
        try { Add-Content -Path $script:DeletedCsv -Value $line -ErrorAction SilentlyContinue } catch {}
        Info "Deleted ($Reason): $Path"
        return $true
    } catch {
        Warn "Could not delete $Path : $($_.Exception.Message)"
        return $false
    }
}

function Add-PortAllowRule {
    param([string]$Spec)
    if ($Spec -match '^(\d{1,5}(?:-\d{1,5})?)(?:/(tcp|udp))?$') {
        $port = $Matches[1]
        $proto = if ($Matches[2]) { $Matches[2].ToUpper() } else { 'TCP' }
        $ruleName = "CP-Allow-$proto-$port"
        # This script owns the CP-Allow-* namespace; rebuild stale or disabled entries.
        & netsh.exe advfirewall firewall delete rule name="$ruleName" 2>&1 | Out-Null
        & netsh.exe advfirewall firewall add rule name="$ruleName" dir=in action=allow protocol=$proto localport=$port 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Info "Created inbound allow rule for README port $proto/$port" }
    } else {
        Warn "Skipping invalid port entry '$Spec' (use 443, 53/udp or 8000-8010)"
    }
}

function Test-AllowedPortFilter {
    param([object[]]$AllowedSpecs, [string]$LocalPort, [object]$Protocol)
    $protoText = [string]$Protocol
    if ($protoText -match '^(6|TCP)$') { $protoText = 'TCP' }
    elseif ($protoText -match '^(17|UDP)$') { $protoText = 'UDP' }
    else { return $false }
    if ($LocalPort -notmatch '^(\d{1,5})(?:-(\d{1,5}))?$') { return $false }
    $localStart = [int]$Matches[1]
    $localEnd = if ($Matches[2]) { [int]$Matches[2] } else { $localStart }
    foreach ($spec in $AllowedSpecs) {
        if ([string]$spec -notmatch '^(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$') { continue }
        $allowStart = [int]$Matches[1]
        $allowEnd = if ($Matches[2]) { [int]$Matches[2] } else { $allowStart }
        $allowProto = if ($Matches[3]) { $Matches[3].ToUpperInvariant() } else { 'TCP' }
        if ($allowProto -eq $protoText -and $allowStart -le $localStart -and $allowEnd -ge $localEnd) { return $true }
    }
    return $false
}

function Test-ExactAllowedPortFilter {
    param([object[]]$AllowedSpecs, [string]$LocalPort, [object]$Protocol)
    $portText = [string]$Protocol
    if ($portText -match '^(6|TCP)$') { $portText = 'TCP' }
    elseif ($portText -match '^(17|UDP)$') { $portText = 'UDP' }
    else { return $false }
    foreach ($spec in $AllowedSpecs) {
        if ([string]$spec -notmatch '^(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$') { continue }
        $start = [int]$Matches[1]
        $end = if ($Matches[2]) { [int]$Matches[2] } else { $start }
        $allowedProtocol = if ($Matches[3]) { $Matches[3].ToUpperInvariant() } else { 'TCP' }
        if ($start -eq [int]$LocalPort -and $end -eq [int]$LocalPort -and $allowedProtocol -eq $portText) { return $true }
    }
    return $false
}

function Test-AllowedPortRule {
    param([string]$Spec)
    if ($Spec -notmatch '^(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$') { return $false }
    $port = if ($Matches[2]) { "$($Matches[1])-$($Matches[2])" } else { $Matches[1] }
    $proto = if ($Matches[3]) { $Matches[3].ToUpperInvariant() } else { 'TCP' }
    $ruleName = "CP-Allow-$proto-$port"
    foreach ($rule in @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' -and "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })) {
        foreach ($filter in @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue)) {
            if (Test-AllowedPortFilter -AllowedSpecs @($Spec) -LocalPort ([string]$filter.LocalPort) -Protocol $filter.Protocol) { return $true }
        }
    }
    return $false
}

function Get-RequiredServiceCandidates {
    param([string]$Name)
    switch -Regex ($Name.Trim()) {
        '^(DNS|DNS Server|DNS Service|Domain Name System)$' { return @('DNS') }
        '^(DHCP|DHCPServer|DHCP Server|Dynamic Host Configuration Protocol)$' { return @('DHCPServer') }
        '^(IIS|IIS Web Server|Internet Information Services|World Wide Web Publishing Service|W3SVC)$' { return @('W3SVC') }
        '^(Web|WebServer|Web Server|HTTP|HTTP Server|WWW)$' {
            $webServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -match '^(W3SVC|Apache.*|httpd|nginx|caddy|lighttpd)$' -or
                $_.DisplayName -match '(?i)World Wide Web Publishing|Apache HTTP Server|nginx|Caddy|lighttpd'
            } | ForEach-Object { $_.Name })
            if ($webServices.Count -gt 0) { return @($webServices | Select-Object -Unique) }
            return @('W3SVC')
        }
        '^(IIS FTP|Microsoft FTP (Service|Server)|FTPSVC|MSFTPSVC)$' { return @('FTPSVC', 'MSFTPSVC') }
        '^(FTP|FTP Server|File Transfer Protocol)$' {
            $ftpServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -match '(?i)ftp' -or $_.DisplayName -match '(?i)FTP Server|File Transfer Protocol|FileZilla Server|Cerberus FTP|CrushFTP|Serv-U|Core FTP|Wing FTP'
            } | ForEach-Object { $_.Name })
            if ($ftpServices.Count -gt 0) { return @($ftpServices | Select-Object -Unique) }
            return @('FTPSVC', 'MSFTPSVC')
        }
        '^(SSH|OpenSSH|sshd)$' { return @('sshd') }
        '^(RDP|Remote Desktop|Remote Desktop Protocol|Remote Desktop Services|RDS|Terminal Services|TermService)$' { return @('TermService') }
        '^(SMB|SMB Server|SMB Sharing|Samba|LanmanServer|Server|File and Printer Sharing|File Sharing|Windows File Sharing|File Shares|Shares|Sharing)$' { return @('LanmanServer') }
        '^(SNMP|SNMP Service|Simple Network Management Protocol)$' { return @('SNMP', 'SNMPTRAP') }
        '^(Print Spooler|Printer|Printers|Printing|Print|Print Server|Spooler)$' { return @('Spooler') }
        '^(WinRM|Windows Remote Management|WS-Management)$' { return @('WinRM') }
        '^(Remote Registry|RemoteRegistry)$' { return @('RemoteRegistry') }
        '^(Windows Event Log|Event Log|EventLog)$' { return @('EventLog') }
        '^(Windows Defender|Microsoft Defender|Defender Antivirus|WinDefend)$' { return @('WinDefend') }
        '^(Windows Time|Time Service|W32Time)$' { return @('W32Time') }
        '^(Windows Update|Update Service|wuauserv)$' { return @('wuauserv') }
        '^(DNS Client|Dnscache)$' { return @('Dnscache') }
        '^(Telnet|Telnet Server|TlntSvr)$' { return @('TlntSvr') }
        '^(NFS|NFS Server|Network File System|NfsService|NfsClnt)$' { return @('NfsService', 'NfsClnt') }
        '^(RIP|RIP Listener|RIPListener)$' { return @('RIPListener') }
        '^(AD LDS|ADLDS|ADAM|Active Directory Lightweight Directory Services)$' {
            return @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^ADAM_' -or $_.DisplayName -match '(?i)Active Directory Lightweight Directory Services' } | ForEach-Object { $_.Name })
        }
        '^(Certificate Services|ADCS|Active Directory Certificate Services|CertSvc)$' { return @('CertSvc') }
        '^(DFS|DFS Namespaces|DFSN|DFS Replication|DFSR)$' { return @('Dfs', 'DFSR') }
        '^(BranchCache|PeerDistSvc)$' { return @('PeerDistSvc') }
        '^(WSUS|Windows Server Update Services)$' { return @('WsusService') }
        '^(WDS|Windows Deployment Services)$' { return @('WDSServer') }
        '^(RRAS|Remote Access|Routing and Remote Access)$' { return @('RemoteAccess', 'RasMan', 'RasAuto') }
        '^(Hyper-V|HyperV|Virtual Machine Management)$' { return @('vmms', 'vmcompute') }
        '^(NPS|RADIUS|Network Policy Server)$' { return @('IAS') }
        '^(MSMQ|Message Queuing|Microsoft Message Queuing)$' { return @('MSMQ') }
        '^(WebDAV|Web-DAV-Publishing|WebDAV Publishing)$' { return @('W3SVC') }
        '^(Web Client)$' { return @('WebClient') }
        '^(OpenVPN|OpenVPN Server)$' { return @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^OpenVPNService' -or $_.DisplayName -match '(?i)OpenVPN' } | ForEach-Object { $_.Name }) }
        '^(WireGuard|WireGuard VPN)$' { return @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(WireGuardManager|WireGuardTunnel\$)' -or $_.DisplayName -match '(?i)WireGuard' } | ForEach-Object { $_.Name }) }
        '^(MySQL|MySQL Server|MariaDB|mysqld)$' {
            $dbServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MySQL|MariaDB|mysqld)' -or $_.DisplayName -match '(?i)MySQL|MariaDB' } | ForEach-Object { $_.Name })
            if ($dbServices.Count -gt 0) { return $dbServices }
            return @('MySQL', 'MariaDB')
        }
        '^(Redis|Redis Server|redis-server)$' { return @('Redis', 'redis-server') }
        '^(MongoDB|Mongo|mongod)$' { return @('MongoDB', 'mongod') }
        '^(Elasticsearch|Elastic Search)$' { return @('elasticsearch-service-x64', 'Elasticsearch') }
        '^(Memcached|Memcache)$' { return @('memcached') }
        '^(SMTP|Mail Server|Simple Mail Transfer Protocol)$' { return @('SMTPSVC', 'MSExchangeTransport') }
        '^(LDAP|Directory Service|Active Directory|AD DS|Active Directory Domain Services|Domain Controller)$' { return @('NTDS') }
        '^(NFS|NFS Server|Network File System)$' { return @('NfsService') }
        '^(SQL Server|Microsoft SQL Server|MSSQL|MSSQLSERVER|SQL Database Engine)$' {
            $sqlServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MSSQLSERVER|MSSQL\$.*)$' -or $_.DisplayName -match '(?i)^SQL Server( \(.*\))?$' } | ForEach-Object { $_.Name })
            if ($sqlServices.Count -gt 0) { return $sqlServices }
            return @('MSSQLSERVER')
        }
        '^(PostgreSQL|Postgres|PostgreSQL Server)$' {
            $pgServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^postgresql' -or $_.DisplayName -match '(?i)postgres' } | ForEach-Object { $_.Name })
            if ($pgServices.Count -gt 0) { return $pgServices }
            return @('postgresql-x64-16', 'postgresql-x64-15', 'postgresql-x64-14', 'postgresql-x64-13')
        }
        '^(Oracle|Oracle Database|Oracle Listener)$' { return @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(OracleService|Oracle.*TNSListener)' -or $_.DisplayName -match '(?i)Oracle.*(Service|Listener)' } | ForEach-Object { $_.Name }) }
        '^(Tomcat|Apache Tomcat)$' { return @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Tomcat' -or $_.DisplayName -match '(?i)Apache Tomcat' } | ForEach-Object { $_.Name }) }
        '^(RabbitMQ|Rabbit MQ)$' { return @('RabbitMQ') }
        '^(Kafka|Apache Kafka)$' { return @('kafka') }
        '^(Cassandra|Apache Cassandra)$' { return @('Cassandra') }
        '^(InfluxDB|Influx Database)$' { return @('InfluxDB') }
        '^(Couchbase|Couchbase Server)$' { return @('CouchbaseServer') }
        default { return @($Name.Trim()) }
    }
}

function Expand-RequiredServiceList {
    param([object[]]$Names)
    $expanded = @()
    foreach ($name in $Names) {
        if ([string]::IsNullOrWhiteSpace([string]$name)) { continue }
        $requested = ([string]$name).Trim()
        $expanded += $requested
        $candidates = @(Get-RequiredServiceCandidates $requested)
        $expanded += $candidates
        $allServices = @(Get-Service -ErrorAction SilentlyContinue)
        $resolved = @($allServices | Where-Object { $_.Name -eq $requested -or $_.DisplayName -eq $requested })
        foreach ($svc in $resolved) { if ($svc.Name) { $expanded += [string]$svc.Name } }
        foreach ($candidate in $candidates) {
            foreach ($svc in @($allServices | Where-Object { $_.Name -eq $candidate -or $_.DisplayName -eq $candidate })) {
                if ($svc.Name) { $expanded += [string]$svc.Name }
            }
        }
    }
    return @($expanded | Select-Object -Unique)
}

function Test-RequiredServiceInstalled {
    param([string]$Name)
    $allServices = @(Get-Service -ErrorAction SilentlyContinue)
    foreach ($candidate in (Get-RequiredServiceCandidates $Name)) {
        if ($allServices | Where-Object { $_.Name -eq $candidate -or $_.DisplayName -eq $candidate }) { return $true }
    }
    return $false
}

function Start-RequiredServiceSet {
    $allServices = @(Get-Service -ErrorAction SilentlyContinue)
    foreach ($requiredName in $KeepServices) {
        $requiredCandidates = @(Get-RequiredServiceCandidates $requiredName)
        $resolvedServices = @()
        foreach ($candidate in $requiredCandidates) {
            $resolvedServices += @($allServices | Where-Object { $_.Name -eq $candidate -or $_.DisplayName -eq $candidate })
        }
        foreach ($svc in @($resolvedServices | Sort-Object Name -Unique)) {
            if ($svc.Status -eq 'Running') { continue }
            try {
                $serviceConfig = Get-CimInstance Win32_Service -Filter "Name='$($svc.Name)'" -ErrorAction SilentlyContinue
                if ($serviceConfig -and $serviceConfig.StartMode -eq 'Disabled') { Set-Service -Name $svc.Name -StartupType Manual -ErrorAction Stop }
                Start-Service -Name $svc.Name -ErrorAction Stop
                Info "Started README-required service '$requiredName' via $($svc.Name)"
            } catch { Warn "Could not start README-required service '$requiredName' ($($svc.Name)): $($_.Exception.Message)" }
        }
    }
}

function Test-RequiredServiceRunning {
    param([string]$Name)
    $allServices = @(Get-Service -ErrorAction SilentlyContinue)
    $services = @()
    foreach ($candidate in (Get-RequiredServiceCandidates $Name)) {
        $services += @($allServices | Where-Object { $_.Name -eq $candidate -or $_.DisplayName -eq $candidate })
    }
    $running = @($services | Where-Object { $_.Status -eq 'Running' }).Count -gt 0
    return [bool]$running
}

function Test-RequiredSoftwarePresent {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if (Test-RequiredServiceInstalled $Name) { return $true }
    if (Get-Command -Name $Name.Trim() -ErrorAction SilentlyContinue) { return $true }
    $needles = @($Name.Trim())
    switch -Regex ($Name.Trim()) {
        '^(7zip|7-zip)$' { $needles = @('7-Zip'); break }
        '^(chrome|google chrome)$' { $needles = @('Google Chrome'); break }
        '^(firefox)$' { $needles = @('Mozilla Firefox'); break }
        '^(edge|microsoft edge)$' { $needles = @('Microsoft Edge'); break }
        '^(vlc)$' { $needles = @('VLC media player', 'VideoLAN VLC'); break }
        '^(notepad\+\+)$' { $needles = @('Notepad\+\+'); break }
    }
    $installed = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })
    $appxPackages = @()
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) { $appxPackages = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue) }
    foreach ($needle in $needles) {
        $pattern = [regex]::Escape($needle)
        if ($installed | Where-Object { [string]$_.DisplayName -match $pattern }) { return $true }
        if ($appxPackages | Where-Object { [string]$_.Name -match $pattern -or [string]$_.PackageFullName -match $pattern }) { return $true }
    }
    return $false
}

function Repair-ShareExposure {
    param([string]$ShareName)
    $sh = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if (-not $sh) { return }
    foreach ($ace in @(Get-SmbShareAccess -Name $ShareName -ErrorAction SilentlyContinue)) {
        if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
        $who = [string]$ace.AccountName
        $right = [string]$ace.AccessRight
        $open = ($who -match '(?i)^(Everyone|ANONYMOUS LOGON|Guests|.*\\Guests)$')
        $broad = ($who -match '(?i)^(NT AUTHORITY\\Authenticated Users|BUILTIN\\Users)$')
        $newRight = $null
        if ($open -and ($right -eq 'Full' -or $right -eq 'Change')) { $newRight = 'Read' }
        elseif ($broad -and $right -eq 'Full') { $newRight = 'Change' }
        if ($newRight) {
            try {
                Revoke-SmbShareAccess -Name $ShareName -AccountName $who -Force -ErrorAction Stop | Out-Null
                Grant-SmbShareAccess -Name $ShareName -AccountName $who -AccessRight $newRight -Force -ErrorAction Stop | Out-Null
                Info "Share '$ShareName': $who $right -> $newRight"
            } catch { Warn "Share '$ShareName': could not change $who : $($_.Exception.Message)" }
        }
    }
    $path = $sh.Path
    if (-not $path -or -not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) { return }
    if ($path -match '^[A-Za-z]:\\?$') { Warn "Share '$ShareName' exposes a whole drive root ($path)"; return }
    try {
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $changed = $false
        foreach ($rule in @($acl.Access)) {
            if ("$($rule.AccessControlType)" -ne 'Allow' -or $rule.IsInherited) { continue }
            if ("$($rule.IdentityReference)" -notmatch '(?i)^(Everyone|NT AUTHORITY\\ANONYMOUS LOGON)$') { continue }
            if ("$($rule.FileSystemRights)" -notmatch 'FullControl|Modify|Write|CreateFiles|AppendData|Delete|ChangePermissions|TakeOwnership') { continue }
            if (-not $changed) {
                try { New-Item -Path $script:RollbackDir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null } catch {}
                & icacls.exe $path /save (Join-Path $script:RollbackDir ("acl-$ShareName.txt")) /c /q 2>&1 | Out-Null
            }
            $null = $acl.RemoveAccessRule($rule)
            $ro = New-Object System.Security.AccessControl.FileSystemAccessRule($rule.IdentityReference, 'ReadAndExecute', $rule.InheritanceFlags, $rule.PropagationFlags, 'Allow')
            $acl.AddAccessRule($ro)
            $changed = $true
        }
        if ($changed) { Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop; Info "NTFS $path : Everyone write access reduced to ReadAndExecute (old ACL saved in rollback folder)" }
    } catch { Warn "Could not adjust NTFS permissions on $path : $($_.Exception.Message)" }
}

function Remove-ProhibitedSoftware {
    param([string[]]$ExtraList = @(), [string[]]$KeepList = @())

    $defaultBad = @(
        # hacking, sniffing and password tools
        'Wireshark', 'TShark', 'Npcap', 'WinPcap', 'USBPcap', 'Nmap', 'Zenmap', 'Ncat', 'Netcat', 'Angry IP Scanner', 'Advanced IP Scanner', 'Advanced Port Scanner',
        'SoftPerfect Network Scanner', 'SuperScan', 'Colasoft', 'NetStumbler', 'inSSIDer', 'Aircrack', 'Ettercap', 'Kismet', 'Bettercap', 'Nikto', 'Sqlmap',
        'Burp Suite', 'OWASP ZAP', 'Fiddler', 'Acunetix', 'Maltego', 'Metasploit', 'Armitage', 'BloodHound', 'SharpHound', 'CrackMapExec', ('Mimi' + 'katz'),
        'Cain', 'Abel', 'Ophcrack', 'L0phtCrack', 'John the Ripper', 'Hashcat', 'Hydra', 'Medusa', 'Brutus', 'PWDump', 'RainbowCrack', 'Elcomsoft', 'Passware', 'PassFab',
        'Low Orbit Ion Cannon', 'High Orbit Ion Cannon', 'LOIC', 'HOIC', 'Process Hacker', 'Cheat Engine', 'ArtMoney',
        # remote control
        'TeamViewer', 'AnyDesk', 'TightVNC', 'UltraVNC', 'RealVNC', 'TigerVNC', 'VNC Server', 'VNC Viewer', 'Radmin', 'Ammyy', 'LogMeIn', 'Hamachi', 'GoToMyPC',
        'Supremo', 'RustDesk', 'Splashtop', 'Dameware', 'ScreenConnect', 'ConnectWise Control', 'NoMachine', 'Remote Utilities', 'Chrome Remote Desktop', 'Parsec',
        'DWService', 'MeshAgent', 'Mesh Agent', 'MeshCentral', 'SimpleHelp', 'NetSupport', 'UltraViewer', 'AeroAdmin', 'Zoho Assist', 'Ngrok',
        # anonymizers / VPN
        'Tor Browser', 'Psiphon', 'Ultrasurf', 'Hotspot Shield', 'Freegate', 'Hola VPN', 'Windscribe', 'CyberGhost', 'TunnelBear',
        # peer-to-peer
        'uTorrent', 'Torrent', 'BitTorrent', 'qBittorrent', 'WebTorrent', 'BitComet', 'BitLord', 'BiglyBT', 'Tixati', 'Tribler', 'Vuze', 'FrostWire', 'LimeWire',
        'Deluge', 'Transmission', 'eMule', 'Shareaza', 'Ares', 'Kazaa', 'Soulseek', 'SoulseekQt', 'DC++', 'Popcorn Time',
        # games and media
        'Kodi', 'Plex', 'Spotify', 'iTunes', 'Steam', 'Epic Games', 'Battle.net', 'GOG Galaxy', 'Ubisoft Connect', 'Uplay', 'Minecraft', 'Roblox', 'League of Legends',
        'Riot Client', 'Riot Vanguard', 'Valorant', 'Aisleriot', 'Minesweeper', 'Solitaire', 'FreeCell', 'Mahjong', 'Pinball', 'Chess Titans', 'Purble Place',
        'Windows 7 Games', 'Freeciv', 'Wesnoth', 'SuperTux', 'SuperTuxKart', 'TuxRacer', 'Minetest', 'Luanti', 'OpenTTD', 'GooseDesktop',
        # miners, spyware and PUPs
        'NiceHash', 'XMRig', 'MinerGate', 'Honeyminer', 'Cudo Miner', 'Kryptex', 'Keylogger', 'Kidlogger', 'Spyrix', 'Refog', 'Ardamax', 'SpyAgent', 'Hoverwatch',
        'CCleaner', 'WebCompanion', 'Web Companion', 'Lavasoft', 'Driver Booster', 'IObit', 'Advanced SystemCare', 'BonziBUDDY', 'Ask Toolbar', 'MyWebSearch',
        'Mindspark', 'Search Protect', 'Segurazo', 'ByteFence', 'Reimage', 'Restoro', 'Wave Browser', 'OneLaunch', 'WebDiscover', 'DriverPack', 'SlimCleaner',
        'MyCleanPC', 'SpeedUpMyPC',
        # servers that do not belong on a workstation
        'FileZilla Server', 'Tftpd32', 'Tftpd64', 'OpenTFTPServer', 'SolarWinds TFTP', 'Serv-U', 'Xlight FTP', 'Cerberus FTP', 'Wing FTP', 'Core FTP Server'
    )
    $neverRemove = @('CyberPatriot', 'CCS', 'Microsoft Edge', 'Microsoft Defender', 'Windows Security', 'VMware', 'VirtualBox', 'Hyper-V', 'PowerShell', 'Windows Terminal', 'Visual C\+\+', '\.NET')
    # Built-in names match whole words only (so "Abel" cannot hit "Label"); README extras match anywhere in the name.
    $targets = @()
    foreach ($b in @($defaultBad | Select-Object -Unique)) { $targets += ('(?<![a-z0-9])' + [regex]::Escape($b) + '(?![a-z0-9])') }
    foreach ($b in @($ExtraList | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) { $targets += [regex]::Escape($b.Trim()) }

    $uninstRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($entry in @(Get-ItemProperty $uninstRoots -ErrorAction SilentlyContinue)) {
        $dn = [string]$entry.DisplayName
        if ([string]::IsNullOrWhiteSpace($dn)) { continue }
        $safeProtected = $false
        foreach ($nr in $neverRemove) { if ($dn -match $nr) { $safeProtected = $true; break } }
        if ($safeProtected) { continue }
        $keepHit = $false
        foreach ($k in $KeepList) { if ($k -and $dn -match [regex]::Escape($k)) { $keepHit = $true; break } }
        if ($keepHit) { continue }

        $matchedBad = $false
        foreach ($bad in $targets) { if ($dn -match $bad) { $matchedBad = $true; break } }
        if (-not $matchedBad) { continue }

        $uninst = [string]$entry.QuietUninstallString
        if ([string]::IsNullOrWhiteSpace($uninst)) { $uninst = [string]$entry.UninstallString }
        if ([string]::IsNullOrWhiteSpace($uninst)) { Warn "Prohibited app detected without uninstaller: $dn"; continue }

        # Every uninstaller gets 90 seconds; one that waits for input is stopped so the run never hangs.
        try {
            $proc = $null
            if ($uninst -match '(?i)MsiExec(\.exe)?\s*/[IX]\s*(\{[A-Z0-9\-]+\})') {
                $proc = Start-Process 'msiexec.exe' -ArgumentList "/x $($Matches[2]) /qn /norestart" -PassThru -WindowStyle Hidden -ErrorAction Stop
            } else {
                $exe = $null; $uargs = ''
                if ($uninst -match '^\s*"([^"]+)"(.*)$') { $exe = $Matches[1]; $uargs = $Matches[2].Trim() }
                elseif (Test-Path -LiteralPath $uninst.Trim()) { $exe = $uninst.Trim() }
                elseif ($uninst -match '^\s*(\S+\.exe)\s*(.*)$') { $exe = $Matches[1]; $uargs = $Matches[2].Trim() }
                if ($exe -and (Test-Path -LiteralPath $exe)) {
                    $leaf = [System.IO.Path]::GetFileName($exe)
                    if ($leaf -match '(?i)^unins\d+\.exe$') {
                        if ($uargs -notmatch '(?i)/VERYSILENT') { $uargs = "$uargs /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim() }
                    } elseif ($leaf -ieq 'AnyDesk.exe') {
                        $uargs = '--remove'
                    } elseif ($uargs -match '(?i)/uninstall\b') {
                        if ($uargs -notmatch '(?i)/silent') { $uargs = "$uargs /silent".Trim() }
                    } elseif ($uargs -notmatch '(?i)(/S\b|/silent|/quiet|/qn|--uninstall)') {
                        $uargs = "$uargs /S".Trim()
                    }
                    $proc = Start-Process -FilePath $exe -ArgumentList $uargs -PassThru -ErrorAction Stop
                } else {
                    Warn "Manual removal may be needed for prohibited software: $dn ($uninst)"
                }
            }
            if ($proc) {
                if ($proc.WaitForExit(90000)) {
                    Info "Uninstalled prohibited software '$dn' (exit $($proc.ExitCode))"
                } else {
                    try { & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null } catch {}
                    Warn "Uninstaller for '$dn' was still waiting after 90s (probably a prompt) and was stopped - remove $dn by hand in Settings > Apps."
                }
            }
        } catch {
            Warn "Failed uninstalling ${dn}: $($_.Exception.Message)"
        }
    }

    # Remove unneeded / prohibited Windows 10 & 11 Appx bloatware (preserving core OS & KeepList).
    # Both inventories are read once (each Get-AppxProvisionedPackage call is slow).
    $appxKeepSafe = 'Store|Calculator|Defender|SecHealthUI|Edge|VCLibs|NET\.Native|UI\.Xaml|WindowsAppRuntime|Photos|Paint|Notepad|Terminal|DesktopAppInstaller|HEIF|WebMedia|AV1|VP9|ScreenSketch'
    $appxBadPatterns = @('*xbox*', '*bing*', '*zune*', '*solitaire*', '*candycrush*', '*minecraft*', '*skypeapp*', '*gethelp*', '*getstarted*', '*3dbuilder*', '*print3d*', '*mixedreality*', '*people*', '*clipchamp*', '*disney*', '*spotify*', '*tiktok*', '*instagram*', '*facebook*', '*netflix*', '*dolphin*', '*bubblewitch*', '*marchofempires*', '*royalrevolt*', '*cookingfever*',
        '*king.com*', '*roblox*', '*asphalt*', '*farmville*', '*hiddencity*', '*wildtangent*', '*gameloft*', '*zynga*', '*mahjong*', '*sudoku*', '*jigsaw*', '*minesweeper*', '*kalilinux*', '*hulu*', '*primevideo*', '*pandora*', '*twitter*', '*tuneinradio*', '*torrent*')
    foreach ($extraAppx in $ExtraList) {
        if ($extraAppx) { $appxBadPatterns += "*$([WildcardPattern]::Escape($extraAppx.Trim()))*" }
    }
    $appxBadPatterns = @($appxBadPatterns | Select-Object -Unique)
    $allAppx = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)
    $allProv = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue)
    foreach ($pkg in $allAppx) {
        $hitPat = $false
        foreach ($pat in $appxBadPatterns) { if ($pkg.Name -like $pat) { $hitPat = $true; break } }
        if (-not $hitPat -or $pkg.Name -match "(?i)$appxKeepSafe") { continue }
        $keepHit = $false
        foreach ($k in $KeepList) { if ($k -and $pkg.Name -match [regex]::Escape($k)) { $keepHit = $true; break } }
        if ($keepHit) { continue }
        try {
            Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
            Info "Removed prohibited/bloat Appx package: $($pkg.Name)"
        } catch {
            try { Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue } catch {}
        }
    }
    foreach ($prov in $allProv) {
        $hitPat = $false
        foreach ($pat in $appxBadPatterns) { if ($prov.DisplayName -like $pat) { $hitPat = $true; break } }
        if (-not $hitPat -or $prov.DisplayName -match "(?i)$appxKeepSafe") { continue }
        $keepHit = $false
        foreach ($k in $KeepList) { if ($k -and $prov.DisplayName -match [regex]::Escape($k)) { $keepHit = $true; break } }
        if ($keepHit) { continue }
        try {
            Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName -ErrorAction Stop | Out-Null
            Info "De-provisioned Appx package: $($prov.DisplayName)"
        } catch {}
    }
}

# =====================================================================
# SECTION 0: FORENSICS EVIDENCE SNAPSHOT
# =====================================================================
Section "0. Forensics Evidence Snapshot Generation"
$EvidenceFile = if ($AuditOnly) {
    Join-Path $env:TEMP ("CP-Audit-{0}.txt" -f [guid]::NewGuid())
} else {
    'C:\CP-Notes\EvidenceSnapshot.txt'
}
$AuditReport = 'C:\CP-Notes\AuditReport.txt'
$osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$csInfo = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
if (-not $SelfTest) {
    $evBuilder = New-Object System.Text.StringBuilder
    function Add-Ev([string]$Title, [object]$Data) {
        [void]$evBuilder.AppendLine("`n--- $Title ---")
        if ($null -ne $Data) { [void]$evBuilder.AppendLine(($Data | Out-String).TrimEnd()) }
    }
    Add-Ev 'Host & OS Summary' "Host: $($env:COMPUTERNAME) | OS: $($osInfo.Caption) (Build $($osInfo.BuildNumber)) | DomainJoined: $($csInfo.PartOfDomain) ($($csInfo.Domain)) | CurrentUser: $current"
    Add-Ev 'Local Users' (Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet | Format-Table -AutoSize)
    Add-Ev 'Local Administrators' (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass | Format-Table -AutoSize)
    Add-Ev 'Active SMB Shares' (Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description | Format-Table -AutoSize)
    Add-Ev 'Listening TCP Ports' (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize)
    Add-Ev 'Installed Programs' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName | Format-Table -AutoSize)
    Add-Ev 'Running Services' (Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name, DisplayName, StartType | Sort-Object Name | Format-Table -AutoSize)
    Add-Ev 'Non-Microsoft Scheduled Tasks' (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | Select-Object TaskPath, TaskName, State | Format-Table -AutoSize)
    Add-Ev 'Hosts File' (Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue)
    $evBuilder.ToString() | Set-Content -LiteralPath $EvidenceFile -Encoding UTF8 -ErrorAction Stop
    if (-not $AuditOnly) {
        $evBuilder.ToString() | Set-Content -LiteralPath $AuditReport -Encoding UTF8 -ErrorAction Stop
        Info "Forensics evidence snapshot written to $EvidenceFile (and $AuditReport)"
    }
}

if ($AuditOnly) {
    Write-Host "`n[AuditOnly] Forensics evidence snapshot generated at $EvidenceFile. Exiting without making system changes." -ForegroundColor Cyan
    exit 0
}

# =====================================================================
# STEP 0: INTERACTIVE TERMINAL INPUT (README-VARIABLE ITEMS ONLY)
# =====================================================================
Section "Step 0: Competition README Inputs & Options"

$csDetect = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$IsDomainJoined = [bool]($csDetect -and $csDetect.PartOfDomain)

$iisSvc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$ftpSvc = Test-RequiredServiceInstalled 'FTP'
$sshSvc = Get-Service -Name sshd -ErrorAction SilentlyContinue
$spoolSvc = Get-Service -Name Spooler -ErrorAction SilentlyContinue
$nonSpecShares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special })

Write-Host "Host Role Detected   : Base Windows Workstation ($($osInfo.Caption) | Build $($osInfo.BuildNumber))" -ForegroundColor Cyan
if ($IsDomainJoined) {
    Write-Host "Domain Status        : Domain-joined ($($csDetect.Domain)) -- Domain GPOs may override local policy" -ForegroundColor Yellow
}
if ($nonSpecShares.Count -gt 0) {
    Write-Host "Existing SMB Shares  : $(($nonSpecShares | ForEach-Object { "$($_.Name) ($($_.Path))" }) -join ', ')" -ForegroundColor Yellow
}

$AuthUsersInput = if ($Users) { $Users } else { '' }
$AuthAdminsInput = if ($Admins) { $Admins } else { '' }
if (-not $Users -and -not $Force -and -not $SelfTest) {
    Write-Host "Shortcut: copy the whole account list out of the README (administrators and users, with the headings), paste it here and press Enter." -ForegroundColor Cyan
    $cpNames = ConvertFrom-CpReadme (Read-CpLines "1) Authorized STANDARD users from README (e.g. alice, bob - or paste the whole list; Enter = none)") 'user'
    $AuthUsersInput = $cpNames.Users
    if (-not $Admins) { $AuthAdminsInput = $cpNames.Admins }
}
if (-not $AuthAdminsInput -and -not $Force -and -not $SelfTest) {
    $cpNames = ConvertFrom-CpReadme (Read-CpLines "2) Authorized ADMINISTRATORS from README (e.g. charlie, dan)") 'admin'
    $AuthAdminsInput = $cpNames.Admins
    if (-not $Users) { $AuthUsersInput = @(@($AuthUsersInput) + @($cpNames.Users) | Where-Object { $_ }) }
}
$AuthorizedUsers = @(Split-CsvList $AuthUsersInput | ForEach-Object { Normalize-Sam $_ })
$AuthorizedAdmins = @(Split-CsvList $AuthAdminsInput | ForEach-Object { Normalize-Sam $_ })

$cpListsTyped = [bool](@($AuthorizedUsers).Count -gt 0 -or @($AuthorizedAdmins).Count -gt 0)
$sec = $null
if ($Password) {
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
} elseif ($cpListsTyped -and -not $KeepPasswords -and -not $Force -and -not $SelfTest) {
    Write-Host "Every authorized user except you gets a new strong password (a common scoring item)." -ForegroundColor Yellow
    $sec = Read-Host "3) Password to give them (Enter = a different random password each, saved in C:\CP-Notes\generated-passwords.txt)" -AsSecureString
    if ($sec -and $sec.Length -eq 0) { $sec = $null }
}
# No typed password: authorized users get random strong passwords (-KeepPasswords skips this).
$script:CpRandomPasswords = [bool](-not $sec -and $cpListsTyped -and -not $KeepPasswords)

$ResetPwUsersInput = if ($ResetPasswordUsers) { $ResetPasswordUsers } else { '' }
$ResetPasswordUserList = @(Split-CsvList $ResetPwUsersInput | ForEach-Object { Normalize-Sam $_ })

$GroupMembershipsInput = if ($GroupMemberships) { $GroupMemberships } elseif (-not $Force -and -not $SelfTest) { Read-Host "4) Groups the README says to create or fill, as user:group (e.g. 'alice:Accounting, bob:Remote Desktop Users'; Enter = none)" } else { '' }
$RequiredGroupMemberships = @(Split-CsvList $GroupMembershipsInput)

$cpShareList = @($nonSpecShares | Where-Object { $_.Name -ne 'PRINT$' } | ForEach-Object { $_.Name })
if (-not $Keep -and -not $Force -and -not $SelfTest) {
    $cpRoles = @()
    $cpRdpOn = ("$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections)" -eq '0')
    if ($cpRdpOn) { $cpRoles += 'Remote Desktop (currently ON)' }
    if ($iisSvc) { $cpRoles += 'IIS web server' }
    if ($ftpSvc) { $cpRoles += 'FTP server' }
    if ($sshSvc) { $cpRoles += 'OpenSSH server' }
    if ($cpShareList.Count -gt 0) { $cpRoles += "file sharing ($($cpShareList -join ', '))" }
    $cpPrinters = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '(?i)Print to PDF|XPS|OneNote|Fax|Send To' })
    if ($cpPrinters.Count -gt 0) { $cpRoles += "printing ($($cpPrinters.Count) printer(s))" }
    $cpOtherSvc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MySQL|MariaDB|MSSQL|Apache|nginx|FileZilla|postgresql|Tomcat)' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    if ($cpOtherSvc.Count -gt 0) { $cpRoles += "other servers: $($cpOtherSvc -join ', ')" }
    Write-Host "Remote access / server software on this PC: $(if ($cpRoles.Count -gt 0) { $cpRoles -join '; ' } else { 'none of the common ones' })" -ForegroundColor Cyan
    Write-Host "Only the critical services you type are kept; the others are turned off." -ForegroundColor Cyan
}
$KeepServicesInput = if ($Keep) { $Keep } elseif (-not $Force -and -not $SelfTest) { Read-Host "5) Critical SERVICES from the README (e.g. 'RDP, IIS, FTP, SSH, SMB, Printing' or service names; Enter = none)" } else { '' }
$KeepServices = @(Expand-RequiredServiceList (Split-CsvList $KeepServicesInput))

$KeepSharesInput = if ($KeepShares) { $KeepShares } elseif ($cpShareList.Count -gt 0 -and -not $Force -and -not $SelfTest) { Read-Host "6) Shared folders here: $($cpShareList -join ', '). Which must be KEPT per the README? (comma-separated; Enter = none)" } else { '' }
$RequiredShares = @(Split-CsvList $KeepSharesInput)

$RequiredSoftwareInput = if ($RequiredSoftware) { $RequiredSoftware } elseif (-not $Force -and -not $SelfTest) { Read-Host "7) Software the README says to KEEP or INSTALL (e.g. 'Firefox, Thunderbird, Notepad++'; Enter = none)" } else { '' }
$cpUnwanted = @(if (-not $Prohibited -and -not $Force -and -not $SelfTest) { Read-CpUnwantedPrograms '8)' @(Split-CsvList $RequiredSoftwareInput) })
$ProhibitedSoftInput = if ($Prohibited) { $Prohibited } else { '' }
$TimeZoneInput = if ($TimeZone) { $TimeZone } else { '' }
$AllowedPortsInput = if ($Ports) { $Ports } else { '' }
$PwOverridesInput = ''
if (-not $Force -and -not $SelfTest -and (Confirm-Prompt "9) Does the README have other specific instructions (extra ports, other prohibited programs, password policy, time zone, files to keep)?" $false)) {
    Write-Host "   Enter = not mentioned in the README" -ForegroundColor DarkGray
    $cpExtra = Read-Host "   Users whose passwords must be reset (comma-separated; Enter = every authorized user except you)"
    if ($cpExtra) { $ResetPasswordUserList = @(Split-CsvList $cpExtra | ForEach-Object { Normalize-Sam $_ }) }
    $cpExtra = Read-Host "   Extra PROHIBITED programs named in the README (hacking tools and games are removed anyway)"
    if ($cpExtra) { $ProhibitedSoftInput = $cpExtra }
    $cpExtra = Read-Host "   Extra inbound PORTS to allow (e.g. '80,443,53/udp')"
    if ($cpExtra) { $AllowedPortsInput = $cpExtra }
    $cpExtra = Read-Host "   Password policy 'MinLen MaxDays MinDays Lockout' (Enter = 14 60 1 5)"
    if ($cpExtra) { $PwOverridesInput = $cpExtra }
    $cpExtra = Read-Host "   Required TIME ZONE ID (e.g. 'Eastern Standard Time'; Enter = unchanged)"
    if ($cpExtra) { $TimeZoneInput = $cpExtra }
    $cpExtra = Read-Host "   Files or folders that must NOT be deleted (full paths, comma-separated)"
    if ($cpExtra) { $KeepFiles = @(@($KeepFiles) + @(Split-CsvList $cpExtra) | Where-Object { $_ }) }
}
$AllowedPorts = @(Split-PortList $AllowedPortsInput)
if ((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '3389' -Protocol 6) -and (Get-Service -Name TermService -ErrorAction SilentlyContinue)) { $RDPRequired = $true }
$configuredRdpPort = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction SilentlyContinue).PortNumber
if ($configuredRdpPort -and (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort ([string]$configuredRdpPort) -Protocol 6) -and (Get-Service -Name TermService -ErrorAction SilentlyContinue)) { $RDPRequired = $true }
if (((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '80' -Protocol 6) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '443' -Protocol 6)) -and (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) { $IISRequired = $true }
if (((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '21' -Protocol 6) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '990' -Protocol 6)) -and (Test-RequiredServiceInstalled 'FTP')) { $FTPRequired = $true }
if (((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '445' -Protocol 6) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '139' -Protocol 6)) -and (Get-Service -Name LanmanServer -ErrorAction SilentlyContinue)) { $SmbRequired = $true }
if (((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '53' -Protocol 6) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '53' -Protocol 17)) -and (Get-Service -Name DNS -ErrorAction SilentlyContinue)) { $KeepServices = Expand-RequiredServiceList (@($KeepServices) + 'DNS') }
if ((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '67' -Protocol 17) -and (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue)) { $KeepServices = Expand-RequiredServiceList (@($KeepServices) + 'DHCPServer') }
if (((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '161' -Protocol 17) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '162' -Protocol 17)) -and (Get-Service -Name SNMP -ErrorAction SilentlyContinue)) { $KeepServices = Expand-RequiredServiceList (@($KeepServices) + 'SNMP') }
foreach ($rolePort in @(
    @{Port='80';Proto=6;Role='HTTP'}, @{Port='443';Proto=6;Role='HTTP'}, @{Port='8000';Proto=6;Role='HTTP'},
    @{Port='8080';Proto=6;Role='HTTP'}, @{Port='8081';Proto=6;Role='HTTP'}, @{Port='8443';Proto=6;Role='HTTP'},
    @{Port='3000';Proto=6;Role='HTTP'},
    @{Port='3306';Proto=6;Role='MySQL'}, @{Port='1433';Proto=6;Role='SQL Server'},
    @{Port='5432';Proto=6;Role='PostgreSQL'}, @{Port='6379';Proto=6;Role='Redis'},
    @{Port='27017';Proto=6;Role='MongoDB'}, @{Port='9200';Proto=6;Role='Elasticsearch'},
    @{Port='9300';Proto=6;Role='Elasticsearch'}, @{Port='11211';Proto=6;Role='Memcached'},
    @{Port='25';Proto=6;Role='SMTP'}, @{Port='465';Proto=6;Role='SMTP'}, @{Port='587';Proto=6;Role='SMTP'},
    @{Port='389';Proto=6;Role='LDAP'}, @{Port='636';Proto=6;Role='LDAP'},
    @{Port='88';Proto=6;Role='LDAP'}, @{Port='88';Proto=17;Role='LDAP'},
    @{Port='3268';Proto=6;Role='LDAP'}, @{Port='3269';Proto=6;Role='LDAP'},
    @{Port='2049';Proto=6;Role='NFS'}, @{Port='111';Proto=6;Role='NFS'}, @{Port='111';Proto=17;Role='NFS'},
    @{Port='5985';Proto=6;Role='WinRM'}, @{Port='5986';Proto=6;Role='WinRM'},
    @{Port='1701';Proto=17;Role='Remote Access'}, @{Port='500';Proto=17;Role='Remote Access'}, @{Port='4500';Proto=17;Role='Remote Access'},
    @{Port='1812';Proto=17;Role='NPS'}, @{Port='1813';Proto=17;Role='NPS'},
    @{Port='1434';Proto=17;Role='SQL Server'}, @{Port='1194';Proto=17;Role='OpenVPN'}, @{Port='51820';Proto=17;Role='WireGuard'},
    @{Port='1521';Proto=6;Role='Oracle'}, @{Port='8080';Proto=6;Role='Tomcat'},
    @{Port='8443';Proto=6;Role='Tomcat'},
    @{Port='5672';Proto=6;Role='RabbitMQ'}, @{Port='15672';Proto=6;Role='RabbitMQ'},
    @{Port='9092';Proto=6;Role='Kafka'}, @{Port='9042';Proto=6;Role='Cassandra'},
    @{Port='8086';Proto=6;Role='InfluxDB'}, @{Port='8091';Proto=6;Role='Couchbase'}
)) {
    if ((Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort $rolePort.Port -Protocol $rolePort.Proto) -and (Test-RequiredServiceInstalled $rolePort.Role)) {
        $KeepServices = Expand-RequiredServiceList (@($KeepServices) + $rolePort.Role)
    }
}

$KeepSoftware = @(Split-CsvList $RequiredSoftwareInput)
$ExtraProhibited = @(@(Split-CsvList $ProhibitedSoftInput) + @($cpUnwanted) | Where-Object { $_ })
$TimeZone = if ($TimeZoneInput) { $TimeZoneInput.Trim() } else { '' }

# Required roles come from the critical-services answer (RDP, SMB, Printing, IIS, FTP, SSH ...).
$RDPRequired = [bool]($RDPRequired -or ('TermService' -in $KeepServices))
$SMBSharingRequired = [bool]($SmbRequired -or $RequiredShares.Count -gt 0 -or ('LanmanServer' -in $KeepServices))
$PrintingRequired = [bool]($PrintingRequired -or ('Spooler' -in $KeepServices))
if ($PrintingRequired -and 'Spooler' -notin $KeepServices) { $KeepServices += 'Spooler' }
$OpenSSHRequired = [bool]($SSHRequired -or ('sshd' -in $KeepServices) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '22' -Protocol 6))
if ('W3SVC' -in $KeepServices) { $IISRequired = $true }
if ('FTPSVC' -in $KeepServices -or 'MSFTPSVC' -in $KeepServices) { $FTPRequired = $true }
if ($FTPRequired) { $KeepServices = Expand-RequiredServiceList (@($KeepServices) + 'FTP') }
if ('TermService' -in $KeepServices) { $RDPRequired = $true }
if ($OpenSSHRequired -and 'sshd' -notin $KeepServices) { $KeepServices += 'sshd' }

$MinLen = 14; $MaxAge = 60; $MinAge = 1; $Lockout = 5
if (-not [string]::IsNullOrWhiteSpace($PwOverridesInput)) {
    $parts = $PwOverridesInput.Trim() -split '\s+'
    $tmp = 0
    if ($parts.Count -ge 1 -and [int]::TryParse($parts[0], [ref]$tmp)) { $MinLen = $tmp }
    if ($parts.Count -ge 2 -and [int]::TryParse($parts[1], [ref]$tmp)) { $MaxAge = $tmp }
    if ($parts.Count -ge 3 -and [int]::TryParse($parts[2], [ref]$tmp)) { $MinAge = $tmp }
    if ($parts.Count -ge 4 -and [int]::TryParse($parts[3], [ref]$tmp)) { $Lockout = $tmp }
}

$DisableIPv6 = -not $KeepIPv6
$DisableBuiltinAdmin = -not $KeepBuiltinAdministrator
if ($DisableBuiltinAdmin -and ('Administrator' -in $AuthorizedAdmins -or 'Administrator' -in $AuthorizedUsers)) {
    $DisableBuiltinAdmin = $false
}
$RemoveAdminShares = if ($KeepAdminShares) { $false } elseif ($DisableAdminShares) { $true } else { (-not $SMBSharingRequired) }
$EnableNTLMRestriction = [bool]$RestrictNTLM
$EnableDCOMRestriction = [bool]$RestrictDCOM
$HardenSharePermissions = $true
$script:Aggressive = -not $Conservative
$KeepFiles = @($KeepFiles | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)

foreach ($name in $AuthorizedUsers + $AuthorizedAdmins + $ResetPasswordUserList) {
    if ([string]::IsNullOrWhiteSpace($name) -or $name -match '[*?\[\]/:|"<>\x00-\x1f]') {
        throw 'Invalid account name. Use comma-separated login names without wildcard characters.'
    }
}
$cpAutoLogon = Get-CpAutoLogonUser
$script:ServiceAccounts = @(Get-CimInstance Win32_Service -ErrorAction Stop |
    Where-Object { $_.StartName -and $_.StartName -notmatch '^(LocalSystem$|LocalService$|NetworkService$|NT AUTHORITY\\|NT SERVICE\\)' } |
    ForEach-Object { ((Normalize-Sam $_.StartName) -split '@')[0] } | Where-Object { $_ } | Select-Object -Unique)
$protectedAccounts = @($script:ServiceAccounts + @($current, $cpAutoLogon) | Where-Object { $_ } | Select-Object -Unique)
Info "Protected from automatic deletion (current, auto-login, services): $($protectedAccounts -join ', ')"

$ListsProvided = [bool](@($AuthorizedUsers).Count -gt 0 -or @($AuthorizedAdmins).Count -gt 0)
$ShareListProvided = [bool](@($RequiredShares).Count -gt 0)
if (-not $ListsProvided) {
    Warn "No user lists supplied. Skipping account reconciliation."
    $AuthorizedUsers = @($current)
    $AuthorizedAdmins = @($current)
} elseif ($AuthorizedAdmins.Count -eq 0) {
    Warn "No authorized admins were supplied; preserving current user '$current' as administrator."
    $AuthorizedAdmins = @($current)
}

if ($ListsProvided) {
    $existingNames = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { $_.Name })
    if (-not $existingNames.Count) { throw 'Could not list accounts. Stopped before account cleanup.' }
    foreach ($name in $AuthorizedUsers + $AuthorizedAdmins) {
        if ($name -match '\s' -and $name -notin $existingNames) {
            throw "Unknown account '$name' contains spaces. Separate usernames with commas or create this account manually first."
        }
    }
}
# Typo guard against existing local accounts (Levenshtein distance <= 2)
if ($ListsProvided -and -not $Force -and -not $SelfTest) {
    $allEntered = @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)
    foreach ($eu in $existingNames) {
        if ($eu -in $allEntered -or $eu -in $builtin -or $eu -in $protectedAccounts) { continue }
        foreach ($ent in @($allEntered | Where-Object { $_ -notin $existingNames -and $_ -notin $script:TypoEntries })) {
            $dist = Get-Levenshtein -A $eu -B $ent
            if ($dist -gt 0 -and $dist -le 2) {
                $rTypo = Read-Host "Typo check: replace missing '$ent' with existing '$eu' in the README list? [y/N]"
                if ($rTypo -and $rTypo.Trim() -match '^(y|yes)$') {
                    $script:TypoProtected += $eu
                    $script:TypoEntries += $ent
                    $AuthorizedUsers += $eu
                    if ($ent -in $AuthorizedAdmins) { $AuthorizedAdmins += $eu }
                    Info "Typo guard protected existing account '$eu'"
                }
                break
            }
        }
    }
    $AuthorizedUsers = @($AuthorizedUsers | Where-Object { $_ -notin $script:TypoEntries } | Select-Object -Unique)
    $AuthorizedAdmins = @($AuthorizedAdmins | Where-Object { $_ -notin $script:TypoEntries } | Select-Object -Unique)
}

# A weak typed password is caught here, before anything changes.
if ($sec -and -not $SelfTest) {
    $pwProblems = @(Test-PasswordStrength -Secure $sec -MinLength ([Math]::Max($MinLen, 12)) -Names ($AuthorizedUsers + $AuthorizedAdmins + @($current)))
    if ($pwProblems.Count -gt 0) {
        Warn ("The password you typed is weak: " + ($pwProblems -join '; '))
        if ($Force -or -not (Confirm-Prompt "Use it anyway? (No = give each user a random strong password instead)" $false)) {
            $sec = $null
            $script:CpRandomPasswords = [bool]($ListsProvided -and -not $KeepPasswords)
        }
    }
}

# Pre-execution Destructive Preview & Confirmation Summary
Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host "   Windows Desktop Hardening Execution Summary            " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Authorized Users     : $($AuthorizedUsers -join ', ')"
Write-Host "Authorized Admins    : $($AuthorizedAdmins -join ', ')"
$cpPwPlan = if ($ResetPasswordUserList.Count -gt 0) { "only $($ResetPasswordUserList -join ', ')" } elseif ($sec -or $script:CpRandomPasswords) { "every authorized user except $current" } else { '' }
$cpPwHow = if ($sec) { 'the password you typed' } else { 'random, saved in C:\CP-Notes\generated-passwords.txt' }
Write-Host "New Passwords        : $(if ($cpPwPlan) { "$cpPwPlan ($cpPwHow)" } else { 'none (passwords unchanged)' })"
Write-Host "Group Memberships    : $(if ($RequiredGroupMemberships) { $RequiredGroupMemberships -join ', ' } else { 'None' })"
Write-Host "Password Policy      : MinLen=$MinLen | MaxAge=$MaxAge d | MinAge=$MinAge d | Lockout=$Lockout"
Write-Host "Required Flags       : RDP=$RDPRequired | SMB=$SMBSharingRequired | Printing=$PrintingRequired | IIS=$IISRequired | FTP=$FTPRequired | SSH=$OpenSSHRequired"
Write-Host "Keep Services        : $(if ($KeepServices) { $KeepServices -join ', ' } else { 'None' })"
Write-Host "Keep SMB Shares      : $(if ($RequiredShares) { $RequiredShares -join ', ' } else { 'None' })"
Write-Host "Extra Inbound Ports  : $(if ($AllowedPorts) { $AllowedPorts -join ', ' } else { 'None' })"
Write-Host "Keep / Prohibit Apps : Keep=[$(($KeepSoftware -join ', '))] | ExtraBad=[$(($ExtraProhibited -join ', '))]"
Write-Host "TimeZone             : $(if ($TimeZone) { $TimeZone } else { 'Unchanged' })"
Write-Host "Admin Shares / IPv6  : RemoveAdminShares=$RemoveAdminShares | DisableIPv6=$DisableIPv6 | DisableBuiltinAdmin=$DisableBuiltinAdmin"

if ($ListsProvided) {
    $allAllowed = @($AuthorizedUsers + $AuthorizedAdmins + $builtin + $protectedAccounts | Select-Object -Unique)
    $toRmUsers = @($existingNames | Where-Object { $_ -notin $allAllowed })
    $toCreate = @($AuthorizedUsers + $AuthorizedAdmins | Where-Object { $_ -notin $existingNames -and $_ -notin $builtin -and $_ -notin $script:TypoEntries -and $_ -ne $current } | Select-Object -Unique)
    if ($toCreate.Count) { Write-Host "[PREVIEW] Local accounts to create         : $($toCreate -join ', ')" -ForegroundColor Yellow }
    $toDemote = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_.Name).Split('\')[-1] } | Where-Object { $_ -and $_ -notin $AuthorizedAdmins -and $_ -notin $builtin -and $_ -ne $current -and $_ -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|Domain Admins|Enterprise Admins)$' })
    if ($toRmUsers.Count -gt 0) { Write-Host "[PREVIEW] Local accounts to disable/remove : $($toRmUsers -join ', ')" -ForegroundColor Yellow }
    if ($toDemote.Count -gt 0) { Write-Host "[PREVIEW] Accounts to remove from Admins  : $($toDemote -join ', ')" -ForegroundColor Yellow }
}

if ($SelfTest) {
    Write-Host "Self-test complete. Exiting without making modifications." -ForegroundColor Green
    exit 0
}

if (-not $Force) {
    if (-not (Confirm-Prompt "`nForensics Questions answered and saved? Proceed with hardening using the summary above?" $false)) {
        Write-Host "Aborted by user before making any changes." -ForegroundColor Yellow
        exit 0
    }
    if (-not $StepByStep) {
        $script:FAST_MODE = $true
        Info "Confirmed Step 0 summary: running full desktop hardening automatically (pass -StepByStep for section prompts)."
    }
}

# =====================================================================
# SECTION 0B: PRE-FLIGHT (PASSWORD CHECK, ROLLBACK, CCS BASELINE)
# =====================================================================
Section "0b. Pre-flight (Rollback Bundle, CCS Baseline)"

$script:CpProcBefore = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -match '(?i)\\CyberPatriot\\|\\CCS' } | ForEach-Object { $_.Name } | Select-Object -Unique)
$script:CpSvcBefore = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' -and $_.PathName -match '(?i)CyberPatriot|\\CCS' } | ForEach-Object { $_.Name } | Select-Object -Unique)
Info ("Scoring-client baseline: processes=[{0}] services=[{1}]" -f ($script:CpProcBefore -join ','), ($script:CpSvcBefore -join ','))

if (-not $SelfTest) {
    $script:RollbackDir = "C:\CP-Notes\rollback-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    try {
        New-Item -Path $script:RollbackDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
        $rb = $script:RollbackDir
        & secedit.exe /export /cfg (Join-Path $rb 'secpol-before.cfg') /quiet 2>&1 | Out-Null
        & auditpol.exe /get /category:* /r > (Join-Path $rb 'auditpol-before.csv') 2>$null
        & netsh.exe advfirewall export (Join-Path $rb 'firewall-before.wfw') 2>&1 | Out-Null
        Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, PasswordLastSet, PasswordNeverExpires | Export-Csv (Join-Path $rb 'users-before.csv') -NoTypeInformation -ErrorAction SilentlyContinue
        Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description | Export-Csv (Join-Path $rb 'shares-before.csv') -NoTypeInformation -ErrorAction SilentlyContinue
        Get-Service -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType | Export-Csv (Join-Path $rb 'services-before.csv') -NoTypeInformation -ErrorAction SilentlyContinue
        Info "Exported pre-hardening rollback bundle to $rb"
    } catch {
        Warn "Could not create complete rollback bundle: $($_.Exception.Message)"
    }
}

# Set TimeZone early if provided
if ($TimeZone) {
    try {
        Set-TimeZone -Id $TimeZone -ErrorAction Stop
        Info "Set system TimeZone to $TimeZone"
    } catch {
        Warn "Could not set TimeZone '$TimeZone': $($_.Exception.Message)"
    }
}

# =====================================================================
# SECTION 1: LOCAL USER ACCOUNTS, PASSWORDS & GROUP MEMBERSHIPS
# =====================================================================
Section "1. Local User Accounts, Passwords & Group Memberships"

if (Confirm-Prompt "Harden built-in accounts (Guest, DefaultAccount, Administrator) and enforce README user/admin lists?") {
    # Disable Guest and DefaultAccount
    foreach ($builtBad in @('Guest', 'DefaultAccount', 'WDAGUtilityAccount')) {
        $bu = Get-LocalUser -Name $builtBad -ErrorAction SilentlyContinue
        if ($bu -and $bu.Enabled) {
            Disable-LocalUser -Name $builtBad -ErrorAction SilentlyContinue
            Info "Disabled built-in account $builtBad"
        }
        try {
            Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $builtBad } | ForEach-Object {
                Remove-LocalGroupMember -Group 'Administrators' -Member $builtBad -ErrorAction SilentlyContinue
                Info "Removed $builtBad from Administrators"
            }
        } catch {}
    }

    # Create any missing authorized users/admins (typed password, or a random one saved first)
    if ($ListsProvided -and -not $SelfTest) {
        foreach ($acct in @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($acct) -or $acct -in $builtin -or $acct -eq $current) { continue }
            if (Get-LocalUser -Name $acct -ErrorAction SilentlyContinue) { continue }
            if ($acct -in $script:TypoEntries) { Warn "Not creating '$acct': you said it is a typo of an existing account"; continue }
            try {
                $newAcctSec = $sec
                if (-not $newAcctSec) {
                    $newAcctPlain = New-CpRandomPassword 20
                    if (-not (Save-CpRandomPassword $acct $newAcctPlain)) { continue }
                    $newAcctSec = ConvertTo-SecureString $newAcctPlain -AsPlainText -Force
                }
                New-LocalUser -Name $acct -Password $newAcctSec -PasswordNeverExpires:$false -AccountNeverExpires -ErrorAction Stop | Out-Null
                $script:CpCreatedUsers += $acct
                & net.exe user $acct /logonpasswordchg:yes 2>&1 | Out-Null
                $grpTarget = if ($acct -in $AuthorizedAdmins) { 'Administrators' } else { 'Users' }
                Add-LocalGroupMember -Group $grpTarget -Member $acct -ErrorAction SilentlyContinue
                Info "Created missing authorized account $acct in $grpTarget"
            } catch {
                if (-not $sec -and -not (Get-LocalUser -Name $acct -ErrorAction SilentlyContinue)) { [void](Save-CpRandomPassword $acct '(NOT APPLIED - account was not created)') }
                Warn "Could not create authorized account $acct : $($_.Exception.Message)"
            }
        }
    }

    # Audit and remove unauthorized local accounts
    if ($ListsProvided) {
        $allowedSet = @($AuthorizedUsers + $AuthorizedAdmins + $builtin + $protectedAccounts | Select-Object -Unique)
        foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
            if ($u.Name -in $allowedSet) { continue }
            try {
                Remove-LocalUser -Name $u.Name -ErrorAction Stop
                Info "Deleted unauthorized local user: $($u.Name)"
            } catch {
                Disable-LocalUser -Name $u.Name -ErrorAction SilentlyContinue
                Warn "Could not delete '$($u.Name)'; disabled instead: $($_.Exception.Message)"
            }
        }

        # Enforce Administrators membership
        foreach ($m in @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)) {
            $memberName = [string]$m.Name
            $sam = $memberName.Split('\')[-1]
            if ([string]::IsNullOrWhiteSpace($sam)) { continue }
            if ($memberName -match '^(NT AUTHORITY|NT SERVICE|BUILTIN)\\') { continue }
            if ($sam -in @('Domain Admins', 'Enterprise Admins')) { continue }
            if ($sam -in $AuthorizedAdmins -or $sam -eq $current) { continue }
            if ($sam -eq 'Administrator' -and -not $DisableBuiltinAdmin) { continue }
            Remove-LocalGroupMember -Group 'Administrators' -Member $m.Name -ErrorAction SilentlyContinue
            Info "Demoted unauthorized administrator '$sam' from Administrators"
            if ($sam -in $AuthorizedUsers) {
                Add-LocalGroupMember -Group 'Users' -Member $m.Name -ErrorAction SilentlyContinue
            }
        }

        foreach ($adm in $AuthorizedAdmins) {
            if ([string]::IsNullOrWhiteSpace($adm) -or ($adm -in $builtin -and $adm -ne 'Administrator')) { continue }
            $lu = Get-LocalUser -Name $adm -ErrorAction SilentlyContinue
            if (-not $lu) { Warn "Authorized admin '$adm' was not found (not created: possible typo, or creation failed - see above)"; continue }
            $inAdm = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $adm }
            if (-not $inAdm) {
                try {
                    Add-LocalGroupMember -Group 'Administrators' -Member $adm -ErrorAction Stop
                    Info "Added authorized admin '$adm' to Administrators"
                } catch { Warn "Could not add '$adm' to Administrators: $($_.Exception.Message)" }
            }
        }
    }

    # Apply README group memberships (user:group). Missing groups are created; group:user is accepted too.
    foreach ($gm in $RequiredGroupMemberships) {
        if ($gm -match '^([^:]+):(.+)$') {
            $gmLeft = $Matches[1].Trim(); $gmRight = $Matches[2].Trim()
            $gmUser = Normalize-Sam $gmLeft
            $gmGroup = $gmRight
            $gmRightUser = Normalize-Sam $gmRight
            $gmLeftKnown = [bool]($gmUser -and (($gmUser -in $AuthorizedUsers) -or ($gmUser -in $AuthorizedAdmins) -or (Get-LocalUser -Name $gmUser -ErrorAction SilentlyContinue)))
            $gmRightKnown = [bool]($gmRightUser -and (($gmRightUser -in $AuthorizedUsers) -or ($gmRightUser -in $AuthorizedAdmins) -or (Get-LocalUser -Name $gmRightUser -ErrorAction SilentlyContinue)))
            if (-not $gmLeftKnown -and $gmRightKnown) { $gmUser = $gmRightUser; $gmGroup = $gmLeft }
            if ($gmUser -and $gmGroup -and -not (Get-LocalGroup -Name $gmGroup -ErrorAction SilentlyContinue)) {
                try { New-LocalGroup -Name $gmGroup -ErrorAction Stop | Out-Null; Info "Created README group '$gmGroup'" }
                catch { Warn "Could not create group '$gmGroup': $($_.Exception.Message)" }
            }
            if ($gmUser -and $gmGroup -and (Get-LocalGroup -Name $gmGroup -ErrorAction SilentlyContinue)) {
                $existsInGrp = Get-LocalGroupMember -Group $gmGroup -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $gmUser }
                if (-not $existsInGrp) {
                    try {
                        Add-LocalGroupMember -Group $gmGroup -Member $gmUser -ErrorAction Stop
                        Info "Added '$gmUser' to required group '$gmGroup'"
                    } catch { Warn "Failed adding '$gmUser' to '$gmGroup': $($_.Exception.Message)" }
                }
            }
        }
    }

    # Ensure authorized accounts are enabled, password required, and PasswordNeverExpires=$false
    foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
        $isAuth = ($u.Name -in $AuthorizedUsers -or $u.Name -in $AuthorizedAdmins)
        if (-not $ListsProvided -or -not $isAuth) { continue }
        if ($u.Name -in $builtin) { continue }
        if (-not $u.Enabled) {
            Enable-LocalUser -Name $u.Name -ErrorAction SilentlyContinue
            Info "Enabled authorized user '$($u.Name)'"
        }
        Set-LocalUser -Name $u.Name -PasswordNeverExpires $false -ErrorAction SilentlyContinue
        & net.exe user "$($u.Name)" /passwordreq:yes 2>&1 | Out-Null
    }

    # Reset passwords for authorized non-current, non-service, non-auto-logon accounts.
    # Typed password if given; otherwise a random strong one per user, saved before it is applied.
    if (($sec -or $script:CpRandomPasswords -or $ResetPasswordUserList.Count -gt 0) -and -not $SelfTest) {
        $pwTargets = if ($ResetPasswordUserList.Count -gt 0) {
            $ResetPasswordUserList
        } else {
            @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)
        }
        $cpRandomCount = 0
        foreach ($target in $pwTargets) {
            if ([string]::IsNullOrWhiteSpace($target) -or $target -in $builtin -or $target -eq $current) {
                if ($target -eq $current) { Warn "Preserved password of current auto-login user '$current'" }
                continue
            }
            if ($target -in $script:ServiceAccounts) {
                Warn "Skipped password reset for custom service account '$target'"
                continue
            }
            if ($cpAutoLogon -and $target -ieq $cpAutoLogon) {
                Warn "Skipped password reset for automatic-logon account '$target' (changing it would break the VM sign-in)"
                continue
            }
            $lu = Get-LocalUser -Name $target -ErrorAction SilentlyContinue
            if (-not $lu) { continue }
            if ($target -in $script:CpCreatedUsers) { continue }   # created this run with a fresh password already
            $useSec = $sec
            $usedRandom = $false
            $recorded = $false
            if (-not $useSec) {
                $rndPlain = New-CpRandomPassword 20
                if (-not (Save-CpRandomPassword $target $rndPlain)) { continue }
                $useSec = ConvertTo-SecureString $rndPlain -AsPlainText -Force
                $usedRandom = $true
                $recorded = $true
            }
            $pwOk = Set-LocalPasswordChecked -User $target -Secure $useSec
            if (-not $pwOk -and -not $usedRandom) {
                # The typed password was refused (complexity/history policy): use a random strong one instead.
                $rndPlain = New-CpRandomPassword 20
                if (Save-CpRandomPassword $target $rndPlain) {
                    $recorded = $true
                    $pwOk = Set-LocalPasswordChecked -User $target -Secure (ConvertTo-SecureString $rndPlain -AsPlainText -Force)
                    $usedRandom = $pwOk
                }
            }
            if (-not $pwOk -and $recorded) { [void](Save-CpRandomPassword $target '(NOT APPLIED - this account kept its old password)') }
            if ($pwOk) {
                if ($usedRandom) { $cpRandomCount++ }
                & net.exe user "$target" /logonpasswordchg:yes 2>&1 | Out-Null
            }
        }
        if ($cpRandomCount -gt 0) {
            Write-Host "[!] $cpRandomCount account(s) got a new random password - see $($script:CpPwFile) (Administrators only)" -ForegroundColor Yellow
        }
    }
}

# =====================================================================
# SECTION 2: PASSWORD, LOCKOUT & USER RIGHTS ASSIGNMENT (SECEDIT)
# =====================================================================
Section "2. Password, Lockout & User Rights Assignment Policies"

if (Confirm-Prompt "Apply password policy, lockout threshold ($Lockout), and SID User Rights Assignment?") {
    $netAcc = & net.exe accounts /minpwlen:$MinLen /minpwage:$MinAge /maxpwage:$MaxAge /uniquepw:24 /lockoutthreshold:$Lockout /lockoutduration:30 /lockoutwindow:30 2>&1
    if ($LASTEXITCODE -ne 0) { Warn "net accounts returned exit ${LASTEXITCODE}: $($netAcc -join ' ')" }
    else { Info "Applied password & lockout policy via net accounts (MinLen=$MinLen, MinAge=$MinAge, MaxAge=$MaxAge, Lockout=$Lockout)" }

    $networkLogonSIDs = if ($SMBSharingRequired -or $IISRequired) { '*S-1-5-32-544,*S-1-5-32-545,*S-1-5-11' } else { '*S-1-5-32-544' }
    $denyNetworkSIDs = if ($SMBSharingRequired -or $RDPRequired) { '*S-1-5-32-546' } else { '*S-1-5-32-546,*S-1-5-113' }
    $rdpAllowSIDs = if ($RDPRequired) { '*S-1-5-32-544,*S-1-5-32-555' } else { '' }
    $rdpDenySIDs = if ($RDPRequired) { '*S-1-5-32-546' } else { '*S-1-5-32-546,*S-1-5-113' }
    $batchSIDs = if ($IISRequired) { '*S-1-5-80-0,*S-1-5-32-568' } else { '*S-1-5-80-0' }

    $adminEnabledInInf = 1
    if ($DisableBuiltinAdmin) {
        $otherEnabledAdm = @($AuthorizedAdmins | Where-Object {
            $lu = Get-LocalUser -Name $_ -ErrorAction SilentlyContinue
            $lu -and $lu.Enabled -and $lu.Name -ne 'Administrator'
        })
        if ($otherEnabledAdm.Count -gt 0) { $adminEnabledInInf = 0 }
    }

    $infPath = Join-Path $env:TEMP 'cp-desk-secpol.inf'
    $sdbPath = Join-Path $env:TEMP 'cp-desk-secpol.sdb'
    $infContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = $MinAge
MaximumPasswordAge = $MaxAge
MinimumPasswordLength = $MinLen
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = $Lockout
ResetLockoutCount = 30
LockoutDuration = 30
RequireLogonToChangePassword = 0
ForceLogoffWhenHourExpire = 1
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
EnableAdminAccount = $adminEnabledInInf
EnableGuestAccount = 0
[Event Audit]
AuditSystemEvents = 3
AuditLogonEvents = 3
AuditObjectAccess = 3
AuditPrivilegeUse = 3
AuditPolicyChange = 3
AuditAccountManage = 3
AuditProcessTracking = 3
AuditDSAccess = 3
AuditAccountLogon = 3
[Privilege Rights]
SeNetworkLogonRight = $networkLogonSIDs
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545
SeRemoteInteractiveLogonRight = $rdpAllowSIDs
SeBatchLogonRight = $batchSIDs
SeServiceLogonRight = *S-1-5-80-0
SeDenyNetworkLogonRight = $denyNetworkSIDs
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = $rdpDenySIDs
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeLockMemoryPrivilege =
SeSyncAgentPrivilege =
SeEnableDelegationPrivilege =
SeTrustedCredManAccessPrivilege =
SeRelabelPrivilege =
SeCreatePermanentPrivilege =
SeDebugPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeRestorePrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = *S-1-5-32-544
SeSystemTimePrivilege = *S-1-5-32-544,*S-1-5-19
SeTimeZonePrivilege = *S-1-5-32-544,*S-1-5-19
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeCreatePagefilePrivilege = *S-1-5-32-544
SeIncreaseBasePriorityPrivilege = *S-1-5-32-544
SeCreateSymbolicLinkPrivilege = *S-1-5-32-544
SeProfileSingleProcessPrivilege = *S-1-5-32-544
SeSystemProfilePrivilege = *S-1-5-32-544
SeCreateGlobalPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeAssignPrimaryTokenPrivilege = *S-1-5-19,*S-1-5-20
SeIncreaseQuotaPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20
SeIncreaseWorkingSetPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20
SeUndockPrivilege = *S-1-5-32-544,*S-1-5-32-545
"@
    Set-Content -Path $infPath -Value $infContent -Encoding Unicode -Force
    $secOut = & secedit.exe /configure /db $sdbPath /cfg $infPath /quiet 2>&1
    if ($LASTEXITCODE -ne 0) { Warn "secedit returned exit ${LASTEXITCODE}: $($secOut -join ' ')" }
    else { Info "Applied secedit INF policy (Password, Lockout, Legacy Audit=3, SID User Rights)" }
    Remove-Item $infPath, $sdbPath -Force -ErrorAction SilentlyContinue
}

# =====================================================================
# SECTION 3: ADVANCED AUDIT POLICY, EVENT LOGS & DESKTOP CIS POLICIES
# =====================================================================
Section "3. Audit Policy, Event Logs & Windows 10/11 Security Registry"

if (Confirm-Prompt "Configure Advanced Audit Policy (all Success & Failure) and Event Log sizes?") {
    & auditpol.exe /set /category:* /success:enable /failure:enable 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Info "Enabled Success & Failure auditing across all categories" }
    else { Warn "auditpol /category:* failed with exit $LASTEXITCODE" }

    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1

    # PowerShell logging (ScriptBlock, Module + Transcript logging) & Security Log WarningLevel
    if (-not (Test-Path 'C:\CP-Notes\PSTranscripts')) { New-Item -Path 'C:\CP-Notes\PSTranscripts' -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscripting' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'OutputDirectory' 'C:\CP-Notes\PSTranscripts' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableInvocationHeader' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' 90

    $evtSvc = Get-Service -Name EventLog -ErrorAction SilentlyContinue
    if ($evtSvc) {
        Set-Service -Name EventLog -StartupType Automatic -ErrorAction SilentlyContinue
        if ($evtSvc.Status -ne 'Running') { Start-Service -Name EventLog -ErrorAction SilentlyContinue }
    }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' 196608
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' 'Retention' '0' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' 'MaxSize' 32768
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' 'Retention' '0' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' 'MaxSize' 32768
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' 'Retention' '0' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' 'MaxSize' 32768
    & wevtutil.exe sl Security /ms:201326592 2>$null | Out-Null
    & wevtutil.exe sl Application /ms:33554432 2>$null | Out-Null
    & wevtutil.exe sl System /ms:33554432 2>$null | Out-Null
    & wevtutil.exe sl Setup /ms:33554432 2>$null | Out-Null

    # AutoAdminLogon cleanup (prevent stored plaintext password auto-login)
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon' '0' 'String'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultPassword' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultUserName' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultDomainName' -ErrorAction SilentlyContinue | Out-Null
}

if (Confirm-Prompt "Apply Windows 10/11 Security Options, UAC, SmartScreen, LSA, SMB Signing & Desktop CIS/Privacy Policies?") {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lsv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $lws = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $nl  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $wl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $sm  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'

    # LSA & Credential Protection
    Set-RegProperty $lsa 'LimitBlankPasswordUse' 1
    Set-RegProperty $lsa 'restrictanonymous' 1
    Set-RegProperty $lsa 'restrictanonymoussam' 1
    Set-RegProperty $lsa 'everyoneincludesanonymous' 0
    Set-RegProperty $lsa 'NoLMHash' 1
    Set-RegProperty $lsa 'LmCompatibilityLevel' 5
    Set-RegProperty $lsa 'disabledomaincreds' 1
    Set-RegProperty $lsa 'forceguest' 0
    Set-RegProperty $lsa 'RunAsPPL' 1
    Set-RegProperty $lsa 'AuditBaseObjects' 0
    Set-RegProperty $lsa 'CrashOnAuditFail' 0
    Set-RegProperty $lsa 'FullPrivilegeAuditing' 0
    Set-RegProperty $lsa 'UseMachineId' 1
    Set-RegProperty "$lsa\FIPSAlgorithmPolicy" 'Enabled' 0
    Set-RegProperty $lsa 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'
    Set-RegProperty "$lsa\MSV1_0" 'AllowNullSessionFallback' 0
    Set-RegProperty "$lsa\MSV1_0" 'AuditReceivingNTLMTraffic' 2
    Set-RegProperty "$lsa\MSV1_0" 'NtlmMinClientSec' 537395200
    Set-RegProperty "$lsa\MSV1_0" 'NtlmMinServerSec' 537395200
    Set-RegProperty "$lsa\pku2u" 'AllowOnlineID' 0
    Set-RegProperty "$lsa\Kerberos\Parameters" 'SupportedEncryptionTypes' 2147483640
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' 'AllowEncryptionOracle' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0

    # UAC Maximum Security
    Set-RegProperty $sys 'EnableLUA' 1
    Set-RegProperty $sys 'ConsentPromptBehaviorAdmin' 2
    Set-RegProperty $sys 'ConsentPromptBehaviorUser' 0
    Set-RegProperty $sys 'PromptOnSecureDesktop' 1
    Set-RegProperty $sys 'LocalAccountTokenFilterPolicy' 0
    Set-RegProperty $sys 'FilterAdministratorToken' 1
    Set-RegProperty $sys 'EnableInstallerDetection' 1
    Set-RegProperty $sys 'EnableSecureUIAPaths' 1
    Set-RegProperty $sys 'EnableUIADesktopToggle' 0
    Set-RegProperty $sys 'EnableVirtualization' 1
    Set-RegProperty $sys 'ValidateAdminCodeSignatures' 0

    # Interactive Logon, CredUI, Inactivity Limit & Legal Banner
    Set-RegProperty $sys 'DontDisplayLastUserName' 1
    Set-RegProperty $sys 'DontDisplayLockedUserId' 3
    Set-RegProperty $sys 'DisableCAD' 0
    Set-RegProperty $sys 'InactivityTimeoutSecs' 900
    Set-RegProperty $sys 'LegalNoticeCaption' 'Authorized Use Only' 'String'
    Set-RegProperty $sys 'LegalNoticeText' 'This workstation is restricted to authorized users. All activities are monitored and logged.' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI' 'DisablePasswordReveal' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnumerateLocalUsers' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontDisplayNetworkSelectionUI' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowDomainPINLogon' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftAccount' 'DisableUserAuth' 1

    # Installer / AutoRun / AutoPlay / SmartScreen / Kernel / PrintNightmare / MSDT
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoDataExecutionPrevention' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoHeapTerminationOnCorruption' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'PreXPSP2ShellProtocolBehavior' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Warn' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled' 'Warn' 'String'
    Set-RegProperty $sm 'SafeDllSearchMode' 1
    Set-RegProperty "$sm\kernel" 'DisableExceptionChainValidation' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnostics' 'EnableDiagnostics' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1

    # WinRM Security Policy (safe even when WinRM kept) + Aggressive WSH & Removable Exec blocks
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowBasic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowUnencryptedTraffic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic' 0
    if ($script:Aggressive) {
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled' 0
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'TrustPolicy' 2
        Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_Execute' 1
    }

    # SMB Signing, Null-Session Scrub, Netlogon & LAN Manager
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -EnableSMB2Protocol $true -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -Force -ErrorAction SilentlyContinue
    if (Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue) {
        Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -ErrorAction SilentlyContinue
    }
    Set-RegProperty $lsv 'AutoDisconnect' 15
    Set-RegProperty $lsv 'RequireSecuritySignature' 1
    Set-RegProperty $lsv 'EnableSecuritySignature' 1
    Set-RegProperty $lsv 'RestrictNullSessAccess' 1
    Set-RegProperty $lsv 'EnableAuthenticateUserSharing' 0
    Set-RegProperty $lsv 'enableforcedlogoff' 1
    Set-RegMultiEmpty $lsv 'NullSessionPipes'
    Set-RegMultiEmpty $lsv 'NullSessionShares'
    Set-RegProperty $lws 'RequireSecuritySignature' 1
    Set-RegProperty $lws 'EnableSecuritySignature' 1
    Set-RegProperty $lws 'EnablePlainTextPassword' 0
    Set-RegProperty $nl 'RequireSignOrSeal' 1
    Set-RegProperty $nl 'SealSecureChannel' 1
    Set-RegProperty $nl 'SignSecureChannel' 1
    Set-RegProperty $nl 'RequireStrongKey' 1
    Set-RegProperty $nl 'DisablePasswordChange' 0
    Set-RegProperty $nl 'MaximumPasswordAge' 30

    # Winlogon & Remote Assistance
    Set-RegProperty $wl 'CachedLogonsCount' '4' 'String'
    Set-RegProperty $wl 'PasswordExpiryWarning' 14
    Set-RegProperty $wl 'ForceUnlockLogon' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fAllowToGetHelp' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0

    # Windows 10/11 Workstation CIS Privacy, Telemetry, Search, Copilot, Recall, Widgets & Store
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenCamera' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenSlideshow' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DisableLockScreenAppNotifications' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'DoNotShowFeedbackNotifications' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsConsumerFeatures' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableSoftLanding' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableTailoredExperiencesWithDiagnosticData' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo' 'DisabledByGroupPolicy' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' 'TurnOffWindowsCopilot' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' 'AllowNewsAndInterests' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortana' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'DisableWebSearch' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCloudSearch' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowIndexingEncryptedStoresOrItems' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' 'DisableLocation' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsAccessLocation' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsActivateWithVoiceAboveLock' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' 'DODownloadMode' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' 'DisableFileSyncNGSC' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 4
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'DisableOSUpgrade' 1

    # Explorer: reveal file extensions and hidden files (cur + all user hives)
    Set-RegProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt' 0
    Set-RegProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'Hidden' 1
    Set-RegProperty 'HKCU:\Software\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
    Set-RegProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaveActive' '1' 'String'
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure' '1' 'String'
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaveTimeOut' '900' 'String'
    foreach ($accRoot in @('HKCU:', 'Registry::HKEY_USERS\.DEFAULT')) {
        Set-RegProperty "$accRoot\Control Panel\Accessibility\StickyKeys" 'Flags' '506' 'String'
        Set-RegProperty "$accRoot\Control Panel\Accessibility\Keyboard Response" 'Flags' '122' 'String'
        Set-RegProperty "$accRoot\Control Panel\Accessibility\ToggleKeys" 'Flags' '58' 'String'
    }

    Invoke-UserHives -IncludeDefault -Action {
        param($hive, $hiveName)
        Set-RegProperty "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'HideFileExt' 0
        Set-RegProperty "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'Hidden' 1
        Set-RegProperty "$hive\Software\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated' 0
        Set-RegProperty "$hive\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" 'NoDriveTypeAutoRun' 255
        Set-RegProperty "$hive\Control Panel\Desktop" 'ScreenSaveActive' '1' 'String'
        Set-RegProperty "$hive\Control Panel\Desktop" 'ScreenSaverIsSecure' '1' 'String'
        Set-RegProperty "$hive\Control Panel\Desktop" 'ScreenSaveTimeOut' '900' 'String'
        Set-RegProperty "$hive\Control Panel\Accessibility\StickyKeys" 'Flags' '506' 'String'
        Set-RegProperty "$hive\Control Panel\Accessibility\Keyboard Response" 'Flags' '122' 'String'
        Set-RegProperty "$hive\Control Panel\Accessibility\ToggleKeys" 'Flags' '58' 'String'
    }
    try {
        powercfg /hibernate off 2>$null | Out-Null
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled' 0
    } catch {}
    Info "Hardened loaded and offline user hives (extensions visible, hidden files, 15m lock, StickyKeys off, Hibernate off)"
}

# =====================================================================
# SECTION 4: REMOTE DESKTOP (RDP) HARDENING
# =====================================================================
Section "4. Remote Desktop (RDP) Hardening"

$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpTcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'

if ($RDPRequired) {
    if (Confirm-Prompt "Harden RDP (enable with NLA, TLS SecurityLayer, High Encryption, Drive Redirection off)?") {
        Set-RegProperty $ts 'fDenyTSConnections' 0
        Set-RegProperty $tsPol 'fDenyTSConnections' 0
        Set-RegProperty $rdpTcp 'UserAuthentication' 1
        Set-RegProperty $tsPol 'UserAuthentication' 1
        Set-RegProperty $rdpTcp 'SecurityLayer' 2
        Set-RegProperty $tsPol 'SecurityLayer' 2
        Set-RegProperty $rdpTcp 'MinEncryptionLevel' 3
        Set-RegProperty $tsPol 'MinEncryptionLevel' 3
        Set-RegProperty $tsPol 'fPromptForPassword' 1
        Set-RegProperty $tsPol 'fEncryptRPCTraffic' 1
        Set-RegProperty $tsPol 'fDisableCdm' 1
        Set-RegProperty $tsPol 'DisablePasswordSaving' 1
        Set-RegProperty $tsPol 'fAllowUnsolicited' 0
        Set-RegProperty $tsPol 'DeleteTempDirsOnExit' 1
        Set-RegProperty $tsPol 'PerSessionTempDir' 1
        Set-RegProperty $ts 'fAllowToGetHelp' 0
        Set-RegProperty $tsPol 'fAllowToGetHelp' 0
        foreach ($rSvc in @('TermService', 'SessionEnv', 'UmRdpService')) {
            if (Get-Service -Name $rSvc -ErrorAction SilentlyContinue) {
                Set-Service -Name $rSvc -StartupType Automatic -ErrorAction SilentlyContinue
                Start-Service -Name $rSvc -ErrorAction SilentlyContinue
            }
        }
        & netsh.exe advfirewall firewall set rule group="remote desktop" new enable=Yes 2>&1 | Out-Null
        Info "RDP enabled and hardened (NLA=1, TLS SecurityLayer=2, MinEncryption=High)"
    }
} else {
    if (Confirm-Prompt "Disable Remote Desktop (RDP) and block TCP 3389?") {
        Set-RegProperty $ts 'fDenyTSConnections' 1
        Set-RegProperty $tsPol 'fDenyTSConnections' 1
        Set-RegProperty $rdpTcp 'UserAuthentication' 1
        Set-RegProperty $tsPol 'fAllowUnsolicited' 0
        Set-RegProperty $tsPol 'DisablePasswordSaving' 1
        Set-RegProperty $tsPol 'fAllowToGetHelp' 0
        Set-RegProperty $ts 'fAllowToGetHelp' 0
        foreach ($rSvc in @('TermService', 'SessionEnv', 'UmRdpService')) {
            if ($rSvc -notin $KeepServices -and (Get-Service -Name $rSvc -ErrorAction SilentlyContinue)) {
                Set-Service -Name $rSvc -StartupType Disabled -ErrorAction SilentlyContinue
                Stop-Service -Name $rSvc -Force -NoWait -ErrorAction SilentlyContinue
            }
        }
        & netsh.exe advfirewall firewall set rule group="remote desktop" new enable=No 2>&1 | Out-Null
        Info "Disabled Remote Desktop (RDP), stopped TermService, and disabled RDP firewall rules"
    }
}

# =====================================================================
# SECTION 5: WINDOWS DEFENDER, ASR, MITIGATIONS & FIREWALL (NETSH)
# =====================================================================
Section "5. Windows Defender, Exploit Guard & Firewall Settings"

if (Confirm-Prompt "Harden Windows Defender (enable RTP, PUA, Network Protection, ASR, CCS exclusions) & Process Mitigations?") {
    # Clear malware-planted Defender-disable Group Policy & local registry overrides
    $defPolRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($dp in @(
        @{Path=$defPolRoot; Name='DisableAntiSpyware'},
        @{Path=$defPolRoot; Name='DisableAntiVirus'},
        @{Path=$defPolRoot; Name='DisableRoutinelyTakingAction'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableRealtimeMonitoring'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableBehaviorMonitoring'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableOnAccessProtection'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableIOAVProtection'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableScriptScanning'},
        @{Path="$defPolRoot\Spynet"; Name='DisableBlockAtFirstSight'}
    )) { Remove-ItemProperty -Path $dp.Path -Name $dp.Name -ErrorAction SilentlyContinue | Out-Null }
    foreach ($pk in 'Paths', 'Extensions', 'Processes') {
        $polEx = "$defPolRoot\Exclusions\$pk"
        if (Test-Path $polEx) {
            $pv = Get-ItemProperty $polEx -ErrorAction SilentlyContinue
            foreach ($prop in @($pv.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Name -notmatch '(?i)CyberPatriot|\\CCS|ccs' })) {
                Remove-ItemProperty -Path $polEx -Name $prop.Name -ErrorAction SilentlyContinue
                Info "Removed policy-based Defender exclusion ($pk): $($prop.Name)"
            }
        }
    }
    $defLocal = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    if ((Test-Path $defLocal) -and $null -ne (Get-ItemProperty $defLocal -ErrorAction SilentlyContinue).DisableAntiSpyware) {
        Set-ItemProperty -Path $defLocal -Name 'DisableAntiSpyware' -Value 0 -ErrorAction SilentlyContinue
    }

    foreach ($dSvc in @('WinDefend', 'WdNisSvc', 'SecurityHealthService', 'Sense')) {
        if (Get-Service -Name $dSvc -ErrorAction SilentlyContinue) {
            Set-Service -Name $dSvc -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $dSvc -ErrorAction SilentlyContinue
        }
    }

    # Add CyberPatriot Scoring Engine exclusions FIRST
    if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
        $ccsPaths = @('C:\CyberPatriot', 'C:\CCS', "$env:ProgramFiles\CyberPatriot", "${env:ProgramFiles(x86)}\CyberPatriot") | Select-Object -Unique
        foreach ($cpPath in $ccsPaths) {
            if (Test-Path $cpPath) { Add-MpPreference -ExclusionPath $cpPath -ErrorAction SilentlyContinue }
        }
        Add-MpPreference -ExclusionProcess 'ccsclient.exe' -ErrorAction SilentlyContinue

        # Remove non-CCS Defender exclusions
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mp) {
            foreach ($exPath in @($mp.ExclusionPath)) {
                if ($exPath -and $exPath -notmatch '(?i)CyberPatriot|\\CCS|ccs') {
                    Remove-MpPreference -ExclusionPath $exPath -ErrorAction SilentlyContinue
                    Info "Removed rogue Defender ExclusionPath: $exPath"
                }
            }
            foreach ($exProc in @($mp.ExclusionProcess)) {
                if ($exProc -and $exProc -notmatch '(?i)ccsclient') {
                    Remove-MpPreference -ExclusionProcess $exProc -ErrorAction SilentlyContinue
                    Info "Removed rogue Defender ExclusionProcess: $exProc"
                }
            }
            foreach ($exExt in @($mp.ExclusionExtension)) {
                if ($exExt) {
                    Remove-MpPreference -ExclusionExtension $exExt -ErrorAction SilentlyContinue
                    Info "Removed rogue Defender ExclusionExtension: $exExt"
                }
            }
            foreach ($exIp in @($mp.ExclusionIpAddress)) {
                if ($exIp) {
                    Remove-MpPreference -ExclusionIpAddress $exIp -ErrorAction SilentlyContinue
                    Info "Removed rogue Defender ExclusionIpAddress: $exIp"
                }
            }
        }

        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableIOAVProtection $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableScriptScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableArchiveScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableEmailScanning $false -ErrorAction SilentlyContinue
        Set-MpPreference -PUAProtection Enabled -ErrorAction SilentlyContinue
        Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue
        Set-MpPreference -MAPSReporting Advanced -ErrorAction SilentlyContinue
        Set-MpPreference -SubmitSamplesConsent SendSafeSamples -ErrorAction SilentlyContinue

        if ($script:Aggressive) {
            $asrIds = @(
                'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550', # Block executable content from email client & webmail
                'D4F940AB-401B-4EFC-AADC-AD5F3C50688A', # Block all Office apps from creating child processes
                '3B576869-A4EC-4529-8536-B80A7769E899', # Block Office apps from creating executable content
                '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84', # Block Office apps from injecting code into other processes
                'D3E037E1-3EB8-44C8-A917-57927947596D', # Block JavaScript or VBScript from launching downloaded executable content
                '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC', # Block execution of potentially obfuscated scripts
                '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B', # Block Win32 API calls from Office macros
                '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2', # Block credential stealing from LSASS
                'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4', # Block untrusted and unsigned processes that run from USB
                'E6DB77E5-3DF2-4CF1-B95A-636979351E5B', # Block persistence through WMI event subscription
                '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C', # Block Adobe Reader from creating child processes
                '56A863A9-875E-4185-98A7-B882C64B5CE5', # Block abuse of exploited vulnerable signed drivers
                'D1E49AAC-8F56-4280-B9BA-993A6D77406C'  # Block process creations originating from PSExec and WMI
            )
            foreach ($id in $asrIds) {
                try { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue } catch {}
            }
            Info "Enabled Windows Defender ASR rules (LSASS, WMI, PSExec, Drivers, Office/Script/USB/Mail)"
        }
        if (Get-Command Update-MpSignature -ErrorAction SilentlyContinue) {
            Start-Job -ScriptBlock { Update-MpSignature -ErrorAction SilentlyContinue } | Out-Null
            Info "Triggered background Windows Defender signature update"
        }
    }

    if (Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue) {
        try {
            Set-ProcessMitigation -System -Enable DEP, EmulateAtlThunks, BottomUp, HighEntropy, SEHOP, ForceRelocateImages -ErrorAction SilentlyContinue
            Info "Enabled System Process Mitigations (DEP, BottomUp/HighEntropy ASLR, SEHOP, ForceRelocateImages)"
        } catch {}
    }
}

if (Confirm-Prompt "Enable Windows Firewall on all profiles (with logging) and block high-risk inbound ports?") {
    Set-Service -Name mpssvc -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name mpssvc -ErrorAction SilentlyContinue

    # Note: use netsh.exe advfirewall rather than Defender-flagged PowerShell rule creation cmdlets
    & netsh.exe advfirewall set allprofiles state on 2>&1 | Out-Null
    & netsh.exe advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound 2>&1 | Out-Null
    & netsh.exe advfirewall set allprofiles logging filename "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" 2>&1 | Out-Null
    & netsh.exe advfirewall set allprofiles logging maxfilesize 16384 2>&1 | Out-Null
    & netsh.exe advfirewall set allprofiles logging droppedconnections enable 2>&1 | Out-Null
    & netsh.exe advfirewall set allprofiles logging allowedconnections enable 2>&1 | Out-Null
    Info "Enabled Windows Firewall on Domain, Private & Public profiles with dropped/allowed logging"

    # Disable risky built-in inbound allow rules unless the corresponding README service is required
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue)) {
        $dGroup = [string]$r.DisplayGroup
        $dName = [string]$r.DisplayName
        $disableIt = $false
        if ($dName -match 'Netcat|Reverse|Backdoor|nc\.exe|Goose') { $disableIt = $true }
        elseif (-not $RDPRequired -and ($dGroup -match 'Remote Desktop' -or $dName -match 'Remote Desktop')) { $disableIt = $true }
        elseif (-not $SMBSharingRequired -and ($dGroup -match 'File and Printer Sharing' -or $dName -match 'File and Printer Sharing')) { $disableIt = $true }
        elseif ('WinRM' -notin $KeepServices -and -not (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5985' -Protocol 6) -and -not (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5986' -Protocol 6) -and ($dGroup -match 'Windows Remote Management' -or $dName -match 'WinRM')) { $disableIt = $true }
        elseif ('SNMP' -notin $KeepServices -and ($dGroup -match 'SNMP' -or $dName -match 'SNMP')) { $disableIt = $true }
        elseif (-not $FTPRequired -and ($dGroup -match 'FTP' -or $dName -match 'FTP Service|World Wide Web')) {
            if ($dName -notmatch 'HTTP' -or -not $IISRequired) { $disableIt = $true }
        }
        elseif ($dGroup -match 'Remote Assistance|Network Discovery|Media Player|PlayTo|Cast to Device|mDNS|UPnP|Wireless Display|Dialer|Remote Event Log|Remote Volume|Remote Service|Remote Scheduled Tasks|Performance Logs|Routing and Remote Access') {
            $disableIt = $true
        }
        if ($disableIt) {
            Disable-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
            Info "Disabled risky inbound firewall rule: $dName ($dGroup)"
        }
    }

    if ($SMBSharingRequired) {
        & netsh.exe advfirewall firewall set rule group="file and printer sharing" new enable=Yes 2>&1 | Out-Null
    }
    if ($IISRequired) {
        Add-PortAllowRule '80/tcp'
        Add-PortAllowRule '443/tcp'
    }
    if ($OpenSSHRequired) {
        Add-PortAllowRule '22/tcp'
    }
    foreach ($ap in $AllowedPorts) { Add-PortAllowRule $ap }

    # Explicit high-risk port blocks via netsh
    $portBlocks = @(
        @{Name='CP-Block-FTP-21';     Proto='TCP'; Port='21';      Skip=($FTPRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '21' -Protocol 6))},
        @{Name='CP-Block-SSH-22';     Proto='TCP'; Port='22';      Skip=($OpenSSHRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '22' -Protocol 6))},
        @{Name='CP-Block-Telnet-23';  Proto='TCP'; Port='23';      Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '23' -Protocol 6)},
        @{Name='CP-Block-TFTP-69';    Proto='UDP'; Port='69';      Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '69' -Protocol 17)},
        @{Name='CP-Block-NB-UDP';     Proto='UDP'; Port='137-138'; Skip=($SMBSharingRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '137' -Protocol 17) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '138' -Protocol 17))},
        @{Name='CP-Block-NB-TCP139';  Proto='TCP'; Port='139';     Skip=($SMBSharingRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '139' -Protocol 6))},
        @{Name='CP-Block-SMB-445';    Proto='TCP'; Port='445';     Skip=($SMBSharingRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '445' -Protocol 6))},
        @{Name='CP-Block-SNMP';       Proto='UDP'; Port='161-162'; Skip=(('SNMP' -in $KeepServices) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '161' -Protocol 17) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '162' -Protocol 17))},
        @{Name='CP-Block-RDP-3389';   Proto='TCP'; Port='3389';    Skip=($RDPRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '3389' -Protocol 6))},
        @{Name='CP-Block-Meterpreter';Proto='TCP'; Port='4444';    Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '4444' -Protocol 6)},
        @{Name='CP-Block-VNC-5900';   Proto='TCP'; Port='5900';    Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5900' -Protocol 6)},
        @{Name='CP-Block-WinRM';      Proto='TCP'; Port='5985-5986'; Skip=(('WinRM' -in $KeepServices) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5985' -Protocol 6) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5986' -Protocol 6))}
    )
    foreach ($pb in $portBlocks) {
        if ($pb.Skip) {
            & netsh.exe advfirewall firewall delete rule name="$($pb.Name)" 2>&1 | Out-Null
            continue
        }
        & netsh.exe advfirewall firewall show rule name="$($pb.Name)" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            & netsh.exe advfirewall firewall add rule name="$($pb.Name)" dir=in action=block protocol=$($pb.Proto) localport=$($pb.Port) 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { Info "Added firewall block rule $($pb.Name) ($($pb.Proto)/$($pb.Port))" }
        }
    }
}

# =====================================================================
# SECTION 6: NETWORK ADAPTER BINDINGS & IPV6 TRANSITION HARDENING
# =====================================================================
Section "6. Network Adapter Bindings & Protocol Hardening"

if (Confirm-Prompt "Harden network adapter bindings, disable LLMNR/mDNS/WPAD, and disable IPv6 transition tunnels?") {
    $badBindings = @('ms_lltdio', 'ms_rspndr')
    if (-not $SMBSharingRequired) { $badBindings += @('ms_server', 'ms_msclient') }
    foreach ($comp in $badBindings) {
        Get-NetAdapterBinding -ComponentID $comp -ErrorAction SilentlyContinue | Where-Object { $_.Enabled } | ForEach-Object {
            Disable-NetAdapterBinding -Name $_.Name -ComponentID $comp -ErrorAction SilentlyContinue
        }
    }

    # Disable LLMNR, mDNS, WPAD, IGMP, TCP timestamps/source routing
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad' 'WpadOverride' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'SynAttackProtect' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'KeepAliveTime' 300000
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'TcpMaxDataRetransmissions' 3
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2

    # CIS 18.6.21+: Disable IPv6 Transition Technologies (Teredo, 6to4, ISATAP)
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition' '6to4_State' 'Disabled' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition' 'ISATAP_State' 'Disabled' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition' 'Teredo_State' 'Disabled' 'String'
    & netsh.exe interface teredo set state disabled 2>&1 | Out-Null
    & netsh.exe interface 6to4 set state disabled 2>&1 | Out-Null
    & netsh.exe interface isatap set state disabled 2>&1 | Out-Null
    Info "Hardened adapter bindings, disabled LLMNR/mDNS/WPAD/SourceRouting, and disabled Teredo/6to4/ISATAP"
}

# =====================================================================
# SECTION 7: PERSISTENCE SWEEP
# =====================================================================
Section "7. Persistence Sweep (IFEO, AppInit, WMI, Tasks, Run Keys, Startup, Services, Hosts)"

if (Confirm-Prompt "Run persistence sweep (IFEO debuggers, AppInit/AppCert DLLs, Winlogon, WMI, Tasks, Run keys, unquoted services, BITS, hosts)?") {
    # IFEO Debugger hijacks & Accessibility binary integrity check (sethc.exe, utilman.exe, osk.exe, magnify.exe)
    $accessBinaries = @('sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe', 'taskmgr.exe')
    foreach ($ifeoRoot in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        foreach ($sub in @(Get-ChildItem $ifeoRoot -ErrorAction SilentlyContinue)) {
            $dbg = (Get-ItemProperty -LiteralPath $sub.PSPath -Name 'Debugger' -ErrorAction SilentlyContinue).Debugger
            if ($dbg) {
                Remove-ItemProperty -LiteralPath $sub.PSPath -Name 'Debugger' -ErrorAction SilentlyContinue
                Info "Removed IFEO Debugger hijack on $($sub.PSChildName): $dbg"
            }
        }
        $silentExitBase = $ifeoRoot -replace 'Image File Execution Options$', 'SilentProcessExit'
        foreach ($se in @(Get-ChildItem $silentExitBase -ErrorAction SilentlyContinue)) {
            $mp = (Get-ItemProperty -LiteralPath $se.PSPath -Name 'MonitorProcess' -ErrorAction SilentlyContinue).MonitorProcess
            if ($mp) {
                Remove-ItemProperty -LiteralPath $se.PSPath -Name 'MonitorProcess' -ErrorAction SilentlyContinue
                Info "Removed SilentProcessExit MonitorProcess hijack on $($se.PSChildName): $mp"
            }
        }
    }
    $cmdHash = (Get-FileHash -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    foreach ($ab in $accessBinaries) {
        $abPath = Join-Path "$env:SystemRoot\System32" $ab
        if (Test-Path -LiteralPath $abPath) {
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($abPath)
                $hh = (Get-FileHash -LiteralPath $abPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                $sig = Get-AuthenticodeSignature -LiteralPath $abPath -ErrorAction SilentlyContinue
                if (($cmdHash -and $hh -eq $cmdHash) -or ($vi.OriginalFilename -and $vi.OriginalFilename -match '(?i)cmd\.exe|powershell|pwsh|wscript|cscript') -or ($sig -and "$($sig.Status)" -ne 'Valid')) {
                    Warn "CRITICAL BACKDOOR DETECTED: $abPath appears replaced/unsigned. Restoring via SFC..."
                    & sfc.exe /scanfile="$abPath" 2>&1 | Out-Null
                }
            } catch {}
        }
    }

    # AppInit_DLLs & AppCertDLLs
    foreach ($appInitPath in @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )) {
        $ap = Get-ItemProperty $appInitPath -ErrorAction SilentlyContinue
        if ($ap -and $ap.AppInit_DLLs) {
            Set-RegProperty $appInitPath 'AppInit_DLLs' '' 'String'
            Set-RegProperty $appInitPath 'LoadAppInit_DLLs' 0
            Info "Cleared AppInit_DLLs in $appInitPath"
        }
    }
    $appCertKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDLLs'
    if (Test-Path $appCertKey) {
        $acProps = Get-ItemProperty $appCertKey -ErrorAction SilentlyContinue
        foreach ($acp in @($acProps.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            Remove-ItemProperty -Path $appCertKey -Name $acp.Name -ErrorAction SilentlyContinue
            Warn "Removed AppCertDLLs entry '$($acp.Name)' ($($acp.Value))"
        }
    }

    # Winlogon Shell & Userinit sanity check
    $wlKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $wlProps = Get-ItemProperty $wlKey -ErrorAction SilentlyContinue
    if ($wlProps -and $wlProps.Shell -and $wlProps.Shell.Trim() -ne 'explorer.exe') {
        Warn "Suspicious Winlogon Shell value '$($wlProps.Shell)'; resetting to 'explorer.exe'"
        Set-RegProperty $wlKey 'Shell' 'explorer.exe' 'String'
    }
    if ($wlProps -and $wlProps.Userinit -and $wlProps.Userinit -notmatch '(?i)^C:\\Windows\\system32\\userinit\.exe,?$') {
        Warn "Suspicious Winlogon Userinit '$($wlProps.Userinit)'; resetting to standard path"
        Set-RegProperty $wlKey 'Userinit' "$env:SystemRoot\system32\userinit.exe," 'String'
    }

    # WMI Event Subscriptions
    try {
        foreach ($fc in @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue)) {
            if ($fc -match '(?i)nc\.exe|ncat|netcat|powershell|cmd\.exe|wscript|mshta|vbscript') {
                Remove-CimInstance -InputObject $fc -ErrorAction SilentlyContinue
                Info "Removed suspicious WMI FilterToConsumerBinding"
            }
        }
        foreach ($cl in @(Get-CimInstance -Namespace 'root\subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction SilentlyContinue)) {
            if ($cl.Name -notmatch 'SCM Event Log Consumer') {
                Warn "Suspicious WMI CommandLineEventConsumer found: $($cl.Name) -> $($cl.CommandLineTemplate)"
                Remove-CimInstance -InputObject $cl -ErrorAction SilentlyContinue
                Info "Removed WMI CommandLineEventConsumer $($cl.Name)"
            }
        }
    } catch {}

    # Scheduled Tasks with suspicious payloads
    $tbDir = Join-Path $script:RollbackDir 'tasks'
    foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
        $actStr = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '
        if ($actStr -match '(?i)nc\.exe|ncat|netcat|nc64|mimikatz|tftpd|\\Users\\|\\Temp\\|AppData|powershell.*[A-Za-z0-9+/=]{80,}|wscript|mshta|\.vbs|\.bat' -and $actStr -notmatch '(?i)CCS|CyberPatriot|OneDrive') {
            try {
                New-Item -Path $tbDir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
                (Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue) | Out-File (Join-Path $tbDir "$($task.TaskName -replace '[\\/:*?`"<>|]', '_').xml") -Encoding UTF8 -ErrorAction SilentlyContinue
            } catch {}
            Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue | Out-Null
            Info "Disabled suspicious Scheduled Task '$($task.TaskPath)$($task.TaskName)' ($actStr)"
        }
    }

    # Cancel suspicious BITS transfers
    if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) {
        foreach ($bj in @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue)) {
            if ($bj.DisplayName -notmatch '(?i)Microsoft|Windows Update|Defender|Edge|Chrome') {
                Warn "Found non-standard BITS job: $($bj.DisplayName); removing."
                Remove-BitsTransfer -BitsJob $bj -ErrorAction SilentlyContinue
            }
        }
    }

    # Localhost proxy hijack check
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $inetProps = Get-ItemProperty $inetKey -ErrorAction SilentlyContinue
    if ($inetProps -and $inetProps.ProxyEnable -eq 1 -and $inetProps.ProxyServer -match '^(127\.0\.0\.1|localhost):') {
        Set-RegProperty $inetKey 'ProxyEnable' 0
        Warn "Disabled localhost HTTP proxy hijack ($($inetProps.ProxyServer))"
    }

    # Audit LocalMachine Root CA store
    if (Test-Path 'Cert:\LocalMachine\Root') {
        $badCerts = @(Get-ChildItem 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object {
            $_.Subject -match '(?i)Fiddler|PortSwigger|Burp|mitmproxy|Charles|Superfish|DO_NOT_TRUST|CyberPatriot-Evil'
        })
        if ($badCerts.Count -gt 0) {
            $certLog = 'C:\CP-Notes\SuspiciousCerts.txt'
            $badCerts | Select-Object Subject, Thumbprint, NotAfter | Out-File $certLog -Encoding UTF8 -Force
            Warn "Suspicious Root CA certificates detected! Review $certLog immediately."
        }
    }

    # Startup folders + Run keys (HKLM, HKCU, HKEY_USERS & offline hives)
    foreach ($sp in @('C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp', "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")) {
        Get-ChildItem $sp -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' -and $_.Name -notmatch 'CCS|CyberPatriot' } | ForEach-Object {
            Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
            Info "Deleted Startup folder item: $($_.FullName)"
        }
    }

    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' -and $_.PSChildName -match '^S-1-5-21-' } | ForEach-Object {
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    $suspRunRegex = '(?i)\\Users\\|\\Temp\\|AppData|\.vbs|\.bat|\.ps1|\.hta|cmd\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|nc\.exe|ncat|netcat|python|OneDrive'
    foreach ($rk in ($runKeys | Select-Object -Unique)) {
        $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in @($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            if ("$($p.Value)" -match $suspRunRegex -and "$($p.Value)" -notmatch 'CCS|CyberPatriot') {
                Remove-ItemProperty -Path $rk -Name $p.Name -ErrorAction SilentlyContinue
                Info "Removed startup/Run entry '$($p.Name)' from $rk"
            }
        }
    }
    Invoke-UserHives -Action {
        param($hive, $hiveName)
        foreach ($rk2 in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
            $kp = "$hive\$rk2"
            $pr = Get-ItemProperty -LiteralPath $kp -ErrorAction SilentlyContinue
            if (-not $pr) { continue }
            foreach ($pp in @($pr.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
                if ("$($pp.Value)" -match $suspRunRegex -and "$($pp.Value)" -notmatch 'CCS|CyberPatriot') {
                    Remove-ItemProperty -LiteralPath $kp -Name $pp.Name -ErrorAction SilentlyContinue
                    Info "Removed offline hive Run entry '$($pp.Name)' ($hiveName)"
                }
            }
        }
    }

    # Services with suspicious paths & unquoted service path fixes
    $VMServices = @('VSS', 'swprv', 'VMTools', 'VGAuthService', 'VBoxService', 'vmicvss', 'vmicguestinterface', 'vmicheartbeat', 'vmicshutdown', 'vmictimesync', 'vmicvmsession', 'vmicrdv', 'vmickvpexchange', 'vmms', 'vmcompute', 'vm3dservice', 'vmware-vmci', 'qemu-ga', 'QEMU-GA', 'spice-vdagent', 'CCSClient')
    foreach ($sv in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $p = [string]$sv.PathName
        if ($sv.Name -in $KeepServices -or $sv.Name -in $VMServices -or $sv.Name -match 'CCS|CyberPatriot') { continue }
        if ($p -match '(?i)\\Users\\|\\Temp\\|AppData|nc\.exe|ncat|netcat|mimikatz|tftpd|cmd\.exe\s+/c|powershell|pwsh|mshta|wscript') {
            Set-Service -Name $sv.Name -StartupType Disabled -ErrorAction SilentlyContinue
            Stop-Service -Name $sv.Name -Force -NoWait -ErrorAction SilentlyContinue
            Info "Disabled service with suspicious executable path: $($sv.Name) ($p)"
            continue
        }
        if ($p -and $p -notmatch '^\s*"' -and $p -notmatch '(?i)^\\SystemRoot\\|^C:\\Windows\\system32\\') {
            if ($p -match '^(?i)([A-Z]:\\[^"]*\s[^"]*\.exe)(\s+.*)?$') {
                $exePart = $Matches[1].Trim()
                $argPart = if ($Matches[2]) { $Matches[2] } else { '' }
                if (Test-Path -LiteralPath $exePart -ErrorAction SilentlyContinue) {
                    $svcReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$($sv.Name)"
                    if (Test-Path $svcReg) {
                        Set-RegProperty $svcReg 'ImagePath' "`"$exePart`"$argPart" 'ExpandString'
                        Info "Fixed unquoted service path for $($sv.Name)"
                    }
                }
            }
        }
    }

    # Audit Hosts file for non-default entries
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        $badHosts = @(Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost(\s|$)' })
        if ($badHosts.Count -gt 0) {
            Copy-Item $hostsPath (Join-Path $script:RollbackDir 'hosts.bak') -Force -ErrorAction SilentlyContinue
            Warn "Non-default entries in HOSTS file (backup saved in rollback): $($badHosts -join '; ')"
            if (Confirm-Prompt "Reset hosts file to clean Windows default (leaving localhost only)?" $false) {
                @(
                    '# Copyright (c) Microsoft Corp.',
                    '127.0.0.1 localhost',
                    '::1 localhost'
                ) | Set-Content -Path $hostsPath -Encoding ASCII -Force
                Info "Cleaned suspicious entries from hosts file"
            }
        }
    }

    # Audit LSA Packages, Netsh Helpers/PortProxy, WinHTTP Proxy & OpenSSH Keys
    $lsaPackagesCheck = @()
    $knownLsa = @('msv1_0', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'kerberos', 'schannel', 'scecli', 'rassfm', '""', '')
    foreach ($lsaVal in @('Authentication Packages', 'Notification Packages', 'Security Packages')) {
        $vals = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name $lsaVal -ErrorAction SilentlyContinue).$lsaVal
        foreach ($v in @($vals)) { if ($v -and $v.Trim() -notin $knownLsa) { $lsaPackagesCheck += "$lsaVal = $v" } }
    }
    if ($lsaPackagesCheck.Count -gt 0) {
        $lsaPackagesCheck | Set-Content 'C:\CP-Notes\SuspiciousLSA.txt' -Encoding UTF8 -Force
        Warn "Non-standard LSA packages found (review C:\CP-Notes\SuspiciousLSA.txt): $($lsaPackagesCheck -join '; ')"
    }
    $netshKey = 'HKLM:\SOFTWARE\Microsoft\Netsh'
    if (Test-Path $netshKey) {
        foreach ($p in @((Get-ItemProperty $netshKey -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            if ("$($p.Value)" -match '(?i)\\Users\\|\\Temp\\|\\AppData\\') {
                Remove-ItemProperty -Path $netshKey -Name $p.Name -ErrorAction SilentlyContinue
                Info "Removed suspicious Netsh Helper DLL '$($p.Name)' ($($p.Value))"
            }
        }
    }
    foreach ($sshKeyFile in @(Get-ChildItem "$env:SystemDrive\Users\*\.ssh\authorized_keys", "$env:ProgramData\ssh\administrators_authorized_keys" -Force -ErrorAction SilentlyContinue)) {
        if (-not $OpenSSHRequired) { Remove-FileLogged $sshKeyFile.FullName 'Unauthorized SSH key (SSH not required)' | Out-Null }
        else { Warn "OpenSSH key file found: $($sshKeyFile.FullName) -- verify against README" }
    }
    $ppOut = (& netsh.exe interface portproxy show all 2>&1 | Out-String)
    if ($ppOut -match '\d+\.\d+\.\d+\.\d+') { & netsh.exe interface portproxy reset 2>&1 | Out-Null; Warn "Reset rogue netsh portproxy forwarder" }
    $whProxy = (& netsh.exe winhttp show proxy 2>&1 | Out-String)
    if ($whProxy -match '127\.0\.0\.1|localhost') { & netsh.exe winhttp reset proxy 2>&1 | Out-Null; Info "Reset rogue WinHTTP localhost proxy" }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}

# =====================================================================
# SECTION 8: WINDOWS 10/11 OPTIONAL FEATURES, DESKTOP SERVICES, BROWSERS & UPDATES
# =====================================================================
Section "8. Optional Features, Risky Desktop Services, Browsers & Updates"

if (Confirm-Prompt "Disable unneeded Windows Optional Features and risky Desktop services?") {
    # Disable risky Windows 10/11 Optional Features
    $optFeaturesToDisable = @(
        'SMB1Protocol', 'SMB1Protocol-Client', 'SMB1Protocol-Server', 'SMB1Protocol-Deprecation',
        'TelnetClient', 'TFTP', 'SimpleTCP',
        'MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root',
        'WorkFolders-Client', 'RasCMAK', 'RIP-Listener'
    )
    if ('Spooler' -notin $KeepServices) {
        $optFeaturesToDisable += @('Printing-XPSServices-Features', 'Printing-Foundation-InternetPrinting-Client', 'FaxServicesClientPackage')
    }
    if (-not $IISRequired) {
        $optFeaturesToDisable += @('IIS-WebServerRole', 'IIS-WebServer')
    }
    if (-not $FTPRequired) {
        $optFeaturesToDisable += @('IIS-FTPServer', 'IIS-FTPSvc', 'IIS-FTPExtensibility')
    }
    if (('WebDAV' -notin $KeepServices) -and ('Web-DAV-Publishing' -notin $KeepServices) -and ('WebDAV Publishing' -notin $KeepServices)) {
        $optFeaturesToDisable += 'IIS-WebDAV'
    }

    if (Get-Command Disable-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        Show-Tick "Checking & disabling risky Windows Optional Features (SMBv1, Telnet, TFTP, PowerShell v2)..."
        $enabledFeatures = @(Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Enabled' } | ForEach-Object { $_.FeatureName })
        foreach ($feat in $optFeaturesToDisable) {
            if ($feat -in $enabledFeatures) {
                try {
                    Disable-WindowsOptionalFeature -Online -FeatureName $feat -NoRestart -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Out-Null
                    Info "Disabled Windows Optional Feature: $feat"
                } catch {}
            }
        }
        Clear-Tick
    }

    # Disable risky Workstation services unless kept in $KeepServices
    $riskyDesktopServices = @(
        'RemoteRegistry', 'SSDPSRV', 'upnphost', 'TlntSvr', 'SNMP', 'SNMPTRAP',
        'Browser', 'TapiSrv', 'lltdsvc', 'PeerDistSvc', 'PNRPsvc', 'p2psvc', 'p2pimsvc', 'PNRPAutoReg',
        'ALG', 'WebClient', 'WMSvc', 'WinRM', 'icssvc', 'RasAuto', 'RasMan', 'SharedAccess', 'WMPNetworkSvc',
        'bthserv', 'BTAGService', 'MapsBroker', 'lfsvc', 'XblAuthManager', 'XblGameSave', 'XboxGipSvc', 'XboxNetApiSvc',
        'DiagTrack', 'dmwappushservice', 'RetailDemo', 'Fax', 'irmon', 'PhoneSvc', 'WFDSConMgrSvc',
        'RemoteAccess', 'WSearch'
    )
    if (-not $PrintingRequired) { $riskyDesktopServices += 'Spooler' }
    if (-not $IISRequired) { $riskyDesktopServices += 'W3SVC' }
    if (-not $FTPRequired) { $riskyDesktopServices += @('FTPSVC', 'MSFTPSVC') }
    if (-not $OpenSSHRequired) { $riskyDesktopServices += @('sshd', 'ssh-agent') }

    foreach ($svcName in ($riskyDesktopServices | Select-Object -Unique)) {
        if ($svcName -in $KeepServices -or $svcName -match 'CCS|CyberPatriot') { continue }
        $keepHit = $false
        foreach ($ks in $KeepServices) { if ($ks -and $svcName -like "*$ks*") { $keepHit = $true; break } }
        if ($keepHit) { continue }
        if ($svcName -eq 'SNMPTRAP' -and 'SNMP' -in $KeepServices) { continue }
        $sv = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($sv) {
            if ($sv.Status -eq 'Running') { Stop-Service -Name $svcName -Force -NoWait -ErrorAction SilentlyContinue }
            Set-Service -Name $svcName -StartupType Disabled -ErrorAction SilentlyContinue
            Info "Stopped and disabled risky desktop service: $svcName"
        }
    }

    if ($IISRequired -and (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        Set-Service -Name W3SVC -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name W3SVC -ErrorAction SilentlyContinue
        $appcmd = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) {
            & $appcmd set config /section:directoryBrowse /enabled:false 2>&1 | Out-Null
            Info "IIS Directory Browsing disabled via appcmd"
        }
    }
}

if (Confirm-Prompt "Harden Microsoft Edge, Google Chrome & Firefox security policies and configure Windows Update?") {
    # Edge & Chrome Group Policy hardening
    foreach ($brPath in @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome')) {
        Set-RegProperty $brPath 'SitePerProcess' 1
        Set-RegProperty $brPath 'PasswordManagerEnabled' 0
        Set-RegProperty $brPath 'DefaultPopupsSetting' 2
        Set-RegProperty $brPath 'AllowOutdatedPlugins' 0
        Set-RegProperty $brPath 'BackgroundModeEnabled' 0
        Set-RegProperty $brPath 'BlockThirdPartyCookies' 1
        Set-RegProperty $brPath 'AutofillAddressEnabled' 0
        Set-RegProperty $brPath 'AutofillCreditCardEnabled' 0
        Set-RegProperty $brPath 'BuiltInDnsClientEnabled' 1
    }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'PreventSmartScreenPromptOverride' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingExtendedReportingEnabled' 0

    # Firefox enterprise policies.json if installed
    foreach ($ffDir in @("$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox")) {
        if (Test-Path $ffDir) {
            $distDir = Join-Path $ffDir 'distribution'
            if (-not (Test-Path $distDir)) { New-Item -Path $distDir -ItemType Directory -Force | Out-Null }
            $ffPol = @{
                policies = @{
                    DisableAppUpdate = $false
                    DisableTelemetry = $true
                    OfferToSaveLogins = $false
                    PasswordManagerEnabled = $false
                    EnableTrackingProtection = @{ Value = $true; Cryptomining = $true; Fingerprinting = $true }
                    HttpsOnlyMode = 'enabled'
                }
            } | ConvertTo-Json -Depth 5
            Set-Content -Path (Join-Path $distDir 'policies.json') -Value $ffPol -Encoding UTF8 -Force
            Info "Wrote hardened Firefox policies.json in $distDir"
        }
    }

    if ($InstallChrome -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        & winget.exe install --id Google.Chrome -e --silent --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null
    }
    if ($SetChromeDefault -and -not $NoDefaultBrowser) {
        $chromeExe = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($chromeExe) {
            $assocXml = @'
<?xml version="1.0" encoding="UTF-8"?>
<DefaultAssociations>
  <Association Identifier=".htm" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".html" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="http" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="https" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
</DefaultAssociations>
'@
            $assocPath = 'C:\CP-Notes\default_associations.xml'
            Set-Content -Path $assocPath -Value $assocXml -Encoding UTF8 -Force
            Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DefaultAssociationsConfiguration' $assocPath 'String'
            Info "Configured DefaultAssociationsConfiguration policy for Google Chrome ($assocPath)"
        } else {
            Warn "-SetChromeDefault specified, but chrome.exe was not found"
        }
    }

    # Clear rogue WSUS / Windows Update block policies & ensure core WU stack runs
    foreach ($wuKey in @(
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='DisableWindowsUpdateAccess'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='DoNotConnectToWindowsUpdateInternetLocations'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='WUServer'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='WUStatusServer'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name='UseWUServer'}
    )) { Remove-ItemProperty -Path $wuKey.Path -Name $wuKey.Name -ErrorAction SilentlyContinue | Out-Null }
    foreach ($wuSvc in @('wuauserv', 'bits', 'cryptsvc', 'UsoSvc')) {
        $sv = Get-Service -Name $wuSvc -ErrorAction SilentlyContinue
        if ($sv) {
            Set-Service -Name $wuSvc -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $wuSvc -ErrorAction SilentlyContinue
        }
    }
    $wuAu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    Set-RegProperty $wuAu 'NoAutoUpdate' 0
    Set-RegProperty $wuAu 'AUOptions' 4
    Set-RegProperty $wuAu 'NoAutoRebootWithLoggedOnUsers' 1
    Set-RegProperty $wuAu 'IncludeRecommendedUpdates' 1

    if (-not $SkipAppUpdates) {
        $cpAppCmds = @()
        if (Get-Command winget -ErrorAction SilentlyContinue) { $cpAppCmds += 'winget.exe upgrade --all --silent --accept-package-agreements --accept-source-agreements' }
        if (Get-Command choco -ErrorAction SilentlyContinue) { $cpAppCmds += 'choco.exe upgrade all -y' }
        if ($cpAppCmds.Count -gt 0) {
            if ($WaitForUpdates -or $StepByStep) {
                Show-Tick "Updating applications (winget/Chocolatey)..."
                foreach ($cpAppCmd in $cpAppCmds) {
                    & cmd.exe /d /c $cpAppCmd 2>&1 | Out-Null
                    if ($LASTEXITCODE -ne 0) { Warn "Application update returned $LASTEXITCODE for $cpAppCmd" }
                }
                Clear-Tick
                Info "Application updates finished (winget/Chocolatey)"
            } else {
                # Browser/app updates keep installing in the background while the rest of the script runs.
                $cpAppLog = 'C:\CP-Notes\app-updates.log'
                $cpAppParts = @($cpAppCmds | ForEach-Object { "$_ >> `"$cpAppLog`" 2>&1" })
                $cpAppLine = 'set "cpUpdateError=" & ' + ($cpAppParts -join ' || set cpUpdateError=1 & ') +
                    ' || set cpUpdateError=1 & (if defined cpUpdateError (echo CP_APP_UPDATES_REVIEW) else (echo CP_APP_UPDATES_DONE)) >> "' + $cpAppLog + '"'
                try {
                    Add-Content -LiteralPath $cpAppLog -Value "CP_APP_UPDATES_STARTED $(Get-Date -Format s)" -Encoding ASCII -ErrorAction Stop
                    Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList @('/d', '/s', '/c', ('"' + $cpAppLine + '"')) -WindowStyle Hidden -ErrorAction Stop | Out-Null
                    $script:CpAppUpdatesBg = $true
                    Info "Started background application updates (winget/Chocolatey; log: $cpAppLog)"
                } catch { Warn "Could not start background application updates: $($_.Exception.Message)" }
            }
        }
    }

    if (-not $SkipWindowsUpdateInstall) {
        $wuScript = 'C:\CP-Notes\wu-install.ps1'
        $wuBody = @'
$ErrorActionPreference = 'Continue'
$log = 'C:\CP-Notes\wu-install.log'
function L($m) { "$((Get-Date).ToString('s')) $m" | Out-File -FilePath $log -Append -Encoding ASCII }
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    L 'Searching for updates...'
    $found = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    L ("Found {0} update(s)" -f $found.Updates.Count)
    if ($found.Updates.Count -eq 0) { L 'Nothing to install.'; exit 0 }
    $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$toDownload.Add($u)
        L ("Queued: {0}" -f $u.Title)
    }
    $dl = $session.CreateUpdateDownloader()
    $dl.Updates = $toDownload
    L 'Downloading...'
    [void]$dl.Download()
    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) { if ($u.IsDownloaded) { [void]$toInstall.Add($u) } }
    L ("Installing {0} downloaded update(s)..." -f $toInstall.Count)
    if ($toInstall.Count -gt 0) {
        $inst = $session.CreateUpdateInstaller()
        $inst.Updates = $toInstall
        $res = $inst.Install()
        L ("Install finished. ResultCode={0} RebootRequired={1}" -f $res.ResultCode, $res.RebootRequired)
    }
} catch { L ("ERROR: {0}" -f $_.Exception.Message) }
'@
        try {
            Set-Content -Path $wuScript -Value $wuBody -Encoding ASCII -Force -ErrorAction Stop
            Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $wuScript) -WindowStyle Hidden | Out-Null
            Info "Started detached background Windows Update install (log: C:\CP-Notes\wu-install.log)"
        } catch { Warn "Could not start background Windows Update install: $($_.Exception.Message)" }
    }
}

# =====================================================================
# SECTION 9: SHARES, PROHIBITED SOFTWARE/APPX & FIXED-DRIVE SWEEP
# =====================================================================
Section "9. SMB Shares, Prohibited Software/Appx, Backdoors & File Sweep"

if ($SMBSharingRequired) {
    Set-Service -Name LanmanServer -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name LanmanServer -ErrorAction SilentlyContinue
}

if (Confirm-Prompt "Prune unauthorized SMB shares and harden share/NTFS permissions?") {
    if ($ShareListProvided) {
        $okShares = @('IPC$')
        if (-not $RemoveAdminShares) { $okShares += @('ADMIN$', 'C$') }
        foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
            if ($sh.Name -notin $okShares -and $sh.Name -notin $RequiredShares) {
                Remove-SmbShare -Name $sh.Name -Force -ErrorAction SilentlyContinue
                Info "Removed unauthorized SMB share '$($sh.Name)'"
            }
        }
    } else {
        $nonDefault = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notin @('IPC$', 'ADMIN$', 'C$', 'PRINT$') })
        if ($nonDefault.Count -gt 0 -and -not $SMBSharingRequired) {
            foreach ($sh in $nonDefault) {
                if (Confirm-Prompt "SMB sharing is NOT required. Remove non-default share '$($sh.Name)' ($($sh.Path))?" $true) {
                    Remove-SmbShare -Name $sh.Name -Force -ErrorAction SilentlyContinue
                    Info "Removed non-default SMB share '$($sh.Name)'"
                }
            }
        }
    }

    foreach ($shareName in $RequiredShares) {
        if (-not (Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue)) {
            Warn "Required SMB share '$shareName' was not found. Create it at the README path if required."
        }
    }

    # Remove unauthorized hidden ($) shares beyond IPC$/ADMIN$/C$/PRINT$
    foreach ($hid in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*$' -and $_.Name -notin @('IPC$', 'ADMIN$', 'C$', 'PRINT$') -and $_.Name -notin $RequiredShares })) {
        Remove-SmbShare -Name $hid.Name -Force -ErrorAction SilentlyContinue
        Info "Removed unauthorized hidden SMB share '$($hid.Name)'"
    }
    if (-not $PrintingRequired -and (Get-SmbShare -Name 'PRINT$' -ErrorAction SilentlyContinue)) {
        Remove-SmbShare -Name 'PRINT$' -Force -ErrorAction SilentlyContinue
        Info "Removed PRINT$ share (local printing not required)"
    }

    # Remove whole drive-root non-special shares unless explicitly kept
    foreach ($rootShare in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Path -match '^[A-Za-z]:\\?$' -and $_.Name -notin $RequiredShares })) {
        try { Remove-SmbShare -Name $rootShare.Name -Force -ErrorAction Stop; Info "Removed drive-root share '$($rootShare.Name)' ($($rootShare.Path))" }
        catch { Warn "Could not remove drive-root share '$($rootShare.Name)': $($_.Exception.Message)" }
    }

    if ($HardenSharePermissions) {
        foreach ($sh2 in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special })) {
            Repair-ShareExposure $sh2.Name
        }
    }
}

if (Confirm-Prompt "Kill backdoor processes, remove prohibited software/Appx, and sweep fixed drives for tools/media?") {
    $badProcs = @('GooseDesktop', 'nc', 'ncat', 'netcat', 'nc64', 'wireshark', 'tshark', 'utorrent', 'bittorrent', 'qbittorrent', 'vuze', 'frostwire', 'limewire', 'deluge', 'ccleaner', 'teamviewer', 'anydesk', 'tftpd32', 'tftpd64', 'mimikatz', 'hashcat', 'cain', 'abel', 'aisleriot', 'nmap', 'zenmap', 'ophcrack', 'hydra', 'sqlmap', 'metasploit')
    $procPaths = @()
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $badProcs })) {
        try { if ($p.Path) { $procPaths += $p.Path } } catch {}
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Info "Killed prohibited/backdoor process: $($p.Name)"
    }
    Start-Sleep -Milliseconds 500
    foreach ($pp in ($procPaths | Select-Object -Unique)) {
        if ($pp -match '(?i)\\(nc|ncat|netcat|nc64)\.exe$' -and (Test-Path -LiteralPath $pp)) {
            [void](Remove-FileLogged $pp 'netcat binary (was running)')
        }
    }

    Remove-ProhibitedSoftware -ExtraList $ExtraProhibited -KeepList $KeepSoftware

    if (-not (Test-Path $script:DeletedCsv)) { try { '"time","path","size","sha256","reason"' | Out-File -FilePath $script:DeletedCsv -Encoding ASCII } catch {} }
    $toolNames = @('nc.exe', 'ncat.exe', 'netcat.exe', 'nc64.exe')
    $toolPatterns = @('mimikatz*', 'hashcat*', 'pwdump*', 'fgdump*', 'gsecdump*', 'wce.exe', 'l0phtcrack*', 'john.exe', 'john-*.exe', '*johntheripper*', 'cain.exe', 'abel.exe', 'ca_setup.exe', '*keylogger*.exe', '*keylog*.exe', '*.torrent', '*tftpd32*', '*tftpd64*', '*opentftp*', 'brutus*', 'ophcrack*', 'hydra*', 'aircrack*', 'sqlmap*', 'nikto*', 'lazagne*', 'rubeus*', 'sharphound*', 'bloodhound*', 'winpeas*', 'procdump*', 'goosedesktop*')
    $mediaExt = @('.mp3', '.mp4', '.m4a', '.m4v', '.flac', '.wav', '.wma', '.aac', '.ogg', '.oga', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.mpg', '.mpeg', '.webm', '.3gp', '.mid', '.midi', '.aiff', '.swf')
    $archiveExt = @('.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.iso', '.deb')
    $auditExt = @('.exe', '.msi', '.bat', '.ps1', '.vbs', '.hta', '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp')
    $skipDirs = '(?i)\\(WinSxS|assembly|servicing|SoftwareDistribution|CyberPatriot|CP-Notes|\$Recycle\.Bin|System Volume Information|WindowsApps|Installer|Package Cache)$'
    $mediaSkip = '(?i)^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|PerfLogs|ProgramData\\Microsoft)\\|\\AppData\\'
    $protectName = 'Forensics|README|CP-Evidence|CP-Notes|CyberPatriot|Scoring|MegaScript'
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' })
    if ($drives.Count -eq 0) { $drives = @("$env:SystemDrive\") }
    $script:SweepDeleted = 0; $script:SweepScanned = 0; $script:SweepErrors = 0
    $archiveHits = New-Object 'System.Collections.Generic.List[string]'
    $suspiciousAudit = New-Object 'System.Collections.Generic.List[string]'
    foreach ($drive in $drives) {
        Show-Tick "Enumerating files on $drive ..."
        Get-FilesFast -Root $drive -SkipDirRegex $skipDirs -OnFile {
            param([string]$f)
            [void]($script:SweepScanned++)
            if (($script:SweepScanned % 25000) -eq 0) { Show-Tick "File sweep: $script:SweepScanned files checked ..." }
            if ($f -notmatch "(?i)$protectName") {
                $kept = $false
                foreach ($kf in $KeepFiles) { if ($kf -and $f -like $kf) { $kept = $true; break } }
                if (-not $kept) {
                    $leaf = [System.IO.Path]::GetFileName($f)
                    $ext = [System.IO.Path]::GetExtension($f).ToLowerInvariant()
                    $reason = $null
                    if ($toolNames -contains $leaf.ToLowerInvariant()) { $reason = 'netcat binary' }
                    else { foreach ($tp in $toolPatterns) { if ($leaf -like $tp) { $reason = "hacking-tool file ($tp)"; break } } }
                    if (-not $reason -and ($mediaExt -contains $ext) -and $f -notmatch $mediaSkip) { $reason = 'media file' }
                    if ($reason) {
                        if (Remove-FileLogged $f $reason) { [void]($script:SweepDeleted++) }
                    } elseif ($f -notmatch $mediaSkip) {
                        if ($archiveExt -contains $ext) { $archiveHits.Add($f) }
                        elseif (($f -match '(?i)^[A-Z]:\\Users\\') -and ($auditExt -contains $ext)) { $suspiciousAudit.Add($f) }
                    }
                }
            }
        }
    }
    Clear-Tick
    Info "File sweep complete: $script:SweepScanned files checked, $script:SweepDeleted deleted (log: $($script:DeletedCsv))"
    if ($script:SweepErrors -gt 0) { Warn "Skipped $script:SweepErrors file(s) that could not be processed; the sweep continued on remaining paths." }
    if ($archiveHits.Count -gt 0) {
        $archiveHits | Out-File 'C:\CP-Notes\archives-to-review.txt' -Encoding ASCII
        Warn "$($archiveHits.Count) archive/ISO file(s) NOT deleted - review C:\CP-Notes\archives-to-review.txt (first: $(($archiveHits | Select-Object -First 3) -join '; '))"
    }
    $auditFile = 'C:\CP-Notes\SuspiciousFiles.txt'
    if ($suspiciousAudit.Count -gt 0) {
        $suspiciousAudit | Set-Content -Path $auditFile -Encoding UTF8 -Force -ErrorAction SilentlyContinue
        Warn "Found $($suspiciousAudit.Count) executable/script/image file(s) in user folders; review $auditFile manually."
    } else {
        "No suspicious user-folder executables/scripts/images found ($(Get-Date))." | Set-Content -Path $auditFile -Encoding UTF8 -Force -ErrorAction SilentlyContinue
    }
}

# =====================================================================
# SECTION 10: SUPPLEMENTAL ACCOUNTS, PRIVILEGED GROUPS & OPTIONS
# =====================================================================
Section "10. Supplemental Privileged Groups & Extra Security Options"

if (Confirm-Prompt "Clean secondary privileged groups, un-hide accounts, and apply supplemental security options?") {
    if ($ListsProvided) {
        foreach ($un in $AuthorizedUsers) {
            if ($un -in $AuthorizedAdmins -or $un -in $builtin) { continue }
            if (-not (Get-LocalUser -Name $un -ErrorAction SilentlyContinue)) { continue }
            $isMem = Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $un }
            if (-not $isMem) { Add-LocalGroupMember -Group 'Users' -Member $un -ErrorAction SilentlyContinue }
        }

        $privGroups = @(
            'Remote Desktop Users', 'Backup Operators', 'Power Users', 'Network Configuration Operators',
            'Hyper-V Administrators', 'Remote Management Users', 'Event Log Readers', 'Distributed COM Users',
            'Performance Log Users', 'Performance Monitor Users', 'Cryptographic Operators', 'Access Control Assistance Operators'
        )
        $softGroups = @('Remote Management Users', 'Event Log Readers', 'Distributed COM Users', 'Performance Log Users', 'Performance Monitor Users', 'Cryptographic Operators', 'Access Control Assistance Operators')
        foreach ($g in $privGroups) {
            if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { continue }
            foreach ($m in @(Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue)) {
                $memberName = [string]$m.Name
                $sam = $memberName.Split('\')[-1]
                if ([string]::IsNullOrWhiteSpace($sam)) { continue }
                if ($memberName -match '^(NT AUTHORITY|NT SERVICE|BUILTIN)\\') { continue }
                if ($sam -in $AuthorizedAdmins -or $sam -eq $current) { continue }
                if (@($RequiredGroupMemberships | Where-Object { (Normalize-Sam (($_ -split ':', 2)[0])) -ieq $sam -and (Normalize-Sam (($_ -split ':', 2)[1])) -ieq $g }).Count -gt 0) { continue }
                if ($sam -in $AuthorizedUsers) {
                    if ($g -eq 'Remote Desktop Users' -and $RDPRequired) { continue }
                    if ($g -in $softGroups) { continue }
                }
                Remove-LocalGroupMember -Group $g -Member $m.Name -ErrorAction SilentlyContinue
                Info "Removed unauthorized member '$sam' from '$g'"
            }
        }
    }

    # Disable built-in Administrator if another enabled authorized admin exists
    if ($DisableBuiltinAdmin) {
        $adminAcct = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
        if ($adminAcct -and $adminAcct.Enabled) {
            $otherAdm = @($AuthorizedAdmins | Where-Object {
                $lu = Get-LocalUser -Name $_ -ErrorAction SilentlyContinue
                $lu -and $lu.Enabled -and $lu.Name -ne 'Administrator'
            })
            if ($otherAdm.Count -gt 0) {
                Disable-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
                Remove-LocalGroupMember -Group 'Administrators' -Member 'Administrator' -ErrorAction SilentlyContinue
                Info "Disabled built-in Administrator (another authorized admin is active)"
            } else {
                Warn "Left built-in Administrator enabled because no other enabled authorized admin was found"
            }
        }
    }

    # Un-hide accounts hidden via SpecialAccounts\UserList
    $specKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (Test-Path $specKey) {
        $spv = Get-ItemProperty $specKey -ErrorAction SilentlyContinue
        foreach ($sp in @($spv.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            Remove-ItemProperty -Path $specKey -Name $sp.Name -ErrorAction SilentlyContinue
            Info "Un-hid account '$($sp.Name)' from SpecialAccounts\UserList"
        }
    }

    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $win = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sm  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $lsv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'

    $extra = @(
        @{Path=$sys; Name='NoConnectedUser'; Value=3; Type='DWord'},
        @{Path=$sys; Name='DisableAutomaticRestartSignOn'; Value=1; Type='DWord'},
        @{Path=$sys; Name='BlockUserFromShowingAccountDetailsOnSignin'; Value=1; Type='DWord'},
        @{Path=$sys; Name='ShutdownWithoutLogon'; Value=0; Type='DWord'},
        @{Path=$sys; Name='DisableCAD'; Value=0; Type='DWord'},
        @{Path=$win; Name='AllocateDASD'; Value='0'; Type='String'},
        @{Path=$win; Name='ShutdownWithoutLogon'; Value=0; Type='DWord'},
        @{Path=$win; Name='DisableCAD'; Value=0; Type='DWord'},
        @{Path="$sm\Memory Management"; Name='ClearPageFileAtShutdown'; Value=1; Type='DWord'},
        @{Path=$sm; Name='ProtectionMode'; Value=1; Type='DWord'},
        @{Path="$sm\Kernel"; Name='ObCaseInsensitive'; Value=1; Type='DWord'},
        @{Path=$lsv; Name='EnableForcedLogOff'; Value=1; Type='DWord'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='AutoConnectAllowedOEM'; Value=0; Type='DWord'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='WiFiSenseCredShared'; Value=0; Type='DWord'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='WiFiSenseOpen'; Value=0; Type='DWord'}
    )
    foreach ($s in $extra) { Set-RegProperty -Path $s.Path -Name $s.Name -Value $s.Value -Type $s.Type }

    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths' 'Machine'
    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths' 'Machine'
    Set-RegMultiEmpty $sm 'OptionalSubsystems'
    Set-RegMultiEmpty "$sm\SubSystems" 'Optional'

    if ($EnableNTLMRestriction) {
        Set-RegProperty "$lsa\MSV1_0" 'RestrictSendingNTLMTraffic' 2
        Set-RegProperty "$lsa\MSV1_0" 'RestrictReceivingNTLMTraffic' 2
        Warn "Strict NTLM restriction enabled"
    }
    if ($EnableDCOMRestriction) {
        $dcomSddl = 'O:BAG:BAD:(A;;CCDCLCSWRP;;;BA)(A;;CCDCLCSWRP;;;SY)(A;;CCDCLCSWRP;;;S-1-5-19)(A;;CCDCLCSWRP;;;S-1-5-20)'
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Ole' 'MachineAccessRestriction' $dcomSddl 'String'
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Ole' 'MachineLaunchRestriction' $dcomSddl 'String'
        Warn "Strict DCOM restriction enabled"
    }
}

# =====================================================================
# SECTION 11: NETWORK, SMB1, UPNP, IPV6, ADMIN SHARES & SCHANNEL/TLS
# =====================================================================
Section "11. SMB1, SCHANNEL/TLS 1.2+, NetBIOS, UPnP, IPv6 & Admin Shares"

if (Confirm-Prompt "Apply SMBv1, SCHANNEL/TLS 1.2+, .NET StrongCrypto, UPnP, NetBIOS & IPv6 hardening?") {
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'SMB1' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue

    # SCHANNEL (SSL 2/3 off both; TLS 1.0/1.1 Server off; TLS 1.2+ on; weak ciphers & MD5 off)
    $schBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($weakProto in @('SSL 2.0', 'SSL 3.0')) {
        foreach ($side in @('Server', 'Client')) {
            Set-RegProperty "$schBase\Protocols\$weakProto\$side" 'Enabled' 0
            Set-RegProperty "$schBase\Protocols\$weakProto\$side" 'DisabledByDefault' 1
        }
    }
    foreach ($weakTls in @('TLS 1.0', 'TLS 1.1')) {
        Set-RegProperty "$schBase\Protocols\$weakTls\Server" 'Enabled' 0
        Set-RegProperty "$schBase\Protocols\$weakTls\Server" 'DisabledByDefault' 1
    }
    $strongProtos = @('TLS 1.2')
    if ([int][System.Environment]::OSVersion.Version.Build -ge 20348) { $strongProtos += 'TLS 1.3' }
    foreach ($goodProto in $strongProtos) {
        foreach ($side in @('Server', 'Client')) {
            Set-RegProperty "$schBase\Protocols\$goodProto\$side" 'Enabled' 1
            Set-RegProperty "$schBase\Protocols\$goodProto\$side" 'DisabledByDefault' 0
        }
    }
    foreach ($weakCipher in @('DES 56/56', 'NULL', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168')) {
        Set-RegProperty "$schBase\Ciphers\$weakCipher" 'Enabled' 0
    }
    Set-RegProperty "$schBase\Hashes\MD5" 'Enabled' 0
    foreach ($goodHash in @('SHA', 'SHA256', 'SHA384', 'SHA512')) {
        Set-RegProperty "$schBase\Hashes\$goodHash" 'Enabled' ([uint32]::MaxValue)
    }

    foreach ($fwKey in @(
        'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'
    )) {
        Set-RegProperty $fwKey 'SchUseStrongCrypto' 1
        Set-RegProperty $fwKey 'SystemDefaultTlsVersions' 1
    }

    # Block UPnP/SSDP UDP 1900 via netsh
    & netsh.exe advfirewall firewall show rule name="CP-Block-UPnP-1900" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        & netsh.exe advfirewall firewall add rule name="CP-Block-UPnP-1900" dir=in action=block protocol=UDP localport=1900 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Info "Added inbound firewall block for UPnP/SSDP UDP 1900" }
    }

    # Disable NetBIOS over TCP/IP
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object {
        Set-ItemProperty -Path $_.PSPath -Name 'NetbiosOptions' -Value 2 -ErrorAction SilentlyContinue
    }
    if (-not $IsDomainJoined) {
        Get-DnsClient -ErrorAction SilentlyContinue | Set-DnsClient -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue
    }

    if ($DisableIPv6) {
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisabledComponents' 255
        Get-NetAdapterBinding -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue | ForEach-Object {
            Disable-NetAdapterBinding -Name $_.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
        }
        Info "Disabled IPv6 (DisabledComponents=255)"
    }

    if ($RemoveAdminShares) {
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks' 0
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareServer' 0
        foreach ($ash in @('C$', 'ADMIN$')) {
            if (Get-SmbShare -Name $ash -ErrorAction SilentlyContinue) {
                Remove-SmbShare -Name $ash -Force -ErrorAction SilentlyContinue
                Info "Removed administrative share $ash"
            }
        }
    }
}

# =====================================================================
# SECTION 11X: EXTENSION PACK - EXTENDED SCORE-FOCUSED REMEDIATION
# ---------------------------------------------------------------------
# Shared block: identical in the Desktop and every Server MegaScript.
#  * Re-uses the README answers collected in Step 0 (authorized users,
#    admins, required services/ports/software, roles, password). It asks
#    one yes/no question (auto-yes in FAST / -All mode).
#  * Every change is appended to C:\CP-Notes\CP-Extension-Changes.csv
#    (time, area, item, before, after) and echoed to the run log.
#  * Findings that are unsafe to fix automatically are written to
#    C:\CP-Notes\CP-Manual-Checklist.txt.
#  * Never touches boot configuration, VBS/HVCI, drivers, or boot-start
#    services, so it cannot leave the VM unbootable.
#  * Runs before Section 12 so the Group Policy refresh and the base
#    re-assertion still happen afterwards; Section 13 calls
#    Invoke-CpxHealth to re-check (and re-apply once) every value here.
# =====================================================================
Section "11X. Extension Pack (security options, policy conflicts, accounts, Defender/ASR, firewall, services, persistence, roles)"

function Get-CpxVar {
    param([string]$Name, $Default = $null)
    $cpxV = Get-Variable -Name $Name -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $cpxV -or $null -eq $cpxV.Value) { return $Default }
    return $cpxV.Value
}

function Get-CpxInt([string]$Name, [int]$Default) {
    try {
        $v = Get-CpxVar $Name $null
        if ($null -eq $v -or "$v" -eq '') { return $Default }
        return [int]$v
    } catch { return $Default }
}

function Get-CpxProp($Obj, [string]$Name) {
    if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name]) { return $Obj.$Name }
    return $null
}

function Format-CpxValue($v) {
    if ($null -eq $v) { return '(unset)' }
    if ($v -is [array]) { return ('[' + (@($v) -join ',') + ']') }
    return "$v"
}

function ConvertTo-CpxDword($v) {
    $l = ([int64]$v) -band 4294967295
    if ($l -gt 2147483647) { $l = $l - 4294967296 }
    return [int32]$l
}

function Test-CpxValueEqual($a, $b) {
    if ($null -eq $a -or $null -eq $b) { return ($null -eq $a -and $null -eq $b) }
    if ($a -is [array] -or $b -is [array]) { return ((@($a) -join "`n") -eq (@($b) -join "`n")) }
    $na = [int64]0; $nb = [int64]0
    if ([int64]::TryParse("$a", [ref]$na) -and [int64]::TryParse("$b", [ref]$nb)) {
        return ((ConvertTo-CpxDword $na) -eq (ConvertTo-CpxDword $nb))
    }
    return ("$a" -eq "$b")
}

function ConvertTo-CpxAsrAction($a) {
    $s = "$a".Trim()
    $n = 0
    if ([int]::TryParse($s, [ref]$n)) { return $n }
    if ($s -match '^(?i)(enabled|block)$') { return 1 }
    if ($s -match '^(?i)(auditmode|audit)$') { return 2 }
    if ($s -match '^(?i)warn$') { return 6 }
    if ($s -match '^(?i)(disabled|disable|off)$') { return 0 }
    return -1
}

function Add-CpxChange {
    param([string]$Area, [string]$Item, [string]$Before = '', [string]$After = '', [switch]$Quiet)
    $script:CpxChangeCount++
    if ($script:CpxAreaCount.ContainsKey($Area)) { $script:CpxAreaCount[$Area]++ } else { $script:CpxAreaCount[$Area] = 1 }
    $row = [pscustomobject]@{ Time = (Get-Date).ToString('s'); Area = $Area; Item = $Item; Before = $Before; After = $After }
    try { $row | Export-Csv -LiteralPath $script:CpxLedger -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop } catch {}
    $msg = "[EXT:$Area] $Item"
    if ($Before -or $After) { $msg += " ($Before -> $After)" }
    if ($Quiet) {
        try { "$((Get-Date).ToString('T')) [INFO] $msg" | Out-File $LogFile -Append -ErrorAction SilentlyContinue } catch {}
    } else {
        Info $msg
    }
}

function Add-CpxTodo([string]$Text) {
    if ($script:CpxTodo.Contains($Text)) { return }
    $script:CpxTodo.Add($Text)
    Warn "[EXT:REVIEW] $Text"
}

function ConvertTo-CpxNativeKey([string]$Path) {
    $p = $Path -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^Registry::', ''
    $p = $p -replace '^HKLM:\\?', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU:\\?', 'HKEY_CURRENT_USER\' -replace '^HKU:\\?', 'HKEY_USERS\' -replace '^HKCR:\\?', 'HKEY_CLASSES_ROOT\'
    return $p.TrimEnd('\')
}

function Open-CpxRegKey([string]$Path, [bool]$Writable) {
    $native = ConvertTo-CpxNativeKey $Path
    $parts = @($native -split '\\', 2)
    if ($parts.Count -lt 2 -or [string]::IsNullOrEmpty($parts[1])) { return $null }
    $hive = $null
    switch ($parts[0].ToUpperInvariant()) {
        'HKEY_LOCAL_MACHINE' { $hive = [Microsoft.Win32.RegistryHive]::LocalMachine }
        'HKEY_USERS' { $hive = [Microsoft.Win32.RegistryHive]::Users }
        'HKEY_CURRENT_USER' { $hive = [Microsoft.Win32.RegistryHive]::CurrentUser }
        'HKEY_CLASSES_ROOT' { $hive = [Microsoft.Win32.RegistryHive]::ClassesRoot }
    }
    if ($null -eq $hive) { return $null }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Default)
    try {
        if ($Writable) { return $base.CreateSubKey($parts[1]) }
        return $base.OpenSubKey($parts[1], $false)
    } finally { $base.Close() }
}

function Get-CpxRegValue([string]$Path, [string]$Name) {
    $k = $null
    try {
        $k = Open-CpxRegKey $Path $false
        if ($null -eq $k) { return $null }
        if (@($k.GetValueNames()) -notcontains $Name) { return $null }
        $val = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($val -is [array]) { return , $val }
        return $val
    } catch {
        return $null
    } finally {
        if ($k) { $k.Close() }
    }
}

function Set-CpxReg {
    param(
        [string]$Path, [string]$Name, $Value, [string]$Type = 'DWord', [string]$Area = 'Registry',
        [switch]$NoVerify, [switch]$Quiet, [switch]$IfAbsent
    )
    try {
        if ($Type -eq 'DWord') { $Value = ConvertTo-CpxDword $Value }
        if ($Type -eq 'MultiString') { $Value = [string[]]@($Value | Where-Object { $null -ne $_ }) }
    } catch { Warn "EXT: bad value for $Path\$Name"; return }
    $before = Get-CpxRegValue $Path $Name
    if ($IfAbsent -and $null -ne $before) { return }
    if (-not $NoVerify) { $script:CpxExpect.Add([pscustomobject]@{ Path = $Path; Name = $Name; Value = $Value; Type = $Type }) }
    if ($null -ne $before -and (Test-CpxValueEqual $before $Value)) { return }
    $k = $null
    try {
        $k = Open-CpxRegKey $Path $true
        if ($null -eq $k) { throw "cannot open $Path" }
        $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]$Type)
        Add-CpxChange $Area "$Path\$Name" (Format-CpxValue $before) (Format-CpxValue $Value) -Quiet:$Quiet
    } catch {
        Warn "EXT: failed setting $Path\$Name : $($_.Exception.Message)"
    } finally {
        if ($k) { $k.Close() }
    }
}

function Set-CpxRegMin {
    # Raises a numeric value to at least $Minimum; never lowers a larger (stricter) setting.
    param([string]$Path, [string]$Name, [int64]$Minimum, [string]$Area = 'Registry')
    $cur = Get-CpxRegValue $Path $Name
    $curN = [int64]0
    if ($null -ne $cur -and -not ($cur -is [array]) -and [int64]::TryParse("$cur", [ref]$curN) -and $curN -ge $Minimum) {
        $script:CpxExpect.Add([pscustomobject]@{ Path = $Path; Name = $Name; Value = (ConvertTo-CpxDword $curN); Type = 'DWord' })
        return
    }
    Set-CpxReg $Path $Name $Minimum 'DWord' -Area $Area
}

function Remove-CpxRegValue([string]$Path, [string]$Name, [string]$Area = 'Registry') {
    $k = $null
    try {
        $k = Open-CpxRegKey $Path $false
        if ($null -eq $k -or @($k.GetValueNames()) -notcontains $Name) { return }
        $old = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $k.Close(); $k = $null
        $k = Open-CpxRegKey $Path $true
        $k.DeleteValue($Name, $false)
        Add-CpxChange $Area "$Path\$Name" (Format-CpxValue $old) '(removed)'
    } catch {
        Warn "EXT: failed removing $Path\$Name : $($_.Exception.Message)"
    } finally {
        if ($k) { $k.Close() }
    }
}

function Get-CpxExpectMap {
    # "relative\hklm\path|valuename" (lower case) -> expected value, for policy-file comparisons.
    $map = @{}
    foreach ($e in $script:CpxExpect) {
        $nk = ConvertTo-CpxNativeKey $e.Path
        if ($nk -notmatch '^HKEY_LOCAL_MACHINE\\') { continue }
        $map[("{0}|{1}" -f $nk.Substring(19), $e.Name).ToLowerInvariant()] = $e.Value
    }
    return $map
}

function Test-CpxKeep([string]$Name) {
    foreach ($kk in @($script:CpxKeep)) { if ("$kk" -ieq $Name) { return $true } }
    return $false
}

function Test-CpxKeepSoftware([string]$Text) {
    if (-not $Text) { return $false }
    foreach ($sw in @($script:CpxKeepSw)) {
        $t = "$sw".Trim()
        if ($t.Length -ge 3 -and $Text.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function Disable-CpxService([string]$Name, [string]$Why) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    $Name = [string]$svc.Name
    if ((Test-CpxKeep $Name) -or $Name -match '(?i)CCS|CyberPatriot') { return }
    foreach ($dep in @($svc.DependentServices)) {
        if ($dep -and (Test-CpxKeep $dep.Name)) { Info "EXT: kept $Name because required service $($dep.Name) depends on it"; return }
    }
    $before = "$($svc.StartType)/$($svc.Status)"
    if ("$($svc.StartType)" -eq 'Disabled' -and "$($svc.Status)" -eq 'Stopped') { return }
    try { Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop }
    catch { & sc.exe config "$Name" start= disabled 2>&1 | Out-Null }
    if ("$($svc.Status)" -ne 'Stopped') { Stop-Service -Name $Name -Force -NoWait -ErrorAction SilentlyContinue }
    $after = Get-Service -Name $Name -ErrorAction SilentlyContinue
    $afterText = if ($after) { "$($after.StartType)" } else { 'unknown' }
    Add-CpxChange 'Services' "Disabled $Name ($Why)" $before $afterText
}

function Backup-CpxFile([string]$Path, [string]$Tag) {
    try {
        if (-not (Test-Path -LiteralPath $script:CpxBackupDir)) { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null }
        $flat = ($Path -replace '[:\\/{}]+', '_').Trim('_')
        if ($flat.Length -gt 120) { $flat = $flat.Substring($flat.Length - 120) }
        $dest = Join-Path $script:CpxBackupDir ("{0}_{1}_{2}" -f (Get-Date -Format 'HHmmss'), $Tag, $flat)
        Copy-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
        return $dest
    } catch { return $null }
}

function Move-CpxQuarantine([string]$Path, [string]$Reason) {
    try {
        if (-not (Test-Path -LiteralPath $script:CpxQuarantine)) { New-Item -ItemType Directory -Path $script:CpxQuarantine -Force -ErrorAction Stop | Out-Null }
        $flat = ($Path -replace '[:\\/]+', '_')
        $dest = Join-Path $script:CpxQuarantine ("{0}_{1}.cpq" -f (Get-Date -Format 'HHmmss'), $flat)
        Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
        Add-CpxChange 'Quarantine' "$Path ($Reason)" 'present' $dest
        return $true
    } catch {
        Warn "EXT: could not quarantine $Path : $($_.Exception.Message)"
        return $false
    }
}

function Read-CpxText([string]$Path) {
    # Reads a text file and remembers its encoding/BOM/newline so it can be written back unchanged.
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $enc = [System.Text.Encoding]::Default
    $skip = 0
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { $enc = New-Object System.Text.UnicodeEncoding($false, $true); $skip = 2 }
    elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $enc = New-Object System.Text.UTF8Encoding($true); $skip = 3 }
    $text = $enc.GetString($bytes, $skip, $bytes.Length - $skip)
    $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    return [pscustomobject]@{ Text = $text; Encoding = $enc; NewLine = $nl; Bom = ($skip -gt 0) }
}

function Write-CpxText([string]$Path, $Info, [string]$Text) {
    [byte[]]$pre = @()
    if ($Info.Bom) { [byte[]]$pre = $Info.Encoding.GetPreamble() }
    $body = $Info.Encoding.GetBytes($Text)
    $ms = New-Object System.IO.MemoryStream
    try {
        if ($pre.Length -gt 0) { $ms.Write($pre, 0, $pre.Length) }
        $ms.Write($body, 0, $body.Length)
        [System.IO.File]::WriteAllBytes($Path, $ms.ToArray())
    } finally { $ms.Dispose() }
}

function Get-CpxWeakWriters([string]$Path) {
    # SIDs of Everyone/Users/Authenticated Users/Interactive/Anonymous that can modify $Path.
    $weak = @()
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        foreach ($ace in @($acl.Access)) {
            if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
            $sid = $null
            $idName = "$($ace.IdentityReference)"
            if ($script:CpxSidCache.ContainsKey($idName)) { $sid = $script:CpxSidCache[$idName] }
            else {
                try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
                $script:CpxSidCache[$idName] = $sid
            }
            if (-not $sid) { continue }
            if ($sid -notin @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7')) { continue }
            $r = [int64]$ace.FileSystemRights
            # WriteData | AppendData | Delete | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
            if ($r -band (2 -bor 4 -bor 65536 -bor 262144 -bor 524288 -bor 1073741824 -bor 268435456)) { $weak += $sid }
        }
    } catch {}
    return @($weak | Select-Object -Unique)
}

function Read-CpxRegistryPol([string]$Path) {
    # Parses a Group Policy Registry.pol (PReg v1). Returns the entry list, or $null when malformed.
    $out = [System.Collections.Generic.List[object]]::new()
    $b = [System.IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8) { return , $out }
    if ([BitConverter]::ToUInt32($b, 0) -ne 0x67655250) { return $null }
    $i = 8
    while ($i + 1 -lt $b.Length) {
        if ([BitConverter]::ToUInt16($b, $i) -ne 0x5B) { return $null }
        $start = $i
        $i += 2
        $s = $i
        while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }
        $key = [System.Text.Encoding]::Unicode.GetString($b, $s, $i - $s)
        $i += 2
        if ($i + 1 -ge $b.Length -or [BitConverter]::ToUInt16($b, $i) -ne 0x3B) { return $null }
        $i += 2
        $s = $i
        while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }
        $val = [System.Text.Encoding]::Unicode.GetString($b, $s, $i - $s)
        $i += 2
        if ($i + 13 -ge $b.Length) { return $null }
        if ([BitConverter]::ToUInt16($b, $i) -ne 0x3B) { return $null }
        $i += 2
        $type = [BitConverter]::ToUInt32($b, $i); $i += 4
        if ([BitConverter]::ToUInt16($b, $i) -ne 0x3B) { return $null }
        $i += 2
        $size = [BitConverter]::ToUInt32($b, $i); $i += 4
        if ([BitConverter]::ToUInt16($b, $i) -ne 0x3B) { return $null }
        $i += 2
        if ($i + [int64]$size + 2 -gt $b.Length) { return $null }
        $data = $null
        if ($size -gt 0) {
            if ($type -eq 4 -and $size -ge 4) { $data = [BitConverter]::ToUInt32($b, $i) }
            elseif ($type -eq 11 -and $size -ge 8) { $data = [BitConverter]::ToUInt64($b, $i) }
            elseif ($type -eq 1 -or $type -eq 2) { $data = [System.Text.Encoding]::Unicode.GetString($b, $i, [int]$size).TrimEnd([char]0) }
            elseif ($type -eq 7) { $data = [string[]]@([System.Text.Encoding]::Unicode.GetString($b, $i, [int]$size).Split([char]0) | Where-Object { $_ -ne '' }) }
            else { $data = "($size bytes)" }
        }
        $i += [int]$size
        if ([BitConverter]::ToUInt16($b, $i) -ne 0x5D) { return $null }
        $i += 2
        $out.Add([pscustomobject]@{ Key = $key; Value = $val; Type = $type; Data = $data; Start = $start; End = $i })
    }
    return , $out
}

function Test-CpxWeakPolEntry([string]$Key, [string]$Name, $Data) {
    # Known-weak policy entries that undo common hardening (returns a reason or $null).
    $k = $Key.ToLowerInvariant(); $n = $Name.ToLowerInvariant()
    $num = $null; $tmp = [int64]0
    if ($null -ne $Data -and -not ($Data -is [array]) -and [int64]::TryParse("$Data", [ref]$tmp)) { $num = $tmp }
    if ($k -match '^software\\policies\\microsoft\\windows defender\\exclusions\\(paths|extensions|processes|ipaddresses)$') {
        if ($Name -notmatch '(?i)cyberpatriot|\\ccs') { return 'Defender exclusion planted in policy' }
        return $null
    }
    if ($k -like 'software\policies\microsoft\windows defender*' -and $n -like 'disable*' -and $num -eq 1 -and
        $n -notin @('disablelocaladminmerge', 'disableautoexclusions', 'disableenhancednotifications', 'disablescanningmappednetworkdrivesforfullscan')) {
        return 'policy disables a Defender protection'
    }
    if ($k -eq 'software\policies\microsoft\windows\windowsupdate\au' -and $n -eq 'noautoupdate' -and $num -eq 1) { return 'policy disables Automatic Updates' }
    if ($k -eq 'software\policies\microsoft\windows\windowsupdate' -and $n -in @('disablewindowsupdateaccess', 'donotconnecttowindowsupdateinternetlocations') -and $num -eq 1) { return 'policy blocks Windows Update' }
    if ($k -like 'software\policies\microsoft\windows\powershell\*' -and $n -in @('enablescriptblocklogging', 'enablemodulelogging', 'enabletranscripting') -and $num -eq 0) { return 'policy disables PowerShell logging' }
    if ($k -like 'software\policies\microsoft\windowsfirewall\*' -and $n -eq 'enablefirewall' -and $num -eq 0) { return 'policy turns the firewall off' }
    if ($k -eq 'software\policies\microsoft\edge' -and $n -in @('smartscreenenabled', 'smartscreenpuaenabled') -and $num -eq 0) { return 'policy disables Edge SmartScreen' }
    if ($k -eq 'software\policies\google\chrome' -and $n -eq 'safebrowsingprotectionlevel' -and $num -eq 0) { return 'policy disables Chrome Safe Browsing' }
    if ($k -eq 'software\policies\microsoft\windows nt\terminal services' -and $n -in @('fallowunsolicited', 'fallowunsolicitedfullcontrol', 'fallowtogethelp', 'fallowfullcontrol') -and $num -eq 1) { return 'policy enables Remote Assistance' }
    if ($k -eq 'software\policies\microsoft\windows\installer' -and $n -eq 'alwaysinstallelevated' -and $num -eq 1) { return 'policy enables AlwaysInstallElevated' }
    if ($k -eq 'software\microsoft\windows\currentversion\policies\system' -and $n -eq 'enablelua' -and $num -eq 0) { return 'policy disables UAC' }
    return $null
}

function Repair-CpxPolFile {
    # Removes Registry.pol entries that conflict with tracked hardening or are known-weak.
    param([string]$PolPath, [string]$Label, [hashtable]$ExpectMap)
    $entries = Read-CpxRegistryPol $PolPath
    if ($null -eq $entries) { Add-CpxTodo "Group Policy file could not be parsed ($Label): $PolPath - review it manually."; return }
    $reasons = @{}
    foreach ($pe in $entries) {
        $vn = [string]$pe.Value
        $keyN = ([string]$pe.Key).Trim('\')
        $reason = $null
        if ($vn -match '^\*\*delvals\.?$') {
            $prefix = ($keyN + '|').ToLowerInvariant()
            foreach ($mk in @($ExpectMap.Keys)) { if ($mk.StartsWith($prefix)) { $reason = 'deletes tracked hardening values'; break } }
        } elseif ($vn -match '^\*\*del\.(.+)$') {
            $mk = ("{0}|{1}" -f $keyN, $Matches[1]).ToLowerInvariant()
            if ($ExpectMap.ContainsKey($mk)) { $reason = 'deletes a tracked hardening value' }
        } elseif ($vn -notmatch '^\*\*') {
            $mk = ("{0}|{1}" -f $keyN, $vn).ToLowerInvariant()
            if ($ExpectMap.ContainsKey($mk)) {
                if (-not (Test-CpxValueEqual $pe.Data $ExpectMap[$mk])) { $reason = 'conflicts with hardened value ' + (Format-CpxValue $ExpectMap[$mk]) }
            } else {
                $reason = Test-CpxWeakPolEntry $keyN $vn $pe.Data
            }
        }
        if ($reason) { $reasons[[string]$pe.Start] = $reason }
    }
    if ($reasons.Count -eq 0) { return }
    $polBytes = [System.IO.File]::ReadAllBytes($PolPath)
    $ms = New-Object System.IO.MemoryStream
    try {
        $ms.Write($polBytes, 0, 8)
        foreach ($pe in $entries) {
            if ($reasons.ContainsKey([string]$pe.Start)) { continue }
            $ms.Write($polBytes, [int]$pe.Start, [int]($pe.End - $pe.Start))
        }
        $bak = Backup-CpxFile $PolPath 'pol'
        if (-not $bak) { Add-CpxTodo "Could not back up $PolPath; policy conflicts left in place."; return }
        [System.IO.File]::WriteAllBytes($PolPath, $ms.ToArray())
    } finally { $ms.Dispose() }
    foreach ($pe in $entries) {
        if (-not $reasons.ContainsKey([string]$pe.Start)) { continue }
        Add-CpxChange 'GroupPolicy' ("[{0}] removed policy entry {1}\{2} ({3})" -f $Label, $pe.Key, $pe.Value, $reasons[[string]$pe.Start]) (Format-CpxValue $pe.Data) '(removed)'
    }
}

function Repair-CpxAuditCsv([string]$Path, [string]$Label) {
    # Advanced-audit policy files override auditpol at every refresh: force Success+Failure, no crash-on-fail.
    $info = Read-CpxText $Path
    $lines = @($info.Text -split "`r?`n")
    $changed = 0
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $f = @($lines[$i] -split ',')
        if ($f.Count -ne 7) { continue }
        if ($f[3] -match '^\{[0-9A-Fa-f-]{36}\}$' -and $f[6].Trim() -ne '3') {
            $f[4] = 'Success and Failure'; $f[5] = ''; $f[6] = '3'
            $lines[$i] = $f -join ','; $changed++
        } elseif ($f[2] -match '^Option:CrashOnAuditFail$' -and $f[6].Trim() -notin @('', '0')) {
            $f[4] = 'Disabled'; $f[6] = '0'
            $lines[$i] = $f -join ','; $changed++
        }
    }
    if ($changed -eq 0) { return }
    if (-not (Backup-CpxFile $Path 'auditcsv')) { return }
    Write-CpxText $Path $info ($lines -join $info.NewLine)
    Add-CpxChange 'GroupPolicy' "[$Label] advanced audit policy file set to Success and Failure ($changed row(s))" 'weaker' 'Success and Failure'
}

function Repair-CpxGptTmpl {
    # Domain GPO security templates (DC only): tighten account policy, tracked registry values, dangerous rights.
    param([string]$Path, [string]$Label, [hashtable]$ExpectMap, [int]$WantLen, [int]$WantMax, [int]$WantMin, [int]$WantLock)
    $info = Read-CpxText $Path
    $lines = @($info.Text -split "`r?`n")
    $section = ''
    $notes = [System.Collections.Generic.List[string]]::new()
    $dangerRights = @('SeDebugPrivilege', 'SeTcbPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege',
        'SeLoadDriverPrivilege', 'SeCreateTokenPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeSecurityPrivilege',
        'SeSystemEnvironmentPrivilege', 'SeManageVolumePrivilege', 'SeEnableDelegationPrivilege', 'SeTrustedCredManAccessPrivilege',
        'SeCreateSymbolicLinkPrivilege', 'SeImpersonatePrivilege', 'SeRemoteShutdownPrivilege', 'SeMachineAccountPrivilege',
        'SeCreatePermanentPrivilege', 'SeLockMemoryPrivilege', 'SeRelabelPrivilege', 'SeSystemtimePrivilege', 'SeShutdownPrivilege')
    $logonRights = @('SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight')
    $lowAll = '(?i)^(\*S-1-1-0|\*S-1-5-11|\*S-1-5-32-545|\*S-1-5-7|\*S-1-5-32-546|\*S-1-5-4|\*S-1-5-21-[\d-]+-(501|513|514)|Everyone|Authenticated Users|Users|Guests|Guest|ANONYMOUS LOGON|INTERACTIVE|Domain Users|Domain Guests)$'
    $lowLogon = '(?i)^(\*S-1-1-0|\*S-1-5-7|\*S-1-5-32-546|\*S-1-5-21-[\d-]+-(501|514)|Everyone|Guests|Guest|ANONYMOUS LOGON|Domain Guests)$'
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        if ($ln -match '^\s*\[(?<s>[^\]]+)\]\s*$') { $section = $Matches['s'].Trim(); continue }
        if ($section -eq 'System Access' -and $ln -match '^\s*(?<k>\w+)\s*=\s*(?<v>-?\d+)\s*$') {
            $k = $Matches['k']; $v = [int64]$Matches['v']; $new = $null
            if ($k -ieq 'MinimumPasswordLength' -and $v -lt $WantLen) { $new = $WantLen }
            elseif ($k -ieq 'PasswordComplexity' -and $v -ne 1) { $new = 1 }
            elseif ($k -ieq 'ClearTextPassword' -and $v -ne 0) { $new = 0 }
            elseif ($k -ieq 'PasswordHistorySize' -and $v -lt 24) { $new = 24 }
            elseif ($k -ieq 'MaximumPasswordAge' -and ($v -le 0 -or $v -gt $WantMax)) { $new = $WantMax }
            elseif ($k -ieq 'MinimumPasswordAge' -and $v -lt $WantMin) { $new = $WantMin }
            elseif ($k -ieq 'LockoutBadCount' -and ($v -le 0 -or $v -gt $WantLock)) { $new = $WantLock }
            elseif ($k -ieq 'LockoutDuration' -and $v -ge 0 -and $v -lt 30) { $new = 30 }
            elseif ($k -ieq 'ResetLockoutCount' -and $v -lt 30) { $new = 30 }
            elseif ($k -ieq 'LSAAnonymousNameLookup' -and $v -ne 0) { $new = 0 }
            elseif ($k -ieq 'EnableGuestAccount' -and $v -ne 0) { $new = 0 }
            if ($null -ne $new) { $lines[$i] = "$k = $new"; $notes.Add("$k $v->$new") }
        } elseif ($section -eq 'Registry Values' -and $ln -match '^\s*(?<k>MACHINE\\[^=]+?)\s*=\s*(?<t>\d+)\s*,(?<v>.*)$') {
            $full = $Matches['k']; $t = [int]$Matches['t']; $v = $Matches['v']
            $rel = $full.Substring(8)
            $cut = $rel.LastIndexOf('\')
            if ($cut -lt 1) { continue }
            $mk = ("{0}|{1}" -f $rel.Substring(0, $cut), $rel.Substring($cut + 1)).ToLowerInvariant()
            if (-not $ExpectMap.ContainsKey($mk)) { continue }
            $ev = $ExpectMap[$mk]
            if ($t -eq 4 -and -not ($ev -is [array])) {
                $cur = [int64]0
                if ([int64]::TryParse($v.Trim(), [ref]$cur) -and (Test-CpxValueEqual $cur $ev)) { continue }
                $out = [int64](ConvertTo-CpxDword $ev); if ($out -lt 0) { $out += 4294967296 }
                $lines[$i] = "$full=4,$out"; $notes.Add("$($rel.Substring($cut + 1)) $v->$out")
            } elseif ($t -eq 1 -and -not ($ev -is [array])) {
                if ((Test-CpxValueEqual $v.Trim().Trim('"') $ev)) { continue }
                $lines[$i] = "$full=1,""$ev"""; $notes.Add("$($rel.Substring($cut + 1)) $v->$ev")
            } elseif ($t -eq 7) {
                $curList = @($v -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                if ((Test-CpxValueEqual ([string[]]$curList) ([string[]]@($ev)))) { continue }
                $lines[$i] = "$full=7," + (@($ev) -join ','); $notes.Add("$($rel.Substring($cut + 1)) -> $(@($ev) -join ',')")
            }
        } elseif ($section -eq 'Privilege Rights' -and $ln -match '^\s*(?<k>Se\w+)\s*=\s*(?<v>.*)$') {
            $k = $Matches['k']; $v = $Matches['v']
            $rx = $null
            if ($k -in $dangerRights) { $rx = $lowAll } elseif ($k -in $logonRights) { $rx = $lowLogon }
            if (-not $rx) { continue }
            $members = @($v -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $keep = @($members | Where-Object { $_ -notmatch $rx })
            if ($keep.Count -ne $members.Count) {
                $gone = @($members | Where-Object { $_ -match $rx })
                $lines[$i] = "$k = " + ($keep -join ',')
                $notes.Add("$k removed $($gone -join ' ')")
            }
        }
    }
    if ($notes.Count -eq 0) { return }
    if (-not (Backup-CpxFile $Path 'gpttmpl')) { Add-CpxTodo "Could not back up $Path; domain policy left unchanged."; return }
    Write-CpxText $Path $info ($lines -join $info.NewLine)
    foreach ($nt in $notes) { Add-CpxChange 'DomainPolicy' "[$Label] $nt" '' '' }
}

function Repair-CpxServiceSddl([string]$Sddl) {
    # Strips change-config/delete/owner/DAC rights that low-privilege principals hold on a service.
    $lowSidRx = '^(WD|AU|BU|AN|BG|IU|DU|DG|S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-7|S-1-5-32-546|S-1-5-4)$'
    $dangerSvcRights = @('DC', 'SD', 'WD', 'WO', 'GA', 'GW')
    $aceRx = '\((?<t>[A-Z]+);(?<f>[^;]*);(?<r>[^;]*);(?<o>[^;]*);(?<io>[^;]*);(?<s>[^;\)]*)\)'
    $result = [pscustomobject]@{ Sddl = $Sddl; Removed = @(); HexRisk = @() }
    if (-not $Sddl -or $Sddl -notmatch 'D:') { return $result }
    $dPos = $Sddl.IndexOf('D:')
    $sPos = $Sddl.IndexOf('S:', $dPos)
    $daclEnd = if ($sPos -gt $dPos) { $sPos } else { $Sddl.Length }
    $dacl = $Sddl.Substring($dPos, $daclEnd - $dPos)
    $sb = New-Object System.Text.StringBuilder
    $last = 0
    $removed = @(); $hex = @()
    foreach ($m in [regex]::Matches($dacl, $aceRx)) {
        [void]$sb.Append($dacl.Substring($last, $m.Index - $last))
        $ace = $m.Value
        $rights = $m.Groups['r'].Value
        if ($m.Groups['t'].Value -eq 'A' -and $m.Groups['s'].Value -match $lowSidRx) {
            if ($rights -match '^0x[0-9A-Fa-f]+$') {
                $rv = [Convert]::ToInt64($rights.Substring(2), 16)
                if ($rv -band (0x2 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)) { $hex += ("{0}:{1}" -f $m.Groups['s'].Value, $rights) }
            } elseif (($rights.Length % 2) -eq 0) {
                $tokens = @(); for ($ti = 0; $ti -lt $rights.Length; $ti += 2) { $tokens += $rights.Substring($ti, 2) }
                $keepTok = @($tokens | Where-Object { $_ -notin $dangerSvcRights })
                if ($keepTok.Count -ne $tokens.Count) {
                    $removed += ("{0}:{1}" -f $m.Groups['s'].Value, (-join @($tokens | Where-Object { $_ -in $dangerSvcRights })))
                    $ace = if ($keepTok.Count -eq 0) { '' } else { '(A;{0};{1};{2};{3};{4})' -f $m.Groups['f'].Value, (-join $keepTok), $m.Groups['o'].Value, $m.Groups['io'].Value, $m.Groups['s'].Value }
                }
            }
        }
        [void]$sb.Append($ace)
        $last = $m.Index + $m.Length
    }
    [void]$sb.Append($dacl.Substring($last))
    $newDacl = $sb.ToString()
    if ($removed.Count -gt 0 -and $newDacl -notmatch '\(A;[^;]*;[^;]*;[^;]*;[^;]*;(SY|BA|S-1-5-18|S-1-5-32-544)\)') {
        # Never leave a service without a SYSTEM/Administrators grant; report it instead.
        $hex += @($removed | ForEach-Object { "$_ (no SYSTEM/Administrators ACE present; fix manually)" })
        $removed = @()
    }
    $result.Removed = $removed
    $result.HexRisk = $hex
    if ($removed.Count -gt 0) { $result.Sddl = $Sddl.Substring(0, $dPos) + $newDacl + $Sddl.Substring($daclEnd) }
    return $result
}

# Takes write access on a folder away from Everyone/Users/Authenticated Users. Whole drives and the
# main Windows folders are never touched. Returns $true when normal users can no longer write there.
function Remove-CpxWeakWrite([string]$Folder, [string]$What) {
    $fd = "$Folder".TrimEnd('\')
    if ($fd -notmatch '^[A-Za-z]:\\[^\\]' -or $fd -match '(?i)^[a-z]:\\(Windows|Users|ProgramData|Program Files( \(x86\))?)$' -or $fd -like "$env:windir\*") { return $false }
    $wk = @(Get-CpxWeakWriters $fd)
    if ($wk.Count -eq 0) { return $true }
    & icacls.exe $fd /inheritance:d 2>&1 | Out-Null
    & icacls.exe $fd /grant '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' 2>&1 | Out-Null
    & icacls.exe $fd /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-5-4' '*S-1-5-7' 2>&1 | Out-Null
    & icacls.exe $fd /grant '*S-1-5-32-545:(OI)(CI)(RX)' 2>&1 | Out-Null
    if (@(Get-CpxWeakWriters $fd).Count -gt 0) { return $false }
    Add-CpxChange 'ACL' "Removed write access of normal users on $What $fd" ($wk -join ',') 'Users: read only'
    return $true
}

function Get-CpxHostsPlan([string[]]$Lines) {
    # Splits hosts-file lines into kept lines, hijacks of security/update/search domains, and other custom entries.
    $secRx = '(?i)(microsoft|windowsupdate|windows\.com|msftncsi|msftconnecttest|live\.com|bing\.com|office|defender|smartscreen|wdcp|update|security|antivirus|malwarebytes|avast|avg\.com|norton|symantec|mcafee|kaspersky|eset|sophos|bitdefender|trendmicro|google|gstatic|mozilla|firefox|chrome|github|cyberpatriot)'
    $localRx = '^(?i)(localhost|localhost\.localdomain|ip6-localhost|ip6-loopback)$'
    $kept = [System.Collections.Generic.List[string]]::new()
    $removed = @(); $other = @()
    foreach ($hl in @($Lines)) {
        $t = (("$hl" -split '#', 2)[0]).Trim()
        if ($t) {
            $fields = @($t -split '\s+')
            if ($fields.Count -ge 2) {
                $names = @($fields | Select-Object -Skip 1)
                if (@($names | Where-Object { $_ -match $secRx -and $_ -notmatch $localRx }).Count -gt 0) { $removed += "$hl".Trim(); continue }
                if (@($names | Where-Object { $_ -notmatch $localRx }).Count -gt 0) { $other += "$hl".Trim() }
            }
        }
        $kept.Add("$hl")
    }
    return [pscustomobject]@{ Kept = $kept.ToArray(); Removed = $removed; Other = $other }
}

function Invoke-CpxHealth {
    # Called from Section 13 (after the Group Policy refresh and the base re-assertion).
    if (-not $script:CpxRan) { return }
    if (-not (Get-Command Check-Health -ErrorAction SilentlyContinue)) { return }
    Write-Host "  --- Extension Pack read-back ---" -ForegroundColor Cyan
    $reasserted = [System.Collections.Generic.List[string]]::new()
    $bad = [System.Collections.Generic.List[string]]::new()
    $total = 0; $ok = 0
    foreach ($e in $script:CpxExpect.ToArray()) {
        $total++
        $cur = Get-CpxRegValue $e.Path $e.Name
        if ($null -eq $cur -or -not (Test-CpxValueEqual $cur $e.Value)) {
            # A Group Policy refresh can delete or revert values; put them back once.
            $reasserted.Add(("{0}\{1} ({2} -> {3})" -f $e.Path, $e.Name, (Format-CpxValue $cur), (Format-CpxValue $e.Value)))
            Set-CpxReg $e.Path $e.Name $e.Value $e.Type -Area 'Reassert' -NoVerify -Quiet
            $cur = Get-CpxRegValue $e.Path $e.Name
        }
        if ($null -ne $cur -and (Test-CpxValueEqual $cur $e.Value)) { $ok++ }
        else { $bad.Add(("{0}\{1} want {2} have {3}" -f $e.Path, $e.Name, (Format-CpxValue $e.Value), (Format-CpxValue $cur))) }
    }
    if ($reasserted.Count -gt 0) {
        Info "EXT: re-applied $($reasserted.Count) value(s) that changed after the policy refresh"
        try {
            $note = @('', "Values changed by the Group Policy refresh and re-applied at $(Get-Date -Format 's') (if a domain GPO keeps reverting one, fix it in gpmc.msc):")
            $note += @($reasserted.ToArray() | ForEach-Object { "[ ] $_" })
            Add-Content -LiteralPath $script:CpxChecklist -Value $note -Encoding UTF8 -ErrorAction Stop
        } catch {}
    }
    Check-Health ("EXT registry baseline verified ({0}/{1})" -f $ok, $total) ($bad.Count -eq 0)
    foreach ($b in @($bad.ToArray() | Select-Object -First 15)) { Check-Health "EXT value $b" $false }
    if (-not $script:CpxIsDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
        $hidden = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.Name -match '\$$' })
        Check-Health 'EXT no enabled hidden (dollar-suffixed) local accounts' ($hidden.Count -eq 0)
    }
    Check-Health 'EXT accessibility binaries are not shell copies' (@($script:CpxAccessibilityBad).Count -eq 0)
    $coreOff = @(foreach ($cs in @('BFE', 'mpssvc', 'EventLog', 'CryptSvc', 'Schedule', 'WinDefend', 'wscsvc', 'wuauserv', 'BITS', 'TrustedInstaller')) { if ("$(Get-CpxRegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$cs" 'Start')" -eq '4') { $cs } })
    Check-Health ("EXT security and update services are not disabled$(if ($coreOff.Count) { ': ' + ($coreOff -join ', ') })") ($coreOff.Count -eq 0)
    Check-Health 'EXT no firewall rule blocks updates, Defender or scoring' (@($script:CpxFwBlockLeft).Count -eq 0)
    if ((Test-Path variable:script:CpxWebScanned) -and $script:CpxWebScanned) {
        $wsLeft = @(@(Get-Variable -Name CpxWebShellLeft -Scope Script -ValueOnly -ErrorAction SilentlyContinue) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
        Check-Health 'EXT no web shells left in the web roots' ($wsLeft.Count -eq 0)
    }
    if (@($script:CpxAsrRules).Count -gt 0 -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
        $mpNow = Get-MpPreference -ErrorAction SilentlyContinue
        $have = @()
        if ($mpNow -and $mpNow.PSObject.Properties['AttackSurfaceReductionRules_Ids'] -and $mpNow.AttackSurfaceReductionRules_Ids) {
            $have = @($mpNow.AttackSurfaceReductionRules_Ids | ForEach-Object { "$_".ToLowerInvariant() })
        }
        $missing = @($script:CpxAsrRules | Where-Object { $_ -notin $have })
        Check-Health ("EXT Defender ASR rules configured ({0}/{1})" -f (@($script:CpxAsrRules).Count - $missing.Count), @($script:CpxAsrRules).Count) ($missing.Count -eq 0)
    }
    if ($script:CpxIsServer -and (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) {
        $openZones = @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not (Get-CpxProp $_ 'IsAutoCreated') -and "$(Get-CpxProp $_ 'SecureSecondaries')" -eq 'TransferAnyServer' })
        Check-Health 'EXT DNS zones do not allow transfers to any server' ($openZones.Count -eq 0)
    }
    if ($script:CpxIsDC -and (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) {
        $asrep = @(Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -ErrorAction SilentlyContinue)
        Check-Health 'EXT no AD users without Kerberos pre-authentication' ($asrep.Count -eq 0)
        $rev = @(Get-ADUser -Filter 'AllowReversiblePasswordEncryption -eq $true' -ErrorAction SilentlyContinue)
        Check-Health 'EXT no AD users with reversible password encryption' ($rev.Count -eq 0)
    }
    Write-Host ("  Extension ledger: {0} ({1} changes) | checklist: {2}" -f $script:CpxLedger, $script:CpxChangeCount, $script:CpxChecklist) -ForegroundColor Cyan
}

# ---------------------------------------------------------------------
# Shared state (script scope so the Section 13/14 hooks can use it)
# ---------------------------------------------------------------------
$script:CpxRan = $false
$script:CpxNotes = 'C:\CP-Notes'
try { if (-not (Test-Path -LiteralPath $script:CpxNotes)) { New-Item -Path $script:CpxNotes -ItemType Directory -Force -ErrorAction Stop | Out-Null } } catch {}
$script:CpxLedger = Join-Path $script:CpxNotes 'CP-Extension-Changes.csv'
$script:CpxChecklist = Join-Path $script:CpxNotes 'CP-Manual-Checklist.txt'
$script:CpxQuarantine = Join-Path $script:CpxNotes 'quarantine'
$script:CpxPwFile = Join-Path $script:CpxNotes 'generated-passwords.txt'
$script:CpxBackupDir = Join-Path $script:CpxNotes ("ext-backup-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:CpxChangeCount = 0
$script:CpxSidCache = @{}
$script:CpxFwBlockLeft = @()
$script:CpxAreaCount = @{}
$script:CpxExpect = [System.Collections.Generic.List[object]]::new()
$script:CpxTodo = [System.Collections.Generic.List[string]]::new()
$script:CpxAccessibilityBad = @()
$script:CpxAsrRules = @()
$script:CpxKeep = @()
$script:CpxKeepSw = @()
$script:CpxIsServer = $false
$script:CpxIsDC = $false
$script:CpxAggressive = $true
$script:CpxWebScanned = $false
$script:CpxWebShellLeft = @()

# All step variables live in this child scope so nothing leaks into Sections 12-14.
& {
    $cpxRunExt = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpxRunExt -and -not (Confirm-Prompt "Run the Extension Pack (extended security options, Group Policy conflict cleanup, Defender/ASR, firewall rule hygiene, service/persistence/role hardening)?" $true)) {
        $cpxRunExt = $false
        Warn "Extension Pack skipped by operator."
    }
    if (-not $cpxRunExt) { return }

    $script:CpxRan = $true
    try { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null } catch {}
    $cpxOs = $null
    try { $cpxOs = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
    $script:CpxIsServer = [bool]($cpxOs -and [int]$cpxOs.ProductType -ne 1)
    $script:CpxIsDC = [bool](Get-CpxVar 'IsDomainController' $false)
    if (-not $script:CpxIsDC -and $cpxOs -and [int]$cpxOs.ProductType -eq 2) { $script:CpxIsDC = $true }
    $script:CpxKeep = @(@(Get-CpxVar 'KeepServices' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $script:CpxKeepSw = @(@(Get-CpxVar 'KeepSoftware' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $script:CpxAggressive = [bool](Get-CpxVar 'Aggressive' $true)
    $cpxAuthUsers = @(@(Get-CpxVar 'AuthorizedUsers' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $cpxAuthAdmins = @(@(Get-CpxVar 'AuthorizedAdmins' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $cpxAllAuth = @(@($cpxAuthUsers) + @($cpxAuthAdmins) | Select-Object -Unique)
    $cpxListsProvided = [bool](Get-CpxVar 'ListsProvided' $false)
    $cpxCurrent = [string](Get-CpxVar 'current' $env:USERNAME)
    $cpxServiceAccts = @(@(Get-CpxVar 'ServiceAccounts' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $cpxGroupReq = @(@(Get-CpxVar 'RequiredGroupMemberships' @()) | Where-Object { $_ })
    $cpxReqPairs = @{}
    foreach ($gm in $cpxGroupReq) {
        $gp = @("$gm" -split ':', 2)
        if ($gp.Count -eq 2) { $cpxReqPairs[("{0}|{1}" -f ($gp[0].Trim() -split '\\')[-1], $gp[1].Trim()).ToLowerInvariant()] = $true }
    }
    $cpxAllowedPorts = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $cpxRDP = [bool](Get-CpxVar 'RDPRequired' $false)
    $cpxIIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')
    $cpxFTP = [bool](Get-CpxVar 'FTPRequired' $false) -or (Test-CpxKeep 'FTPSVC')
    $cpxSSH = [bool](Get-CpxVar 'OpenSSHRequired' $false) -or [bool](Get-CpxVar 'SSHRequired' $false) -or (Test-CpxKeep 'sshd')
    $cpxPrintNeeded = [bool](Get-CpxVar 'PrintingRequired' $false) -or (Test-CpxKeep 'Spooler')
    $cpxWinRMNeeded = (Test-CpxKeep 'WinRM') -or (@($cpxAllowedPorts | Where-Object { "$_" -match '(^|\D)598[56](\D|$)' }).Count -gt 0)
    $cpxMinLen = Get-CpxInt 'MinLen' 14
    $cpxMaxAge = Get-CpxInt 'MaxAge' 60
    $cpxMinAge = Get-CpxInt 'MinAge' 1
    $cpxLockout = Get-CpxInt 'Lockout' 5
    Info ("EXT context: Server={0} DC={1} IIS={2} FTP={3} SSH={4} RDP={5} Print={6} WinRM={7} Lists={8} Aggressive={9}" -f $script:CpxIsServer, $script:CpxIsDC, $cpxIIS, $cpxFTP, $cpxSSH, $cpxRDP, $cpxPrintNeeded, $cpxWinRMNeeded, $cpxListsProvided, $script:CpxAggressive)

    # -----------------------------------------------------------------
    # A. Extended Security Options / CIS registry baseline
    # -----------------------------------------------------------------
    try {
        $sysPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $wlKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $srvKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $wksKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
        $polWin = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        $polNT = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT'
        $tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'

        foreach ($kv in @(
            @('DontDisplayLastUserName', 1), @('DontDisplayUserName', 1), @('DontDisplayLockedUserId', 3),
            @('DisableCAD', 0), @('InactivityTimeoutSecs', 900), @('ShutdownWithoutLogon', 0),
            @('EnableLUA', 1), @('ConsentPromptBehaviorAdmin', 2), @('ConsentPromptBehaviorUser', 0),
            @('PromptOnSecureDesktop', 1), @('EnableInstallerDetection', 1), @('EnableSecureUIAPaths', 1),
            @('EnableVirtualization', 1), @('FilterAdministratorToken', 1), @('EnableUIADesktopToggle', 0),
            @('LocalAccountTokenFilterPolicy', 0), @('NoConnectedUser', 3), @('MSAOptional', 1),
            @('DisableAutomaticRestartSignOn', 1)
        )) { Set-CpxReg $sysPol $kv[0] $kv[1] -Area 'SecurityOptions' }

        Set-CpxReg $wlKey 'PasswordExpiryWarning' 14 -Area 'SecurityOptions'
        Set-CpxReg $wlKey 'ScRemoveOption' '1' 'String' -Area 'SecurityOptions'
        Set-CpxReg $wlKey 'ScreenSaverGracePeriod' '5' 'String' -Area 'SecurityOptions'
        Set-CpxReg $wlKey 'AllocateDASD' '0' 'String' -Area 'SecurityOptions'
        Set-CpxReg $wlKey 'AllocateCDRoms' '1' 'String' -Area 'SecurityOptions'
        Set-CpxReg $wlKey 'AllocateFloppies' '1' 'String' -Area 'SecurityOptions'

        $lnText = [string](Get-CpxRegValue $sysPol 'LegalNoticeText')
        if ([string]::IsNullOrWhiteSpace($lnText)) {
            Set-CpxReg $sysPol 'LegalNoticeCaption' 'Authorized Use Only' 'String' -Area 'SecurityOptions'
            Set-CpxReg $sysPol 'LegalNoticeText' 'This system is for authorized users only. Activity is monitored and logged; unauthorized use is prohibited.' 'String' -Area 'SecurityOptions'
        }

        foreach ($kv in @(
            @('LimitBlankPasswordUse', 1), @('NoLMHash', 1), @('LmCompatibilityLevel', 5),
            @('RestrictAnonymous', 1), @('RestrictAnonymousSAM', 1), @('EveryoneIncludesAnonymous', 0),
            @('DisableDomainCreds', 1), @('ForceGuest', 0), @('UseMachineId', 1),
            @('SCENoApplyLegacyAuditPolicy', 1), @('CrashOnAuditFail', 0), @('RunAsPPL', 1)
        )) { Set-CpxReg $lsaKey $kv[0] $kv[1] -Area 'SecurityOptions' }
        if (-not $script:CpxIsDC) { Set-CpxReg $lsaKey 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String' -Area 'SecurityOptions' }
        Set-CpxReg "$lsaKey\MSV1_0" 'allownullsessionfallback' 0 -Area 'SecurityOptions'
        Set-CpxReg "$lsaKey\MSV1_0" 'NTLMMinClientSec' 537395200 -Area 'SecurityOptions'
        Set-CpxReg "$lsaKey\MSV1_0" 'NTLMMinServerSec' 537395200 -Area 'SecurityOptions'
        Set-CpxReg "$lsaKey\MSV1_0" 'AuditReceivingNTLMTraffic' 2 -Area 'SecurityOptions'
        Set-CpxReg "$lsaKey\MSV1_0" 'RestrictSendingNTLMTraffic' 1 -Area 'SecurityOptions'
        Set-CpxReg "$lsaKey\pku2u" 'AllowOnlineID' 0 -Area 'SecurityOptions'
        Set-CpxReg "$sysPol\Kerberos\Parameters" 'SupportedEncryptionTypes' 2147483640 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'Negotiate' 0 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM' 'RelaxMinimumPasswordLengthLimits' 1 -Area 'SecurityOptions'

        foreach ($kv in @(
            @('RequireSecuritySignature', 1), @('EnableSecuritySignature', 1), @('RestrictNullSessAccess', 1),
            @('AutoDisconnect', 15), @('EnableForcedLogoff', 1), @('SmbServerNameHardeningLevel', 1),
            @('SMB1', 0), @('DisableCompression', 1)
        )) { Set-CpxReg $srvKey $kv[0] $kv[1] -Area 'SMB' }
        Set-CpxReg $srvKey 'NullSessionPipes' ([string[]]@()) 'MultiString' -Area 'SMB'
        Set-CpxReg $srvKey 'NullSessionShares' ([string[]]@()) 'MultiString' -Area 'SMB'
        foreach ($kv in @(@('RequireSecuritySignature', 1), @('EnableSecuritySignature', 1), @('EnablePlainTextPassword', 0))) { Set-CpxReg $wksKey $kv[0] $kv[1] -Area 'SMB' }
        Set-CpxReg "$polWin\LanmanWorkstation" 'AllowInsecureGuestAuth' 0 -Area 'SMB'

        $nlKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        foreach ($kv in @(@('RequireSignOrSeal', 1), @('SealSecureChannel', 1), @('SignSecureChannel', 1), @('DisablePasswordChange', 0), @('MaximumPasswordAge', 30), @('RequireStrongKey', 1))) {
            Set-CpxReg $nlKey $kv[0] $kv[1] -Area 'SecurityOptions'
        }
        if ($script:CpxIsDC) {
            Set-CpxReg $nlKey 'FullSecureChannelProtection' 1 -Area 'DomainController'
            Set-CpxReg $nlKey 'RefusePasswordChange' 0 -Area 'DomainController'
            Remove-CpxRegValue $nlKey 'VulnerableChannelAllowList' 'DomainController'
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2 -Area 'DomainController'
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 1 -Area 'DomainController'
            $dsrm = Get-CpxRegValue $lsaKey 'DsrmAdminLogonBehavior'
            if ($null -ne $dsrm -and "$dsrm" -ne '0') { Set-CpxReg $lsaKey 'DsrmAdminLogonBehavior' 0 -Area 'DomainController' }
        }

        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' 0 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SetCommand' 0 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'ObCaseInsensitive' 1 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'DisableExceptionChainValidation' 0 -Area 'ExploitProtection'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1 -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems' 'Optional' ([string[]]@()) 'MultiString' -Area 'SecurityOptions'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1 -Area 'SecurityOptions'

        $tcp = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
        $tcp6 = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
        foreach ($kv in @(@('DisableIPSourceRouting', 2), @('EnableICMPRedirect', 0), @('PerformRouterDiscovery', 0), @('TcpMaxDataRetransmissions', 3), @('KeepAliveTime', 300000), @('EnableDeadGWDetect', 0))) {
            Set-CpxReg $tcp $kv[0] $kv[1] -Area 'Network'
        }
        foreach ($kv in @(@('DisableIPSourceRouting', 2), @('TcpMaxDataRetransmissions', 3))) { Set-CpxReg $tcp6 $kv[0] $kv[1] -Area 'Network' }
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1 -Area 'Network'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' 2 -Area 'Network'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0 -Area 'Network'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' 90 -Area 'Logging'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\RasMan\Parameters' 'DisableSavePassword' 1 -Area 'Network'

        Set-CpxReg "$polWin\Network Connections" 'NC_AllowNetBridge_NLA' 0 -Area 'Network'
        Set-CpxReg "$polWin\Network Connections" 'NC_ShowSharedAccessUI' 0 -Area 'Network'
        Set-CpxReg "$polWin\Network Connections" 'NC_StdDomainUserSetLocation' 1 -Area 'Network'
        Set-CpxReg "$polWin\NetworkProvider\HardenedPaths" '\\*\NETLOGON' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String' -Area 'Network'
        Set-CpxReg "$polWin\NetworkProvider\HardenedPaths" '\\*\SYSVOL' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String' -Area 'Network'
        foreach ($n in @('EnableRegistrars', 'DisableFlashConfigRegistrar', 'DisableInBand802DOT11Registrar', 'DisableUPnPRegistrar', 'DisableWPDRegistrar')) {
            Set-CpxReg "$polWin\WCN\Registrars" $n 0 -Area 'Network'
        }
        Set-CpxReg "$polWin\WCN\UI" 'DisableWcnUi' 1 -Area 'Network'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Peernet' 'Disabled' 1 -Area 'Network'
        Set-CpxReg "$polWin\WcmSvc\GroupPolicy" 'fMinimizeConnections' 3 -Area 'Network'
        Set-CpxReg "$polNT\DNSClient" 'EnableMulticast' 0 -Area 'Network'
        Set-CpxReg "$polNT\DNSClient" 'DisableSmartNameResolution' 1 -Area 'Network'
        if (-not $script:CpxIsServer) {
            Set-CpxReg "$polNT\Rpc" 'RestrictRemoteClients' 1 -Area 'Network'
            Set-CpxReg "$polNT\Rpc" 'EnableAuthEpResolution' 1 -Area 'Network'
        }

        foreach ($kv in @(@('DontDisplayNetworkSelectionUI', 1), @('DontEnumerateConnectedUsers', 1), @('EnumerateLocalUsers', 0), @('DisableLockScreenAppNotifications', 1), @('BlockDomainPicturePassword', 1), @('AllowDomainPINLogon', 0), @('EnableSmartScreen', 1), @('EnableCdp', 0), @('BlockUserFromShowingAccountDetailsOnSignin', 1))) {
            Set-CpxReg "$polWin\System" $kv[0] $kv[1] -Area 'SystemPolicy'
        }
        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' 'EnumerateAdministrators' 0 -Area 'SystemPolicy'
        Set-CpxReg "$polWin\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" 'Deny_Execute' 1 -Area 'SystemPolicy'
        Set-CpxReg "$polWin\CredUI" 'DisablePasswordReveal' 1 -Area 'SystemPolicy'
        Set-CpxReg "$polWin\CredentialsDelegation" 'AllowProtectedCreds' 1 -Area 'SystemPolicy'
        Set-CpxReg "$sysPol\CredSSP\Parameters" 'AllowEncryptionOracle' 0 -Area 'SystemPolicy'
        Set-CpxReg "$polWin\Personalization" 'NoLockScreenCamera' 1 -Area 'SystemPolicy'
        Set-CpxReg "$polWin\Personalization" 'NoLockScreenSlideshow' 1 -Area 'SystemPolicy'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization' 'AllowInputPersonalization' 0 -Area 'Privacy'
        Set-CpxReg "$polWin\AdvertisingInfo" 'DisabledByGroupPolicy' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\GameDVR" 'AllowGameDVR' 0 -Area 'Privacy'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace' 'AllowWindowsInkWorkspace' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\Windows Search" 'AllowIndexingEncryptedStoresOrItems' 0 -Area 'Privacy'
        Set-CpxReg "$polWin\Windows Search" 'AllowCortana' 0 -Area 'Privacy'
        Set-CpxReg "$polWin\CloudContent" 'DisableWindowsConsumerFeatures' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\Explorer" 'NoAutoplayfornonVolume' 1 -Area 'AutoPlay'
        Set-CpxReg "$polWin\Explorer" 'NoDataExecutionPrevention' 0 -Area 'ExploitProtection'
        Set-CpxReg "$polWin\Explorer" 'NoHeapTerminationOnCorruption' 0 -Area 'ExploitProtection'
        $expPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Set-CpxReg $expPol 'NoAutorun' 1 -Area 'AutoPlay'
        Set-CpxReg $expPol 'NoDriveTypeAutoRun' 255 -Area 'AutoPlay'
        Set-CpxReg $expPol 'PreXPSP2ShellProtocolBehavior' 0 -Area 'ExploitProtection'
        Set-CpxReg $expPol 'NoWebServices' 1 -Area 'SystemPolicy'
        Set-CpxReg $expPol 'NoInternetOpenWith' 1 -Area 'SystemPolicy'
        $pwrKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51'
        Set-CpxReg $pwrKey 'DCSettingIndex' 1 -Area 'SystemPolicy'
        Set-CpxReg $pwrKey 'ACSettingIndex' 1 -Area 'SystemPolicy'

        Set-CpxReg "$polNT\Printers" 'DisableWebPnPDownload' 1 -Area 'Printing'
        Set-CpxReg "$polNT\Printers" 'DisableHTTPPrinting' 1 -Area 'Printing'
        Set-CpxReg "$polNT\Printers" 'CopyFilesPolicy' 1 -Area 'Printing'
        Set-CpxReg "$polNT\Printers" 'RedirectionguardPolicy' 1 -Area 'Printing'
        Set-CpxReg "$polNT\Printers\PointAndPrint" 'RestrictDriverInstallationToAdministrators' 1 -Area 'Printing'
        Set-CpxReg "$polNT\Printers\PointAndPrint" 'NoWarningNoElevationOnInstall' 0 -Area 'Printing'
        Set-CpxReg "$polNT\Printers\PointAndPrint" 'UpdatePromptSettings' 0 -Area 'Printing'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1 -Area 'Printing'
        if (-not $cpxPrintNeeded) { Set-CpxReg "$polNT\Printers" 'RegisterSpoolerRemoteRpcEndPoint' 2 -Area 'Printing' }

        Set-CpxReg "$polWin\Installer" 'EnableUserControl' 0 -Area 'Installer'
        Set-CpxReg "$polWin\Installer" 'AlwaysInstallElevated' 0 -Area 'Installer'
        Set-CpxReg "$polWin\Installer" 'SafeForScripting' 0 -Area 'Installer'

        foreach ($kv in @(@('AllowBasic', 0), @('AllowUnencryptedTraffic', 0), @('AllowDigest', 0))) { Set-CpxReg "$polWin\WinRM\Client" $kv[0] $kv[1] -Area 'WinRM' }
        foreach ($kv in @(@('AllowBasic', 0), @('AllowUnencryptedTraffic', 0), @('DisableRunAs', 1))) { Set-CpxReg "$polWin\WinRM\Service" $kv[0] $kv[1] -Area 'WinRM' }
        if (-not $script:CpxIsServer -and -not $cpxWinRMNeeded) { Set-CpxReg "$polWin\WinRM\Service\WinRS" 'AllowRemoteShellAccess' 0 -Area 'WinRM' }

        foreach ($kv in @(
            @('fAllowUnsolicited', 0), @('fAllowToGetHelp', 0), @('DisablePasswordSaving', 1), @('fDisableCdm', 1),
            @('fDisableCcm', 1), @('fDisableLPT', 1), @('fDisablePNPRedir', 1), @('fPromptForPassword', 1),
            @('fEncryptRPCTraffic', 1), @('MinEncryptionLevel', 3), @('SecurityLayer', 2), @('UserAuthentication', 1),
            @('MaxIdleTime', 900000), @('MaxDisconnectionTime', 60000), @('DeleteTempDirsOnExit', 1),
            @('PerSessionTempDir', 1), @('fSingleSessionPerUser', 1)
        )) { Set-CpxReg $tsPol $kv[0] $kv[1] -Area 'RemoteDesktop' }

        foreach ($prof in @('DomainProfile', 'PrivateProfile', 'PublicProfile')) {
            $fp = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$prof"
            Set-CpxReg $fp 'EnableFirewall' 1 -Area 'Firewall'
            Set-CpxReg $fp 'DefaultInboundAction' 1 -Area 'Firewall'
            Set-CpxReg $fp 'DefaultOutboundAction' 0 -Area 'Firewall'
            Set-CpxReg $fp 'DisableNotifications' 1 -Area 'Firewall'
            Set-CpxReg "$fp\Logging" 'LogDroppedPackets' 1 -Area 'Firewall'
            Set-CpxReg "$fp\Logging" 'LogSuccessfulConnections' 1 -Area 'Firewall'
            Set-CpxRegMin "$fp\Logging" 'LogFileSize' 16384 -Area 'Firewall'
            Set-CpxReg "$fp\Logging" 'LogFilePath' '%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log' 'ExpandString' -Area 'Firewall'
        }

        foreach ($el in @(@('Application', 32768), @('System', 32768), @('Setup', 32768), @('Security', 196608))) {
            Set-CpxRegMin "$polWin\EventLog\$($el[0])" 'MaxSize' $el[1] -Area 'Logging'
            Set-CpxReg "$polWin\EventLog\$($el[0])" 'Retention' '0' 'String' -Area 'Logging'
        }

        # Defender policy (no Disable* values here: the base removes those; preferences are set in step D)
        $wd = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        Set-CpxReg $wd 'PUAProtection' 1 -Area 'Defender'
        Set-CpxReg "$wd\MpEngine" 'MpEnablePus' 1 -Area 'Defender'
        Set-CpxReg "$wd\MpEngine" 'MpCloudBlockLevel' 2 -Area 'Defender'
        Set-CpxReg "$wd\MpEngine" 'EnableFileHashComputation' 1 -Area 'Defender'
        Set-CpxReg "$wd\Spynet" 'SpynetReporting' 2 -Area 'Defender'
        Set-CpxReg "$wd\Spynet" 'SubmitSamplesConsent' 1 -Area 'Defender'
        Set-CpxReg "$wd\Spynet" 'LocalSettingOverrideSpynetReporting' 0 -Area 'Defender'
        Set-CpxReg "$wd\Scan" 'CheckForSignaturesBeforeRunningScan' 1 -Area 'Defender'
        Set-CpxReg "$wd\Windows Defender Exploit Guard\Network Protection" 'EnableNetworkProtection' 1 -Area 'Defender'

        if ($script:CpxIsServer) {
            foreach ($esc in @('HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}')) {
                if (Test-Path -LiteralPath $esc) { Set-CpxReg $esc 'IsInstalled' 1 -Area 'IE-ESC' }
            }
        }

        $chromeKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
        $edgeKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        # Unconditional: images plant weak browser policies (SmartScreen off, popups allowed, ...) as scored items.
        foreach ($bk in @($chromeKey, $edgeKey)) {
            Set-CpxReg $bk 'DownloadRestrictions' 1 -Area 'Browser'
            Set-CpxReg $bk 'SSLErrorOverrideAllowed' 0 -Area 'Browser'
            Set-CpxReg $bk 'BlockExternalExtensions' 1 -Area 'Browser'
            Set-CpxReg $bk 'ImportSavedPasswords' 0 -Area 'Browser'
            Set-CpxReg $bk 'SitePerProcess' 1 -Area 'Browser'
            Set-CpxReg $bk 'AutofillCreditCardEnabled' 0 -Area 'Browser'
            Set-CpxReg $bk 'AutofillAddressEnabled' 0 -Area 'Browser'
            Set-CpxReg $bk 'PasswordManagerEnabled' 0 -Area 'Browser'
            Set-CpxReg $bk 'DefaultPopupsSetting' 2 -Area 'Browser'
            Set-CpxReg $bk 'SSLVersionMin' 'tls1.2' 'String' -Area 'Browser'
            Set-CpxReg $bk 'BrowserGuestModeEnabled' 0 -Area 'Browser'
        }
        Set-CpxReg $chromeKey 'RemoteAccessHostFirewallTraversal' 0 -Area 'Browser'
        Set-CpxRegMin $chromeKey 'SafeBrowsingProtectionLevel' 1 -Area 'Browser'
        Set-CpxReg $chromeKey 'SafeBrowsingProceedAnywayDisabled' 1 -Area 'Browser'
        Set-CpxReg $edgeKey 'SmartScreenEnabled' 1 -Area 'Browser'
        Set-CpxReg $edgeKey 'SmartScreenPuaEnabled' 1 -Area 'Browser'
        Set-CpxReg $edgeKey 'PreventSmartScreenPromptOverride' 1 -Area 'Browser'
        Set-CpxReg $edgeKey 'PreventSmartScreenPromptOverrideForFiles' 1 -Area 'Browser'
        Set-CpxReg $edgeKey 'TyposquattingCheckerEnabled' 1 -Area 'Browser'
        foreach ($fl in @("$chromeKey\ExtensionInstallForcelist", "$edgeKey\ExtensionInstallForcelist", 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist')) {
            $flk = Open-CpxRegKey $fl $false
            if ($null -eq $flk) { continue }
            $entries = @(); foreach ($vn in @($flk.GetValueNames())) { $entries += ("{0}={1}" -f $vn, $flk.GetValue($vn)) }
            $flk.Close()
            if ($entries.Count -eq 0) { continue }
            if (Test-CpxKeepSoftware ($entries -join ' ')) { Add-CpxTodo "Force-installed browser extensions kept (README software match): $fl"; continue }
            try {
                Remove-Item -LiteralPath $fl -Recurse -Force -ErrorAction Stop
                Add-CpxChange 'Browser' "Removed force-installed browser extension policy $fl" ($entries -join '; ') '(removed)'
            } catch { Add-CpxTodo "Review force-installed browser extensions in $fl : $($entries -join '; ')" }
        }

        # Additional CIS values (set here so step B also removes Group Policy entries that would undo them)
        Set-CpxReg $sysPol 'UndockWithoutLogon' 0 -Area 'SecurityOptions'
        Set-CpxReg $sysPol 'BlockHostedAppAccessWinRT' 1 -Area 'SecurityOptions'
        if ("$(Get-CpxRegValue $sysPol 'DisableBkGndGroupPolicy')" -eq '1') { Remove-CpxRegValue $sysPol 'DisableBkGndGroupPolicy' 'GroupPolicy' }
        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'AllowOnlineTips' 0 -Area 'Privacy'
        foreach ($kv in @(@('EnableActivityFeed', 0), @('PublishUserActivities', 0), @('UploadUserActivities', 0), @('AllowCrossDeviceClipboard', 0), @('EnableFontProviders', 0))) {
            Set-CpxReg "$polWin\System" $kv[0] $kv[1] -Area 'Privacy'
        }
        $regCse = "$polWin\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
        Set-CpxReg $regCse 'NoBackgroundPolicy' 0 -Area 'GroupPolicy'
        Set-CpxReg $regCse 'NoGPOListChanges' 0 -Area 'GroupPolicy'
        Set-CpxReg "$polWin\PreviewBuilds" 'AllowBuildPreview' 0 -Area 'WindowsUpdate'
        Set-CpxReg "$polWin\DataCollection" 'DoNotShowFeedbackNotifications' 1 -Area 'Privacy'
        foreach ($kv in @(@('AllowSearchToUseLocation', 0), @('ConnectedSearchUseWeb', 0), @('DisableWebSearch', 1))) { Set-CpxReg "$polWin\Windows Search" $kv[0] $kv[1] -Area 'Privacy' }
        Set-CpxReg "$polWin\SettingSync" 'DisableSettingSync' 2 -Area 'Privacy'
        Set-CpxReg "$polWin\SettingSync" 'DisableSettingSyncUserOverride' 1 -Area 'Privacy'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds' 'DisableEnclosureDownload' 1 -Area 'Browser'
        Set-CpxReg "$polWin\AppCompat" 'DisableInventory' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\Explorer" 'NoUseStoreOpenWith' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\CloudContent" 'DisableConsumerAccountStateContent' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\CloudContent" 'DisableCloudOptimizedContent' 1 -Area 'Privacy'
        Set-CpxReg "$polWin\AppPrivacy" 'LetAppsActivateWithVoiceAboveLock' 2 -Area 'Privacy'
        Set-CpxReg "$polWin\TextInput" 'AllowLinguisticDataCollection' 0 -Area 'Privacy'
        Set-CpxReg "$polWin\Messaging" 'AllowMessageSync' 0 -Area 'Privacy'
        Set-CpxReg "$polWin\ScriptedDiagnosticsProvider\Policy" 'DisableQueryRemoteServer' 0 -Area 'Privacy'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3 -Area 'SecurityOptions'
        if ($script:CpxIsDC) { Set-CpxReg $lsaKey 'SubmitControl' 0 -Area 'SecurityOptions' }
        Info "EXT: extended security-option baseline processed ($($script:CpxExpect.Count) values tracked)"
    } catch { Warn "EXT step A (security options) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # B. Group Policy conflicts. Images often plant weak settings in the
    #    local GPO (and, on DCs, in domain GPOs); they silently revert the
    #    hardening at every refresh. Remove only conflicting/known-weak
    #    entries (backups go to C:\CP-Notes\ext-backup-*).
    # -----------------------------------------------------------------
    try {
        $expectMap = Get-CpxExpectMap
        $gpRoot = Join-Path $env:windir 'System32\GroupPolicy'
        $localPol = Join-Path $gpRoot 'Machine\Registry.pol'
        if (Test-Path -LiteralPath $localPol) { Repair-CpxPolFile $localPol 'Local GPO' $expectMap }
        $localAudit = Join-Path $gpRoot 'Machine\Microsoft\Windows NT\Audit\audit.csv'
        if (Test-Path -LiteralPath $localAudit) { Repair-CpxAuditCsv $localAudit 'Local GPO' }
        if ($script:CpxIsDC) {
            $sysvolRoot = [string](Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol')
            if ($sysvolRoot) { $sysvolRoot = [Environment]::ExpandEnvironmentVariables($sysvolRoot) }
            if (-not $sysvolRoot -or -not (Test-Path -LiteralPath $sysvolRoot)) { $sysvolRoot = Join-Path $env:windir 'SYSVOL\sysvol' }
            $wantLen = [Math]::Min([Math]::Max($cpxMinLen, 8), 14)
            $wantMax = [Math]::Max($cpxMaxAge, 2)
            $wantMin = [Math]::Min([Math]::Max($cpxMinAge, 1), $wantMax - 1)
            $wantLock = [Math]::Max($cpxLockout, 3)
            $gpoDirs = @()
            foreach ($dom in @(Get-ChildItem -LiteralPath $sysvolRoot -Directory -ErrorAction SilentlyContinue)) {
                $polDir = Join-Path $dom.FullName 'Policies'
                if (Test-Path -LiteralPath $polDir) { $gpoDirs += @(Get-ChildItem -LiteralPath $polDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' }) }
            }
            $seen = @{}
            foreach ($gd in $gpoDirs) {
                if ($seen.ContainsKey($gd.Name)) { continue }
                $seen[$gd.Name] = $true
                $label = "GPO $($gd.Name)"
                try {
                    $p1 = Join-Path $gd.FullName 'Machine\Registry.pol'
                    if (Test-Path -LiteralPath $p1) { Repair-CpxPolFile $p1 $label $expectMap }
                    $p2 = Join-Path $gd.FullName 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
                    if (Test-Path -LiteralPath $p2) { Repair-CpxGptTmpl -Path $p2 -Label $label -ExpectMap $expectMap -WantLen $wantLen -WantMax $wantMax -WantMin $wantMin -WantLock $wantLock }
                    $p3 = Join-Path $gd.FullName 'Machine\Microsoft\Windows NT\Audit\audit.csv'
                    if (Test-Path -LiteralPath $p3) { Repair-CpxAuditCsv $p3 $label }
                    # Group Policy Preference passwords (cpassword) are decryptable by any domain user.
                    foreach ($gx in @(Get-ChildItem -LiteralPath $gd.FullName -Recurse -File -Filter '*.xml' -ErrorAction SilentlyContinue)) {
                        $gi = Read-CpxText $gx.FullName
                        if ($gi.Text -notmatch 'cpassword="[^"]+"') { continue }
                        if (-not (Backup-CpxFile $gx.FullName 'gpp')) { Add-CpxTodo "GPP password found in $($gx.FullName); remove it in GPMC."; continue }
                        Write-CpxText $gx.FullName $gi ([regex]::Replace($gi.Text, 'cpassword="[^"]+"', 'cpassword=""'))
                        Add-CpxChange 'DomainPolicy' "[$label] Removed stored Group Policy Preference password from $($gx.Name)" 'cpassword set' 'cpassword empty'
                        Add-CpxTodo "A GPP password was stored in $($gx.FullName); change that account's password (it was readable by every domain user)."
                    }
                } catch { Warn "EXT: GPO $($gd.Name) review error: $($_.Exception.Message)" }
            }
            Info "EXT: reviewed $($seen.Count) domain GPO(s) in SYSVOL for weak/conflicting settings"
        }
    } catch { Warn "EXT step B (Group Policy conflicts) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # C. SMB server/client configuration through the SMB cmdlets
    # -----------------------------------------------------------------
    try {
        $smbS = Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($smbS) {
            $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
            $smbWant = [ordered]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true; EnableSecuritySignature = $true; AuditSmb1Access = $true; RejectUnencryptedAccess = $true }
            foreach ($k in @($smbWant.Keys)) {
                if (-not $smbS.Parameters.ContainsKey($k) -or -not $smbCfg.PSObject.Properties[$k]) { continue }
                if ("$($smbCfg.$k)" -eq "$($smbWant[$k])") { continue }
                $sp = @{}; $sp[$k] = $smbWant[$k]
                try { Set-SmbServerConfiguration @sp -Force -Confirm:$false -ErrorAction Stop; Add-CpxChange 'SMB' "SMB server $k" "$($smbCfg.$k)" "$($smbWant[$k])" } catch {}
            }
        }
        $smbC = Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue
        if ($smbC) {
            $smbCl = Get-SmbClientConfiguration -ErrorAction Stop
            $smbCWant = [ordered]@{ RequireSecuritySignature = $true; EnableSecuritySignature = $true; EnableInsecureGuestLogons = $false }
            foreach ($k in @($smbCWant.Keys)) {
                if (-not $smbC.Parameters.ContainsKey($k) -or -not $smbCl.PSObject.Properties[$k]) { continue }
                if ("$($smbCl.$k)" -eq "$($smbCWant[$k])") { continue }
                $sp = @{}; $sp[$k] = $smbCWant[$k]
                try { Set-SmbClientConfiguration @sp -Force -Confirm:$false -ErrorAction Stop; Add-CpxChange 'SMB' "SMB client $k" "$($smbCl.$k)" "$($smbCWant[$k])" } catch {}
            }
        }
    } catch { Warn "EXT step C (SMB cmdlets) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # D. Defender: complete ASR rule set, threat-action overrides, MAPS
    # -----------------------------------------------------------------
    try {
        $mpCmd = Get-Command Set-MpPreference -ErrorAction SilentlyContinue
        if ($mpCmd -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
            $mpp = $null
            try { $mpp = Get-MpPreference -ErrorAction Stop } catch {}
            # 1 = Block, 2 = Audit, 6 = Warn. Rules that can block legitimate tools stay in Audit.
            $asrWant = [ordered]@{
                '56a863a9-875e-4185-98a7-b882c64b5ce5' = 1   # abuse of exploited vulnerable signed drivers
                '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 1   # Adobe Reader child processes
                'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 1   # Office child processes
                '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 1   # credential stealing from LSASS
                'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 1   # executable content from email/webmail
                '01443614-cd74-433a-b99e-2ecdc07bfc25' = 2   # prevalence/age/trusted-list (audit only)
                '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 1   # obfuscated scripts
                'd3e037e1-3eb8-44c8-a917-57927947596d' = 1   # JS/VBS launching downloaded executables
                '3b576869-a4ec-4529-8536-b80a7769e899' = 1   # Office creating executable content
                '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 1   # Office code injection
                '26190899-1602-49e8-8b27-eb1d0a1ce869' = 1   # Office communication app child processes
                'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 1   # persistence through WMI event subscription
                'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 2   # PSExec/WMI process creation (audit only)
                '33ddedf1-c6e0-47cb-833e-de6133960387' = 1   # rebooting into Safe Mode
                'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 1   # untrusted/unsigned processes from USB
                'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 1   # copied or impersonated system tools
                '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 1   # Win32 API calls from Office macros
                'c1db55ab-c21a-4637-bb3f-a12568109d35' = 2   # advanced ransomware protection (audit: can hit unknown tools)
            }
            if ($script:CpxIsServer) { $asrWant['a8f5898e-1dc8-49a9-9878-85004b8a61e6'] = 1 }   # webshell creation on servers
            $asrRank = @{ 0 = 0; 2 = 1; 6 = 2; 1 = 3 }
            $curIds = @(); $curActs = @()
            if ($mpp -and $mpp.PSObject.Properties['AttackSurfaceReductionRules_Ids'] -and $mpp.AttackSurfaceReductionRules_Ids) {
                $curIds = @($mpp.AttackSurfaceReductionRules_Ids)
                if ($mpp.PSObject.Properties['AttackSurfaceReductionRules_Actions'] -and $mpp.AttackSurfaceReductionRules_Actions) { $curActs = @($mpp.AttackSurfaceReductionRules_Actions) }
            }
            $curMap = @{}
            for ($ai = 0; $ai -lt $curIds.Count; $ai++) {
                if (-not $curIds[$ai]) { continue }
                $act = -1
                if ($ai -lt $curActs.Count) { $act = ConvertTo-CpxAsrAction $curActs[$ai] }
                $curMap[([string]$curIds[$ai]).ToLowerInvariant()] = $act
            }
            $asrOk = @()
            foreach ($id in @($asrWant.Keys)) {
                $want = [int]$asrWant[$id]
                $have = -1
                if ($curMap.ContainsKey($id)) { $have = [int]$curMap[$id] }
                $haveRank = -1
                if ($asrRank.ContainsKey($have)) { $haveRank = [int]$asrRank[$have] }
                if ($haveRank -ge [int]$asrRank[$want]) { $asrOk += $id; continue }   # never weaken an existing rule
                try {
                    Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $want -ErrorAction Stop
                    $asrOk += $id
                    $haveText = if ($have -ge 0) { [string]$have } else { 'unset' }
                    Add-CpxChange 'Defender' "ASR rule $id" $haveText ([string]$want)
                } catch {}
            }
            $script:CpxAsrRules = @($asrOk)
            if ($mpp -and $mpp.PSObject.Properties['AttackSurfaceReductionOnlyExclusions'] -and $mpp.AttackSurfaceReductionOnlyExclusions) {
                $asrEx = @($mpp.AttackSurfaceReductionOnlyExclusions | Where-Object { $_ -and "$_" -notmatch '(?i)CyberPatriot|\\CCS' -and "$_" -notmatch '^N/A' })
                if ($asrEx.Count -gt 0) {
                    try { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asrEx -ErrorAction Stop; Add-CpxChange 'Defender' 'Removed ASR-only exclusions' ($asrEx -join '; ') '(removed)' } catch {}
                }
            }

            if ($mpp -and $script:CpxAggressive) {
                foreach ($k in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension')) {
                    $ex = @(@(Get-CpxProp $mpp $k) | Where-Object { $_ -and "$_" -notmatch '(?i)CyberPatriot|\\CCS|^ccs' -and "$_" -notmatch '^N/A' -and -not (Test-CpxKeepSoftware "$_") })
                    if ($ex.Count -eq 0) { continue }
                    $sp = @{}; $sp[$k] = $ex
                    try { Remove-MpPreference @sp -ErrorAction Stop; Add-CpxChange 'Defender' "Removed $k entries" ($ex -join '; ') '(removed)' } catch {}
                }
            }
            if ($mpp) {
                foreach ($ta in @('LowThreatDefaultAction', 'ModerateThreatDefaultAction', 'HighThreatDefaultAction', 'SevereThreatDefaultAction', 'UnknownThreatDefaultAction')) {
                    if (-not $mpp.PSObject.Properties[$ta] -or -not $mpCmd.Parameters.ContainsKey($ta)) { continue }
                    $tv = "$($mpp.$ta)"
                    if ($tv -in @('6', '9', 'Allow', 'NoAction')) {
                        $sp = @{}; $sp[$ta] = 'Quarantine'
                        try { Set-MpPreference @sp -ErrorAction Stop; Add-CpxChange 'Defender' $ta $tv 'Quarantine' } catch {}
                    }
                }
                if ($mpp.PSObject.Properties['ThreatIDDefaultAction_Ids'] -and $mpp.ThreatIDDefaultAction_Ids) {
                    $tids = @($mpp.ThreatIDDefaultAction_Ids)
                    $tacts = @()
                    if ($mpp.PSObject.Properties['ThreatIDDefaultAction_Actions'] -and $mpp.ThreatIDDefaultAction_Actions) { $tacts = @($mpp.ThreatIDDefaultAction_Actions) }
                    $badIds = @()
                    for ($ti = 0; $ti -lt $tids.Count; $ti++) {
                        $act = ''
                        if ($ti -lt $tacts.Count) { $act = "$($tacts[$ti])" }
                        if ($act -in @('6', '9', 'Allow', 'NoAction')) { $badIds += $tids[$ti] }
                    }
                    if ($badIds.Count -gt 0) {
                        try { Remove-MpPreference -ThreatIDDefaultAction_Ids $badIds -ErrorAction Stop; Add-CpxChange 'Defender' "Removed $($badIds.Count) per-threat 'Allow' override(s)" ($badIds -join ',') '(removed)' } catch {}
                    }
                }
            }

            $mpWant = [ordered]@{}
            if ($script:CpxIsServer) { $mpWant['AllowNetworkProtectionOnWinServer'] = $true }
            foreach ($pair in @(
                @('DisableRealtimeMonitoring', $false), @('DisableBehaviorMonitoring', $false), @('DisableIOAVProtection', $false),
                @('DisableScriptScanning', $false), @('DisableArchiveScanning', $false), @('DisableEmailScanning', $false),
                @('DisableRemovableDriveScanning', $false), @('DisableBlockAtFirstSeen', $false), @('CheckForSignaturesBeforeRunningScan', $true),
                @('PUAProtection', 1), @('MAPSReporting', 2), @('SubmitSamplesConsent', 1), @('CloudBlockLevel', 2), @('CloudExtendedTimeout', 50),
                @('EnableNetworkProtection', 1), @('EnableFileHashComputation', $true), @('SignatureUpdateInterval', 4),
                @('DisableIntrusionPreventionSystem', $false), @('DisableScanningNetworkFiles', $false), @('DisableInboundConnectionFiltering', $false),
                @('DisableDnsParsing', $false), @('DisableDnsOverTcpParsing', $false), @('DisableHttpParsing', $false), @('DisableTlsParsing', $false),
                @('DisableRdpParsing', $false), @('DisableSshParsing', $false), @('DisableSmtpParsing', $false), @('DisableFtpParsing', $false),
                @('RealTimeScanDirection', 0), @('UILockdown', $false)
            )) { $mpWant[$pair[0]] = $pair[1] }
            if ($mpp) {
                # 8 = never. Only planted "never" schedules are changed.
                foreach ($k in @('ScanScheduleDay', 'RemediationScheduleDay')) { if ("$(Get-CpxProp $mpp $k)" -eq '8') { $mpWant[$k] = 0 } }
                $sigOrder = "$(Get-CpxProp $mpp 'SignatureFallbackOrder')"
                if ($sigOrder -and $sigOrder -notmatch 'MicrosoftUpdateServer|MMPC') { $mpWant['SignatureFallbackOrder'] = 'MicrosoftUpdateServer|MMPC' }
                $mpRem = Get-Command Remove-MpPreference -ErrorAction SilentlyContinue
                $ipEx = @(@(Get-CpxProp $mpp 'ExclusionIpAddress') | Where-Object { $_ -and "$_" -notmatch '^N/A' })
                if ($ipEx.Count -gt 0) {
                    try { Remove-MpPreference -ExclusionIpAddress $ipEx -ErrorAction Stop; Add-CpxChange 'Defender' 'Removed IP address exclusions' ($ipEx -join '; ') '(removed)' }
                    catch { Add-CpxTodo "Defender ignores traffic of $($ipEx -join ', '). Remove it with: Remove-MpPreference -ExclusionIpAddress <address>" }
                }
                foreach ($k in @('ProxyServer', 'ProxyPacUrl')) {
                    $pv = "$(Get-CpxProp $mpp $k)"
                    if (-not $pv) { continue }
                    if ($mpRem -and $mpRem.Parameters.ContainsKey($k)) {
                        $sp = @{}; $sp[$k] = $true
                        try { Remove-MpPreference @sp -ErrorAction Stop; Add-CpxChange 'Defender' "Removed Defender $k (it can cut off updates and cloud protection)" $pv '(removed)'; continue } catch {}
                    }
                    Add-CpxTodo "Defender uses $k '$pv'. Remove it if the README does not mention this proxy."
                }
            }
            $pending = @()
            foreach ($k in @($mpWant.Keys)) {
                if (-not $mpCmd.Parameters.ContainsKey($k)) { continue }
                $cur = ''
                if ($mpp -and $mpp.PSObject.Properties[$k]) { $cur = "$($mpp.$k)" }
                if ($cur -eq "$($mpWant[$k])") { continue }
                $sp = @{}; $sp[$k] = $mpWant[$k]
                try { Set-MpPreference @sp -ErrorAction Stop; $pending += [pscustomobject]@{ K = $k; Before = $cur } } catch {}
            }
            if ($pending.Count -gt 0) {
                $mpAfter = $null
                try { $mpAfter = Get-MpPreference -ErrorAction Stop } catch {}
                foreach ($pd in $pending) {
                    $now = '?'
                    if ($mpAfter -and $mpAfter.PSObject.Properties[$pd.K]) { $now = "$($mpAfter.($pd.K))" }
                    if ($now -eq "$($mpWant[$pd.K])") { Add-CpxChange 'Defender' $pd.K $pd.Before $now }
                    else { Add-CpxTodo "Defender setting $($pd.K) did not stick (now '$now'). Tamper Protection or a policy may block it; set it in Windows Security." }
                }
            }
        }
    } catch { Warn "EXT step D (Defender/ASR) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # E. Firewall rule hygiene: disable inbound allow rules for hacking/
    #    remote-access tools, programs in user-writable folders, and
    #    custom "allow every port" rules. README CP-* rules are kept.
    # -----------------------------------------------------------------
    try {
        if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
            $appMap = @{}; $portMap = @{}; $addrMap = @{}; $svcMap = @{}
            foreach ($af in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) { $appMap[[string]$af.InstanceID] = "$($af.Program)" }
            foreach ($pf in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) { $portMap[[string]$pf.InstanceID] = $pf }
            foreach ($adf in @(Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)) { $addrMap[[string]$adf.InstanceID] = "$($adf.RemoteAddress)" }
            foreach ($sf in @(Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue)) { $svcMap[[string]$sf.InstanceID] = "$($sf.Service)" }
            $toolExact = '(?i)\\(nc|nc64|ncat|netcat|socat|psexec|psexec64|psexesvc|paexec|plink|nmap|zenmap|wce|cain|hydra|hashcat|chisel|ngrok|frpc|frps|tvnserver|winvnc|vncserver|radmin|ammyy|aa_v3|anydesk|teamviewer|teamviewer_service|tv_w32|tv_x64|meterpreter|beacon|mimikatz|procdump|procdump64|lazagne|pwdump|fgdump|gsecdump|rubeus|sharphound|bloodhound|responder|ophcrack|john|cracker|keylogger|backdoor|bindshell|revshell|reverse_shell)\.exe$'
            $toolPrefix = '(?i)\\(mimikatz|lazagne|netcat|tightvnc|ultravnc|realvnc|teamviewer|anydesk|ammyy|radmin|meterpreter|metasploit|cobaltstrike|keylogger|backdoor)[^\\]*\.exe$'
            $userPathRx = '(?i)^[a-z]:\\(users\\public\\|users\\[^\\]+\\(downloads|desktop|documents|music|videos|pictures|appdata\\local\\temp)\\|temp\\|windows\\temp\\|perflogs\\|\$recycle\.bin\\)'
            $fwDisabled = 0
            # Clear-text, remote-control and backdoor ports. The value is the service that may need the port.
            $riskPort = @{ '21/TCP' = 'FTPSVC'; '23/TCP' = 'TlntSvr'; '69/UDP' = 'WDSServer'; '161/UDP' = 'SNMP'; '162/UDP' = 'SNMPTRAP'; '512/TCP' = ''; '513/TCP' = ''; '514/TCP' = ''; '1337/TCP' = ''; '4444/TCP' = ''; '5554/TCP' = ''; '5800/TCP' = ''; '5900/TCP' = ''; '5901/TCP' = ''; '6666/TCP' = ''; '6667/TCP' = ''; '12345/TCP' = ''; '31337/TCP' = '' }
            foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue)) {
                $dn = "$($r.DisplayName)"
                if ($dn -like 'CP-*') { continue }
                $iid = [string]$r.InstanceID
                $prog = ''
                if ($appMap.ContainsKey($iid)) { $prog = [Environment]::ExpandEnvironmentVariables($appMap[$iid]) }
                if ((Test-CpxKeepSoftware $prog) -or (Test-CpxKeepSoftware $dn)) { continue }
                $reason = $null
                if ($prog -and $prog -ne 'Any' -and ($prog -match $toolExact -or $prog -match $toolPrefix)) { $reason = 'hacking/remote-access tool' }
                elseif ($prog -and $prog -ne 'Any' -and $prog -match $userPathRx) { $reason = 'program in a user-writable folder' }
                else {
                    $lp = 'Any'; $proto = 'Any'; $raddr = 'Any'; $svcN = 'Any'
                    if ($portMap.ContainsKey($iid)) { $lp = "$($portMap[$iid].LocalPort)"; $proto = "$($portMap[$iid].Protocol)" -replace '^6$', 'TCP' -replace '^17$', 'UDP' }
                    if ($addrMap.ContainsKey($iid)) { $raddr = $addrMap[$iid] }
                    if ($svcMap.ContainsKey($iid)) { $svcN = $svcMap[$iid] }
                    if (-not $r.Group -and ($prog -eq '' -or $prog -eq 'Any') -and $lp -eq 'Any' -and $proto -in @('Any', 'TCP', 'UDP') -and $raddr -eq 'Any' -and $svcN -eq 'Any') { $reason = 'custom rule allowing every inbound port' }
                    elseif ($lp -match '^\d+( \d+)*$') {
                        $lpAll = @($lp -split ' ')
                        $lpBad = @($lpAll | Where-Object {
                            $rk = "$_/$proto".ToUpperInvariant()
                            $riskPort.ContainsKey($rk) -and -not (Test-AllowedPortFilter -AllowedSpecs $cpxAllowedPorts -LocalPort $_ -Protocol $proto) -and -not ($riskPort[$rk] -and (Test-CpxKeep $riskPort[$rk])) -and -not ($rk -eq '21/TCP' -and $cpxFTP)
                        })
                        if ($lpBad.Count -eq $lpAll.Count) { $reason = "opens insecure port $lp/$proto that the README does not list" }
                        elseif ($lpBad.Count -gt 0) {
                            $lpGood = [string[]]@($lpAll | Where-Object { $_ -notin $lpBad })
                            try {
                                if (-not $script:CpxAggressive) { throw 'report only' }
                                Set-NetFirewallRule -Name $r.Name -LocalPort $lpGood -ErrorAction Stop
                                Add-CpxChange 'Firewall' "Closed insecure port(s) $($lpBad -join ', ')/$proto in inbound rule '$dn'" $lp ($lpGood -join ' ')
                            } catch { Add-CpxTodo "Inbound firewall rule '$dn' opens $lp/$proto. Remove the insecure port(s) $($lpBad -join ', ') from it." }
                        }
                    }
                }
                if ($reason) {
                    try {
                        Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop
                        $fwDisabled++
                        $progNote = if ($prog -and $prog -ne 'Any') { " ($prog)" } else { '' }
                        Add-CpxChange 'Firewall' ("Disabled inbound rule '{0}' - {1}{2}" -f $dn, $reason, $progNote) 'enabled' 'disabled'
                    } catch { Add-CpxTodo "Inbound firewall rule '$dn' looks unsafe ($reason) but could not be disabled." }
                }
            }
            # Block rules that cut off updates, Defender, the web, a README port or the scoring client.
            $cutSvc = @('wuauserv', 'bits', 'dosvc', 'usosvc', 'waasmedicsvc', 'cryptsvc', 'windefend', 'wdnissvc', 'sense', 'w32time', 'dnscache', 'dhcp', 'mpssvc')
            $cutProg = '(?i)(\\(svchost|MsMpEng|MpCmdRun|NisSrv|MpDefenderCoreService|MsSense|SecurityHealthService|SecurityHealthSystray|smartscreen|wuauclt|usoclient|MoUsoCoreWorker|SIHClient|TiWorker|TrustedInstaller|CCSClient|CCS[^\\]*)\.exe$|\\CCS\\|CyberPatriot|^System$)'
            $cutName = '(?i)(windows ?update|defender|cyberpatriot|\bccs\b|scoring)'
            foreach ($r in @(Get-NetFirewallRule -Action Block -Enabled True -ErrorAction SilentlyContinue)) {
                $dn = "$($r.DisplayName)"
                if ($dn -like 'CP-*') { continue }
                $iid = [string]$r.InstanceID
                $outb = ("$($r.Direction)" -eq 'Outbound')
                $prog = ''; $lp = 'Any'; $rp = 'Any'; $proto = 'Any'; $raddr = 'Any'; $svcN = 'Any'
                if ($appMap.ContainsKey($iid)) { $prog = [Environment]::ExpandEnvironmentVariables($appMap[$iid]) }
                if ($portMap.ContainsKey($iid)) { $lp = "$($portMap[$iid].LocalPort)"; $rp = "$($portMap[$iid].RemotePort)"; $proto = "$($portMap[$iid].Protocol)" -replace '^6$', 'TCP' -replace '^17$', 'UDP' }
                if ($addrMap.ContainsKey($iid)) { $raddr = $addrMap[$iid] }
                if ($svcMap.ContainsKey($iid)) { $svcN = $svcMap[$iid] }
                $noProg = ($prog -eq '' -or $prog -eq 'Any')
                $reason = $null
                if ($svcN -in $cutSvc) { $reason = "blocks the Windows service $svcN" }
                elseif (-not $noProg -and $prog -match $cutProg -and ($svcN -eq 'Any' -or $prog -notmatch '(?i)\\svchost\.exe$') -and ($outb -or $prog -match '(?i)CCS|CyberPatriot')) { $reason = 'blocks a Windows security/update or scoring program' }
                elseif ($outb -and $dn -match $cutName) { $reason = 'blocks updates, Defender or scoring' }
                elseif ($outb -and $noProg -and $svcN -eq 'Any' -and $raddr -eq 'Any' -and -not $r.Group -and ($rp -eq 'Any' -or @($rp -split ' ' | Where-Object { $_ -in @('53', '80', '443') }).Count -gt 0)) { $reason = "blocks all outgoing traffic on port(s) $rp" }
                elseif (-not $outb -and $raddr -eq 'Any' -and $svcN -eq 'Any' -and $lp -match '^\d+( \d+)*$' -and @($lp -split ' ' | Where-Object { Test-AllowedPortFilter -AllowedSpecs $cpxAllowedPorts -LocalPort $_ -Protocol $proto }).Count -gt 0) { $reason = "blocks port $lp/$proto, which the README needs" }
                if (-not $reason) {
                    if ($outb -and -not $r.Group) { Add-CpxTodo ("Custom outbound block rule '{0}' (program {1}, port {2}, address {3}). Remove it if the README does not ask for it." -f $dn, $(if ($noProg) { 'Any' } else { $prog }), $rp, $raddr) }
                    continue
                }
                try {
                    Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop
                    $fwDisabled++
                    Add-CpxChange 'Firewall' ("Disabled {0} block rule '{1}' - {2}" -f $(if ($outb) { 'outbound' } else { 'inbound' }), $dn, $reason) 'enabled' 'disabled'
                } catch {
                    $script:CpxFwBlockLeft += $dn
                    Add-CpxTodo "Firewall rule '$dn' $reason, but it could not be disabled (it may come from Group Policy). Remove it in wf.msc or gpedit.msc."
                }
            }
            Info "EXT: firewall rule hygiene complete ($fwDisabled rule(s) disabled)"
        }
    } catch { Warn "EXT step E (firewall rules) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # F. Accounts: hidden '$' accounts, flags, groups
    # -----------------------------------------------------------------
    if (-not $cpxListsProvided -or $KeepPasswords) {
        Add-CpxTodo 'Review authorized accounts for missing or expired passwords. No sign-in attempts were made.'
    }

    # F2. Local accounts: hidden '$' accounts, password flags, groups the base sweep does not cover
    try {
        if (-not $script:CpxIsDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
            foreach ($lu in @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\$$' })) {
                if ($lu.Name -in $cpxAllAuth -or $lu.Name -in $protectedAccounts -or $lu.Name -in $script:TypoProtected) { continue }
                try {
                    if ($cpxListsProvided) {
                        Remove-LocalUser -Name $lu.Name -ErrorAction Stop
                        Add-CpxChange 'Accounts' ("Deleted hidden local account {0} (name ends with a dollar sign)" -f $lu.Name) 'present' 'deleted'
                    } elseif ($lu.Enabled -and $script:CpxAggressive) {
                        Disable-LocalUser -Name $lu.Name -ErrorAction Stop
                        Add-CpxChange 'Accounts' "Disabled hidden local account $($lu.Name) (name ends with a dollar sign)" 'enabled' 'disabled'
                    } elseif ($lu.Enabled) {
                        Add-CpxTodo "Review hidden local account '$($lu.Name)'. No account list provided."
                    }
                } catch { Add-CpxTodo "Hidden local account '$($lu.Name)' could not be removed/disabled." }
            }
            foreach ($lu in @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.Name -in $cpxAllAuth })) {
                if ($lu.PSObject.Properties['UserMayChangePassword'] -and -not $lu.UserMayChangePassword) {
                    try { Set-LocalUser -Name $lu.Name -UserMayChangePassword $true -ErrorAction Stop; Add-CpxChange 'Accounts' "Allowed '$($lu.Name)' to change its own password" 'cannot change' 'can change' } catch {}
                }
                if ($lu.PSObject.Properties['PasswordRequired'] -and -not $lu.PasswordRequired) {
                    & net.exe user $lu.Name /passwordreq:yes 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Accounts' "Password now required for '$($lu.Name)'" 'not required' 'required' }
                }
            }
            if ($cpxListsProvided) {
                foreach ($g in @('Replicator', 'Storage Replica Administrators', 'Device Owners', 'RDS Remote Access Servers', 'RDS Endpoint Servers', 'RDS Management Servers', 'Certificate Service DCOM Access', 'IIS_IUSRS')) {
                    if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { continue }
                    $members = @()
                    try { $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop) } catch { continue }
                    foreach ($m in $members) {
                        if ("$($m.ObjectClass)" -ne 'User') { continue }
                        $mName = [string]$m.Name
                        if ($mName -match '^(NT AUTHORITY|NT SERVICE|BUILTIN|IIS APPPOOL)\\') { continue }
                        $short = $mName.Split('\')[-1]
                        if ($short -ieq $cpxCurrent -or $short -in $cpxServiceAccts -or $short -in $cpxAuthAdmins) { continue }
                        if ("$(Get-CpxProp $m 'SID')" -match '-(500|501|503|504)$') { continue }
                        if ($cpxReqPairs.ContainsKey(("{0}|{1}" -f $short, $g).ToLowerInvariant())) { continue }
                        try { Remove-LocalGroupMember -Group $g -Member $mName -ErrorAction Stop; Add-CpxChange 'Groups' "Removed '$short' from local group '$g'" 'member' 'removed' } catch {}
                    }
                }
            }
        }
    } catch { Warn "EXT step F2 (local accounts) error: $($_.Exception.Message)" }

    # F3. Active Directory (domain controllers only)
    try {
        if ($script:CpxIsDC -and (Get-Module -ListAvailable ActiveDirectory)) {
            Import-Module ActiveDirectory -ErrorAction Stop
            $dom = Get-ADDomain -ErrorAction Stop
            try {
                $maqObj = Get-ADObject -Identity $dom.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction Stop
                $maq = Get-CpxProp $maqObj 'ms-DS-MachineAccountQuota'
                if ($null -eq $maq -or "$maq" -ne '0') {
                    Set-ADDomain -Identity $dom -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop
                    Add-CpxChange 'ActiveDirectory' 'ms-DS-MachineAccountQuota' (Format-CpxValue $maq) '0'
                }
            } catch { Warn "EXT: MachineAccountQuota not changed: $($_.Exception.Message)" }
            try {
                $pre2k = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
                foreach ($mdn in @($pre2k.member)) {
                    if ("$mdn" -match '^CN=(S-1-5-7|S-1-1-0),') {
                        $who = $Matches[1]
                        Set-ADGroup -Identity $pre2k -Remove @{ member = "$mdn" } -ErrorAction Stop
                        Add-CpxChange 'ActiveDirectory' "Removed $who from Pre-Windows 2000 Compatible Access" 'member' 'removed'
                    }
                }
            } catch { Warn "EXT: Pre-Windows 2000 group not changed: $($_.Exception.Message)" }
            try {
                $cfgNC = (Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
                $dsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$cfgNC"
                $dsObj = Get-ADObject -Identity $dsPath -Properties dSHeuristics -ErrorAction Stop
                $dsh = [string](Get-CpxProp $dsObj 'dSHeuristics')
                if ($dsh.Length -ge 7 -and $dsh.Substring(6, 1) -eq '2') {
                    $newDsh = $dsh.Substring(0, 6) + '0' + $dsh.Substring(7)
                    Set-ADObject -Identity $dsPath -Replace @{ dSHeuristics = $newDsh } -ErrorAction Stop
                    Add-CpxChange 'ActiveDirectory' 'Disabled anonymous LDAP operations (dSHeuristics)' $dsh $newDsh
                }
            } catch {}
            $adProps = @('DoesNotRequirePreAuth', 'AllowReversiblePasswordEncryption', 'PasswordNotRequired', 'TrustedForDelegation', 'TrustedToAuthForDelegation', 'UseDESKeyOnly', 'CannotChangePassword', 'Enabled')
            foreach ($u in @(Get-ADUser -Filter * -Properties $adProps -ErrorAction SilentlyContinue)) {
                $sam = [string]$u.SamAccountName
                if ($sam -ieq 'krbtgt') { continue }
                $fix = @{}
                if (Get-CpxProp $u 'DoesNotRequirePreAuth') { $fix['DoesNotRequirePreAuth'] = $false }
                if (Get-CpxProp $u 'AllowReversiblePasswordEncryption') { $fix['AllowReversiblePasswordEncryption'] = $false }
                if ((Get-CpxProp $u 'PasswordNotRequired') -and $sam -ine 'Guest') { $fix['PasswordNotRequired'] = $false }
                if (Get-CpxProp $u 'TrustedForDelegation') { $fix['TrustedForDelegation'] = $false }
                if (Get-CpxProp $u 'TrustedToAuthForDelegation') { $fix['TrustedToAuthForDelegation'] = $false }
                if (Get-CpxProp $u 'UseDESKeyOnly') { $fix['UseDESKeyOnly'] = $false }
                if ($fix.Count -gt 0) {
                    try { Set-ADAccountControl -Identity $u @fix -ErrorAction Stop; Add-CpxChange 'ActiveDirectory' "Cleared weak account flags on $sam" (@($fix.Keys) -join ',') 'false' } catch {}
                }
                if ((Get-CpxProp $u 'CannotChangePassword') -and (Get-CpxProp $u 'Enabled') -and $sam -in $cpxAllAuth) {
                    try { Set-ADUser -Identity $u -CannotChangePassword $false -ErrorAction Stop; Add-CpxChange 'ActiveDirectory' "Allowed $sam to change its password" 'cannot change' 'can change' } catch {}
                }
            }
            try {
                $dcNames = @(Get-ADDomainController -Filter * -ErrorAction Stop | ForEach-Object { $_.Name })
                foreach ($c in @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -ErrorAction SilentlyContinue)) {
                    if ($c.Name -in $dcNames) { continue }
                    Set-ADAccountControl -Identity $c -TrustedForDelegation $false -ErrorAction Stop
                    Add-CpxChange 'ActiveDirectory' "Removed unconstrained delegation from computer $($c.Name)" 'trusted' 'not trusted'
                }
            } catch {}
            try {
                $guestAd = Get-ADUser -Identity 'Guest' -ErrorAction Stop
                if ($guestAd.Enabled) { Disable-ADAccount -Identity $guestAd -ErrorAction Stop; Add-CpxChange 'ActiveDirectory' 'Disabled domain Guest' 'enabled' 'disabled' }
            } catch {}
            try {
                # DCSync backdoor: explicit replication rights on the domain root for anyone except the built-in DC/admin groups.
                $replRights = @{
                    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'
                    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'
                    '89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set'
                }
                $rootPath = 'AD:\' + $dom.DistinguishedName
                $rootAcl = Get-Acl -Path $rootPath -ErrorAction Stop
                $badAces = @()
                foreach ($ace in @($rootAcl.Access)) {
                    if ("$($ace.AccessControlType)" -ne 'Allow' -or $ace.IsInherited) { continue }
                    $ot = "$($ace.ObjectType)".ToLowerInvariant()
                    if (-not $replRights.ContainsKey($ot)) { continue }
                    $aceSid = "$($ace.IdentityReference)"
                    try { $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
                    if ($aceSid -in @('S-1-5-9', 'S-1-5-18', 'S-1-5-32-544') -or $aceSid -match '^S-1-5-21-.+-(498|512|516|519|521)$') { continue }
                    $badAces += [pscustomobject]@{ Ace = $ace; Who = "$($ace.IdentityReference)"; Right = $replRights[$ot] }
                }
                if ($badAces.Count -gt 0) {
                    if ($script:CpxAggressive) {
                        try { [IO.File]::WriteAllText((Join-Path $script:CpxBackupDir 'domain-root-acl.sddl.txt'), $rootAcl.Sddl) } catch {}
                        foreach ($b in $badAces) { $rootAcl.RemoveAccessRuleSpecific($b.Ace) }
                        Set-Acl -Path $rootPath -AclObject $rootAcl -ErrorAction Stop
                        foreach ($b in $badAces) { Add-CpxChange 'ActiveDirectory' "Removed DCSync right '$($b.Right)' from $($b.Who)" 'granted' 'removed' }
                    } else {
                        foreach ($b in $badAces) { Add-CpxTodo "DCSync risk: $($b.Who) has '$($b.Right)' on the domain root - remove it unless the README requires it." }
                    }
                }
            } catch { Warn "EXT: domain replication rights not checked: $($_.Exception.Message)" }
            if ($cpxListsProvided) {
                # Privileged groups the base AD sweep does not cover.
                foreach ($g in @('Key Admins', 'Enterprise Key Admins', 'Incoming Forest Trust Builders', 'Network Configuration Operators', 'Hyper-V Administrators', 'Storage Replica Administrators', 'Cryptographic Operators', 'Remote Management Users', 'Replicator', 'Event Log Readers', 'Distributed COM Users', 'Performance Log Users', 'Cert Publishers', 'DnsUpdateProxy')) {
                    $gms = @()
                    try { $gms = @(Get-ADGroupMember -Identity $g -ErrorAction Stop) } catch { continue }
                    foreach ($m in $gms) {
                        if ("$($m.objectClass)" -ne 'user') { continue }
                        $msam = [string]$m.SamAccountName
                        if ($msam -ieq $cpxCurrent -or $msam -ieq 'krbtgt' -or "$($m.SID)" -match '-500$') { continue }
                        if ($msam -in $cpxAuthAdmins -or $msam -in $cpxServiceAccts) { continue }
                        if ($cpxReqPairs.ContainsKey(("{0}|{1}" -f $msam, $g).ToLowerInvariant())) { continue }
                        try { Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false -ErrorAction Stop; Add-CpxChange 'ActiveDirectory' "Removed '$msam' from privileged group '$g'" 'member' 'removed' } catch {}
                    }
                }
            }
        }
    } catch { Warn "EXT step F3 (Active Directory) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # G. Risky services that are not README-required
    # -----------------------------------------------------------------
    try {
        $svcPlan = @(
            @('RemoteRegistry', 'remote registry', $false), @('TlntSvr', 'Telnet server', $false), @('tftpd', 'TFTP server', $false),
            @('simptcp', 'Simple TCP/IP services', $false), @('SNMPTRAP', 'SNMP trap', (Test-CpxKeep 'SNMP')), @('SNMP', 'SNMP agent', $false),
            @('SSDPSRV', 'SSDP discovery', $false), @('upnphost', 'UPnP device host', $false), @('FDResPub', 'function discovery publication', $false),
            @('fdPHost', 'function discovery provider', $false), @('RpcLocator', 'RPC locator', $false), @('WebClient', 'WebDAV client', $false),
            @('RemoteAccess', 'routing and remote access', $false), @('SharedAccess', 'internet connection sharing', (Test-CpxKeep 'RemoteAccess')),
            @('icssvc', 'mobile hotspot', $false), @('Fax', 'fax', $false), @('lfsvc', 'geolocation', $false), @('MapsBroker', 'maps', $false),
            @('RetailDemo', 'retail demo', $false), @('WMPNetworkSvc', 'media sharing', $false), @('XblAuthManager', 'Xbox', $false),
            @('XblGameSave', 'Xbox', $false), @('XboxNetApiSvc', 'Xbox', $false), @('XboxGipSvc', 'Xbox', $false), @('AJRouter', 'AllJoyn', $false),
            @('p2psvc', 'peer networking', $false), @('p2pimsvc', 'peer identity', $false), @('PNRPsvc', 'PNRP', $false), @('PNRPAutoReg', 'PNRP', $false),
            @('Browser', 'computer browser', $false), @('NetTcpPortSharing', 'Net.Tcp port sharing', $false), @('DiagTrack', 'telemetry', $false),
            @('dmwappushservice', 'WAP push', $false), @('WpcMonSvc', 'parental controls', $false), @('MSiSCSI', 'iSCSI initiator', $false),
            @('NfsService', 'NFS server', $false), @('NfsClnt', 'NFS client', $false), @('SMTPSVC', 'SMTP mail server', $false), @('LPDSVC', 'LPD print server', $cpxPrintNeeded),
            @('RasAuto', 'automatic dial-up', $false), @('PhoneSvc', 'phone service', $false), @('HomeGroupListener', 'HomeGroup', $false), @('HomeGroupProvider', 'HomeGroup', $false),
            @('irmon', 'infrared', $false), @('wisvc', 'Windows Insider', $false),
            @('FTPSVC', 'FTP server', $cpxFTP), @('MSFTPSVC', 'FTP server', $cpxFTP),
            @('FileZilla Server', 'FileZilla FTP server', $cpxFTP), @('W3SVC', 'IIS web server', $cpxIIS), @('IISADMIN', 'IIS admin', $cpxIIS),
            @('WMSvc', 'IIS management', $cpxIIS), @('sshd', 'OpenSSH server', $cpxSSH), @('ssh-agent', 'OpenSSH agent', $cpxSSH),
            @('Spooler', 'print spooler', $cpxPrintNeeded)
        )
        if (-not $script:CpxIsServer) { $svcPlan += , @('WinRM', 'WinRM remote management', $cpxWinRMNeeded) }
        foreach ($sp in $svcPlan) {
            if ([bool]$sp[2]) { continue }
            Disable-CpxService $sp[0] $sp[1]
        }
        # Remote-control tools (prohibited software unless the README lists them)
        $ratRx = '(?i)(TeamViewer|AnyDesk|TightVNC|UltraVNC|RealVNC|VNC Server|uvnc|Radmin|Ammyy|Remote Utilities|NetSupport|DameWare|LogMeIn|ScreenConnect|ConnectWise Control|Chrome Remote Desktop|chromoting|RustDesk|Splashtop|SimpleHelp|Mesh ?Agent)'
        foreach ($rs in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName) $($_.Name)" -match $ratRx })) {
            if (Test-CpxKeepSoftware "$($rs.DisplayName) $($rs.Name)") { continue }
            Disable-CpxService $rs.Name 'remote-control tool not required by the README'
        }
    } catch { Warn "EXT step G (services) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # H. Persistence / privilege-escalation paths
    # -----------------------------------------------------------------
    # H1. PowerShell profile backdoors
    try {
        $profPaths = [System.Collections.Generic.List[string]]::new()
        foreach ($p in @("$PSHOME\profile.ps1", "$PSHOME\Microsoft.PowerShell_profile.ps1", "$PSHOME\Microsoft.PowerShellISE_profile.ps1",
                         "$env:windir\SysWOW64\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
                         "$env:ProgramFiles\PowerShell\7\profile.ps1", "$env:ProgramFiles\PowerShell\7\Microsoft.PowerShell_profile.ps1")) { $profPaths.Add($p) }
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($sub in @('Documents\WindowsPowerShell', 'Documents\PowerShell', 'OneDrive\Documents\WindowsPowerShell', 'OneDrive\Documents\PowerShell')) {
                foreach ($fn in @('profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1', 'Microsoft.VSCode_profile.ps1')) {
                    $profPaths.Add((Join-Path (Join-Path $ud.FullName $sub) $fn))
                }
            }
        }
        $profRx = '(?i)(\bIEX\b|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|Start-BitsTransfer|FromBase64String|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|System\.Net\.Sockets|TcpClient|TcpListener|nc(at|64)?\.exe|powercat|Add-MpPreference|Set-MpPreference|New-Service|schtasks|bitsadmin|certutil|mshta|regsvr32|rundll32|New-LocalUser|Add-LocalGroupMember|net\s+(user|localgroup))'
        foreach ($pp in $profPaths) {
            if (-not (Test-Path -LiteralPath $pp)) { continue }
            $txt = ''
            try { $txt = [System.IO.File]::ReadAllText($pp) } catch { continue }
            if ($txt -match $profRx) { [void](Move-CpxQuarantine $pp 'PowerShell profile with download/exec/persistence code') }
            elseif (@($txt -split '\r?\n' | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }).Count -gt 0) {
                if (-not $script:CpxAggressive -or (Test-CpxKeepSoftware $txt) -or -not (Move-CpxQuarantine $pp 'PowerShell profile (runs every time PowerShell opens)')) { Add-CpxTodo "PowerShell profile present: $pp (review its contents)." }
            }
        }
    } catch { Warn "EXT step H1 (PowerShell profiles) error: $($_.Exception.Message)" }

    # H2. Accessibility-binary hijacks that survived the base sweep (sticky keys / utilman / ...)
    try {
        $tiSvc = Get-Service -Name TrustedInstaller -ErrorAction SilentlyContinue
        if ($tiSvc -and "$($tiSvc.StartType)" -eq 'Disabled') {
            try { Set-Service -Name TrustedInstaller -StartupType Manual -ErrorAction Stop; Add-CpxChange 'Services' 'Re-enabled Windows Modules Installer (TrustedInstaller) so SFC and Windows Update work' 'Disabled' 'Manual' } catch {}
        }
        $shellHashes = @()
        foreach ($ref in @("$env:windir\System32\cmd.exe", "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe", "$env:windir\explorer.exe", "$env:windir\System32\taskmgr.exe")) {
            try { $shellHashes += (Get-FileHash -LiteralPath $ref -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        }
        $shellNameRx = '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|regedit|mmc|conhost|wscript|cscript)\.exe$'
        $sxsDirs = $null
        $archPrefix = if ([Environment]::Is64BitOperatingSystem) { 'amd64_' } else { 'x86_' }
        foreach ($acc in @('sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe')) {
            $ap = Join-Path $env:windir "System32\$acc"
            if (-not (Test-Path -LiteralPath $ap)) { continue }
            $orig = ''; $h = $null
            try { $orig = "$((Get-Item -LiteralPath $ap -ErrorAction Stop).VersionInfo.OriginalFilename)" } catch {}
            try { $h = (Get-FileHash -LiteralPath $ap -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            $origBase = ($orig -replace '(?i)\.mui$', '').Trim()
            $hijacked = ($h -and $h -in $shellHashes) -or ($origBase -match $shellNameRx)
            if (-not $hijacked) { continue }
            Warn "EXT: $ap is a copy of a shell/system tool (OriginalFilename=$orig) - restoring it"
            & sfc.exe "/scanfile=$ap" 2>&1 | Out-Null
            $h2 = $null; $orig2 = ''
            try { $h2 = (Get-FileHash -LiteralPath $ap -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            try { $orig2 = "$((Get-Item -LiteralPath $ap -ErrorAction Stop).VersionInfo.OriginalFilename)" } catch {}
            if ($h2 -and $h2 -notin $shellHashes -and (($orig2 -replace '(?i)\.mui$', '').Trim() -notmatch $shellNameRx)) {
                Add-CpxChange 'Persistence' "Restored hijacked accessibility binary $acc with SFC" $orig $orig2
                continue
            }
            # SFC could not repair it: copy the newest signed original from the component store.
            if ($null -eq $sxsDirs) { $sxsDirs = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'WinSxS') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$archPrefix*" }) }
            $stem = [IO.Path]::GetFileNameWithoutExtension($acc).ToLowerInvariant()
            $best = $null; $bestVer = $null
            foreach ($sd in $sxsDirs) {
                if ($sd.Name.ToLowerInvariant().IndexOf($stem) -lt 0) { continue }
                $cand = Join-Path $sd.FullName $acc
                if (-not (Test-Path -LiteralPath $cand)) { continue }
                try {
                    $ci = Get-Item -LiteralPath $cand -ErrorAction Stop
                    $cOrig = ("$($ci.VersionInfo.OriginalFilename)" -replace '(?i)\.mui$', '').Trim()
                    if ($cOrig -ine $acc) { continue }
                    if ((Get-FileHash -LiteralPath $cand -Algorithm SHA256 -ErrorAction Stop).Hash -in $shellHashes) { continue }
                    if ("$((Get-AuthenticodeSignature -LiteralPath $cand -ErrorAction Stop).Status)" -ne 'Valid') { continue }
                    $cv = [version]'0.0'
                    try { $cv = [version]("$($ci.VersionInfo.FileMajorPart).$($ci.VersionInfo.FileMinorPart).$($ci.VersionInfo.FileBuildPart).$($ci.VersionInfo.FilePrivatePart)") } catch {}
                    if ($null -eq $bestVer -or $cv -gt $bestVer) { $best = $cand; $bestVer = $cv }
                } catch {}
            }
            $restored = $false
            if ($best) {
                try {
                    & takeown.exe /f $ap /a 2>&1 | Out-Null
                    & icacls.exe $ap /grant '*S-1-5-32-544:(F)' 2>&1 | Out-Null
                    Copy-Item -LiteralPath $best -Destination $ap -Force -ErrorAction Stop
                    & icacls.exe $ap /setowner 'NT SERVICE\TrustedInstaller' 2>&1 | Out-Null
                    & icacls.exe $ap /grant:r '*S-1-5-32-544:(RX)' 2>&1 | Out-Null
                    $restored = $true
                    Add-CpxChange 'Persistence' "Restored hijacked accessibility binary $acc from the component store" $orig "$best"
                } catch {}
            }
            if (-not $restored) {
                # Last resort: remove the backdoor copy (the accessibility tool simply stops opening).
                & takeown.exe /f $ap /a 2>&1 | Out-Null
                & icacls.exe $ap /grant '*S-1-5-32-544:(F)' 2>&1 | Out-Null
                if (Move-CpxQuarantine $ap 'accessibility binary replaced by a shell (sticky-keys style backdoor)') { continue }
                $script:CpxAccessibilityBad += $acc
                Add-CpxTodo "Accessibility binary $ap still matches a shell/system tool. Restore it (DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow)."
            }
        }
    } catch { Warn "EXT step H2 (accessibility binaries) error: $($_.Exception.Message)" }

    # H3. Unquoted service paths with spaces (classic privilege escalation)
    try {
        foreach ($svcKey in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
            $svcPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($svcKey.PSChildName)"
            $raw = Get-CpxRegValue $svcPath 'ImagePath'
            if (-not $raw -or $raw -is [array]) { continue }
            $raw = [string]$raw
            if ($raw.StartsWith('"') -or $raw -notmatch '\s' -or $raw -match '^\\') { continue }
            if ($raw -notmatch '^(?<exe>.+?\.exe)(?<args>(\s.*)?)$') { continue }
            $exe = $Matches['exe']; $args2 = $Matches['args']
            if ($exe -notmatch '\s') { continue }
            if (-not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($exe)))) { continue }
            $kind = 'ExpandString'
            try { $kind = "$((Get-Item -LiteralPath $svcPath -ErrorAction Stop).GetValueKind('ImagePath'))" } catch {}
            Set-CpxReg $svcPath 'ImagePath' ('"' + $exe + '"' + $args2) $kind -Area 'Services' -NoVerify
        }
    } catch { Warn "EXT step H3 (unquoted service paths) error: $($_.Exception.Message)" }

    # H4. Service binaries writable by Everyone/Users/Authenticated Users
    try {
        foreach ($ws in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            $pn = "$($ws.PathName)".Trim()
            if (-not $pn) { continue }
            $exePath = $null
            if ($pn -match '^"(?<p>[^"]+)"') { $exePath = $Matches['p'] }
            elseif ($pn -match '^(?<p>.+?\.exe)(\s|$)') { $exePath = $Matches['p'] }
            if (-not $exePath) { continue }
            $exePath = [Environment]::ExpandEnvironmentVariables($exePath)
            if ($exePath -like "$env:windir\*" -or -not (Test-Path -LiteralPath $exePath)) { continue }
            if ($exePath -match '(?i)CyberPatriot|\\CCS') { continue }
            $writers = @(Get-CpxWeakWriters $exePath)
            if ($writers.Count -eq 0) { continue }
            & icacls.exe $exePath /inheritance:d 2>&1 | Out-Null
            & icacls.exe $exePath /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-5-4' '*S-1-5-7' 2>&1 | Out-Null
            & icacls.exe $exePath /grant:r '*S-1-5-32-545:(RX)' 2>&1 | Out-Null
            Add-CpxChange 'ACL' "Removed low-privilege write access from service binary $exePath ($($ws.Name))" ($writers -join ',') 'Users:RX only'
            $svcDir = Split-Path -Parent $exePath
            if (@(Get-CpxWeakWriters $svcDir).Count -gt 0 -and (-not $script:CpxAggressive -or -not (Remove-CpxWeakWrite $svcDir "the folder of service $($ws.Name):"))) { Add-CpxTodo "Folder of service $($ws.Name) is writable by low-privilege users: $svcDir" }
        }
    } catch { Warn "EXT step H4 (service binary ACLs) error: $($_.Exception.Message)" }

    # H5. Service objects that let ordinary users reconfigure them (sc config binpath= escalation)
    try {
        $sections = [System.Security.AccessControl.AccessControlSections]'Access,Audit'
        $fixedSvc = 0
        foreach ($svc in @(Get-Service -ErrorAction SilentlyContinue)) {
            $sname = [string]$svc.Name
            if ($sname -match '(?i)CCS|CyberPatriot') { continue }
            # Services without a stored descriptor use the SCM default, which is safe.
            $sdBytes = Get-CpxRegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$sname\Security" 'Security'
            if ($null -eq $sdBytes -or -not ($sdBytes -is [byte[]])) { continue }
            $sd = $null
            try { $sd = ([System.Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$sdBytes, 0)).GetSddlForm($sections) } catch { continue }
            $fix = Repair-CpxServiceSddl $sd
            foreach ($hx in @($fix.HexRisk)) { Add-CpxTodo "Service $sname grants change rights to $hx; fix with sc sdset." }
            $removedNotes = @($fix.Removed)
            if ($removedNotes.Count -eq 0) { continue }
            $newSd = [string]$fix.Sddl
            try { $null = New-Object System.Security.AccessControl.RawSecurityDescriptor($newSd) } catch { Add-CpxTodo "Service $sname grants ordinary users control ($($removedNotes -join ', ')); fix with sc sdset."; continue }
            & sc.exe sdset "$sname" "$newSd" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { $fixedSvc++; Add-CpxChange 'ServiceACL' "Removed user control rights from service $sname ($($removedNotes -join ', '))" $sd $newSd }
            else { Add-CpxTodo "Service $sname grants ordinary users control ($($removedNotes -join ', ')); sc sdset failed." }
        }
        Info "EXT: service permission review complete ($fixedSvc service(s) fixed)"
    } catch { Warn "EXT step H5 (service permissions) error: $($_.Exception.Message)" }

    # H6. Hosts-file hijacks of update/security/search domains
    try {
        $hostsPath = Join-Path $env:windir 'System32\drivers\etc\hosts'
        if (Test-Path -LiteralPath $hostsPath) {
            $plan = Get-CpxHostsPlan ([string[]]@(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue))
            $keptLines = @($plan.Kept)
            $removedLines = @($plan.Removed)
            $otherLines = @($plan.Other)
            if ($script:CpxAggressive -and $otherLines.Count -gt 0) {
                # Kept: this computer, its domain, Docker, README software, and plain internal names on a private address
                $hnOwn = @($env:COMPUTERNAME, $env:USERDNSDOMAIN, "$((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain)", 'docker.internal') | Where-Object { "$_".Trim() -and "$_" -ne 'WORKGROUP' } | ForEach-Object { [regex]::Escape($_) }
                $hnOwnRx = '(?i)(\s|\.)(' + (@($hnOwn) -join '|') + ')(\s|\.|$)'
                $hnLanRx = '(?i)^\s*(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\S+(\s+([\w-]+|[\w.-]+\.(local|lan|corp|internal|home|test)))+\s*(#.*)?$'
                $dropLines = @($otherLines | Where-Object { $_ -notmatch $hnOwnRx -and $_ -notmatch $hnLanRx -and -not (Test-CpxKeepSoftware $_) })
                $keptLines = @($keptLines | Where-Object { "$_".Trim() -notin $dropLines })
                $removedLines = @($removedLines) + @($dropLines)
                $otherLines = @($otherLines | Where-Object { $_ -notin $dropLines })
            }
            if ($removedLines.Count -gt 0) {
                [void](Backup-CpxFile $hostsPath 'hosts')
                try {
                    (Get-Item -LiteralPath $hostsPath -Force).Attributes = 'Normal'
                    Set-Content -LiteralPath $hostsPath -Value $keptLines -Encoding ASCII -Force -ErrorAction Stop
                    foreach ($rl in $removedLines) { Add-CpxChange 'Hosts' "Removed hosts entry '$rl'" 'present' 'removed' }
                    & ipconfig.exe /flushdns 2>&1 | Out-Null
                } catch { Add-CpxTodo "Could not rewrite the hosts file; remove these entries manually: $($removedLines -join ' | ')" }
            }
            foreach ($ol in $otherLines) { Add-CpxTodo "Hosts file entry kept (verify it is required): $ol" }
        }
    } catch { Warn "EXT step H6 (hosts) error: $($_.Exception.Message)" }

    # H7. SAM/SYSTEM hive ACL (HiveNightmare, CVE-2021-36934) and planted netsh helper DLLs
    try {
        $samAcl = (@(& icacls.exe (Join-Path $env:windir 'System32\config\SAM') 2>$null) -join "`n")
        if ($samAcl -match '(?i)BUILTIN\\Users:(\(I\))?\(RX\)') {
            & icacls.exe (Join-Path $env:windir 'System32\config\*.*') /inheritance:e 2>&1 | Out-Null
            Add-CpxChange 'ACL' 'Removed BUILTIN\Users read access from the SAM/SYSTEM/SECURITY hives (HiveNightmare)' 'Users:RX' 'admin-only'
            Add-CpxTodo 'Older Volume Shadow Copies may still expose the SAM hive (CVE-2021-36934); delete them with vssadmin if the README allows.'
        }
        $nsKey = 'HKLM:\SOFTWARE\Microsoft\NetSh'
        $nsk = Open-CpxRegKey $nsKey $false
        if ($nsk) {
            $nsVals = @{}
            foreach ($n in @($nsk.GetValueNames())) { $nsVals[$n] = [string]$nsk.GetValue($n) }
            $nsk.Close()
            foreach ($n in @($nsVals.Keys)) {
                $dll = [Environment]::ExpandEnvironmentVariables($nsVals[$n])
                if ($dll -match '[\\/]') {
                    if ($dll -notlike "$env:windir\*") { Remove-CpxRegValue $nsKey $n 'Persistence' }
                } elseif ($dll -and -not (Test-Path -LiteralPath (Join-Path $env:windir "System32\$dll"))) {
                    if ($dll -match '(?i)^(ifmon|rasmontr|authfwcfg|dhcpcmonitor|dot3cfg|fwcfg|hnetmon|netiohlp|nettrace|nshhttp|nshipsec|nshwfp|p2pnetsh|peerdistsh|rpcnsh|wcnnetsh|whhelper|wlancfg|wshelper|wwancfg|napmontr|dhcpnetsh|netprofm|nshwins|winsnsh|nlbmprov|hcsnetsh|vfpnetsh|netprovfw)\.dll$') { continue }
                    if ($script:CpxAggressive) { Remove-CpxRegValue $nsKey $n 'Persistence' }
                    else { Add-CpxTodo "netsh helper DLL '$dll' (HKLM\SOFTWARE\Microsoft\NetSh\$n) is not a Windows component; review and remove it." }
                }
            }
        }
    } catch { Warn "EXT step H7 (hive ACL / netsh helpers) error: $($_.Exception.Message)" }

    # H8. WMI permanent event subscriptions with script/command consumers
    try {
        $consumers = @()
        foreach ($cls in @('ActiveScriptEventConsumer', 'CommandLineEventConsumer')) {
            $consumers += @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)" -notmatch '(?i)SCM Event Log Consumer|CyberPatriot|CCS' })
        }
        if ($consumers.Count -gt 0) {
            $bindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue)
            foreach ($c in $consumers) {
                $cName = "$($c.Name)"
                $detail = ''
                $clt = Get-CpxProp $c 'CommandLineTemplate'; $stx = Get-CpxProp $c 'ScriptText'; $sfn = Get-CpxProp $c 'ScriptFileName'
                if ($clt) { $detail = "$clt" } elseif ($stx) { $detail = ("$stx" -replace '\s+', ' ') } elseif ($sfn) { $detail = "$sfn" }
                if ($detail.Length -gt 200) { $detail = $detail.Substring(0, 200) }
                foreach ($bd in $bindings) {
                    $bc = Get-CpxProp $bd 'Consumer'
                    if (-not $bc -or "$(Get-CpxProp $bc 'Name')" -ne $cName) { continue }
                    $bf = Get-CpxProp $bd 'Filter'
                    $fName = if ($bf) { "$(Get-CpxProp $bf 'Name')" } else { '' }
                    try { Remove-CimInstance -InputObject $bd -ErrorAction Stop } catch {}
                    if ($fName) {
                        foreach ($flt in @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)" -eq $fName })) {
                            try { Remove-CimInstance -InputObject $flt -ErrorAction Stop } catch {}
                        }
                    }
                }
                try {
                    Remove-CimInstance -InputObject $c -ErrorAction Stop
                    Add-CpxChange 'Persistence' "Removed WMI event consumer '$cName' ($($c.CimClass.CimClassName))" $detail '(removed)'
                } catch { Add-CpxTodo "WMI event consumer '$cName' could not be removed: $detail" }
            }
        }
    } catch { Warn "EXT step H8 (WMI subscriptions) error: $($_.Exception.Message)" }

    # H9. Scheduled tasks hidden anywhere (including \Microsoft\) that run hacking tools or download cradles
    try {
        $taskRx = '(?i)((\\|\s|^|")(nc|nc64|ncat|netcat|socat|mimikatz|psexec|psexec64|paexec|plink|procdump|procdump64|lazagne|chisel|ngrok)\.exe|powercat|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|(powershell|pwsh)(\.exe)?"?\s(.*\s)?[-/]e(c|n[a-z]*)?\s+"?[A-Za-z0-9+/=]{8,}|\bIEX\b|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|Start-BitsTransfer|certutil(\.exe)?"?\s.*-urlcache|bitsadmin(\.exe)?"?\s.*/transfer|regsvr32(\.exe)?"?\s.*/i:\s*https?:|mshta(\.exe)?"?\s+"?(https?:|vbscript:|javascript:)|rundll32(\.exe)?"?\s.*(javascript:|https?:)|\\Users\\Public\\|\\PerfLogs\\|\bnet1?(\.exe)?"?\s+(user|localgroup)\s)'
        foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            if ("$($task.State)" -eq 'Disabled') { continue }
            $acts = @()
            foreach ($a in @($task.Actions)) {
                $exe = Get-CpxProp $a 'Execute'
                if (-not $exe) { continue }
                $argText = Get-CpxProp $a 'Arguments'
                $acts += ("{0} {1}" -f $exe, $argText).Trim()
            }
            if ($acts.Count -eq 0) { continue }
            $actStr = [Environment]::ExpandEnvironmentVariables(($acts -join ' | '))
            if ($actStr -match '(?i)CyberPatriot|\\CCS\\') { continue }
            $full = "$($task.TaskPath)$($task.TaskName)"
            if ((Test-CpxKeepSoftware $actStr) -or (Test-CpxKeepSoftware $full)) { continue }
            $taskWhy = ''
            if ($actStr -notmatch $taskRx) {
                if ("$($task.TaskPath)" -like '\Microsoft\*' -or $full -match '(?i)CyberPatriot|CCS|VMware|VirtualBox|QEMU') { continue }
                $tExe = [Environment]::ExpandEnvironmentVariables("$(Get-CpxProp (@($task.Actions)[0]) 'Execute')").Trim().Trim('"')
                if ($actStr -match '(?i)(^|[\\"\s|])(powershell|powershell_ise|pwsh|cmd|wscript|cscript|mshta|regsvr32|python[w\d.]*|perl|ruby|bash)(\.exe)?("|\s|$)|\.(bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1)("|\s|$)') { $taskWhy = 'custom task that runs a script' }
                elseif ($tExe -match '^[A-Za-z]:\\' -and $tExe -notmatch '(?i)^[a-z]:\\(Windows|Program Files( \(x86\))?|ProgramData\\Microsoft)\\') {
                    if (-not (Test-Path -LiteralPath $tExe)) { $taskWhy = 'custom task whose program is missing' }
                    elseif ("$((Get-AuthenticodeSignature -LiteralPath $tExe -ErrorAction SilentlyContinue).Status)" -ne 'Valid') { $taskWhy = 'custom task that runs an unsigned program' }
                }
                if (-not $taskWhy) { continue }
                if (-not $script:CpxAggressive) { Add-CpxTodo "Scheduled task $full ($taskWhy): $actStr"; continue }
            }
            try {
                $xml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop
                $xf = Join-Path $script:CpxBackupDir ("task_{0}.xml" -f ($full -replace '[\\/:*?"<>|]', '_'))
                Set-Content -LiteralPath $xf -Value $xml -Encoding UTF8 -ErrorAction SilentlyContinue
            } catch {}
            try {
                Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
                Add-CpxChange 'Persistence' "Disabled scheduled task $full$(if ($taskWhy) { " ($taskWhy)" })" $actStr 'disabled'
            } catch { Add-CpxTodo "Suspicious scheduled task $full could not be disabled: $actStr" }
        }
    } catch { Warn "EXT step H9 (scheduled tasks) error: $($_.Exception.Message)" }

    # H10. Traffic interception: rogue root certificates and machine WinHTTP proxy
    try {
        $caRx = '(?i)(Fiddler|PortSwigger|Burp|mitmproxy|Charles Proxy|Superfish|eDellRoot|DSDTestProvider|DO_NOT_TRUST|PrivDog|Komodia)'
        foreach ($storeName in @('Root', 'AuthRoot', 'CA', 'TrustedPublisher')) {
            $st = $null
            try {
                $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
                $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                foreach ($cert in @($st.Certificates | Where-Object { "$($_.Subject) $($_.Issuer)" -match $caRx })) {
                    try {
                        $cf = Join-Path $script:CpxBackupDir ("cert_{0}_{1}.cer" -f $storeName, $cert.Thumbprint)
                        [System.IO.File]::WriteAllBytes($cf, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
                        $st.Remove($cert)
                        Add-CpxChange 'Certificates' "Removed interception certificate '$($cert.Subject)' from LocalMachine\$storeName" $cert.Thumbprint '(removed)'
                    } catch { Add-CpxTodo "Remove certificate '$($cert.Subject)' ($($cert.Thumbprint)) from LocalMachine\$storeName manually." }
                }
            } catch {} finally { if ($st) { $st.Close() } }
        }
        foreach ($cu in @(Get-ChildItem 'Cert:\CurrentUser\Root' -ErrorAction SilentlyContinue | Where-Object { "$($_.Subject) $($_.Issuer)" -match $caRx })) {
            # Taken out through the registry: the certificate store would open a question window
            $cuK = "HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates\$($cu.Thumbprint)"
            if ($script:CpxAggressive) { try { Remove-Item -LiteralPath $cuK -Recurse -Force -ErrorAction Stop } catch {} }
            if ($script:CpxAggressive -and -not (Test-Path -LiteralPath $cuK) -and -not (Test-Path -LiteralPath "Cert:\CurrentUser\Root\$($cu.Thumbprint)")) { Add-CpxChange 'Certificates' "Removed interception certificate '$($cu.Subject)' from CurrentUser\Root" $cu.Thumbprint '(removed)' }
            else { Add-CpxTodo "Interception root certificate '$($cu.Subject)' is trusted by the current user; delete it in certmgr.msc." }
        }
        $wh = (@(& netsh.exe winhttp show proxy 2>$null) -join "`n")
        if ($wh -match '(?im)Proxy Server\(s\)\s*:\s*(?<p>\S+)') {
            $pxy = $Matches['p']
            if (($script:CpxAggressive -and -not (Test-CpxKeepSoftware $pxy)) -or $pxy -match '(?i)(127\.\d+\.\d+\.\d+|localhost|\[?::1\]?)') {
                & netsh.exe winhttp reset proxy 2>&1 | Out-Null
                Add-CpxChange 'Proxy' 'Reset the machine WinHTTP proxy' $pxy 'direct'
            } else { Add-CpxTodo "Machine WinHTTP proxy is set to $pxy; run 'netsh winhttp reset proxy' unless the README requires it." }
        }
    } catch { Warn "EXT step H10 (certificates/proxy) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # I. Server roles: DNS, DHCP, IIS
    # -----------------------------------------------------------------
    if ($script:CpxIsServer) {
        try {
            if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                foreach ($z in @(Get-DnsServerZone -ErrorAction SilentlyContinue)) {
                    if ((Get-CpxProp $z 'IsAutoCreated') -or "$(Get-CpxProp $z 'ZoneType')" -ne 'Primary' -or "$($z.ZoneName)" -eq 'TrustAnchors') { continue }
                    $ss = "$(Get-CpxProp $z 'SecureSecondaries')"
                    if ($ss -eq 'TransferAnyServer') {
                        $hasSecondaries = @(@(Get-CpxProp $z 'SecondaryServers') | Where-Object { $_ }).Count -gt 0
                        $mode = if ($hasSecondaries) { 'TransferToZoneNameServer' } else { 'NoTransfer' }
                        try { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries $mode -ErrorAction Stop; Add-CpxChange 'DNS' "Zone transfers for $($z.ZoneName)" $ss $mode } catch {}
                    }
                    $du = "$(Get-CpxProp $z 'DynamicUpdate')"
                    if ($du -eq 'NonsecureAndSecure') {
                        $mode = if (Get-CpxProp $z 'IsDsIntegrated') { 'Secure' } else { 'None' }
                        try { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate $mode -ErrorAction Stop; Add-CpxChange 'DNS' "Dynamic updates for $($z.ZoneName)" $du $mode } catch {}
                    }
                }
                try {
                    $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction Stop
                    if (-not (Get-CpxProp $gq 'Enable')) { Set-DnsServerGlobalQueryBlockList -Enable $true -ErrorAction Stop; Add-CpxChange 'DNS' 'Global query block list (wpad/isatap)' 'disabled' 'enabled' }
                } catch {}
                try {
                    $dc2 = Get-DnsServerCache -ErrorAction Stop
                    if (-not (Get-CpxProp $dc2 'EnablePollutionProtection') -or [int](Get-CpxProp $dc2 'LockingPercent') -lt 100) {
                        Set-DnsServerCache -PollutionProtection $true -LockingPercent 100 -ErrorAction Stop
                        Add-CpxChange 'DNS' 'Cache pollution protection + 100% cache locking' 'weaker' 'enabled'
                    }
                } catch {}
            }
            if (Get-Command Get-DhcpServerAuditLog -ErrorAction SilentlyContinue) {
                try {
                    $dal = Get-DhcpServerAuditLog -ErrorAction Stop
                    if (-not (Get-CpxProp $dal 'Enable')) { Set-DhcpServerAuditLog -Enable $true -ErrorAction Stop; Add-CpxChange 'DHCP' 'DHCP audit logging' 'disabled' 'enabled' }
                } catch {}
            }
            $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
            if ($cpxIIS -and (Test-Path -LiteralPath $appcmd)) {
                foreach ($verb in @('TRACE', 'TRACK')) {
                    & $appcmd set config /section:system.webServer/security/requestFiltering "/+verbs.[verb='$verb',allowed='false']" /commit:apphost 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS' "Denied HTTP verb $verb" 'allowed' 'denied' }
                }
                foreach ($cmdArgs in @(
                    @('/section:system.webServer/security/requestFiltering', '/allowDoubleEscaping:false'),
                    @('/section:system.webServer/directoryBrowse', '/enabled:false'),
                    @('/section:system.webServer/httpLogging', '/dontLog:false'),
                    @('/section:system.webServer/httpErrors', '/errorMode:DetailedLocalOnly')
                )) {
                    & $appcmd set config $cmdArgs[0] $cmdArgs[1] /commit:apphost 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS' "appcmd $($cmdArgs[0]) $($cmdArgs[1])" '' 'applied' -Quiet }
                }
                foreach ($pool in @(& $appcmd list apppool /text:name 2>$null)) {
                    if (-not $pool) { continue }
                    $idType = "$(& $appcmd list apppool "$pool" /text:processModel.identityType 2>$null)".Trim()
                    if ($idType -eq 'LocalSystem') {
                        & $appcmd set apppool "$pool" /processModel.identityType:ApplicationPoolIdentity 2>&1 | Out-Null
                        if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS' "App pool '$pool' identity" 'LocalSystem' 'ApplicationPoolIdentity' }
                    }
                }
                foreach ($pf in @(Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -Recurse -File -Include 'phpinfo.php', 'info.php', 'test.php' -ErrorAction SilentlyContinue)) {
                    $pc = ''; try { $pc = [System.IO.File]::ReadAllText($pf.FullName) } catch {}
                    if ($pc -match '(?i)phpinfo\s*\(') { [void](Move-CpxQuarantine $pf.FullName 'phpinfo() disclosure page in web root') }
                }
            }
        } catch { Warn "EXT step I (server roles) error: $($_.Exception.Message)" }
    }

    # -----------------------------------------------------------------
    # J. OpenSSH Server configuration (only when SSH is README-required)
    # -----------------------------------------------------------------
    try {
        $sshCfg = Join-Path $env:ProgramData 'ssh\sshd_config'
        if ($cpxSSH -and (Test-Path -LiteralPath $sshCfg)) {
            $sshdExe = Join-Path $env:windir 'System32\OpenSSH\sshd.exe'
            $sshSvc = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
            if ($sshSvc -and "$($sshSvc.PathName)" -match '^"?(?<p>[^"]+?sshd\.exe)') { $sshdExe = $Matches['p'] }
            $origText = [System.IO.File]::ReadAllText($sshCfg)
            $lines = [System.Collections.Generic.List[string]]::new()
            foreach ($l in ($origText -split "`r?`n")) { $lines.Add($l) }
            while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1])) { $lines.RemoveAt($lines.Count - 1) }
            $changed = @()
            foreach ($opt in @(@('PermitEmptyPasswords', 'no'), @('MaxAuthTries', '4'), @('LoginGraceTime', '60'), @('ClientAliveInterval', '300'), @('ClientAliveCountMax', '3'), @('AllowTcpForwarding', 'no'), @('AllowAgentForwarding', 'no'), @('StrictModes', 'yes'), @('LogLevel', 'VERBOSE'), @('HostbasedAuthentication', 'no'), @('IgnoreRhosts', 'yes'))) {
                $firstMatch = -1
                for ($li = 0; $li -lt $lines.Count; $li++) { if ($lines[$li] -match '^\s*Match\s') { $firstMatch = $li; break } }
                $limit = if ($firstMatch -ge 0) { $firstMatch } else { $lines.Count }
                $found = $false
                for ($li = 0; $li -lt $limit; $li++) {
                    if ($lines[$li] -match ('^\s*' + [regex]::Escape($opt[0]) + '\s+(?<v>\S+)')) {
                        $found = $true
                        if ($Matches['v'] -ine $opt[1]) { $lines[$li] = "$($opt[0]) $($opt[1])"; $changed += "$($opt[0])=$($opt[1])" }
                        break
                    }
                }
                if (-not $found) { $lines.Insert($limit, "$($opt[0]) $($opt[1])"); $changed += "$($opt[0])=$($opt[1])" }
            }
            if ($changed.Count -gt 0) {
                [void](Backup-CpxFile $sshCfg 'sshd')
                [System.IO.File]::WriteAllText($sshCfg, (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
                $valid = $false
                if (Test-Path -LiteralPath $sshdExe) { & $sshdExe -t -f $sshCfg 2>&1 | Out-Null; $valid = ($LASTEXITCODE -eq 0) }
                if ($valid) {
                    Restart-Service -Name sshd -ErrorAction SilentlyContinue
                    Add-CpxChange 'OpenSSH' "Hardened sshd_config ($($changed -join ', '))" 'default' 'hardened'
                } else {
                    [System.IO.File]::WriteAllText($sshCfg, $origText, (New-Object System.Text.UTF8Encoding($false)))
                    Add-CpxTodo "sshd_config hardening could not be validated (sshd -t); original restored. Apply manually: $($changed -join ', ')"
                }
            }
            $akf = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
            if (Test-Path -LiteralPath $akf) {
                $keyCount = @(Get-Content -LiteralPath $akf -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*(ssh|ecdsa|sk-)' }).Count
                if (@(Get-CpxWeakWriters $akf).Count -gt 0) {
                    & icacls.exe $akf /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' 2>&1 | Out-Null
                    Add-CpxChange 'OpenSSH' 'Restricted administrators_authorized_keys ACL to Administrators/SYSTEM' 'weak' 'restricted'
                }
                if ($keyCount -gt 0 -and (-not $script:CpxAggressive -or (Test-CpxKeepSoftware 'administrators_authorized_keys') -or -not (Move-CpxQuarantine $akf "$keyCount SSH key(s) that log on as administrator without a password"))) { Add-CpxTodo "administrators_authorized_keys holds $keyCount key(s); delete any not authorized by the README ($akf)." }
            }
            if ($script:CpxAggressive -and $cpxListsProvided) {
                foreach ($uak in @(Get-ChildItem -Path "$env:SystemDrive\Users\*\.ssh\authorized_keys*" -Force -ErrorAction SilentlyContinue)) {
                    $uakUser = Split-Path -Leaf (Split-Path -Parent (Split-Path -Parent $uak.FullName))
                    if ($uakUser -in $cpxAllAuth -or $uakUser -in $protectedAccounts) { continue }
                    [void](Move-CpxQuarantine $uak.FullName "SSH keys of '$uakUser', who is not on the README lists")
                }
            }
        }
    } catch { Warn "EXT step J (OpenSSH) error: $($_.Exception.Message)" }

    # Installed Microsoft Office versions (macro policy is written per user in step K)
    $cpxOfficeVers = @()
    try {
        foreach ($oxe in @('Winword.exe', 'Excel.exe', 'Powerpnt.exe', 'Outlook.exe', 'MsAccess.exe')) {
            foreach ($apRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths')) {
                $apPath = [string](Get-CpxRegValue "$apRoot\$oxe" '')
                if ($apPath -match '(?i)\\Office(1[4-6])\\') { $cpxOfficeVers += "$($Matches[1]).0" }
            }
        }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') { $cpxOfficeVers += '16.0' }
        $cpxOfficeVers = @($cpxOfficeVers | Select-Object -Unique)
        if ($cpxOfficeVers.Count -gt 0) { Info "EXT: Microsoft Office detected ($($cpxOfficeVers -join ', ')) - macro security will be set for every profile" }
    } catch {}

    # -----------------------------------------------------------------
    # K. Per-user policy for every profile (and the Default profile)
    # -----------------------------------------------------------------
    try {
        $beforeCount = $script:CpxChangeCount
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            $pd = "$root\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
            Set-CpxReg $pd 'ScreenSaveActive' '1' 'String' -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $pd 'ScreenSaverIsSecure' '1' 'String' -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $pd 'ScreenSaveTimeOut' '900' 'String' -Area 'UserPolicy' -NoVerify -Quiet -IfAbsent
            $att = "$root\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"
            Set-CpxReg $att 'SaveZoneInformation' 2 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $att 'ScanWithAntiVirus' 3 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $att 'HideZoneInfoOnProperties' 1 -Area 'UserPolicy' -NoVerify -Quiet
            $ue = "$root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
            Set-CpxReg $ue 'NoInplaceSharing' 1 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $ue 'NoDriveTypeAutoRun' 255 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg $ue 'NoAutorun' 1 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated' 0 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" 'NoToastApplicationNotificationOnLockScreen' 1 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" 'DisableAutoplay' 1 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'HideFileExt' 0 -Area 'UserPolicy' -NoVerify -Quiet
            # Proxy / PAC hijacks in each profile
            $inet = "$root\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            $pxOn = Get-CpxRegValue $inet 'ProxyEnable'
            $pxSrv = [string](Get-CpxRegValue $inet 'ProxyServer')
            if ("$pxOn" -eq '1' -and $pxSrv) {
                if (($script:CpxAggressive -and -not (Test-CpxKeepSoftware $pxSrv)) -or $pxSrv -match '(?i)(^|=|;)\s*(127\.\d+\.\d+\.\d+|localhost|\[?::1\]?)(:\d+)?') { Set-CpxReg $inet 'ProxyEnable' 0 -Area 'Proxy' -NoVerify; Remove-CpxRegValue $inet 'ProxyServer' 'Proxy' }
                else { Add-CpxTodo "User profile $sid uses proxy '$pxSrv'; remove it unless the README requires it." }
            }
            $pac = [string](Get-CpxRegValue $inet 'AutoConfigURL')
            if ($pac) {
                if (($script:CpxAggressive -and -not (Test-CpxKeepSoftware $pac)) -or $pac -match '(?i)^(file:|https?://(127\.|localhost|\[?::1|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}))') { Remove-CpxRegValue $inet 'AutoConfigURL' 'Proxy' }
                else { Add-CpxTodo "User profile $sid uses proxy auto-config '$pac'; remove it unless the README requires it." }
            }
            # Microsoft Office: no macros without notification, no VBA object-model access,
            # internet macros blocked, Protected View on (policy + the Trust Center value users see)
            foreach ($ov in @($cpxOfficeVers)) {
                $opol = "$root\Software\Policies\Microsoft\Office\$ov"
                foreach ($oa in @('word', 'excel', 'powerpoint', 'access', 'publisher', 'visio', 'project')) {
                    Set-CpxReg "$opol\$oa\Security" 'VBAWarnings' 4 -Area 'Office' -NoVerify -Quiet
                    Set-CpxReg "$opol\$oa\Security" 'AccessVBOM' 0 -Area 'Office' -NoVerify -Quiet
                    if ($oa -in @('word', 'excel', 'powerpoint', 'visio', 'access')) { Set-CpxReg "$opol\$oa\Security" 'blockcontentexecutionfrominternet' 1 -Area 'Office' -NoVerify -Quiet }
                    $ouser = "$root\Software\Microsoft\Office\$ov\$oa\Security"
                    $uvw = Get-CpxRegValue $ouser 'VBAWarnings'
                    if ($null -ne $uvw -and "$uvw" -match '^\d+$' -and [int]"$uvw" -lt 4) { Set-CpxReg $ouser 'VBAWarnings' 4 -Area 'Office' -NoVerify -Quiet }
                    $uvb = Get-CpxRegValue $ouser 'AccessVBOM'
                    if ($null -ne $uvb -and "$uvb" -ne '0') { Set-CpxReg $ouser 'AccessVBOM' 0 -Area 'Office' -NoVerify -Quiet }
                }
                foreach ($oa in @('word', 'excel', 'powerpoint')) {
                    foreach ($pvn in @('DisableInternetFilesInPV', 'DisableAttachmentsInPV', 'DisableUnsafeLocationsInPV')) { Set-CpxReg "$opol\$oa\Security\ProtectedView" $pvn 0 -Area 'Office' -NoVerify -Quiet }
                }
                Set-CpxReg "$opol\outlook\security" 'level' 4 -Area 'Office' -NoVerify -Quiet
                Set-CpxReg "$opol\common\security" 'macroruntimescanscope' 2 -Area 'Office' -NoVerify -Quiet
            }
        }
        Info "EXT: per-user policy applied to all profiles ($($script:CpxChangeCount - $beforeCount) value change(s); details in the ledger)"
    } catch { Warn "EXT step K (user hives) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # L. Operational event logs used by graders and forensics
    # -----------------------------------------------------------------
    try {
        foreach ($ln in @('Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall')) {
            $logInfo = (@(& wevtutil.exe gl $ln 2>$null) -join "`n")
            if (-not $logInfo) { continue }
            $en = $logInfo -match '(?im)^enabled:\s*true'
            $ms2 = [int64]0
            if ($logInfo -match '(?im)^\s*maxSize:\s*(\d+)') { $ms2 = [int64]$Matches[1] }
            if (-not $en -or $ms2 -lt 67108864) {
                & wevtutil.exe sl $ln /e:true /ms:67108864 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Logging' "Event log $ln enabled at 64 MB" "enabled=$en size=$ms2" 'enabled, 64 MB' }
            }
        }
    } catch { Warn "EXT step L (event logs) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # L2. Firefox: profile preferences (what checklists read), user.js,
    #     enterprise policies.json (UTF-8, no BOM) and registry policies
    # -----------------------------------------------------------------
    try {
        $ffUtf8 = New-Object System.Text.UTF8Encoding($false)
        $ffInstalls = @(@("$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox") | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'firefox.exe')) } | Select-Object -Unique)
        $ffProfiles = @()
        foreach ($ud in @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            $ffRoot = Join-Path $ud.FullName 'AppData\Roaming\Mozilla\Firefox'
            if (-not (Test-Path -LiteralPath $ffRoot)) { continue }
            foreach ($pd in @(Get-ChildItem -LiteralPath (Join-Path $ffRoot 'Profiles') -Directory -Force -ErrorAction SilentlyContinue)) { $ffProfiles += $pd.FullName }
            $ini = Join-Path $ffRoot 'profiles.ini'
            if (-not (Test-Path -LiteralPath $ini)) { continue }
            $secs = @(); $sec = $null
            foreach ($ln in @(Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue)) {
                if ($ln -match '^\s*\[') { $sec = @{ Rel = '1'; Path = '' }; $secs += $sec; continue }
                if ($null -eq $sec) { continue }
                if ($ln -match '^\s*IsRelative\s*=\s*(\d)') { $sec.Rel = $Matches[1] }
                elseif ($ln -match '^\s*Path\s*=\s*(.+?)\s*$') { $sec.Path = $Matches[1] }
            }
            foreach ($s in $secs) {
                if (-not $s.Path) { continue }
                $pp = if ($s.Rel -eq '0') { $s.Path } else { Join-Path $ffRoot ($s.Path -replace '/', '\') }
                if (Test-Path -LiteralPath $pp -PathType Container) { $ffProfiles += (Get-Item -LiteralPath $pp -Force).FullName }
            }
        }
        $ffProfiles = @($ffProfiles | Sort-Object -Unique)

        if ($ffProfiles.Count -gt 0 -and @(Get-Process -Name firefox -ErrorAction SilentlyContinue).Count -gt 0) {
            if (Confirm-Prompt "Firefox is open. Close it now so its insecure settings can be fixed (reopen it afterwards)?" $true) {
                foreach ($fp in @(Get-Process -Name firefox -ErrorAction SilentlyContinue)) { try { [void]$fp.CloseMainWindow() } catch {} }
                for ($w = 0; $w -lt 10 -and @(Get-Process -Name firefox -ErrorAction SilentlyContinue).Count -gt 0; $w++) { Start-Sleep -Seconds 1 }
                if ($script:CpxAggressive -and @(Get-Process -Name firefox -ErrorAction SilentlyContinue).Count -gt 0) {
                    Stop-Process -Name firefox -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 2
                }
            }
            if (@(Get-Process -Name firefox -ErrorAction SilentlyContinue).Count -gt 0) { Add-CpxTodo 'Firefox is still open: close it and start it again so the hardened preferences (user.js) take effect.' }
        }

        # Insecure user values (removed) and the secure values written to prefs.js and user.js.
        $ffBad = @{
            'dom.disable_open_during_load' = '^false$'; 'browser.safebrowsing.enabled' = '^false$'
            'browser.safebrowsing.malware.enabled' = '^false$'; 'browser.safebrowsing.phishing.enabled' = '^false$'
            'browser.safebrowsing.blockedURIs.enabled' = '^false$'; 'browser.safebrowsing.downloads.enabled' = '^false$'
            'browser.safebrowsing.downloads.remote.enabled' = '^false$'; 'browser.safebrowsing.downloads.remote.block_potentially_unwanted' = '^false$'
            'browser.safebrowsing.downloads.remote.block_uncommon' = '^false$'; 'browser.safebrowsing.downloads.remote.block_dangerous' = '^false$'
            'browser.safebrowsing.downloads.remote.block_dangerous_host' = '^false$'; 'xpinstall.whitelist.required' = '^false$'
            'xpinstall.signatures.required' = '^false$'; 'extensions.update.enabled' = '^false$'
            'extensions.update.autoUpdateDefault' = '^false$'; 'app.update.auto' = '^false$'; 'app.update.enabled' = '^false$'
            'app.update.service.enabled' = '^false$'; 'security.tls.version.min' = '^[0-2]$'; 'security.tls.version.fallback-limit' = '^[0-2]$'
            'security.ssl.enable_ocsp_stapling' = '^false$'; 'security.OCSP.enabled' = '^0$'
            'security.mixed_content.block_active_content' = '^false$'; 'network.cookie.cookieBehavior' = '^0$'
            'signon.rememberSignons' = '^true$'
        }
        $ffSecure = [ordered]@{
            'dom.disable_open_during_load' = 'true'
            'browser.safebrowsing.malware.enabled' = 'true'
            'browser.safebrowsing.phishing.enabled' = 'true'
            'browser.safebrowsing.downloads.enabled' = 'true'
            'browser.safebrowsing.downloads.remote.block_potentially_unwanted' = 'true'
            'browser.safebrowsing.downloads.remote.block_uncommon' = 'true'
            'xpinstall.whitelist.required' = 'true'
            'signon.rememberSignons' = 'false'
            'privacy.donottrackheader.enabled' = 'true'
            'dom.security.https_only_mode' = 'true'
        }
        $prefRx = '^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.*?)\s*\)\s*;'
        foreach ($prof in $ffProfiles) {
            foreach ($fname in @('prefs.js', 'user.js')) {
                $pf = Join-Path $prof $fname
                $exists = Test-Path -LiteralPath $pf -PathType Leaf
                if (-not $exists -and $fname -eq 'prefs.js') { continue }
                $oldText = ''
                if ($exists) { $oldText = [IO.File]::ReadAllText($pf, $ffUtf8) }
                $nl = if ($oldText.Contains("`r`n") -or -not $exists) { "`r`n" } else { "`n" }
                $out = [System.Collections.Generic.List[string]]::new()
                $removed = @()
                foreach ($ln in @($oldText -split "`r?`n")) {
                    if ($ln -match $prefRx) {
                        $pn = $Matches[1]; $pv = $Matches[2].Trim().Trim('"')
                        $isBad = $ffBad.ContainsKey($pn) -and ($pv -match $ffBad[$pn])
                        if ($isBad) { $removed += "$pn=$pv" }
                        if ($isBad -or $ffSecure.Contains($pn)) { continue }
                    }
                    $out.Add($ln)
                }
                while ($out.Count -gt 0 -and $out[$out.Count - 1] -eq '') { $out.RemoveAt($out.Count - 1) }
                foreach ($k in $ffSecure.Keys) { $out.Add(('user_pref("{0}", {1});' -f $k, $ffSecure[$k])) }
                $newText = ($out -join $nl) + $nl
                if ($newText -ceq $oldText) { continue }
                if ($exists) { [void](Backup-CpxFile $pf 'firefox') }
                try {
                    [IO.File]::WriteAllText($pf, $newText, $ffUtf8)
                    $was = if ($removed.Count -gt 0) { 'removed ' + ($removed -join ', ') } else { 'secure values missing' }
                    Add-CpxChange 'Browser' "Firefox $fname hardened ($prof)" $was "$($ffSecure.Count) secure preferences"
                } catch { Add-CpxTodo "Could not update $pf : $($_.Exception.Message)" }
            }
        }

        foreach ($ffDir in $ffInstalls) {
            $dist = Join-Path $ffDir 'distribution'
            $pj = Join-Path $dist 'policies.json'
            $pol = [ordered]@{}
            $oldJson = ''
            if (Test-Path -LiteralPath $pj -PathType Leaf) {
                $oldJson = [IO.File]::ReadAllText($pj)
                try {
                    $curPol = $oldJson | ConvertFrom-Json -ErrorAction Stop
                    if ($curPol -and $curPol.PSObject.Properties['policies'] -and $curPol.policies) { foreach ($p in $curPol.policies.PSObject.Properties) { $pol[$p.Name] = $p.Value } }
                } catch { Add-CpxTodo "Firefox policies.json in $dist could not be parsed and was replaced (backup in $($script:CpxBackupDir))." }
            }
            foreach ($dn in @('Proxy', 'AppUpdateURL')) {
                if ($pol.Contains($dn)) { $pol.Remove($dn); Add-CpxChange 'Browser' "Removed Firefox policy '$dn' from $pj" 'set' '(removed)' }
            }
            foreach ($xn in @('ExtensionSettings', 'Extensions')) {
                if ($pol.Contains($xn)) { Add-CpxTodo "Firefox policies.json in $dist sets '$xn' (force-installed add-ons?) - keep only what the README requires." }
            }
            $prefPol = [ordered]@{}
            if ($pol.Contains('Preferences') -and $pol['Preferences'] -and $pol['Preferences'].PSObject) {
                foreach ($p in $pol['Preferences'].PSObject.Properties) { if ($p.MemberType -eq 'NoteProperty') { $prefPol[$p.Name] = $p.Value } }
            }
            foreach ($k in @('browser.safebrowsing.malware.enabled', 'browser.safebrowsing.phishing.enabled', 'browser.safebrowsing.downloads.enabled',
                             'browser.safebrowsing.downloads.remote.block_potentially_unwanted', 'browser.safebrowsing.downloads.remote.block_uncommon',
                             'dom.disable_open_during_load', 'xpinstall.whitelist.required')) {
                $prefPol[$k] = [ordered]@{ Value = $true; Status = 'locked' }
            }
            $pol['Preferences'] = $prefPol
            $pol['DisableTelemetry'] = $true
            $pol['DisableFirefoxStudies'] = $true
            $pol['DisableAppUpdate'] = $false
            $pol['AppAutoUpdate'] = $true
            $pol['ExtensionUpdate'] = $true
            $pol['OfferToSaveLogins'] = $false
            $pol['PasswordManagerEnabled'] = $false
            $pol['PopupBlocking'] = [ordered]@{ Default = $true; Locked = $true }
            $pol['EnableTrackingProtection'] = [ordered]@{ Value = $true; Cryptomining = $true; Fingerprinting = $true }
            $pol['HttpsOnlyMode'] = 'enabled'
            $pol['SSLVersionMin'] = 'tls1.2'
            $json = ([ordered]@{ policies = $pol } | ConvertTo-Json -Depth 12)
            if ($json -ceq $oldJson) { continue }
            try {
                if (-not (Test-Path -LiteralPath $dist)) { New-Item -ItemType Directory -Path $dist -Force -ErrorAction Stop | Out-Null }
                if ($oldJson) { [void](Backup-CpxFile $pj 'firefox') }
                [IO.File]::WriteAllText($pj, $json, $ffUtf8)
                Add-CpxChange 'Browser' "Firefox enterprise policies written: $pj" $(if ($oldJson) { 'previous policies' } else { '(none)' }) 'popup blocker, safe browsing, add-on install warning, no saved passwords, auto-update (locked)'
            } catch { Add-CpxTodo "Could not write $pj : $($_.Exception.Message)" }
        }

        # Registry (GPO-style) Firefox policies take precedence over policies.json: repair malformed values.
        $ffReg = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
        if (Test-Path -LiteralPath $ffReg) {
            if ($null -ne (Get-CpxRegValue $ffReg 'EnableTrackingProtection')) { Remove-CpxRegValue $ffReg 'EnableTrackingProtection' 'Browser' }
            foreach ($kv in @(@('Value', 1), @('Cryptomining', 1), @('Fingerprinting', 1))) { Set-CpxReg "$ffReg\EnableTrackingProtection" $kv[0] $kv[1] -Area 'Browser' }
            Set-CpxReg "$ffReg\PopupBlocking" 'Default' 1 -Area 'Browser'
            Set-CpxReg "$ffReg\PopupBlocking" 'Locked' 1 -Area 'Browser'
            Set-CpxReg $ffReg 'DisableFirefoxStudies' 1 -Area 'Browser'
            Set-CpxReg $ffReg 'DisableTelemetry' 1 -Area 'Browser'
            Set-CpxReg $ffReg 'OfferToSaveLogins' 0 -Area 'Browser'
            Set-CpxReg $ffReg 'PasswordManagerEnabled' 0 -Area 'Browser'
            $ffRegPrefs = "$ffReg\Preferences"
            $rk = Open-CpxRegKey $ffRegPrefs $false
            if ($null -ne $rk) {
                $vnames = @($rk.GetValueNames())
                $rk.Close()
                foreach ($vn in $vnames) {
                    # Booleans stored as "true"/"false" strings are rejected by Firefox; GPO booleans are DWORD 1/0.
                    $vv = Get-CpxRegValue $ffRegPrefs $vn
                    if ($vv -is [string] -and $vv -match '^(?i)(true|false)$') { Set-CpxReg $ffRegPrefs $vn ([int]($vv -ieq 'true')) -Area 'Browser' }
                }
            }
        }
        if ($ffInstalls.Count -gt 0 -or $ffProfiles.Count -gt 0) { Info "EXT: Firefox hardened ($($ffInstalls.Count) install(s), $($ffProfiles.Count) profile(s))" }
    } catch { Warn "EXT step L3 (Firefox) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # N. Web roots (IIS / XAMPP / WAMP): web shells, phpinfo pages,
    #    downloadable backups, web.config debug/trace/errors, write ACLs
    # -----------------------------------------------------------------
    try {
        $webRoots = [System.Collections.Generic.List[string]]::new()
        $ftpRoots = [System.Collections.Generic.List[string]]::new()
        foreach ($wr in @('C:\inetpub\wwwroot', 'C:\inetpub\ftproot', 'C:\xampp\htdocs', 'C:\wamp64\www', 'C:\wamp\www', 'C:\laragon\www')) {
            if (Test-Path -LiteralPath $wr -PathType Container) { $webRoots.Add($wr) }
        }
        $ftpRoots.Add('C:\inetpub\ftproot')
        $ahc = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $ahc) {
            # Every IIS site's folders; folders of FTP sites are remembered so their files are only reported, not moved.
            $vdirs = @()
            try {
                [xml]$ahx = [System.IO.File]::ReadAllText($ahc)
                foreach ($site in @($ahx.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                    $isFtp = $null -ne $site.SelectSingleNode("bindings/binding[@protocol='ftp']")
                    foreach ($vd in @($site.SelectNodes('application/virtualDirectory'))) { $vdirs += , @($vd.GetAttribute('physicalPath'), $isFtp) }
                }
            } catch {
                $ahcText = ''
                try { $ahcText = [System.IO.File]::ReadAllText($ahc) } catch {}
                foreach ($pm in @([regex]::Matches($ahcText, '(?i)physicalPath="([^"]+)"'))) { $vdirs += , @($pm.Groups[1].Value, $false) }
            }
            foreach ($vd in $vdirs) {
                if (-not $vd[0]) { continue }
                $pp = [Environment]::ExpandEnvironmentVariables([string]$vd[0]).TrimEnd('\')
                if ($pp -match '(?i)^[a-z]:$' -or $pp -match '(?i)^[a-z]:\\(windows|program files|program files \(x86\)|programdata|users)$' -or $pp -match '(?i)^[a-z]:\\windows\\') { continue }
                if ($vd[1]) { $ftpRoots.Add($pp) }
                if ((Test-Path -LiteralPath $pp -PathType Container) -and -not ($webRoots -contains $pp)) { $webRoots.Add($pp) }
            }
        }
        if ($webRoots.Count -gt 0) {
            $script:CpxWebScanned = $true
            # Detection words are split so this script is not itself mistaken for a web shell.
            $pSys = 'sys' + 'tem'; $pEv = 'ev' + 'al'; $pShx = 'shell' + '_exec'
            $reShell = [regex]::new(('(?i)(^|[^a-z0-9_>:$])(' + $pSys + '|exec|' + $pShx + '|passthru|popen|proc_open|pcntl_exec|assert|' + $pEv + '|create_function|call_user_func(_array)?)\s*\(\s*@?\s*((stripslashes|base64_decode|urldecode|rawurldecode|trim|str_rot13|hex2bin)\s*\(\s*)?\$_(get|post|request|cookie|server|files)' +
                    '|`\s*\$_(get|post|request|cookie)' +
                    '|(^|[^a-z0-9_>:$])(' + $pEv + '|assert)\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|convert_uudecode)\s*\(' +
                    '|(^|[^a-z0-9_.])(' + $pEv + '|execute|executeglobal)\s*\(?\s*request\s*(\.\s*(item|form|querystring|params)|\(|\[)' +
                    '|' + ('files' + 'man') + '|' + ('c99' + 'shell') + '|' + ('r57' + 'shell') + '|' + ('b37' + '4k') + '|' + ('wee' + 'vely') + '|' + ('pentest' + 'monkey') + '|' + ('php-reverse' + '-shell') + '|' + ('indo' + 'xploit') +
                    '|getruntime\(\)\.exec\(\s*request\.getparameter'), [System.Text.RegularExpressions.RegexOptions]::Multiline)
            $reAspExec = [regex]'(?i)(WScript\.Shell|Shell\.Application|Process\.Start|ProcessStartInfo)'
            $reAspReq = [regex]'(?i)Request\s*(\.\s*(item|form|querystring|params)|\(|\[)'
            $reDump = [regex]'(?i)(\.(sql|bak|old|orig|save|swp)|\.sql\.(gz|zip|7z))$|^(web\.config|wp-config\.php)\.'
            $codeExt = @('.php', '.php3', '.php4', '.php5', '.php7', '.phtml', '.phar', '.inc', '.asp', '.aspx', '.ashx', '.asmx', '.ascx', '.cshtml', '.jsp', '.jspx')
            $aspExt = @('.asp', '.aspx', '.ashx', '.asmx', '.ascx', '.cshtml')
            $seenWeb = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $webHits = 0
            foreach ($wRoot in $webRoots) {
                $inFtp = @($ftpRoots | Where-Object { $wRoot -ieq $_ -or $wRoot.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
                foreach ($wf in @(Get-ChildItem -LiteralPath $wRoot -Recurse -Depth 12 -File -Force -ErrorAction SilentlyContinue)) {
                    if (-not $seenWeb.Add($wf.FullName)) { continue }
                    $wExt = "$($wf.Extension)".ToLowerInvariant()
                    if ($wf.Name -ieq 'web.config') {
                        try {
                            $wi = Read-CpxText $wf.FullName
                            $nt = $wi.Text
                            $nt = [regex]::Replace($nt, '(?i)(<compilation\b[^>]*?\bdebug\s*=\s*")true(")', '${1}false${2}')
                            $nt = [regex]::Replace($nt, '(?i)(<trace\b[^>]*?\benabled\s*=\s*")true(")', '${1}false${2}')
                            $nt = [regex]::Replace($nt, '(?i)(<customErrors\b[^>]*?\bmode\s*=\s*")Off(")', '${1}RemoteOnly${2}')
                            $nt = [regex]::Replace($nt, '(?i)(<directoryBrowse\b[^>]*?\benabled\s*=\s*")true(")', '${1}false${2}')
                            $nt = [regex]::Replace($nt, '(?i)(<httpErrors\b[^>]*?\berrorMode\s*=\s*")Detailed(")', '${1}DetailedLocalOnly${2}')
                            if ($nt -ne $wi.Text) {
                                [void](Backup-CpxFile $wf.FullName 'webconfig')
                                Write-CpxText $wf.FullName $wi $nt
                                Add-CpxChange 'Web' "web.config hardened (debug/trace off, custom errors on, no directory browsing): $($wf.FullName)" 'weak' 'hardened'
                            }
                        } catch { Warn "EXT: could not harden $($wf.FullName) : $($_.Exception.Message)" }
                        continue
                    }
                    $why = $null
                    if ($reDump.IsMatch($wf.Name)) { $why = 'backup or database dump inside a web root (anyone can download it)' }
                    elseif ($codeExt -contains $wExt -and $wf.Length -lt 2MB) {
                        $wt = ''
                        try { $wt = [System.IO.File]::ReadAllText($wf.FullName) } catch { continue }
                        if ($reShell.IsMatch($wt)) { $why = 'web shell (runs commands sent from a browser)' }
                        elseif ($aspExt -contains $wExt -and $reAspExec.IsMatch($wt) -and $reAspReq.IsMatch($wt)) { $why = 'web shell (starts programs with browser input)' }
                        elseif ($wExt -like '.ph*' -and $wf.Length -lt 4KB -and $wt -match '(?i)phpinfo\s*\(') { $why = 'phpinfo() page (shows the server configuration to anyone)' }
                    }
                    if (-not $why) { continue }
                    $webHits++
                    if ($inFtp -and $why -like 'backup*') { Add-CpxTodo "$why (FTP share - delete it unless the README says users need it) : $($wf.FullName)"; continue }
                    if ($script:CpxAggressive -and (Move-CpxQuarantine $wf.FullName $why)) { continue }
                    if ($why -like 'web shell*') { $script:CpxWebShellLeft += $wf.FullName }
                    Add-CpxTodo "$why : $($wf.FullName)"
                }
                $weakW = @(Get-CpxWeakWriters $wRoot)
                if ($weakW.Count -gt 0) {
                    # Only ACEs set directly on the web root are replaced (write -> read/execute); inherited ones are reported.
                    $explicitW = @()
                    try {
                        foreach ($ace in @((Get-Acl -LiteralPath $wRoot -ErrorAction Stop).Access)) {
                            if ($ace.IsInherited -or "$($ace.AccessControlType)" -ne 'Allow') { continue }
                            $asid = $null
                            try { $asid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { continue }
                            if ($weakW -contains $asid -and ([int64]$ace.FileSystemRights -band (2 -bor 4 -bor 65536 -bor 262144 -bor 524288 -bor 1073741824 -bor 268435456))) { $explicitW += $asid }
                        }
                    } catch {}
                    foreach ($wsid in @($explicitW | Select-Object -Unique)) {
                        & icacls.exe $wRoot /remove:g "*$wsid" 2>&1 | Out-Null
                        & icacls.exe $wRoot /grant "*${wsid}:(OI)(CI)(RX)" 2>&1 | Out-Null
                    }
                    $stillW = @(Get-CpxWeakWriters $wRoot)
                    if ($explicitW.Count -gt 0 -and $stillW.Count -lt $weakW.Count) { Add-CpxChange 'Web' "Removed Everyone/Users write access on $wRoot" ($weakW -join ',') $(if ($stillW.Count -gt 0) { "inherited: $($stillW -join ',')" } else { 'read-only' }) }
                    if ($stillW.Count -gt 0 -and (-not $script:CpxAggressive -or -not (Remove-CpxWeakWrite $wRoot 'the web root'))) { Add-CpxTodo "Web root $wRoot is writable by $($stillW -join ', ') (inherited from a parent folder) - remove that write access unless the site must accept uploads." }
                }
            }
            Info "EXT: web roots scanned ($($webRoots -join '; ')) - $webHits finding(s)"
        }
    } catch { Warn "EXT step N (web roots) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # O. Office-suite policies: LibreOffice macro level (locked),
    #    Adobe Reader protected mode / protected view / enhanced security
    #    (Chrome and Edge policies are in step A)
    # -----------------------------------------------------------------
    try {
        $pf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
        foreach ($arKey in @('HKLM:\SOFTWARE\Adobe\Acrobat Reader\DC', 'HKLM:\SOFTWARE\WOW6432Node\Adobe\Acrobat Reader\DC', 'HKLM:\SOFTWARE\Adobe\Adobe Acrobat\DC', 'HKLM:\SOFTWARE\WOW6432Node\Adobe\Adobe Acrobat\DC')) {
            if (-not (Test-Path -LiteralPath $arKey)) { continue }
            $arPol = if ($arKey -match 'Acrobat Reader') { 'HKLM:\SOFTWARE\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown' } else { 'HKLM:\SOFTWARE\Policies\Adobe\Adobe Acrobat\DC\FeatureLockDown' }
            foreach ($kv in @(@('bProtectedMode', 1), @('iProtectedView', 2), @('bEnhancedSecurityStandalone', 1), @('bEnhancedSecurityInBrowser', 1), @('iFileAttachmentPerms', 1), @('bEnableFlash', 0))) {
                Set-CpxReg $arPol $kv[0] $kv[1] -Area 'Office'
            }
        }
        $loExe = @(@("$env:ProgramFiles\LibreOffice\program\soffice.exe", "$pf86\LibreOffice\program\soffice.exe") | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
        if ($loExe.Count -gt 0) {
            $lo = 'HKLM:\SOFTWARE\Policies\LibreOffice\org.openoffice.Office.Common\Security\Scripting\MacroSecurityLevel'
            Set-CpxReg $lo 'Value' '3' 'String' -Area 'Office'
            Set-CpxReg $lo 'Type' 'xs:int' 'String' -Area 'Office'
            Set-CpxReg $lo 'Final' 1 -Area 'Office'
        }
    } catch { Warn "EXT step O (office policies) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # P. Setup answer files holding passwords, SNMP community strings,
    #    saved credentials and PowerShell history (report only)
    # -----------------------------------------------------------------
    try {
        foreach ($uf in @("$env:windir\Panther\Unattend.xml", "$env:windir\Panther\Unattend\Unattend.xml", "$env:windir\Panther\autounattend.xml",
                "$env:windir\System32\sysprep\unattend.xml", "$env:windir\System32\sysprep\Panther\unattend.xml", "$env:SystemDrive\unattend.xml",
                "$env:SystemDrive\autounattend.xml", "$env:SystemDrive\sysprep.inf", "$env:SystemDrive\sysprep\sysprep.xml", "$env:SystemDrive\sysprep\sysprep.inf")) {
            if (-not (Test-Path -LiteralPath $uf -PathType Leaf)) { continue }
            $ut = ''
            try { $ut = [System.IO.File]::ReadAllText($uf) } catch { continue }
            # Setup blanks used passwords as *SENSITIVE*DATA*DELETED*; only files that still hold one are touched.
            if ($ut -match '(?is)<(AdministratorPassword|Password|AutoLogon)\b[^>]*>(?:(?!</\1>).)*?<Value>\s*(?!\*SENSITIVE\*DATA\*DELETED\*)[^<\s]' -or $ut -match '(?im)^\s*AdminPassword\s*=\s*"?(?!\*)[^\s"]') {
                if ($script:CpxAggressive) { [void](Move-CpxQuarantine $uf 'setup answer file containing an account password') }
                else { Add-CpxTodo "Setup answer file $uf contains an account password - delete it." }
            }
        }
        if (Get-Service -Name 'SNMP' -ErrorAction SilentlyContinue) {
            $vc = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
            $vk = Open-CpxRegKey $vc $false
            if ($null -ne $vk) {
                $cnames = @($vk.GetValueNames() | Where-Object { $_ })
                $vk.Close()
                foreach ($cn in $cnames) {
                    if ($cn -in @('public', 'private')) { Remove-CpxRegValue $vc $cn 'SNMP'; continue }
                    $rights = Get-CpxRegValue $vc $cn
                    if ("$rights" -match '^\d+$' -and [int]"$rights" -ge 8) { Set-CpxReg $vc $cn 4 -Area 'SNMP' }
                }
            }
            if (Test-CpxKeep 'SNMP') {
                $pk = Open-CpxRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers' $false
                $pmCount = 0
                if ($null -ne $pk) { $pmCount = @($pk.GetValueNames() | Where-Object { $_ }).Count; $pk.Close() }
                if ($pmCount -eq 0) {
                    if ($script:CpxAggressive) {
                        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers' '1' 'localhost' 'String' -Area 'SNMP'
                        Add-CpxTodo 'SNMP now answers only this computer. If the README names a monitoring host, add it: services.msc > SNMP Service > Security.'
                    } else { Add-CpxTodo 'SNMP accepts requests from any host (PermittedManagers is empty) - add only the monitoring host named in the README.' }
                }
            }
        }
        $ckOut = @(& cmdkey.exe /list 2>$null)
        $ckTargets = @($ckOut | Where-Object { "$_" -match '^\s*Target:\s*\S' } | ForEach-Object { ("$_" -replace '^\s*Target:\s*', '').Trim() } |
                Where-Object { $_ -notmatch '(?i)(MicrosoftAccount|WindowsLive|virtualapp/didlogical|MicrosoftOffice|OneDrive|XboxLive|SSO_POP_Device)' })
        if ($script:CpxAggressive) {
            foreach ($ckT in @($ckTargets | Where-Object { $_ -match '(?i)(Domain:interactive=|TERMSRV/|Domain:target=)' })) {
                $ckArg = $ckT -replace '(?i)^[a-z]+:target=', ''
                & cmdkey.exe "/delete:$ckArg" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Add-CpxChange 'Credentials' "Deleted saved Windows credential of $cpxCurrent for $ckArg" 'saved' 'deleted'
                    $ckTargets = @($ckTargets | Where-Object { $_ -ne $ckT })
                }
            }
        }
        if ($ckTargets.Count -gt 0) { Add-CpxTodo ("Saved Windows credentials for $cpxCurrent : {0} - remove any the README does not need (cmdkey /delete:<target>)." -f ($ckTargets -join '; ')) }
        foreach ($ph in @(Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -Force -ErrorAction SilentlyContinue)) {
            $phHits = @(Select-String -LiteralPath $ph.FullName -Pattern '(passw(or)?d|pwd\s*=|-AsPlainText|ConvertTo-SecureString|net\s+user\s+\S+\s+\S+|cmdkey\s+/add|-Credential)' -ErrorAction SilentlyContinue | Select-Object -First 5)
            if ($phHits.Count -gt 0) { Add-CpxTodo ("PowerShell history may contain passwords: {0} (lines {1}) - check it for forensics answers, then clear it." -f $ph.FullName, (($phHits | ForEach-Object { $_.LineNumber }) -join ',')) }
        }
    } catch { Warn "EXT step P (answer files/SNMP/credentials) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # Q. Core protection that planted settings often sabotage: security
    #    services switched off, service DLLs in odd folders, programs
    #    posing as Windows processes, log-on rights of service accounts
    # -----------------------------------------------------------------
    # Q1. Security, firewall and update services that were switched off
    try {
        $coreSvc = [ordered]@{
            BFE = 2; mpssvc = 2; EventLog = 2; CryptSvc = 2; Winmgmt = 2; Schedule = 2; SamSs = 2; gpsvc = 2; ProfSvc = 2
            EventSystem = 2; LanmanWorkstation = 2; Dnscache = 2; NlaSvc = 2; Dhcp = 2; WinDefend = 2; MDCoreSvc = 2; wscsvc = 2
            sppsvc = 2; UsoSvc = 2; WdNisSvc = 3; SecurityHealthService = 3; webthreatdefsvc = 3; wuauserv = 3; WaaSMedicSvc = 3
            BITS = 3; TrustedInstaller = 3; msiserver = 3; W32Time = 3; Appinfo = 3; AppIDSvc = 3; KeyIso = 3; netprofm = 3
            VSS = 3; swprv = 3; mpsdrv = 3; WdNisDrv = 3
        }
        if ($script:CpxIsDC) { foreach ($cs in @('NTDS', 'Kdc', 'Netlogon', 'DFSR', 'ADWS', 'IsmServ', 'DNS')) { $coreSvc[$cs] = 2 } }
        $coreFixed = @(); $coreRestart = @()
        foreach ($cs in @($coreSvc.Keys)) {
            $csKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$cs"
            if ("$(Get-CpxRegValue $csKey 'Start')" -ne '4') { continue }
            $csWant = [int]$coreSvc[$cs]
            $csMode = if ($csWant -eq 2) { 'Automatic' } else { 'Manual' }
            try { Set-Service -Name $cs -StartupType $csMode -ErrorAction Stop } catch {}
            if ("$(Get-CpxRegValue $csKey 'Start')" -eq '4') {
                # Windows refuses the normal way for protected services. The registry value counts at the next start.
                try { Set-ItemProperty -LiteralPath $csKey -Name 'Start' -Value $csWant -Type DWord -ErrorAction Stop } catch {}
                if ("$(Get-CpxRegValue $csKey 'Start')" -ne '4') { $coreRestart += $cs }
            }
            if ("$(Get-CpxRegValue $csKey 'Start')" -eq '4') {
                Add-CpxTodo "Core service '$cs' is disabled and Windows protects it. Turn it on in Windows Security (or services.msc), or set $csKey\Start to $csWant in Safe Mode."
                continue
            }
            $coreFixed += $cs
            Add-CpxChange 'Services' "Re-enabled core service $cs" 'Disabled' $csMode
        }
        foreach ($cs in @('WdFilter', 'WdBoot')) {
            if ("$(Get-CpxRegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$cs" 'Start')" -eq '4') {
                Add-CpxTodo "Defender driver '$cs' is disabled (boot drivers are not changed automatically). Set HKLM:\SYSTEM\CurrentControlSet\Services\$cs\Start to 0, then restart the VM."
            }
        }
        $coreRun = @('BFE', 'mpssvc', 'EventLog', 'CryptSvc', 'Winmgmt', 'Schedule', 'WinDefend')
        if (-not $script:CpxIsServer) { $coreRun += 'wscsvc' }
        $coreRun = @(@($coreRun) + @($coreFixed | Where-Object { [int]$coreSvc[$_] -eq 2 }) | Select-Object -Unique)
        $coreStarted = @()
        foreach ($cs in $coreRun) {
            if ($cs -in $coreRestart) { continue }
            $sv = Get-Service -Name $cs -ErrorAction SilentlyContinue
            if (-not $sv -or "$($sv.Status)" -eq 'Running' -or "$($sv.StartType)" -eq 'Disabled') { continue }
            & sc.exe start $cs 2>&1 | Out-Null
            $coreStarted += $cs
        }
        if ($coreStarted.Count -gt 0) {
            $coreLeft = $coreStarted
            for ($w = 0; $w -lt 16; $w++) {
                $coreLeft = @($coreStarted | Where-Object { "$((Get-Service -Name $_ -ErrorAction SilentlyContinue).Status)" -ne 'Running' })
                if ($coreLeft.Count -eq 0) { break }
                Start-Sleep -Milliseconds 500
            }
            foreach ($cs in $coreStarted) {
                if ($cs -notin $coreLeft) { Add-CpxChange 'Services' "Started core service $cs" 'Stopped' 'Running' }
                else { Add-CpxTodo "Core service '$cs' is enabled but did not start. Restart the VM, then check it in services.msc." }
            }
        }
        if ($coreRestart.Count -gt 0) {
            $rsNote = if (@($coreRestart | Where-Object { $_ -in @('BFE', 'mpssvc', 'mpsdrv') }).Count -gt 0) { ' and run this script again, so the firewall rules are applied too' } else { '' }
            Add-CpxTodo "Restart the VM$rsNote. These protected services were disabled and only start after a restart: $($coreRestart -join ', ')"
        }
    } catch { Warn "EXT step Q1 (core services) error: $($_.Exception.Message)" }

    # Signature checks used by the steps below. Windows' own files are signed through a catalog, which
    # only works while the Cryptographic service runs: if a known good file does not pass, nothing is
    # removed because of a missing signature.
    $aepSys32 = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }
    # True when the DLL exists and carries a valid signature. Bare names are looked up in System32.
    $aepSigned = {
        param($name)
        $f = [Environment]::ExpandEnvironmentVariables("$name").Trim().Trim('"')
        if (-not $f) { return $false }
        if ($f -notmatch '\.[A-Za-z]{3}$') { $f += '.dll' }
        if ($f -notmatch '^[A-Za-z]:\\') { $f = Join-Path $aepSys32 $f }
        if (-not (Test-Path -LiteralPath $f)) { return $false }
        "$((Get-AuthenticodeSignature -LiteralPath $f -ErrorAction SilentlyContinue).Status)" -eq 'Valid'
    }
    $aepTrust = [bool](& $aepSigned 'msv1_0.dll')
    $aepUnsigned = { param($name) $aepTrust -and -not (& $aepSigned $name) }
    # Quarantines a planted DLL that nothing refers to any more. Signed files are never moved. 'gone' = no such file (left).
    $aepJail = {
        param($name, $why)
        if (-not $script:CpxAggressive -or -not (& $aepUnsigned $name)) { return $false }
        $f = [Environment]::ExpandEnvironmentVariables("$name").Trim().Trim('"')
        if ($f -notmatch '\.[A-Za-z]{3}$') { $f += '.dll' }
        if ($f -notmatch '^[A-Za-z]:\\') { $f = Join-Path $aepSys32 $f }
        if (-not (Test-Path -LiteralPath $f)) { return 'gone' }
        if (-not (Test-Path -LiteralPath $f -PathType Leaf) -or (Test-CpxKeepSoftware $f) -or $f -match '(?i)CCS|CyberPatriot') { return $false }
        return [bool](Move-CpxQuarantine $f $why)
    }
    if (-not $aepTrust) { Add-CpxTodo 'Windows could not check file signatures. Restart the VM and run this script again, so planted system DLLs are found too.' }

    # Q2. Services that load their DLL from a folder no Windows service uses
    try {
        # Windows services whose DLL has had the same name since Windows 10 / Server 2016
        $dllStd = @{
            BFE = 'bfe.dll'; mpssvc = 'mpssvc.dll'; EventLog = 'wevtsvc.dll'; CryptSvc = 'cryptsvc.dll'; Winmgmt = 'wbem\WMIsvc.dll'
            Schedule = 'schedsvc.dll'; gpsvc = 'gpsvc.dll'; ProfSvc = 'profsvc.dll'; EventSystem = 'es.dll'; LanmanWorkstation = 'wkssvc.dll'
            LanmanServer = 'srvsvc.dll'; Dnscache = 'dnsrslvr.dll'; NlaSvc = 'nlasvc.dll'; Dhcp = 'dhcpcore.dll'; wscsvc = 'wscsvc.dll'
            BITS = 'qmgr.dll'; W32Time = 'w32time.dll'; Appinfo = 'appinfo.dll'; AppIDSvc = 'appidsvc.dll'; netprofm = 'netprofmsvc.dll'
            TermService = 'termsrv.dll'; Themes = 'themeservice.dll'; SENS = 'sens.dll'; seclogon = 'seclogon.dll'; iphlpsvc = 'iphlpsvc.dll'
            lmhosts = 'lmhsvc.dll'; WinRM = 'WsmSvc.dll'; Wcmsvc = 'wcmsvc.dll'; ShellHWDetection = 'shsvcs.dll'
        }
        $svcRootKey = Open-CpxRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services' $false
        if ($svcRootKey) {
            $dllHits = @()
            try {
                foreach ($sn in @($svcRootKey.GetSubKeyNames())) {
                    foreach ($subName in @("$sn\Parameters", $sn)) {
                        $sk = $svcRootKey.OpenSubKey($subName, $false)
                        if (-not $sk) { continue }
                        try { $dll = "$($sk.GetValue('ServiceDll', ''))" } finally { $sk.Close() }
                        if ($dll) { $dllHits += , @($sn, $dll, $subName); break }
                    }
                }
            } finally { $svcRootKey.Close() }
            foreach ($dh in $dllHits) {
                $dll = [Environment]::ExpandEnvironmentVariables($dh[1]).Trim('"').Trim() -replace '^\\\?\?\\', '' -replace '^(?i)\\SystemRoot\\', "$env:SystemRoot\"
                if ($dll -notmatch '^[A-Za-z]:\\') { continue }
                $dllSafe = $dll.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) -and $dll -notmatch '(?i)\\Windows\\(Temp|Tasks|Tracing)\\|\\spool\\drivers\\color\\'
                $dllGood = $dllStd["$($dh[0])"]
                # The normal file in its normal folder is never touched or listed
                if ($dllGood -and $dll -match ('(?i)^[a-z]:\\Windows\\(System32|Sysnative)\\{0}$' -f [regex]::Escape($dllGood))) { continue }
                if ($dllGood -and (Split-Path -Leaf $dll) -ine (Split-Path -Leaf $dllGood) -and (& $aepUnsigned $dll)) { $dllSafe = $false }
                elseif ($dllGood -and -not $dllSafe -and (Test-CpxKeep $dh[0]) -and (& $aepSigned $dll)) { $dllSafe = $true }
                if ($dllGood -and -not $dllSafe -and $script:CpxAggressive -and $aepTrust -and (& $aepSigned $dllGood)) {
                    # The original file is still there and signed by Microsoft: point the service back at it
                    $dllKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($dh[2])"
                    $dllWant = "%SystemRoot%\System32\$dllGood"
                    Set-CpxReg $dllKey 'ServiceDll' $dllWant 'ExpandString' -Area 'Persistence'
                    if ("$(Get-CpxRegValue $dllKey 'ServiceDll')" -eq $dllWant) {
                        if ("$(& $aepJail $dll "loaded by the Windows service $($dh[0]) instead of its own DLL")" -eq 'True') { Add-CpxTodo "Windows service '$($dh[0])' was repaired and the planted DLL $dll was quarantined. Restart the VM before the round ends." }
                        else { Add-CpxTodo "Windows service '$($dh[0])' loaded $dll instead of its own DLL and was repaired. Restart the VM, then delete that file if the README does not need it." }
                        continue
                    }
                }
                if ($dllSafe -and -not $dllGood -and $script:CpxAggressive -and (Test-Path -LiteralPath $dll) -and
                    "$((Get-Item -LiteralPath $dll -Force -ErrorAction SilentlyContinue).VersionInfo.CompanyName)" -notmatch '(?i)Microsoft|VMware|Broadcom|Oracle|innotek|QEMU|Red Hat|Citrix|Parallels|Intel|NVIDIA|AMD|Advanced Micro|Realtek' -and
                    -not ($coreSvc -and $coreSvc.Contains($dh[0])) -and (& $aepUnsigned $dll)) {
                    if (-not (Test-CpxKeep $dh[0]) -and -not (Test-CpxKeepSoftware "$($dh[0]) $dll") -and "$($dh[0]) $dll" -notmatch '(?i)CCS|CyberPatriot') {
                        Disable-CpxService $dh[0] "loads the unsigned file $dll, which is not from Microsoft"
                        continue
                    }
                }
                if ($dllSafe -or (-not $dllGood -and $dll -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData\\Microsoft)\\')) { continue }
                if ((Test-CpxKeep $dh[0]) -or (Test-CpxKeepSoftware "$($dh[0]) $dll") -or "$($dh[0]) $dll" -match '(?i)CCS|CyberPatriot') { continue }
                if ($dllGood -or ($coreSvc -and $coreSvc.Contains($dh[0]))) {
                    Add-CpxTodo "Windows service '$($dh[0])' loads its DLL from $dll - put ServiceDll back to the original file in %SystemRoot%\System32 (compare with a clean Windows), then restart."
                } elseif ($script:CpxAggressive -and ($dll -match '(?i)^[a-z]:\\(Users|Temp|PerfLogs|ProgramData|Windows|\$Recycle\.Bin)\\' -or -not (& $aepSigned $dll))) {
                    Disable-CpxService $dh[0] "loads its DLL from $dll"
                    if (-not (& $aepJail $dll "loaded by the disabled service $($dh[0])")) { Add-CpxTodo "Service '$($dh[0])' loaded $dll and was disabled. Check whether the README needs it; if not, delete the service and the file." }
                } else { Add-CpxTodo "Service '$($dh[0])' loads its DLL from an unusual folder: $dll" }
            }
        }
    } catch { Warn "EXT step Q2 (service DLLs) error: $($_.Exception.Message)" }

    # Q2b. Services whose program lies outside Windows and Program Files and has no valid signature
    try {
        foreach ($us in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            if (-not $script:CpxAggressive -or "$($us.StartMode)" -eq 'Disabled') { continue }
            $usCmd = "$($us.PathName)".Trim()
            if ($usCmd -notmatch '^"(?<p>[^"]+)"' -and $usCmd -notmatch '(?i)^(?<p>.+?\.exe)(\s|$)') { continue }
            $usExe = [Environment]::ExpandEnvironmentVariables($Matches['p']) -replace '^\\\?\?\\', ''
            if ($usExe -notmatch '^[A-Za-z]:\\' -or $usExe -match '(?i)^[a-z]:\\(Windows|Program Files( \(x86\))?|ProgramData\\(Microsoft|Package Cache))\\') { continue }
            if ((Test-CpxKeep $us.Name) -or (Test-CpxKeepSoftware "$($us.Name) $($us.DisplayName) $usExe") -or "$($us.Name) $usExe" -match '(?i)CCS|CyberPatriot') { continue }
            if ((Test-Path -LiteralPath $usExe) -and "$((Get-AuthenticodeSignature -LiteralPath $usExe -ErrorAction SilentlyContinue).Status)" -eq 'Valid') { continue }
            Disable-CpxService $us.Name "unsigned program in an unusual folder: $usExe"
        }
    } catch { Warn "EXT step Q2b (service programs) error: $($_.Exception.Message)" }

    # Q3. Programs that use the name of a Windows process but run from another folder
    try {
        $sysProc = @('svchost', 'lsass', 'lsm', 'csrss', 'winlogon', 'wininit', 'services', 'smss', 'spoolsv', 'taskhostw', 'taskhost', 'conhost', 'dllhost', 'RuntimeBroker', 'sihost', 'dwm', 'explorer', 'userinit', 'LogonUI', 'fontdrvhost', 'WmiPrvSE')
        $sysDir = "$env:SystemRoot\"
        $contRx = '(?i)\\(windowsfilter|Containers|WinSxS|Windows\.old)\\'
        foreach ($sp in @(Get-Process -Name $sysProc -ErrorAction SilentlyContinue)) {
            $spPath = ''
            try { $spPath = "$($sp.Path)" -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', '' } catch {}
            if ($spPath -notmatch '^[A-Za-z]:\\' -or $spPath.StartsWith($sysDir, [StringComparison]::OrdinalIgnoreCase) -or $spPath -match $contRx) { continue }
            if (Test-CpxKeepSoftware $spPath) { continue }
            if (-not $script:CpxAggressive) { Add-CpxTodo "Process '$($sp.Name)' (PID $($sp.Id)) uses a Windows name but runs from $spPath"; continue }
            $spHash = "$((Get-FileHash -LiteralPath $spPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash)"
            Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue
            Add-CpxChange 'Persistence' "Stopped fake Windows process $($sp.Name) (PID $($sp.Id)), SHA256 $spHash" $spPath 'stopped'
            for ($w = 0; $w -lt 6 -and (Get-Process -Id $sp.Id -ErrorAction SilentlyContinue); $w++) { Start-Sleep -Milliseconds 300 }
            if (Test-Path -LiteralPath $spPath) {
                if (-not (Move-CpxQuarantine $spPath 'uses the name of a Windows process')) { Add-CpxTodo "Delete the fake Windows program $spPath" }
            }
        }
        # The same names on disk, not running right now. Copies signed by Microsoft are left alone.
        $dirSpecs = foreach ($dr in @("$env:SystemDrive\Users", $env:ProgramData, "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs")) {
            if (-not (Test-Path -LiteralPath $dr)) { continue }
            foreach ($pn in @('svchost', 'lsass', 'csrss', 'winlogon', 'services', 'smss', 'spoolsv', 'taskhostw', 'explorer')) { '"{0}\{1}.exe"' -f $dr, $pn }
        }
        if ($dirSpecs) {
            foreach ($hit in @(& cmd.exe /d /c "dir /s /b /a-d $(@($dirSpecs) -join ' ') 2>nul")) {
                $hit = "$hit".Trim()
                if (-not $hit -or $hit -match $contRx -or (Test-CpxKeepSoftware $hit) -or -not (Test-Path -LiteralPath $hit)) { continue }
                $sig = Get-AuthenticodeSignature -LiteralPath $hit -ErrorAction SilentlyContinue
                if ($sig -and "$($sig.Status)" -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=Microsoft Corporation') { continue }
                if (-not $script:CpxAggressive -or -not (Move-CpxQuarantine $hit 'unsigned file with the name of a Windows program')) { Add-CpxTodo "Unsigned file with the name of a Windows program: $hit" }
            }
        }
    } catch { Warn "EXT step Q3 (fake Windows processes) error: $($_.Exception.Message)" }

    # Q4. Log-on rights that services and scheduled tasks need. The password-policy step writes the
    #     rights as fixed lists, which would stop a required service that runs under its own account.
    try {
        $rtRead = {
            param($file)
            $h = @{}
            foreach ($ln in @(Get-Content -LiteralPath $file -ErrorAction SilentlyContinue)) {
                if ($ln -match '^\s*(Se\w+)\s*=\s*(.*)$') { $rn = $Matches[1]; $h[$rn] = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            }
            $h
        }
        $rtSid = {
            param($name)
            $leaf = ("$name" -split '\\')[-1]
            if ("$name" -match '^(\.|{0})\\' -f [regex]::Escape($env:COMPUTERNAME) -or "$name" -notmatch '[\\@]') {
                try { $lu = Get-LocalUser -Name $leaf -ErrorAction Stop; if ($lu.SID) { return "$($lu.SID)" } } catch {}
                $name = "$env:COMPUTERNAME\$leaf"
            }
            try { return (New-Object System.Security.Principal.NTAccount("$name")).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { return $null }
        }
        $rtBuiltin = '(?i)^(|LocalSystem|(\.\\|NT AUTHORITY\\)?(SYSTEM|LocalService|NetworkService|LOCAL SERVICE|NETWORK SERVICE)|NT SERVICE\\.*|S-1-5-(18|19|20))$'
        $rtInf = Join-Path $script:CpxBackupDir 'user-rights-now.inf'
        & secedit.exe /export /cfg $rtInf /areas USER_RIGHTS /quiet 2>&1 | Out-Null
        if (Test-Path -LiteralPath $rtInf) {
            $rtNow = & $rtRead $rtInf
            $rtAdd = @{}
            $rtWhy = @()
            $rtNeed = {
                param($right, $sid, $label)
                if (-not $sid) { return }
                $leaf = ("$label" -split '\\')[-1]
                if (@($rtNow[$right] | Where-Object { $_ -and ($_ -ieq "*$sid" -or $_ -ieq $leaf -or ("$_" -split '\\')[-1] -ieq $leaf) }).Count -gt 0) { return }
                if ($rtAdd.ContainsKey($right) -and $rtAdd[$right] -contains "*$sid") { return }
                $rtAdd[$right] = @(@($rtAdd[$right]) + "*$sid" | Where-Object { $_ })
                "$label ($right)"
            }
            foreach ($sv in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
                if ("$($sv.StartMode)" -eq 'Disabled' -or "$($sv.StartName)" -match $rtBuiltin) { continue }
                $rtWhy += @(& $rtNeed 'SeServiceLogonRight' (& $rtSid $sv.StartName) "$($sv.StartName)")
            }
            foreach ($tk in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
                if ("$($tk.State)" -eq 'Disabled') { continue }
                $tp = Get-CpxProp $tk 'Principal'
                if ("$(Get-CpxProp $tp 'LogonType')" -notin @('Password', 'S4U', 'InteractiveOrPassword')) { continue }
                $tu = "$(Get-CpxProp $tp 'UserId')"
                if ($tu -match $rtBuiltin) { continue }
                $tl = ($tu -split '\\')[-1]
                if ($cpxListsProvided -and $tl -notin $cpxAllAuth -and $tl -notin $cpxServiceAccts -and $tl -ne $cpxCurrent) { continue }
                $rtWhy += @(& $rtNeed 'SeBatchLogonRight' (& $rtSid $tu) $tu)
            }
            # Accounts of installed roles (IIS app pools, SQL Server, Hyper-V ...) that held a right before the hardening
            $rtOld = @('secpol-before.cfg', 'secpol-before.inf') | ForEach-Object { Join-Path "$script:RollbackDir" $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
            if ($rtOld) {
                $rtPrev = & $rtRead $rtOld
                foreach ($right in @('SeServiceLogonRight', 'SeBatchLogonRight', 'SeAssignPrimaryTokenPrivilege', 'SeIncreaseQuotaPrivilege', 'SeAuditPrivilege', 'SeImpersonatePrivilege', 'SeCreateSymbolicLinkPrivilege', 'SeManageVolumePrivilege')) {
                    foreach ($tok in @($rtPrev[$right] | Where-Object { $_ -match '^\*S-1-5-(80|82|83)-' })) { $rtWhy += @(& $rtNeed $right $tok.TrimStart('*') $tok) }
                }
            }
            if ($rtAdd.Count -gt 0) {
                $rtLines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]')
                foreach ($right in @($rtAdd.Keys)) { $rtLines += "$right = " + ((@($rtNow[$right] | Where-Object { $_ }) + @($rtAdd[$right])) -join ',') }
                $rtNew = Join-Path $script:CpxBackupDir 'user-rights-new.inf'
                Set-Content -LiteralPath $rtNew -Value $rtLines -Encoding Unicode -ErrorAction Stop
                & secedit.exe /configure /db (Join-Path $script:CpxBackupDir 'user-rights.sdb') /cfg $rtNew /areas USER_RIGHTS /quiet 2>&1 | Out-Null
                & secedit.exe /export /cfg $rtInf /areas USER_RIGHTS /quiet 2>&1 | Out-Null
                $rtNow = & $rtRead $rtInf
                $rtMiss = @(foreach ($right in @($rtAdd.Keys)) { foreach ($tok in $rtAdd[$right]) { if (@($rtNow[$right]) -notcontains $tok) { "$right $tok" } } })
                Add-CpxChange 'UserRights' ("Kept log-on rights needed by services/tasks: " + ((@($rtWhy | Where-Object { $_ }) | Select-Object -Unique) -join '; ')) 'removed by the fixed lists' $(if ($rtMiss.Count -eq 0) { 'granted' } else { 'check' })
                $rtNamed = @($rtMiss | Where-Object { $_ -match 'S-1-5-21-' })
                if ($rtNamed.Count -gt 0) { Add-CpxTodo "Check in secpol.msc > User Rights Assignment that service accounts can log on as a service: $((@($rtWhy | Where-Object { $_ }) | Select-Object -Unique) -join '; ')" }
            }
        }
    } catch { Warn "EXT step Q4 (service log-on rights) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # R. Start-up and hijack points the base persistence sweep does not
    #    look at: file associations, Active Setup, cmd AutoRun, LSA and
    #    print DLLs, PATH, planted policies, per-user logon commands.
    #    Windows leaves all of these empty, so every entry the README
    #    does not name is removed (old value in the change log).
    # -----------------------------------------------------------------
    $aepRx = '(?i)(\\Users\\Public\\|\\PerfLogs\\|\\(AppData\\Local\\Temp|Windows\\Temp|Temp|\$Recycle\.Bin)\\[^\s"]+\.(exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll)|\bmshta(\.exe)?"?\s+"?(https?:|vbscript:|javascript:))'
    $aepBad = {
        param($text)
        $t = [Environment]::ExpandEnvironmentVariables("$text")
        ($t -match $aepRx) -or ($taskRx -and $t -match $taskRx)
    }
    # Removes a start-up value that a clean Windows does not have. With -Conservative it is only listed.
    $aepValue = {
        param($key, $name, $what)
        $v = Get-CpxRegValue $key $name
        if ($null -eq $v -or "$(@($v) -join ' ')".Trim() -eq '') { return }
        $txt = "$(@($v) -join ' ')"
        if (Test-CpxKeepSoftware $txt) { return }
        if ($script:CpxAggressive) { Remove-CpxRegValue $key $name 'Persistence' }
        else { Add-CpxTodo "$what runs '$txt' ($key\$name). Remove it if the README does not need it." }
    }

    # R1. Programs, batch files and screen savers must start themselves, not something else first
    try {
        $assoc = [ordered]@{ exefile = '"%1" %*'; comfile = '"%1" %*'; batfile = '"%1" %*'; cmdfile = '"%1" %*'; piffile = '"%1" %*'; scrfile = '"%1" /S' }
        foreach ($cls in @($assoc.Keys)) {
            $ck = "HKLM:\SOFTWARE\Classes\$cls\shell\open\command"
            $cv = Get-CpxRegValue $ck ''
            if ($null -ne $cv -and "$cv".Trim() -ne $assoc[$cls]) { Set-CpxReg $ck '' $assoc[$cls] 'String' -Area 'Persistence' }
            $ek = "HKLM:\SOFTWARE\Classes\.$($cls.Substring(0, 3))"
            $cv = Get-CpxRegValue $ek ''
            if ($cv -and "$cv" -ne $cls) { Set-CpxReg $ek '' $cls 'String' -Area 'Persistence' }
        }
        $assocStd = @{ txtfile = @('%SystemRoot%\system32\NOTEPAD.EXE %1', 'notepad'); inffile = @('%SystemRoot%\system32\NOTEPAD.EXE %1', 'notepad'); inifile = @('%SystemRoot%\system32\NOTEPAD.EXE %1', 'notepad'); regfile = @('regedit.exe "%1"', 'regedit'); mscfile = @('%SystemRoot%\system32\mmc.exe "%1" %*', 'mmc') }
        foreach ($cls in @($assocStd.Keys)) {
            $ck = "HKLM:\SOFTWARE\Classes\$cls\shell\open\command"
            $cv = "$(Get-CpxRegValue $ck '')"
            if (-not $script:CpxAggressive -or -not $cv.Trim() -or (Test-CpxKeepSoftware $cv)) { continue }
            if ((& $aepBad $cv) -or $cv -notmatch "(?i)$($assocStd[$cls][1])") { Set-CpxReg $ck '' $assocStd[$cls][0] $(if ($cls -eq 'regfile') { 'String' } else { 'ExpandString' }) -Area 'Persistence' }
        }
        foreach ($cls in @('txtfile', 'regfile', 'htmlfile', 'mscfile', 'ms-settings', 'inffile', 'inifile')) {
            $ck = "HKLM:\SOFTWARE\Classes\$cls\shell\open\command"
            $cv = "$(Get-CpxRegValue $ck '')"
            if ($cv -and (& $aepBad $cv)) { Add-CpxTodo "Opening a '$cls' item runs '$cv' ($ck). Put the Windows default back (compare with a clean Windows)." }
        }
    } catch { Warn "EXT step R1 (file associations) error: $($_.Exception.Message)" }

    # R2. Machine-wide start-up values
    try {
        foreach ($sw in @('SOFTWARE', 'SOFTWARE\WOW6432Node')) {
            & $aepValue "HKLM:\$sw\Microsoft\Command Processor" 'AutoRun' 'Every command prompt'
            $winK = "HKLM:\$sw\Microsoft\Windows NT\CurrentVersion\Windows"
            if ("$(Get-CpxRegValue $winK 'AppInit_DLLs')".Trim()) {
                Set-CpxReg $winK 'AppInit_DLLs' '' 'String' -Area 'Persistence'
                Set-CpxReg $winK 'LoadAppInit_DLLs' 0 -Area 'Persistence'
            }
            foreach ($vn in @('Load', 'Run')) { & $aepValue $winK $vn 'Every logon' }
            $asRoot = Open-CpxRegKey "HKLM:\$sw\Microsoft\Active Setup\Installed Components" $false
            if ($asRoot) {
                try { $asNames = @($asRoot.GetSubKeyNames()) } finally { $asRoot.Close() }
                foreach ($an in $asNames) {
                    $ak = "HKLM:\$sw\Microsoft\Active Setup\Installed Components\$an"
                    $stub = "$(Get-CpxRegValue $ak 'StubPath')"
                    if ($stub -and (& $aepBad $stub) -and -not (Test-CpxKeepSoftware $stub)) { Remove-CpxRegValue $ak 'StubPath' 'Persistence' }
                }
            }
        }
        & $aepValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Taskman' 'The task manager shortcut'
        $acRoot = Open-CpxRegKey 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' $false
        if ($acRoot) {
            try { $acNames = @($acRoot.GetValueNames() | Where-Object { $_ }) } finally { $acRoot.Close() }
            foreach ($an in $acNames) {
                $ak = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
                $dll = "$(Get-CpxRegValue $ak $an)"
                if ((& $aepUnsigned $dll) -or (& $aepBad $dll) -or ($script:CpxAggressive -and -not (Test-CpxKeepSoftware $dll))) { Remove-CpxRegValue $ak $an 'Persistence' }
                else { Add-CpxTodo "AppCertDlls loads $dll into every program. Remove it if the README does not need it." }
            }
        }
        # Programs started before Windows itself. Only entries that are not 'autocheck ...' are taken out.
        $smK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $beNow = Get-CpxRegValue $smK 'BootExecute'
        $be = @($beNow | Where-Object { "$_".Trim() })
        $beBad = @($be | Where-Object { "$_" -notmatch '^\s*autocheck\s' -and (& $aepUnsigned ($($bx = ("$_".Trim() -split '\s+')[0]; if ($bx -match '\.[A-Za-z]{3}$') { $bx } else { "$bx.exe" }))) })
        if ($beBad.Count -gt 0) {
            $beKeep = @($be | Where-Object { $_ -notin $beBad })
            if (@($beKeep | Where-Object { $_ -match '^\s*autocheck\s' }).Count -eq 0) { $beKeep = @('autocheck autochk *') + $beKeep }
            Set-CpxReg $smK 'BootExecute' ([string[]]$beKeep) 'MultiString' -Area 'Persistence'
        }
        # Silent-process-exit monitors (GlobalFlag 0x200) start a second program when the first one closes
        $ifK = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        $ifRoot = Open-CpxRegKey $ifK $false
        if ($ifRoot) {
            try { $ifNames = @($ifRoot.GetSubKeyNames()) } finally { $ifRoot.Close() }
            foreach ($an in $ifNames) {
                $gf = "$(Get-CpxRegValue "$ifK\$an" 'GlobalFlag')"
                $gn = 0
                if ($gf -match '^0x([0-9A-Fa-f]{1,8})$') { $gn = [Convert]::ToInt64($Matches[1], 16) } elseif ($gf -match '^\d{1,10}$') { $gn = [int64]$gf }
                if ($gn -band 512) { Remove-CpxRegValue "$ifK\$an" 'GlobalFlag' 'Persistence' }
            }
        }
    } catch { Warn "EXT step R2 (start-up values) error: $($_.Exception.Message)" }

    # R3. DLLs loaded by the logon process, the print spooler, the network and the clock service
    try {
        $lsaK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $lsaKnown = @('msv1_0', 'scecli', 'rassfm', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'negoexts', 'cloudap', 'livessp', 'credssp', '""', '')
        foreach ($pair in @(@($lsaK, 'Authentication Packages'), @($lsaK, 'Notification Packages'), @($lsaK, 'Security Packages'), @("$lsaK\OSConfig", 'Security Packages'))) {
            # Taken into a variable first: the helper hands lists back as one object, and this list must stay a list
            $now = Get-CpxRegValue $pair[0] $pair[1]
            $cur = @($now | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
            $bad = @()
            foreach ($e in $cur) {
                if ("$e".Trim().ToLowerInvariant() -in $lsaKnown) { continue }
                if (& $aepUnsigned $e) { $bad += $e } else { Add-CpxTodo "LSA $($pair[1]) loads '$e', which can see passwords. Check that the README needs it." }
            }
            if ($bad.Count -gt 0) {
                $left = @($cur | Where-Object { $_ -notin $bad })
                $must = @{ 'Authentication Packages' = 'msv1_0'; 'Notification Packages' = 'scecli' }[$pair[1]]
                if ($must -and $left -notcontains $must) { $left = @($must) + $left }
                if ($left.Count -eq 0) { $left = @('""') }
                Set-CpxReg $pair[0] $pair[1] ([string[]]$left) 'MultiString' -Area 'Persistence'
            }
        }
        foreach ($pm in @(@('Monitors', 'Driver'), @('Providers', 'Name'))) {
            $pmK = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\$($pm[0])"
            $pmRoot = Open-CpxRegKey $pmK $false
            if (-not $pmRoot) { continue }
            try { $pmNames = @($pmRoot.GetSubKeyNames()) } finally { $pmRoot.Close() }
            foreach ($an in $pmNames) {
                $dll = "$(Get-CpxRegValue "$pmK\$an" $pm[1])"
                if (-not $dll -or $dll -in @('localspl.dll', 'tcpmon.dll', 'usbmon.dll', 'WSDMon.dll', 'FXSMON.DLL', 'AppMon.dll', 'APMon.dll', 'IPPMon.dll', 'win32spl.dll', 'inetpp.dll', 'lprmon.dll') -or -not (& $aepUnsigned $dll)) { continue }
                & reg.exe export "HKLM\SYSTEM\CurrentControlSet\Control\Print\$($pm[0])\$an" (Join-Path $script:CpxBackupDir ("print_{0}.reg" -f ($an -replace '[^\w.-]', '_'))) /y 2>&1 | Out-Null
                Remove-CpxRegValue "$pmK\$an" $pm[1] 'Persistence'
                if (-not (& $aepJail $dll "loaded by the print spooler entry $an")) { Add-CpxTodo "Print $($pm[0].TrimEnd('s').ToLowerInvariant()) '$an' loaded the unsigned file $dll and was switched off. Delete the file if the README does not need it." }
            }
        }
        $nsRoot = Open-CpxRegKey 'HKLM:\SOFTWARE\Microsoft\NetSh' $false
        if ($nsRoot) {
            try { $nsNames = @($nsRoot.GetValueNames() | Where-Object { $_ }) } finally { $nsRoot.Close() }
            foreach ($an in $nsNames) {
                $dll = "$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\NetSh' $an)"
                if ($dll -and $dll -notmatch '(?i)^(ifmon|rasmontr|authfwcfg|dhcpcmonitor|dot3cfg|fwcfg|hnetmon|netiohlp|nettrace|nshhttp|nshipsec|nshwfp|p2pnetsh|peerdistsh|rpcnsh|wcnnetsh|whhelper|wlancfg|wshelper|wwancfg|napmontr|dhcpnetsh|netprofm|nshwins|winsnsh|nlbmprov|hcsnetsh|vfpnetsh|netprovfw)\.dll$' -and (& $aepUnsigned $dll) -and -not (Test-CpxKeepSoftware $dll)) { Remove-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\NetSh' $an 'Persistence' }
            }
        }
        $npOk = @('RDPNP', 'LanmanWorkstation', 'webclient', 'P9NP', 'vmhgfs', 'VBoxMRXNP', 'prl_np', 'NfsNp', 'DfsC')
        foreach ($ok in @('Order', 'HwOrder')) {
            $npK = "HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\$ok"
            $cur = @("$(Get-CpxRegValue $npK 'ProviderOrder')" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $bad = @($cur | Where-Object { $_ -notin $npOk -and (& $aepUnsigned (Get-CpxRegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$_\NetworkProvider" 'ProviderPath')) })
            if ($bad.Count -gt 0) { Set-CpxReg $npK 'ProviderOrder' (@($cur | Where-Object { $_ -notin $bad }) -join ',') 'String' -Area 'Persistence' }
        }
        $tpK = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders'
        $tpRoot = Open-CpxRegKey $tpK $false
        if ($tpRoot) {
            try { $tpNames = @($tpRoot.GetSubKeyNames()) } finally { $tpRoot.Close() }
            foreach ($an in $tpNames) {
                $dll = "$(Get-CpxRegValue "$tpK\$an" 'DllName')"
                if (-not $dll -or $dll -match '(?i)\\(w32time|vmictimeprovider)\.dll$' -or -not (& $aepUnsigned $dll)) { continue }
                Set-CpxReg "$tpK\$an" 'Enabled' 0 -Area 'Persistence'
                if (-not (& $aepJail $dll "loaded by the time provider $an")) { Add-CpxTodo "Time provider '$an' loads the unsigned file $dll and was switched off. Delete it if the README does not need it." }
            }
        }
    } catch { Warn "EXT step R3 (system DLL lists) error: $($_.Exception.Message)" }

    # R4. PATH: a folder that everybody can write to lets a planted program run instead of a Windows tool
    try {
        $envK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $pathKeep = @(); $pathDrop = @()
        foreach ($pe in @("$(Get-CpxRegValue $envK 'Path')" -split ';' | Where-Object { $_.Trim() })) {
            $px = [Environment]::ExpandEnvironmentVariables($pe.Trim().Trim('"'))
            if ($px -in @('.', '..', '\') -or "$px\" -match '(?i)^[a-z]:\\((Users\\Public|Temp|PerfLogs|Windows\\Temp)\\|\\?$)|\\AppData\\Local\\Temp\\') { $pathDrop += $pe; continue }
            $pathKeep += $pe
            if ((Test-Path -LiteralPath $px -PathType Container) -and @(Get-CpxWeakWriters $px).Count -gt 0 -and (-not $script:CpxAggressive -or -not (Remove-CpxWeakWrite $px 'the PATH folder'))) { Add-CpxTodo "PATH folder $px can be changed by normal users. Take their write permission away or remove it from PATH." }
        }
        if ($pathDrop.Count -gt 0 -and $pathKeep.Count -gt 0) { Set-CpxReg $envK 'Path' ($pathKeep -join ';') 'ExpandString' -Area 'Persistence' }
    } catch { Warn "EXT step R4 (PATH) error: $($_.Exception.Message)" }

    # R5. Planted policies: firewall off, any script allowed, admin tools blocked
    try {
        foreach ($fp in @('DomainProfile', 'StandardProfile', 'PrivateProfile', 'PublicProfile')) {
            $fk = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$fp"
            if ("$(Get-CpxRegValue $fk 'EnableFirewall')" -eq '0') { Set-CpxReg $fk 'EnableFirewall' 1 -Area 'Firewall' }
            if ("$(Get-CpxRegValue $fk 'DefaultInboundAction')" -eq '0') { Set-CpxReg $fk 'DefaultInboundAction' 1 -Area 'Firewall' }
            if ("$(Get-CpxRegValue "$fk\RemoteAdminSettings" 'Enabled')" -eq '1') { Set-CpxReg "$fk\RemoteAdminSettings" 'Enabled' 0 -Area 'Firewall' }
        }
        if ("$((Get-Service -Name mpssvc -ErrorAction SilentlyContinue).Status)" -ne 'Running') {
            # The firewall service cannot take settings while it is stopped: prepare them for its next start.
            foreach ($fp in @('DomainProfile', 'StandardProfile', 'PublicProfile')) {
                $fk = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$fp"
                Set-CpxReg $fk 'EnableFirewall' 1 -Area 'Firewall'
                Set-CpxReg $fk 'DefaultInboundAction' 1 -Area 'Firewall'
            }
        }
        $psPol = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        if ("$(Get-CpxRegValue "HKLM:\$psPol" 'ExecutionPolicy')" -in @('Unrestricted', 'Bypass')) {
            Remove-CpxRegValue "HKLM:\$psPol" 'ExecutionPolicy' 'PowerShell'
            Remove-CpxRegValue "HKLM:\$psPol" 'EnableScripts' 'PowerShell'
        }
        foreach ($sw in @('SOFTWARE', 'SOFTWARE\WOW6432Node')) {
            $psK = "HKLM:\$sw\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell"
            if ("$(Get-CpxRegValue $psK 'ExecutionPolicy')" -in @('Unrestricted', 'Bypass')) { Set-CpxReg $psK 'ExecutionPolicy' 'RemoteSigned' 'String' -Area 'PowerShell' }
        }
        foreach ($vn in @('DisableTaskMgr', 'DisableRegistryTools', 'DisableLockWorkstation', 'DisableChangePassword')) {
            $rk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            if ("$(Get-CpxRegValue $rk $vn)" -match '^[1-9]') { Remove-CpxRegValue $rk $vn 'SystemPolicy' }
        }
        # Remote Desktop: strongest transport on the listener itself, no program started for every session
        $rdpK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        if ($null -ne (Get-CpxRegValue $rdpK 'PortNumber')) {
            Set-CpxRegMin $rdpK 'SecurityLayer' 2 -Area 'RemoteDesktop'
            Set-CpxReg $rdpK 'UserAuthentication' 1 -Area 'RemoteDesktop'
        }
        $raK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
        foreach ($vn in @('fAllowToGetHelp', 'fAllowFullControl')) { Set-CpxReg $raK $vn 0 -Area 'RemoteDesktop' }
        # An update server nobody asked for keeps the VM from ever finding updates
        $wuK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        foreach ($vn in @('WUServer', 'WUStatusServer', 'UpdateServiceUrlAlternate', 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations')) { Remove-CpxRegValue $wuK $vn 'WindowsUpdate' }
        Remove-CpxRegValue "$wuK\AU" 'UseWUServer' 'WindowsUpdate'
        & $aepValue $rdpK 'InitialProgram' 'Every Remote Desktop session'
        & $aepValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'InitialProgram' 'Every Remote Desktop session'
        $wdK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd'
        $wdV = "$(Get-CpxRegValue $wdK 'StartupPrograms')"
        if ($wdV -and $wdV -ne 'rdpclip') { Set-CpxReg $wdK 'StartupPrograms' 'rdpclip' 'String' -Area 'Persistence' }
    } catch { Warn "EXT step R5 (planted policies) error: $($_.Exception.Message)" }

    # R6. Group Policy start-up, shutdown, logon and logoff scripts
    try {
        foreach ($gs in @('Machine', 'User')) {
            foreach ($gi in @('scripts.ini', 'psscripts.ini')) {
                $gf = Join-Path $aepSys32 "GroupPolicy\$gs\Scripts\$gi"
                if (-not (Test-Path -LiteralPath $gf)) { continue }
                $gCmds = @(); $gBad = $false; $gSec = ''
                foreach ($ln in @((Read-CpxText $gf).Text -split '\r?\n')) {
                    if ($ln -match '^\s*\[(\w+)\]') { $gSec = $Matches[1]; continue }
                    if ($ln -notmatch '^\s*\d+(CmdLine|Parameters)\s*=\s*(.+?)\s*$') { continue }
                    $gKind = $Matches[1]; $gVal = $Matches[2]
                    $gCmds += $gVal
                    if (& $aepBad $gVal) { $gBad = $true }
                    if ($gKind -eq 'CmdLine' -and $gVal -notmatch '[\\/]') {
                        $gScript = Join-Path (Split-Path -Parent $gf) "$gSec\$gVal"
                        if ((Test-Path -LiteralPath $gScript) -and (Get-Item -LiteralPath $gScript -Force).Length -lt 1MB -and (& $aepBad ((Read-CpxText $gScript).Text))) { $gBad = $true }
                    }
                }
                if ($gCmds.Count -eq 0) { continue }
                if (($gBad -or -not (Test-CpxKeepSoftware ($gCmds -join ' '))) -and $script:CpxAggressive -and (Move-CpxQuarantine $gf "Group Policy script list that runs: $($gCmds -join ' | ')")) { continue }
                Add-CpxTodo "Group Policy runs scripts for the $($gs.ToLowerInvariant()): $($gCmds -join ' | ') (see $gf). Remove them if the README does not need them."
            }
        }
    } catch { Warn "EXT step R6 (Group Policy scripts) error: $($_.Exception.Message)" }

    # R7. The same kinds of entries in every user profile
    try {
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            $ucv = "$root\Software\Microsoft\Windows\CurrentVersion"
            $unt = "$root\Software\Microsoft\Windows NT\CurrentVersion"
            & $aepValue "$root\Environment" 'UserInitMprLogonScript' "The logon of $sid"
            & $aepValue "$root\Software\Microsoft\Command Processor" 'AutoRun' "Every command prompt of $sid"
            foreach ($vn in @('Load', 'Run')) { & $aepValue "$unt\Windows" $vn "The logon of $sid" }
            foreach ($vn in @('Shell', 'Userinit', 'Taskman')) {
                $v = "$(Get-CpxRegValue "$unt\Winlogon" $vn)".Trim()
                if ($v -and $v -notmatch '(?i)^("?[a-z]:\\windows\\)?explorer\.exe"?$') { & $aepValue "$unt\Winlogon" $vn "The logon of $sid" }
            }
            & $aepValue "$ucv\Policies\System" 'Shell' "The desktop of $sid"
            $scr = "$(Get-CpxRegValue "$root\Control Panel\Desktop" 'SCRNSAVE.EXE')"
            if ($scr -and (& $aepBad $scr)) { Remove-CpxRegValue "$root\Control Panel\Desktop" 'SCRNSAVE.EXE' 'Persistence' }
            foreach ($vn in @('DisableTaskMgr', 'DisableRegistryTools', 'DisableLockWorkstation', 'DisableChangePassword')) {
                if ("$(Get-CpxRegValue "$ucv\Policies\System" $vn)" -match '^[1-9]') { Remove-CpxRegValue "$ucv\Policies\System" $vn 'UserPolicy' }
            }
            foreach ($vn in @('NoControlPanel', 'NoFolderOptions', 'NoRun')) {
                if ("$(Get-CpxRegValue "$ucv\Policies\Explorer" $vn)" -match '^[1-9]') { Remove-CpxRegValue "$ucv\Policies\Explorer" $vn 'UserPolicy' }
            }
            if ("$(Get-CpxRegValue "$root\Software\Policies\Microsoft\Windows\System" 'DisableCMD')" -match '^[1-9]') { Remove-CpxRegValue "$root\Software\Policies\Microsoft\Windows\System" 'DisableCMD' 'UserPolicy' }
            if ("$(Get-CpxRegValue "$root\Software\Policies\Microsoft\Windows\PowerShell" 'ExecutionPolicy')" -in @('Unrestricted', 'Bypass')) {
                Remove-CpxRegValue "$root\Software\Policies\Microsoft\Windows\PowerShell" 'ExecutionPolicy' 'PowerShell'
                Remove-CpxRegValue "$root\Software\Policies\Microsoft\Windows\PowerShell" 'EnableScripts' 'PowerShell'
            }
            $upK = "$root\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell"
            if ("$(Get-CpxRegValue $upK 'ExecutionPolicy')" -in @('Unrestricted', 'Bypass')) { Remove-CpxRegValue $upK 'ExecutionPolicy' 'PowerShell' }
            # A per-user copy of these classes is only ever created to run something else first
            foreach ($cls in @('exefile', 'comfile', 'batfile', 'cmdfile', 'ms-settings', 'mscfile')) {
                $ck = "$root\Software\Classes\$cls\shell\open\command"
                $cv = "$(Get-CpxRegValue $ck '')"
                if (-not $cv -or $cv.Trim() -eq '"%1" %*') { continue }
                Remove-CpxRegValue $ck 'DelegateExecute' 'Persistence'
                Remove-CpxRegValue $ck '' 'Persistence'
                try { Remove-Item -LiteralPath $ck -Force -ErrorAction Stop } catch {}
            }
            $clRoot = Open-CpxRegKey "$root\Software\Classes\CLSID" $false
            if ($clRoot) {
                try { $clNames = @($clRoot.GetSubKeyNames()) } finally { $clRoot.Close() }
                foreach ($cn in $clNames) {
                    foreach ($sn in @('InprocServer32', 'LocalServer32')) {
                        $cv = "$(Get-CpxRegValue "$root\Software\Classes\CLSID\$cn\$sn" '')"
                        if ($cv -and (& $aepBad $cv) -and -not (Test-CpxKeepSoftware $cv)) { Remove-CpxRegValue "$root\Software\Classes\CLSID\$cn\$sn" '' 'Persistence' }
                    }
                }
            }
        }
    } catch { Warn "EXT step R7 (per-user start-up points) error: $($_.Exception.Message)" }

    # R8. Start-up entries whose program is missing, or unsigned and outside Windows and Program Files
    try {
        $runScan = {
            param($rk)
            $rr = Open-CpxRegKey $rk $false
            if (-not $rr) { return }
            try { $rNames = @($rr.GetValueNames() | Where-Object { $_ }) } finally { $rr.Close() }
            foreach ($rn in $rNames) {
                $rv = [Environment]::ExpandEnvironmentVariables("$(Get-CpxRegValue $rk $rn)").Trim()
                if (-not $rv -or (Test-CpxKeepSoftware "$rn $rv") -or "$rn $rv" -match '(?i)CCS|CyberPatriot|VMware|VBoxTray|SecurityHealth') { continue }
                if ($rv -notmatch '^"(?<p>[^"]+)"' -and $rv -notmatch '(?i)^(?<p>[a-z]:\\.+?\.[a-z0-9]{2,4})(\s|,|$)') { continue }
                $rp = $Matches['p']
                if ($rp -notmatch '^[A-Za-z]:\\') { continue }
                if (Test-Path -LiteralPath $rp) {
                    if ($rp -match '(?i)^[a-z]:\\(Windows|Program Files( \(x86\))?)\\') { continue }
                    if ("$((Get-AuthenticodeSignature -LiteralPath $rp -ErrorAction SilentlyContinue).Status)" -eq 'Valid') { continue }
                }
                Remove-CpxRegValue $rk $rn 'Persistence'
            }
        }
        if ($script:CpxAggressive) {
            foreach ($sw in @('SOFTWARE', 'SOFTWARE\WOW6432Node')) {
                foreach ($rs in @('Run', 'RunOnce', 'RunServices', 'RunServicesOnce', 'Policies\Explorer\Run')) { & $runScan "HKLM:\$sw\Microsoft\Windows\CurrentVersion\$rs" }
            }
            Invoke-UserHives -IncludeDefault -Action {
                param($root, $sid)
                foreach ($rs in @('Run', 'RunOnce', 'Policies\Explorer\Run')) { & $runScan "$root\Software\Microsoft\Windows\CurrentVersion\$rs" }
            }
        }
    } catch { Warn "EXT step R8 (start-up programs) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # S. More benchmark settings (CIS / STIG). None of them can stop Windows from starting.
    # -----------------------------------------------------------------
    try {
        $polW = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        $polN = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT'
        foreach ($sv in @(
                @("$polW\System", 'BlockUserInputMethodsForSignIn', 1),
                @("$polW\CurrentVersion\AppModel\StateManager", 'AllowSharedLocalAppData', 0),
                @("$polW\WDI\{9c5a40da-b965-4fc3-8781-88dd50a6299d}", 'ScenarioExecutionEnabled', 0),
                @("$polW\Connect", 'RequirePinForPairing', 1),
                @("$polW\DataCollection", 'DisableEnterpriseAuthProxy', 1),
                @("$polW\DataCollection", 'DisableOneSettingsDownloads', 1),
                @("$polW\DataCollection", 'EnableOneSettingsAuditing', 1),
                @("$polW\DataCollection", 'LimitDiagnosticLogCollection', 1),
                @("$polW\DataCollection", 'LimitDumpCollection', 1),
                @("$polW\Device Metadata", 'PreventDeviceMetadataFromNetwork', 1),
                @("$polW\OOBE", 'DisablePrivacyExperience', 1),
                @("$polW\WindowsAI", 'AllowRecallEnablement', 0),
                @("$polW\Sudo", 'Enabled', 0),
                @("$polW\WindowsUpdate\AU", 'ScheduledInstallDay', 0),
                @("$polW\WindowsUpdate", 'SetDisablePauseUXAccess', 1),
                @("$polW\Appx", 'AllowDevelopmentWithoutDevLicense', 0),
                @("$polW\Appx", 'AllowAllTrustedApps', 0),
                @("$polN\DNSClient", 'EnableNetbios', 2),
                @("$polN\DNSClient", 'DoHPolicy', 2),
                @("$polN\CurrentVersion\Software Protection Platform", 'NoGenTicket', 1),
                @("$polN\Printers\RPC", 'RpcUseNamedPipeProtocol', 0),
                @("$polN\Printers\RPC", 'RpcProtocols', 5),
                @("$polN\Printers\RPC", 'ForceKerberosForRpc', 0),
                @("$polN\Printers\RPC", 'RpcTcpPort', 0),
                @('HKLM:\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures', 'EnhancedAntiSpoofing', 1),
                @('HKLM:\SOFTWARE\Policies\Microsoft\Camera', 'AllowCamera', 0),
                @('HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds', 'AllowBasicAuthInClear', 0),
                @('HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter', 'EnabledV9', 1),
                @('HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter', 'PreventOverride', 1),
                @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\NIS', 'EnableConvertWarnToBlock', 1),
                @("$polW\LanmanServer", 'AuditClientDoesNotSupportEncryption', 1),
                @("$polW\LanmanServer", 'AuditClientDoesNotSupportSigning', 1),
                @("$polW\LanmanServer", 'AuditInsecureGuestLogon', 1),
                @("$polW\LanmanServer", 'EnableAuthRateLimiter', 1),
                @("$polW\LanmanServer", 'InvalidAuthenticationDelayTimeInMs', 2000),
                @("$polW\LanmanWorkstation", 'AuditInsecureGuestLogon', 1),
                @("$polW\LanmanWorkstation", 'AuditServerDoesNotSupportEncryption', 1),
                @("$polW\LanmanWorkstation", 'AuditServerDoesNotSupportSigning', 1),
                @("$polW\LanmanWorkstation", 'EnableMailslots', 0),
                @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'TokenLeakDetectDelaySecs', 30),
                @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'CWDIllegalInDllSearch', 2)
            )) { Set-CpxReg $sv[0] $sv[1] $sv[2] -Area 'Benchmark' -Quiet }
        Set-CpxReg "$polN\MitigationOptions" 'MitigationOptions_FontBocking' '1000000000000' 'String' -Area 'Benchmark' -Quiet
        # Planted values that switch a protection off
        foreach ($sv in @(@('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'DisableLoopbackCheck'), @('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'DisableStrictNameChecking'))) {
            if ("$(Get-CpxRegValue $sv[0] $sv[1])" -match '^[1-9]') { Set-CpxReg $sv[0] $sv[1] 0 -Area 'Benchmark' }
        }
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            Set-CpxReg "$root\Software\Policies\Microsoft\Assistance\Client\1.0" 'NoImplicitFeedback' 1 -Area 'UserPolicy' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Policies\Microsoft\WindowsMediaPlayer" 'PreventCodecDownload' 1 -Area 'UserPolicy' -NoVerify -Quiet
        }
    } catch { Warn "EXT step S (more benchmark settings) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # M. Manual follow-up checklist + summary
    # -----------------------------------------------------------------
    try {
        $cl = [System.Collections.Generic.List[string]]::new()
        $cl.Add("CP Extension Pack - manual follow-up checklist ($(Get-Date -Format 's'))")
        $cl.Add("Host: $env:COMPUTERNAME | Server=$($script:CpxIsServer) | DC=$($script:CpxIsDC) | Changes recorded: $($script:CpxChangeCount) -> $($script:CpxLedger)")
        $cl.Add("Backups of every edited policy/config file: $($script:CpxBackupDir)")
        $cl.Add('')
        $cl.Add('Changes by area:')
        foreach ($ak in @($script:CpxAreaCount.Keys | Sort-Object)) { $cl.Add(("  {0,-18} {1}" -f $ak, $script:CpxAreaCount[$ak])) }
        $cl.Add('')
        $cl.Add('Items the script detected but did not (or could not) fix automatically:')
        if ($script:CpxTodo.Count -eq 0) { $cl.Add('  (none)') }
        foreach ($t in $script:CpxTodo) { $cl.Add("[ ] $t") }
        $cl.Add('')
        $cl.Add('Always-manual items:')
        $cl.Add('[ ] Answer every Forensics Question BEFORE deleting the files/users/tools it references (quarantined files are in C:\CP-Notes\quarantine).')
        $cl.Add('[ ] Re-read the README for required services, software versions, and users the script could not infer.')
        $cl.Add('[ ] Update required third-party software to the latest version (browsers, office suite, editors, FTP/web servers).')
        $cl.Add('[ ] Reboot once Windows Update finishes, then re-run the health check (Section 13).')
        if (Test-Path -LiteralPath $script:CpxPwFile) { $cl.Add("[ ] Generated passwords were stored in $($script:CpxPwFile) (Administrators-only). Give them to the README users or reset them as required.") }
        $cl.Add('')
        $cl.Add('Installed programs (review against the README prohibited/required lists):')
        $progs = @()
        foreach ($ip in @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue)) {
            $dnm = Get-CpxProp $ip 'DisplayName'
            if (-not $dnm) { continue }
            $pub = Get-CpxProp $ip 'Publisher'; $ver = Get-CpxProp $ip 'DisplayVersion'
            if ("$pub" -match '(?i)^Microsoft' -and "$dnm" -match '(?i)(Visual C\+\+|\.NET|Edge|Update|Windows)') { continue }
            $progs += ("  - {0} {1} [{2}]" -f $dnm, $ver, $pub)
        }
        foreach ($pl in @($progs | Sort-Object -Unique)) { $cl.Add($pl) }
        $cl.Add('')
        $cl.Add('Listening TCP ports (port -> process):')
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique)) {
            $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            $pname = if ($proc) { $proc.ProcessName } else { '?' }
            $cl.Add(("  - {0,-6} {1}" -f $c.LocalPort, $pname))
        }
        Set-Content -LiteralPath $script:CpxChecklist -Value $cl -Encoding UTF8 -ErrorAction Stop
        Info "EXT: manual checklist written to $($script:CpxChecklist)"
    } catch { Warn "EXT step M (checklist) error: $($_.Exception.Message)" }

    $areaText = (@($script:CpxAreaCount.Keys | Sort-Object | ForEach-Object { "$_=$($script:CpxAreaCount[$_])" }) -join ', ')
    Info ("EXT: Extension Pack finished - {0} change(s) [{1}] recorded in {2}; {3} item(s) need manual review" -f $script:CpxChangeCount, $areaText, $script:CpxLedger, $script:CpxTodo.Count)
}

# =====================================================================
# SECTION 12: FINAL DEFENDER SCAN & POLICY REFRESH
# =====================================================================
Section "12. Final Defender Quick Scan & Group Policy Refresh"

if (-not $SelfTest) {
    $cpMpCmd = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not $WaitForUpdates -and (Test-Path -LiteralPath $cpMpCmd)) {
        # The quick scan keeps running in the background; results show in Windows Security > Protection history.
        try {
            Start-Process -FilePath $cpMpCmd -ArgumentList @('-Scan', '-ScanType', '1') -WindowStyle Hidden -ErrorAction Stop | Out-Null
            Info "Started a background Defender quick scan (results: Windows Security > Protection history)"
        } catch { Warn "Could not start the background Defender scan: $($_.Exception.Message)" }
    } elseif (Get-Command Start-MpScan -ErrorAction SilentlyContinue) {
        Invoke-Busy -Activity "Running Windows Defender Quick Scan" -JobAction {
            Start-MpScan -ScanType QuickScan -ErrorAction SilentlyContinue
        }
        Info "Defender Quick Scan completed"
    }
    Show-Tick "Refreshing Group Policy (gpupdate /force)..."
    & gpupdate.exe /force /wait:60 2>&1 | Out-Null
    Clear-Tick
    Info "Group Policy refreshed"
}

# =====================================================================
# SECTION 12B: POST-POLICY SECURITY STATE REASSERTION
# =====================================================================
Section "12B. Post-Policy Security State Reassertion"

if (-not $AuditOnly -and -not $SelfTest -and (Confirm-Prompt "Re-apply critical audit, Defender, SMB, and firewall safeguards after Group Policy refresh?")) {
    foreach ($setting in @(
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='NoLMHash'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='RestrictAnonymous'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='RestrictAnonymousSAM'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='EveryoneIncludesAnonymous'; V=0},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='LmCompatibilityLevel'; V=5},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N='RunAsPPL'; V=1},
        @{P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N='EnableLUA'; V=1},
        @{P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N='ConsentPromptBehaviorAdmin'; V=2},
        @{P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N='PromptOnSecureDesktop'; V=1},
        @{P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N='LocalAccountTokenFilterPolicy'; V=0},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; N='UseLogonCredential'; V=0},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='RequireSecuritySignature'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='RestrictNullSessAccess'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='SMB1'; V=0},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N='RequireSecuritySignature'; V=1},
        @{P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N='EnablePlainTextPassword'; V=0},
        @{P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N='NoDriveTypeAutoRun'; V=255},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; N='AlwaysInstallElevated'; V=0}
    )) { Set-RegProperty $setting.P $setting.N $setting.V }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' 196608

    foreach ($dp in @(
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; N='DisableAntiSpyware'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; N='DisableAntiVirus'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; N='DisableRealtimeMonitoring'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; N='DisableBehaviorMonitoring'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; N='DisableOnAccessProtection'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; N='DisableIOAVProtection'},
        @{P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; N='DisableScriptScanning'}
    )) { Remove-ItemProperty -Path $dp.P -Name $dp.N -ErrorAction SilentlyContinue }
    $mpCommand = Get-Command Set-MpPreference -ErrorAction SilentlyContinue
    if ($mpCommand) {
        $mpSettings = [ordered]@{
            DisableRealtimeMonitoring=$false; DisableBehaviorMonitoring=$false; DisableIOAVProtection=$false
            DisableScriptScanning=$false; DisableArchiveScanning=$false; PUAProtection='Enabled'
            EnableNetworkProtection='Enabled'; MAPSReporting='Advanced'; SubmitSamplesConsent='SendSafeSamples'
        }
        foreach ($mpName in @($mpSettings.Keys)) {
            if ($mpCommand.Parameters.ContainsKey($mpName)) {
                $finalMpParameter = @{}
                $finalMpParameter[$mpName] = $mpSettings[$mpName]
                try { Set-MpPreference @finalMpParameter -ErrorAction Stop }
                catch { Warn "Final Defender setting $mpName could not be applied: $($_.Exception.Message)" }
            }
        }
    }

    try {
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384 -ErrorAction Stop
        Set-Service -Name mpssvc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name mpssvc -ErrorAction SilentlyContinue
        Info 'Reasserted enabled Windows Firewall profiles, default inbound blocking, and firewall logging'
    } catch { Warn "Final firewall profile reassertion was incomplete: $($_.Exception.Message)" }
    $auditResult = & auditpol.exe /set /subcategory:* /success:enable /failure:enable 2>&1
    if ($LASTEXITCODE -eq 0) { Info 'Re-enabled Success and Failure auditing across advanced audit subcategories' }
    else { Warn "Final audit policy reassertion failed: $auditResult" }
}

# SECTION 13: AUTOMATIC HEALTH CHECK & LIVE READ-BACK VERIFICATION
# =====================================================================
Section "13. Automatic Health Check & Read-Back Verification"

$pCount = 0; $fCount = 0; $sCount = 0
function Check-Health($name, $condition) {
    if ($condition) { Write-Host "  [ PASS ] $name" -ForegroundColor Green; Info "HEALTH PASS: $name"; $script:pCount++ }
    else { Write-Host "  [ FAIL ] $name" -ForegroundColor Red; Warn "HEALTH FAIL: $name"; $script:fCount++; $script:FailList += $name }
}

Check-Health "Windows Firewall Service Running" ((Get-Service mpssvc -ErrorAction SilentlyContinue).Status -eq 'Running')
Check-Health "Windows Defender Service Running" ((Get-Service WinDefend -ErrorAction SilentlyContinue).Status -eq 'Running')
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $mpFinalStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mpFinalStatus -and $mpFinalStatus.PSObject.Properties['RealTimeProtectionEnabled']) {
        Check-Health "Defender real-time protection enabled" ($mpFinalStatus.RealTimeProtectionEnabled)
    }
}
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    $mpFinalPreference = Get-MpPreference -ErrorAction SilentlyContinue
    if ($mpFinalPreference) {
        if ($mpFinalPreference.PSObject.Properties['PUAProtection']) { Check-Health "Defender PUA protection enabled" ("$($mpFinalPreference.PUAProtection)" -match '^(Enabled|1)$') }
        if ($mpFinalPreference.PSObject.Properties['EnableNetworkProtection']) { Check-Health "Defender Network Protection enabled" ("$($mpFinalPreference.EnableNetworkProtection)" -match '^(Enabled|1)$') }
        if ($mpFinalPreference.PSObject.Properties['DisableIOAVProtection'] -and $mpFinalPreference.PSObject.Properties['DisableScriptScanning']) {
            Check-Health "Defender IOAV and script scanning enabled" (-not $mpFinalPreference.DisableIOAVProtection -and -not $mpFinalPreference.DisableScriptScanning)
        }
    }
}
foreach ($fwp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
    Check-Health "Firewall enabled with logging on profile $($fwp.Name)" ("$($fwp.Enabled)" -eq 'True' -and "$($fwp.LogBlocked)" -eq 'True')
}
foreach ($allowedPort in $AllowedPorts) {
    Check-Health "README inbound allow rule active: $allowedPort" (Test-AllowedPortRule $allowedPort)
}
Start-RequiredServiceSet
foreach ($requiredService in $KeepServices) {
    Check-Health "README-required service active: $requiredService" (Test-RequiredServiceRunning $requiredService)
}
foreach ($requiredApp in $KeepSoftware) {
    Check-Health "README-required software present: $requiredApp" (Test-RequiredSoftwarePresent $requiredApp)
}

if ($TimeZone) { Check-Health "System Time Zone is $TimeZone" ((Get-TimeZone).Id -eq $TimeZone) }

if ($RDPRequired) {
    $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -ErrorAction SilentlyContinue).UserAuthentication
    $deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue).fDenyTSConnections
    Check-Health "RDP enabled with NLA" ($deny -eq 0 -and $nla -eq 1)
} else {
    $deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue).fDenyTSConnections
    Check-Health "RDP disabled" ($deny -eq 1)
}

if (-not $PrintingRequired) {
    $sp = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    Check-Health "Print Spooler disabled" ((-not $sp) -or $sp.StartType -eq 'Disabled')
}
foreach ($svcName in 'RemoteRegistry', 'SNMP', 'SNMPTRAP', 'upnphost', 'SSDPSRV', 'TlntSvr', 'bthserv', 'DiagTrack', 'XblAuthManager', 'SharedAccess') {
    if ($svcName -in $KeepServices -or ($svcName -eq 'SNMPTRAP' -and 'SNMP' -in $KeepServices)) { continue }
    $sv = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($sv) { Check-Health "Service $svcName is Disabled" ("$($sv.StartType)" -eq 'Disabled') }
}

# Read-back secedit verification
$chkInf = Join-Path $env:TEMP 'cp-desk-verify.inf'
& secedit.exe /export /cfg $chkInf /quiet 2>&1 | Out-Null
if (Test-Path $chkInf) {
    $pol = @{}
    foreach ($ln in @(Get-Content $chkInf -ErrorAction SilentlyContinue)) {
        if ($ln -match '^\s*([A-Za-z0-9]+)\s*=\s*(.*?)\s*$') { $pol[$Matches[1]] = $Matches[2] }
    }
    Check-Health "Password length >= $MinLen (secedit)" ([int]$pol['MinimumPasswordLength'] -ge $MinLen)
    Check-Health "Password history >= 24 (secedit)" ([int]$pol['PasswordHistorySize'] -ge 24)
    Check-Health "Max password age 1-$MaxAge days (secedit)" ([int]$pol['MaximumPasswordAge'] -ge 1 -and [int]$pol['MaximumPasswordAge'] -le $MaxAge)
    Check-Health "Min password age >= $MinAge day (secedit)" ([int]$pol['MinimumPasswordAge'] -ge $MinAge)
    Check-Health "Password complexity enabled (secedit)" ($pol['PasswordComplexity'] -eq '1')
    Check-Health "Reversible encryption disabled (secedit)" ($pol['ClearTextPassword'] -eq '0')
    Check-Health "Lockout threshold 1-$Lockout (secedit)" ([int]$pol['LockoutBadCount'] -ge 1 -and [int]$pol['LockoutBadCount'] -le $Lockout)
    Check-Health "Lockout duration >= 30 min (secedit)" ([int]$pol['LockoutDuration'] -ge 30)
    Check-Health "Debug programs right = Administrators only" ($pol['SeDebugPrivilege'] -eq '*S-1-5-32-544')
    Check-Health "Act as part of the OS right = no one" (-not $pol['SeTcbPrivilege'])
    Remove-Item $chkInf -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "  [ SKIP ] secedit export failed; skipped policy read-back" -ForegroundColor Yellow
    $sCount++
}

# Advanced auditpol read-back
$auditRows = @(& auditpol.exe /get /category:* /r 2>&1 | ConvertFrom-Csv -ErrorAction SilentlyContinue)
if ($auditRows.Count -gt 0 -and ($auditRows[0].PSObject.Properties.Name -contains 'Inclusion Setting')) {
    $notBoth = @($auditRows | Where-Object { $_.'Inclusion Setting' -ne 'Success and Failure' } | ForEach-Object { $_.Subcategory })
    Check-Health "Every advanced audit subcategory is Success and Failure" ($notBoth.Count -eq 0)
    if ($notBoth.Count -gt 0) { Warn ("Not Success+Failure: " + ($notBoth -join ', ')) }
}

# Registry read-back checks (LSA, UAC, SMB, Desktop CIS, Privacy)
$regChecks = @(
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'LimitBlankPasswordUse'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'restrictanonymous'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'restrictanonymoussam'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'everyoneincludesanonymous'; V = 0 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'NoLMHash'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'LmCompatibilityLevel'; V = 5 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'RunAsPPL'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'SCENoApplyLegacyAuditPolicy'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'EnableLUA'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ConsentPromptBehaviorAdmin'; V = 2 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ConsentPromptBehaviorUser'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'PromptOnSecureDesktop'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'LocalAccountTokenFilterPolicy'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'DontDisplayLastUserName'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'DisableCAD'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ShutdownWithoutLogon'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'NoConnectedUser'; V = 3 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI'; N = 'DisablePasswordReveal'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'RequireSecuritySignature'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'RestrictNullSessAccess'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'SMB1'; V = 0 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N = 'RequireSecuritySignature'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N = 'EnablePlainTextPassword'; V = 0 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; N = 'ProtectionMode'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; N = 'SafeDllSearchMode'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'; N = 'ClearPageFileAtShutdown'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; N = 'UseLogonCredential'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N = 'NoDriveTypeAutoRun'; V = 255 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; N = 'AlwaysInstallElevated'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; N = 'EnableSmartScreen'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; N = 'ShellSmartScreenLevel'; V = 'Warn' },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; N = 'EnableScriptBlockLogging'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition'; N = 'Teredo_State'; V = 'Disabled' },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; N = 'fAllowToGetHelp'; V = 0 }
)
foreach ($rc in $regChecks) {
    $rv = $null
    try { $rv = (Get-ItemProperty -Path $rc.P -Name $rc.N -ErrorAction Stop).($rc.N) } catch {}
    Check-Health ("{0}\{1} = {2}" -f ($rc.P -replace '^HKLM:\\', ''), $rc.N, $rc.V) ("$rv" -eq "$($rc.V)")
}

$guestCheck = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
Check-Health "Built-in Guest account disabled" ($guestCheck -and -not $guestCheck.Enabled)
if ($DisableBuiltinAdmin) {
    $admCheck = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
    Check-Health "Built-in Administrator disabled" ((-not $admCheck) -or (-not $admCheck.Enabled))
}
if ($ListsProvided) {
    $extraAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_.Name).Split('\')[-1] } | Where-Object { $_ -and $_ -notin $AuthorizedAdmins -and $_ -notin $builtin -and $_ -ne $current -and $_ -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|Domain Admins|Enterprise Admins)$' })
    Check-Health "No unauthorized local administrators remain" ($extraAdmins.Count -eq 0)
    $extraUsers = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.Name -notin $AuthorizedUsers -and $_.Name -notin $AuthorizedAdmins -and $_.Name -notin $builtin -and $_.Name -ne $current })
    $keptUsers = @($extraUsers | Where-Object { $_.Name -in $protectedAccounts })
    $extraUsers = @($extraUsers | Where-Object { $_.Name -notin $protectedAccounts })
    if ($keptUsers.Count -gt 0) { Warn ("Not in the README lists, but kept because a Windows service or automatic sign-in uses them: " + (($keptUsers | ForEach-Object { $_.Name }) -join ', ') + ". Check the README; if they are not allowed, change the service first, then delete them.") }
    Check-Health "No unauthorized enabled local users remain" ($extraUsers.Count -eq 0)
}

if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    $mpv = Get-MpPreference -ErrorAction SilentlyContinue
    $oddEx = @(@($mpv.ExclusionPath) + @($mpv.ExclusionProcess) + @($mpv.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch '(?i)CyberPatriot|\\CCS|ccs' })
    Check-Health "No unexplained Defender exclusions" ($oddEx.Count -eq 0)
}

# Verify scoring client still running
foreach ($pn in $script:CpProcBefore) {
    $pbase = [System.IO.Path]::GetFileNameWithoutExtension($pn)
    Check-Health "CyberPatriot scoring process still running: $pn" ($null -ne (Get-Process -Name $pbase -ErrorAction SilentlyContinue))
}
foreach ($sn in $script:CpSvcBefore) {
    Check-Health "CyberPatriot scoring service still running: $sn" ((Get-Service -Name $sn -ErrorAction SilentlyContinue).Status -eq 'Running')
}

if (Get-Command Invoke-CpxHealth -ErrorAction SilentlyContinue) { Invoke-CpxHealth }
Write-Host "Health Check Summary: $pCount PASS | $fCount FAIL | $sCount SKIP" -ForegroundColor Green
if ($script:FailList.Count -gt 0) {
    Write-Host "`nFAILED CHECKS - review before finishing the round:" -ForegroundColor Red
    foreach ($ff in $script:FailList) { Write-Host "  - $ff" -ForegroundColor Red }
}

# =====================================================================
# SECTION 14: FINAL VERIFICATION REPORT
# =====================================================================
Section "14. Final Verification Report"

Write-Host "Active SMB Shares    : $((Get-SmbShare -ErrorAction SilentlyContinue).Name -join ', ')"
Write-Host "Firewall Profiles    : Domain=$((Get-NetFirewallProfile -Profile Domain -ErrorAction SilentlyContinue).Enabled), Public=$((Get-NetFirewallProfile -Profile Public -ErrorAction SilentlyContinue).Enabled), Private=$((Get-NetFirewallProfile -Profile Private -ErrorAction SilentlyContinue).Enabled)"

$pendingFileRename = $null
try { $pendingFileRename = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations } catch {}
$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                 ($null -ne $pendingFileRename)
if ($rebootPending) {
    Warn "A reboot is pending to finish applying changes."
    Write-Host "Reboot required      : Yes (reboot once background updates finish and it is safe)" -ForegroundColor Yellow
} else {
    Info "No pending reboot detected."
    Write-Host "Reboot required      : No"
}

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "   Windows Desktop MegaScript Hardening Completed!        " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "Total run time         : $('{0:hh\:mm\:ss}' -f ((Get-Date) - $script:RunStart))" -ForegroundColor Cyan
Write-Host "Summary log written to : $SummaryFile" -ForegroundColor Cyan
Write-Host "Log file written to    : $LogFile" -ForegroundColor Cyan
if (Get-Variable -Name CpxLedger -Scope Script -ErrorAction SilentlyContinue) {
    Write-Host "Extension change log   : $($script:CpxLedger)" -ForegroundColor Cyan
    Write-Host "Manual checklist       : $($script:CpxChecklist)" -ForegroundColor Cyan
    if (Test-Path -LiteralPath $script:CpxPwFile) { Write-Host "Generated passwords    : $($script:CpxPwFile) (Administrators only)" -ForegroundColor Yellow }
}
Write-Host "Rollback bundle        : $($script:RollbackDir)" -ForegroundColor Cyan
Write-Host "Deleted-files log      : $($script:DeletedCsv)" -ForegroundColor Cyan
Write-Host "Windows Update log     : C:\CP-Notes\wu-install.log (background install)" -ForegroundColor Cyan
if ($script:CpAppUpdatesBg) { Write-Host "App updates log        : C:\CP-Notes\app-updates.log (background; check for CP_APP_UPDATES_DONE or CP_APP_UPDATES_REVIEW)" -ForegroundColor Cyan }
if (Test-Path 'C:\CP-Notes\archives-to-review.txt') {
    Write-Host "Archives to review     : C:\CP-Notes\archives-to-review.txt" -ForegroundColor Cyan
}
if (Test-Path 'C:\CP-Notes\SuspiciousFiles.txt') {
    Write-Host "Suspicious files audit : C:\CP-Notes\SuspiciousFiles.txt" -ForegroundColor Cyan
}

if (-not $Force -and -not $SelfTest) {
    $openLogResp = Read-Host "Open the change summary log file now? [y/N]"
    if ($openLogResp -and $openLogResp.Trim() -match '^(y|yes)$') {
        if (Test-Path $SummaryFile) { Get-Content $SummaryFile }
        else { Warn "Summary file not found: $SummaryFile" }
    }
}

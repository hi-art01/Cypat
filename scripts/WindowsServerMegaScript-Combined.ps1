# HOW TO RUN (single file): save this file on the image as WindowsServerMegaScript-Combined.ps1 (any name ending in .ps1), then
#   right-click it > "Run with PowerShell". It re-launches itself as Administrator (approve the UAC
#   prompt) in a 64-bit Windows PowerShell window that stays open after the run.
#   Or, from an Administrator PowerShell window:  powershell -ExecutionPolicy Bypass -File .\WindowsServerMegaScript-Combined.ps1
#   Leave managed policies and antivirus protection enabled. Review any block before proceeding.
# Target: Windows Server 2016 / 2019 / 2022 member servers and Domain Controllers (recommended server script). For Windows 10/11 use WindowsDesktopMegaScript.ps1.
<#
.SYNOPSIS
  WindowsServerMegaScript - interactive CyberPatriot Windows Server hardening.

.DESCRIPTION
  Asks only README-specific questions (authorized administrators and users, new passwords,
  groups, critical services, shares to keep, required software; ports, time zone and
  password policy only when you say the README mentions them), then runs
  core and supplemental hardening for Windows Server 2016/2019/2022 member servers
  and Domain Controllers.

  The script is interactive by default. Every list can also be supplied as a parameter
  for unattended runs, and -Force accepts the defaults without prompting.

  Section 11X (Extension Pack) adds local/domain Group Policy conflict repair, the full Defender ASR rule set, firewall rule hygiene, service permission fixes,
  WMI/scheduled-task/certificate persistence cleanup and extra Domain Controller hardening.
  Every change is logged to C:\CP-Notes\CP-Extension-Changes.csv and anything that needs a
  human decision is listed in C:\CP-Notes\CP-Manual-Checklist.txt.

.PARAMETER Users
  Authorized standard users, comma-separated or as an array.

.PARAMETER Admins
  Authorized administrators only, comma-separated or as an array.

.PARAMETER Keep
  Services that must never be disabled (for example DNS,DHCP,W3SVC,Spooler).

.PARAMETER KeepShares
  SMB shares that must be preserved in addition to the built-in shares.

.PARAMETER Password
  Secure password used to create missing authorized accounts and reset authorized
  account passwords. Omit it to give each authorized user a random strong password
  (saved in C:\CP-Notes\generated-passwords.txt); add -KeepPasswords to leave them unchanged.

.PARAMETER KeepIPv6
  Leaves IPv6 enabled. By default the interactive prompt asks, and unattended runs
  disable IPv6 on member servers.

.PARAMETER KeepBuiltinAdministrator
  Never disables the built-in Administrator account.

.PARAMETER RestrictNTLM
  Applies NTLM restriction policies. Can break legacy NTLM-only applications.

.PARAMETER RestrictDCOM
  Restricts DCOM to local access. Can break remote management tools.

.PARAMETER DisableAdminShares
  Removes C$ and ADMIN$ and prevents them from being recreated.

.PARAMETER SkipAppUpdates
  Skips winget/Chocolatey application update attempts.

.PARAMETER SkipDefenderScan
  Skips the optional final Defender signature update and quick scan.

.PARAMETER SSHRequired
  Preserves and hardens OpenSSH Server (sshd) if installed.

.PARAMETER InstallChrome
  Installs Google Chrome via winget/Chocolatey if not already installed.

.PARAMETER KeepAdminShares
  Preserves C$ and ADMIN$ even on standalone non-SMB servers.

.PARAMETER StepByStep
  Prompts before running each hardening section instead of running all modules automatically.

.PARAMETER KeepPasswords
  Leaves the passwords of existing authorized users unchanged.

.PARAMETER WaitForUpdates
  Installs application updates before continuing instead of in the background.

.PARAMETER SelfTest
  Shows the configuration and planned modules, then exits without changes.

.PARAMETER AuditOnly
  Collects a read-only audit report and exits.

.EXAMPLE
  .\WindowsServerMegaScript.ps1

.EXAMPLE
  .\WindowsServerMegaScript.ps1 -Users alice,bob -Admins alice -Keep W3SVC,Spooler -KeepShares Data

.EXAMPLE
  $pw = Read-Host -AsSecureString "Password for authorized accounts"
  .\WindowsServerMegaScript.ps1 -Users alice,bob -Admins alice -Password $pw -Force
#>

param(
    [switch]$Force,
    [switch]$SelfTest,
    [switch]$AuditOnly,
    [switch]$SmbRequired,
    [switch]$KeepIPv6,
    [switch]$RestrictNTLM,
    [switch]$RestrictDCOM,
    [switch]$DisableAdminShares,
    [switch]$KeepAdminShares,
    [switch]$KeepBuiltinAdministrator,
    [switch]$SkipAppUpdates,
    [switch]$SSHRequired,
    [switch]$InstallChrome,
    [switch]$NoDefaultBrowser,
    [switch]$SkipWindowsUpdateInstall,
    [switch]$SkipDefenderScan,
    [switch]$Conservative,
    [switch]$RDPRequired,
    [switch]$IISRequired,
    [switch]$FTPRequired,
    [switch]$StepByStep,
    [switch]$KeepPasswords,
    [switch]$WaitForUpdates,
    [string[]]$Users,
    [string[]]$Admins,
    [string[]]$Keep,
    [string[]]$KeepShares,
    [string[]]$KeepFiles,
    [string[]]$Ports,
    [securestring]$Password,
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
if ($cpxGType -eq 1) {
    Write-Host ''
    Write-Host '[!] This is the Windows SERVER script, but this machine is a Windows 10/11 workstation.' -ForegroundColor Yellow
    Write-Host '    Use WindowsDesktopMegaScript.ps1 on Windows 10/11 images.' -ForegroundColor Yellow
    if (-not $Force -and -not $SelfTest -and -not $AuditOnly) {
        $cpxGResp = Read-Host 'Continue with the SERVER script anyway? [y/N]'
        if (-not ($cpxGResp -and $cpxGResp.Trim() -match '^(y|yes)$')) { Write-Host 'Stopped - no changes were made.' -ForegroundColor Yellow; return }
    }
}

$ErrorActionPreference = 'Continue'
$script:SkipRunLogs = [bool]($SelfTest -or $AuditOnly)
$current = $env:USERNAME

$LogFile = "C:\Windows\Temp\CP-WindowsServer-Hardening-Log.txt"
$SummaryFile = "C:\CP-Notes\summary.txt"
$Desktop = [Environment]::GetFolderPath('Desktop')
if (-not $Desktop -or -not (Test-Path $Desktop -ErrorAction SilentlyContinue)) {
    if ($env:USERPROFILE -and (Test-Path "$env:USERPROFILE\Desktop" -ErrorAction SilentlyContinue)) { $Desktop = "$env:USERPROFILE\Desktop" }
    elseif ($AuditOnly -and $env:TEMP) { $Desktop = $env:TEMP }
    else { $Desktop = "C:\CP-Notes" }
}
$EvFile = if ($AuditOnly) {
    Join-Path $Desktop ("CP-Audit-{0}-{1}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [guid]::NewGuid().ToString('N'))
} else {
    Join-Path $Desktop 'CP-Evidence.txt'
}

function Split-CsvList {
    param([object]$Value)
    if ($null -eq $Value) { return @() }
    $text = (@($Value) -join ',')
    if ([string]::IsNullOrWhiteSpace($text)) { return @() }
    return @($text -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Split-PortList {
    param([object]$Value)
    if ($null -eq $Value) { return @() }
    $text = (@($Value) -join ',')
    if ([string]::IsNullOrWhiteSpace($text)) { return @() }
    $out = @()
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

function Normalize-Sam {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    return (($Name.Trim() -split '\\')[-1]).Trim()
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

function Merge-List {
    param([object[]]$Base = @(), [object[]]$Extra = @())
    return @((@($Base) + @($Extra)) | Where-Object { $_ } | Select-Object -Unique)
}

function Remove-ProhibitedSoftware {
    param(
        [string[]]$ExtraList = @(),
        [string[]]$KeepList = @()
    )
    $baseProhibited = @(
        'CCleaner', 'WebCompanion', 'Lavasoft', 'Driver Booster', 'IObit', 'Advanced SystemCare', 'BonziBUDDY',
        'OpenTFTPServer', 'TFTPD32', 'TFTPD64', 'tftpd-hpa', 'SolarWinds TFTP',
        'AisleRiot', 'Freeciv', 'Battle for Wesnoth', 'Wesnoth', 'Minesweeper', 'Solitaire', 'Mahjong', 'SuperTux', 'TuxRacer', 'Minetest', 'GCompris', '2048',
        'BitTorrent', 'uTorrent', 'qBittorrent', 'Deluge', 'Vuze', 'FrostWire', 'LimeWire', 'eMule', 'Shareaza', 'Transmission', 'Ares', 'Kazaa',
        'Wireshark', 'TShark', 'GooseDesktop', 'Cain', 'Abel', 'Nmap', 'Zenmap', 'John', 'Hydra',
        'Ophcrack', 'Aircrack', 'Netcat', 'Ncat', 'FileZilla Server', 'Brutus', 'PWDump', 'L0phtCrack',
        'Metasploit', 'Armitage', 'Ettercap', 'Kismet', 'Nikto', 'Sqlmap', 'Hashcat', 'Medusa',
        'Mimikatz', 'Angry IP Scanner', 'Advanced IP Scanner', 'Advanced Port Scanner', 'Npcap', 'WinPcap',
        'NetStumbler', 'inSSIDer', 'Bettercap', 'Responder', 'BloodHound', 'SharpHound', 'CrackMapExec', 'Chisel', 'Ngrok',
        'Fiddler', 'Burp Suite', 'OWASP ZAP', 'Process Hacker', 'Cheat Engine', 'ArtMoney',
        'TeamViewer', 'AnyDesk', 'TightVNC', 'RealVNC', 'UltraVNC', 'TigerVNC', 'LogMeIn', 'Hamachi', 'Radmin VPN', 'GoToMyPC', 'Ammyy', 'Supremo', 'RustDesk', 'Splashtop', 'Radmin', 'Dameware', 'ScreenConnect',
        'Tor Browser', 'Psiphon', 'Ultrasurf', 'Hotspot Shield', 'Freegate',
        'Kodi', 'Plex', 'Spotify', 'iTunes', 'Steam', 'Epic Games', 'Battle.net', 'Minecraft', 'Roblox',
        'USBPcap', 'SoftPerfect Network Scanner', 'SuperScan', 'Acunetix', 'Maltego', 'RainbowCrack', 'Elcomsoft', 'Passware', 'PassFab', 'LOIC', 'HOIC',
        'VNC Server', 'VNC Viewer', 'Chrome Remote Desktop', 'NoMachine', 'Remote Utilities', 'Parsec', 'DWService', 'MeshAgent', 'Mesh Agent', 'MeshCentral', 'SimpleHelp',
        'NetSupport', 'UltraViewer', 'AeroAdmin', 'Zoho Assist', 'Hola VPN', 'Windscribe', 'CyberGhost', 'TunnelBear', 'WebTorrent', 'BitComet', 'BitLord', 'BiglyBT',
        'Tixati', 'Tribler', 'Soulseek', 'Popcorn Time', 'GOG Galaxy', 'Ubisoft Connect', 'League of Legends', 'Riot Client', 'Riot Vanguard', 'Valorant', 'OpenTTD',
        'NiceHash', 'XMRig', 'MinerGate', 'Cudo Miner', 'Kryptex', 'Keylogger', 'Kidlogger', 'Spyrix', 'Refog', 'Ardamax', 'SpyAgent', 'Web Companion', 'Ask Toolbar',
        'Segurazo', 'ByteFence', 'Reimage', 'Restoro', 'Wave Browser', 'OneLaunch', 'DriverPack', 'SlimCleaner', 'MyCleanPC', 'Serv-U', 'Xlight FTP', 'Cerberus FTP', 'Wing FTP', 'Core FTP Server'
    )
    $prohibited = @($baseProhibited + $ExtraList | Select-Object -Unique | Where-Object { $_ })
    $uninstKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    # Read the registry and package inventories once instead of once per prohibited name.
    Show-Tick "Reading installed-program inventory..."
    $installedPrograms = @(Get-ItemProperty $uninstKeys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })
    Clear-Tick

    $allPackages = $null
    if (Get-Command Get-Package -ErrorAction SilentlyContinue) {
        Show-Tick "Reading package-manager inventory..."
        $allPackages = @(Get-Package -ErrorAction SilentlyContinue)
        Clear-Tick
    }

    $uninstalledEntries = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($app in $prohibited) {
        # Match whole product names so a short name such as "Abel" cannot match "Label".
        $appPattern = '(?i)(?<![A-Za-z0-9])' + [regex]::Escape($app) + '(?![A-Za-z0-9])'
        $skipApp = $false
        foreach ($k in $KeepList) {
            if ($k -and $app -match [regex]::Escape($k)) { $skipApp = $true; break }
        }
        if ($skipApp) { continue }

        $appEntries = @($installedPrograms | Where-Object { $_.DisplayName -match $appPattern })
        foreach ($entry in $appEntries) {
            $displayName = $entry.DisplayName
            if (-not $displayName -or $displayName -match 'CyberPatriot|CCSClient|\bCCS\b') { continue }
            if ($uninstalledEntries.Contains($displayName)) { continue }

            $isKept = $false
            foreach ($k in ($KeepList + @('Edge','Chrome','Chromium','Firefox','Notepad++','WinSCP','7-Zip'))) {
                if ($k -and $displayName -match [regex]::Escape($k) -and $app -notin $ExtraList) { $isKept = $true; break }
            }
            if (-not $isKept) {
                if ($script:FAST_MODE -or (Confirm-Prompt "Uninstall prohibited software '$displayName'?")) {
                    $null = $uninstalledEntries.Add($displayName)
                    $unstr = if ($entry.QuietUninstallString) { $entry.QuietUninstallString } else { $entry.UninstallString }
                    if ($unstr) {
                        Info "Uninstalling prohibited software: $displayName"
                        try {
                            $proc = $null
                            if ($unstr -match 'msiexec') {
                                $guid = [regex]::Match($unstr, '\{[A-Fa-f0-9-]+\}').Value
                                if ($guid) {
                                    $proc = Start-Process msiexec.exe -ArgumentList "/x $guid /qn /norestart" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
                                } else {
                                    $proc = Start-Process cmd.exe -ArgumentList "/c $($unstr -replace '/I','/X') /qn /norestart" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
                                }
                            } elseif ($entry.QuietUninstallString) {
                                $proc = Start-Process cmd.exe -ArgumentList "/c $unstr" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
                            } else {
                                $trimmed = $unstr.Trim()
                                if ($trimmed -match '^"([^"]+)"\s*(.*)$') {
                                    $exe = $Matches[1]; $extraArgs = $Matches[2]
                                    $proc = Start-Process -FilePath $exe -ArgumentList "$extraArgs /S /silent /quiet /norestart" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
                                } else {
                                    $proc = Start-Process cmd.exe -ArgumentList "/c `"$trimmed`" /S /quiet /norestart" -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
                                }
                            }
                            if ($proc -and -not $proc.WaitForExit(90000)) {
                                Warn "Uninstaller for '$displayName' timed out after 90s; terminating hung installer"
                                try { & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null } catch { try { $proc.Kill() } catch {} }
                            }
                        } catch {
                            Warn "Failed uninstalling '$displayName': $($_.Exception.Message)"
                        }
                    }
                }
            }
        }
        if ($null -ne $allPackages) {
            $pkgs = @($allPackages | Where-Object { $_.Name -match $appPattern -and $_.Name -notmatch 'CyberPatriot|CCSClient|\bCCS\b' } | Where-Object {
                $pkgName = $_.Name
                -not ($KeepList | Where-Object { $_ -and $pkgName -match [regex]::Escape($_) })
            })
            $pkgs | Uninstall-Package -Force -ErrorAction SilentlyContinue
        }
    }

    # Remove Store / Appx bloatware if Appx cmdlets exist (e.g. Server with Desktop Experience or Windows 10/11)
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
        $badAppx = @(
            '*Xbox*','*CandyCrush*','*BubbleWitch*','*MicrosoftSolitaireCollection*','*ZuneMusic*',
            '*ZuneVideo*','*BingWeather*','*BingNews*','*BingSports*','*BingFinance*',
            '*SkypeApp*','*MixedReality*','*Minecraft*','*Disney*','*Spotify*'
        )
        # Both inventories are read once (Get-AppxProvisionedPackage is slow; it used to run once per pattern).
        $allApx = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)
        $allPrv = @()
        if (Get-Command Remove-AppxProvisionedPackage -ErrorAction SilentlyContinue) { $allPrv = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue) }
        foreach ($pattern in $badAppx) {
            $skipAppx = $false
            foreach ($k in $KeepList) {
                if ($k -and $pattern -match [regex]::Escape($k)) { $skipAppx = $true; break }
            }
            if ($skipAppx) { continue }
            foreach ($apx in @($allApx | Where-Object { $_.Name -like $pattern })) {
                Remove-AppxPackage -Package $apx.PackageFullName -AllUsers -ErrorAction SilentlyContinue
                Info "Removed Appx package: $($apx.Name)"
            }
            foreach ($prv in @($allPrv | Where-Object { $_.DisplayName -like $pattern })) {
                Remove-AppxProvisionedPackage -Online -PackageName $prv.PackageName -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }

    $targets = @(
        "$env:ProgramFiles\CCleaner", "${env:ProgramFiles(x86)}\CCleaner",
        "$env:ProgramFiles\Lavasoft", "${env:ProgramFiles(x86)}\Lavasoft",
        "$env:ProgramFiles\OpenTFTPServer", "${env:ProgramFiles(x86)}\OpenTFTPServer",
        "$env:ProgramFiles\Wireshark", "${env:ProgramFiles(x86)}\Wireshark",
        "$env:ProgramFiles\Nmap", "${env:ProgramFiles(x86)}\Nmap",
        "$env:ProgramFiles\Zenmap", "${env:ProgramFiles(x86)}\Zenmap",
        "$env:ProgramFiles\TightVNC", "${env:ProgramFiles(x86)}\TightVNC",
        "$env:ProgramFiles\RealVNC", "${env:ProgramFiles(x86)}\RealVNC",
        "$env:ProgramFiles\UltraVNC", "${env:ProgramFiles(x86)}\UltraVNC",
        "$env:ProgramFiles\TeamViewer", "${env:ProgramFiles(x86)}\TeamViewer",
        "$env:ProgramFiles\AnyDesk", "${env:ProgramFiles(x86)}\AnyDesk",
        "$env:APPDATA\BitTorrent", "$env:APPDATA\uTorrent",
        "$env:APPDATA\qBittorrent", "$env:APPDATA\GooseDesktop"
    )
    foreach ($t in $targets) {
        if (-not $t) { continue }
        $leaf = Split-Path -Leaf $t
        $keepTarget = $false
        foreach ($k in $KeepList) {
            if ($k -and $leaf -match [regex]::Escape($k)) { $keepTarget = $true; break }
        }
        if ($keepTarget) { continue }
        if (Test-Path $t) {
            Remove-Item -Path $t -Recurse -Force -ErrorAction SilentlyContinue
            Info "Deleted leftover directory: $t"
        }
    }
    Clear-Tick
}

if (-not $AuditOnly -and -not $SelfTest -and -not (Test-Path "C:\CP-Notes")) {
    New-Item -Path "C:\CP-Notes" -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
}
if (-not $AuditOnly -and -not $SelfTest) {
    try {
        $runBanner = "`r`n===== MegaScript Run Started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') (User: $current) ====="
        $runBanner | Out-File $LogFile -Append -ErrorAction SilentlyContinue
        $runBanner | Out-File $SummaryFile -Append -ErrorAction SilentlyContinue
    } catch {}
}

$script:RunStart = Get-Date
$script:StepIndex = 0
$script:TickActive = $false
$script:TickWidth = 100
$script:InteractiveConsole = $true
try { $script:InteractiveConsole = -not [Console]::IsOutputRedirected } catch {}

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

function Confirm-Prompt([string]$msg, [bool]$defaultYes=$true) {
    if ($script:ALL_MODULES) { return $true }
    $suffix = if ($defaultYes) { "[Y/n]" } else { "[y/N]" }
    $resp = Read-Host "$msg $suffix"
    if ([string]::IsNullOrWhiteSpace($resp)) { return $defaultYes }
    return ($resp.Trim() -match '^(y|yes)$')
}

function Confirm-Timed([string]$msg, [int]$timeoutSec=10) {
    if ($script:ALL_MODULES) { return $true }
    if ($script:FAST_MODE) {
        Write-Host "$msg [Y/n] (Auto-Y in ${timeoutSec}s): " -NoNewline -ForegroundColor Yellow
        $resp = $null
        $startTime = Get-Date
        while (((Get-Date) - $startTime).TotalSeconds -lt $timeoutSec) {
            try {
                if ([Console]::KeyAvailable) {
                    $resp = Read-Host
                    break
                }
            } catch {
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if ([string]::IsNullOrWhiteSpace($resp)) {
            Write-Host " [Timeout -> Auto Y]" -ForegroundColor Yellow
            return $true
        }
        return ($resp.Trim() -match '^(y|yes)$')
    } else {
        return Confirm-Prompt $msg $true
    }
}

function Set-RegProperty {
    param([string]$Path, [string]$Name, $Value, [string]$Type='DWord')
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
        Info "$Path\$Name = $Value"
    } catch { Warn "Failed setting $Path\$Name : $($_.Exception.Message)" }
}

function Set-RegMultiEmpty {
    param([string]$RegPath, [string]$Name)
    try {
        if (-not (Test-Path $RegPath)) { New-Item -Path $RegPath -Force | Out-Null }
        New-ItemProperty -Path $RegPath -Name $Name -Value ([string[]]@()) -PropertyType MultiString -Force -ErrorAction Stop | Out-Null
        Info "$RegPath\$Name = (blank)"
    } catch { Warn "Failed MultiEmpty $RegPath\$Name : $($_.Exception.Message)" }
}

$script:RollbackDir = 'C:\CP-Notes\rollback'
$script:DeletedCsv = 'C:\CP-Notes\deleted-files.csv'
$script:FailList = @()
$script:TypoProtected = @()
$script:CpProcBefore = @()
$script:CpSvcBefore = @()

function Get-Levenshtein {
    param([string]$A, [string]$B)
    $a1 = $A.ToLowerInvariant(); $b1 = $B.ToLowerInvariant()
    if ($a1 -eq $b1) { return 0 }
    if ($a1.Length -eq 0) { return $b1.Length }
    if ($b1.Length -eq 0) { return $a1.Length }
    $prev = New-Object 'int[]' ($b1.Length + 1)
    $cur  = New-Object 'int[]' ($b1.Length + 1)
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
    if ($plain -match '\d') { $classes++ }
    if ($plain -match '[^A-Za-z0-9]') { $classes++ }
    if ($classes -lt 3) { $problems += 'fewer than 3 of: lowercase, uppercase, digit, symbol' }
    foreach ($n in $Names) {
        if ($n -and $n.Length -ge 3 -and $plain.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $problems += "contains the account name '$n'" }
    }
    $plain = $null
    return [pscustomobject]@{ Ok = ($problems.Count -eq 0); Problems = $problems }
}

# Random per-user passwords (used when no README password is typed). Each one is written to
# C:\CP-Notes\generated-passwords.txt (Administrators only) BEFORE it is applied, so none is lost.
# If a user is listed more than once, the LAST line is the current password.
$script:CpPwFile = 'C:\CP-Notes\generated-passwords.txt'
$script:CpRandomPasswords = $false
$script:CpWeakPwAccepted = $false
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

# Typed README password, or a new random one that is saved first. $null = do not change.
function Get-CpPasswordFor {
    param([string]$Name, [switch]$ForceRandom)
    if ($sec -and -not $ForceRandom) { return $sec }
    $plain = New-CpRandomPassword 20
    if (-not (Save-CpRandomPassword $Name $plain)) { return $null }
    return (ConvertTo-SecureString $plain -AsPlainText -Force)
}

function Get-CpAutoLogonUser {
    try {
        $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
        if ("$($wl.AutoAdminLogon)" -eq '1' -and $wl.DefaultUserName) { return ([string]$wl.DefaultUserName).Split('\')[-1] }
    } catch {}
    return ''
}

function Set-LocalPasswordChecked {
    param([string]$Name)
    $useSec = Get-CpPasswordFor $Name
    if (-not $useSec) { return $false }
    $recorded = -not $sec
    try {
        Set-LocalUser -Name $Name -Password $useSec -PasswordNeverExpires $false -ErrorAction Stop
        & net.exe user $Name /passwordreq:yes 2>&1 | Out-Null
        Info "Password reset for local account $Name$(if (-not $sec) { ' (random; see C:\CP-Notes\generated-passwords.txt)' })"
        return $true
    } catch {
        $firstErr = $_.Exception.Message
        if ($sec) {
            # The typed password was refused (complexity/history policy): use a random strong one instead.
            $rnd = Get-CpPasswordFor $Name -ForceRandom
            if ($rnd) {
                $recorded = $true
                try {
                    Set-LocalUser -Name $Name -Password $rnd -PasswordNeverExpires $false -ErrorAction Stop
                    & net.exe user $Name /passwordreq:yes 2>&1 | Out-Null
                    Info "Typed password was refused for $Name; set a random one instead (see C:\CP-Notes\generated-passwords.txt)"
                    return $true
                } catch {}
            }
        }
        if ($recorded) { [void](Save-CpRandomPassword $Name '(NOT APPLIED - this account kept its old password)') }
        Warn "Password reset FAILED for $Name : $firstErr"
        return $false
    }
}

function Set-CpAdPassword {
    param($Identity, [string]$Sam)
    $newSec = Get-CpPasswordFor $Sam
    if (-not $newSec) { return $false }
    $recorded = -not $sec
    try {
        Set-ADAccountPassword -Identity $Identity -Reset -NewPassword $newSec -ErrorAction Stop
        return $true
    } catch {
        $firstErr = $_.Exception.Message
        if ($sec) {
            $rnd = Get-CpPasswordFor $Sam -ForceRandom
            if ($rnd) {
                $recorded = $true
                try {
                    Set-ADAccountPassword -Identity $Identity -Reset -NewPassword $rnd -ErrorAction Stop
                    Info "Typed password was refused for $Sam; set a random one instead (see C:\CP-Notes\generated-passwords.txt)"
                    return $true
                } catch {}
            }
        }
        if ($recorded) { [void](Save-CpRandomPassword $Sam '(NOT APPLIED - this account kept its old password)') }
        Warn "AD password reset failed for ${Sam}: $firstErr"
        return $false
    }
}

function Invoke-UserHives {
    param([Parameter(Mandatory = $true)][scriptblock]$Action, [switch]$IncludeDefault)
    $targets = @()
    $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem $profileList -ErrorAction SilentlyContinue)) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-5-21-') { continue }
        $pip = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($pip) { $targets += [pscustomobject]@{ Name = $sid; Dat = (Join-Path $pip 'NTUSER.DAT') } }
    }
    if ($IncludeDefault) { $targets += [pscustomobject]@{ Name = 'CP_DEFAULT'; Dat = "$env:SystemDrive\Users\Default\NTUSER.DAT" } }
    foreach ($t in $targets) {
        $root = "Registry::HKEY_USERS\$($t.Name)"
        $loadedHere = $false
        if (-not (Test-Path -LiteralPath $root)) {
            if (-not (Test-Path -LiteralPath $t.Dat)) { continue }
            & reg.exe load "HKU\$($t.Name)" "$($t.Dat)" 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { Warn "Could not load profile hive for $($t.Name) (it may be in use)"; continue }
            $loadedHere = $true
        }
        try { & $Action $root $t.Name }
        catch { Warn "User-hive action failed for $($t.Name): $($_.Exception.Message)" }
        finally {
            if ($loadedHere) {
                [gc]::Collect(); [gc]::WaitForPendingFinalizers()
                & reg.exe unload "HKU\$($t.Name)" 2>&1 | Out-Null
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

function Disable-ServiceSafe {
    param([string]$Name, [string]$Why = '')
    if ($Name -in $KeepServices -or $Name -match 'CCS|CyberPatriot') {
        Info "Kept service $Name (required or scoring-client service)"
        return
    }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    try { Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop }
    catch { Warn "Could not disable service $Name : $($_.Exception.Message)"; return }
    if ($svc.Status -ne 'Stopped') { Stop-Service -Name $Name -Force -NoWait -ErrorAction SilentlyContinue }
    $after = (Get-Service -Name $Name -ErrorAction SilentlyContinue).StartType
    if ("$after" -eq 'Disabled') { Info "Disabled service $Name $Why" }
    else { Warn "Service $Name is still not Disabled (StartType=$after)" }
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
        $open  = ($who -match '(?i)^(Everyone|ANONYMOUS LOGON|Guests|.*\\Guests)$')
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

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "   CyberPatriot Windows Server MegaScript (Combined)" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "   Started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray

# ---------------------------------------------------------------------
# FORENSICS GATE
# ---------------------------------------------------------------------
if (-not $Force -and -not $SelfTest -and -not $AuditOnly) {
    Write-Host "`nReminder: answer and SAVE every Forensics Question (and set your Unique Identifier) before you" -ForegroundColor Yellow
    Write-Host "confirm the summary below - the script deletes users, files and programs they may ask about." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------
# MODULE 0: FORENSICS EVIDENCE SNAPSHOT
# ---------------------------------------------------------------------
Section "0. Forensics Evidence Snapshot Generation"

function Add-Ev($title, $data) {
    "`n=== $title ===" | Out-File $EvFile -Append -Encoding utf8
    if ($null -ne $data) { ($data | Out-String -Width 250) | Out-File $EvFile -Append -Encoding utf8 }
}

if (-not $SelfTest) {
    if (Test-Path -LiteralPath $EvFile) {
        $EvidenceBackup = "$EvFile.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([guid]::NewGuid().ToString('N'))"
        try {
            Copy-Item -LiteralPath $EvFile -Destination $EvidenceBackup -ErrorAction Stop
            Info "Preserved existing evidence snapshot at: $EvidenceBackup"
        } catch {
            Write-Error "Could not preserve existing evidence snapshot; refusing to overwrite it: $($_.Exception.Message)"
            exit 1
        }
    }

    try {
        $EvidenceCollectionFailed = $false
        Show-Tick "Collecting forensic evidence snapshot (users, services, ports, firewall, updates)..."
        "CP Evidence Collected $(Get-Date) on $env:COMPUTERNAME by $env:USERNAME" | Out-File $EvFile -Force -Encoding utf8
        Add-Ev 'OS' (Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,InstallDate | Format-List)
        Add-Ev 'Local users' (Get-LocalUser | Select-Object Name,Enabled,SID,LastLogon,PasswordLastSet,PasswordRequired,PasswordExpires,Description | Format-Table -AutoSize)
        Add-Ev 'Local groups' (Get-LocalGroup | ForEach-Object { $g=$_.Name; Get-LocalGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{Group=$g;Member=$_.Name;Type=$_.ObjectClass} } } | Format-Table -AutoSize)
        Add-Ev 'Shares' (Get-SmbShare | Select-Object Name,Path,Description,Special,CurrentUsers | Format-Table -AutoSize)
        Add-Ev 'Share permissions' (Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue } | Select-Object Name,AccountName,AccessControlType,AccessRight | Format-Table -AutoSize)
        Add-Ev 'Listening ports' (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | ForEach-Object { $pr = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; [pscustomobject]@{Port=$_.LocalPort;Addr=$_.LocalAddress;PID=$_.OwningProcess;Proc=$pr.Name;Path=$pr.Path} } | Format-Table -AutoSize)
        Add-Ev 'Services' (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,State,StartMode,PathName | Sort-Object Name | Format-Table -AutoSize)
        Add-Ev 'Startup commands' (Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Select-Object Name,Command,Location,User | Format-Table -AutoSize)
        Add-Ev 'Scheduled tasks (non-Microsoft with actions)' (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '\\Microsoft\\' } | ForEach-Object { $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '; [pscustomobject]@{TaskPath=$_.TaskPath;TaskName=$_.TaskName;State=$_.State;Actions=$act} } | Format-Table -AutoSize)
        Add-Ev 'Installed software' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher | Format-Table -AutoSize)
        Add-Ev 'Hosts file (pre-cleanup)' (Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue)
        Add-Ev 'Winlogon & LSA packages' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue | Select-Object PSPath,Shell,Userinit,AutoAdminLogon,DefaultUserName,'Security Packages','Authentication Packages','Notification Packages' | Format-List)
        Add-Ev 'Windows Update policy keys' (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue | Format-List)
        if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
            Add-Ev 'Microsoft Defender exclusions' (Get-MpPreference -ErrorAction SilentlyContinue | Select-Object ExclusionPath,ExclusionExtension,ExclusionProcess,ExclusionIpAddress | Format-List)
        }
        Add-Ev 'Local account and password policy' (& net.exe accounts 2>&1)
        Add-Ev 'Current user privileges and groups' (& whoami.exe /all 2>&1)
        Add-Ev 'Audit policy' (& auditpol.exe /get /category:* 2>&1)
        Add-Ev 'Firewall profiles' (Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize)
        Add-Ev 'Enabled inbound firewall rules' (Get-NetFirewallRule -Enabled True -Direction Inbound -ErrorAction SilentlyContinue | Select-Object DisplayName,Action,Profile,PolicyStoreSourceType | Format-Table -AutoSize)
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            Add-Ev 'Microsoft Defender status' (Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled | Format-List)
        }
        Add-Ev 'Installed updates' (& { try { Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | Sort-Object -Property @{ Expression = { if ($_.InstalledOn) { [datetime]$_.InstalledOn } else { [datetime]::MinValue } } } -Descending | Select-Object -First 50 HotFixID,Description,InstalledOn | Format-Table -AutoSize } catch { Get-HotFix -ErrorAction SilentlyContinue | Sort-Object -Property @{ Expression = { if ($_.InstalledOn) { [datetime]$_.InstalledOn } else { [datetime]::MinValue } } } -Descending | Select-Object -First 50 HotFixID,Description,InstalledOn | Format-Table -AutoSize } })
        if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
            $evFeatureNames = @('FS-SMB1','Telnet-Client','NFS-Client','Web-Server','Web-Ftp-Server','TFTP-Client','SNMP-Service','RIP-Listener')
            Add-Ev 'Windows Server feature state' (Get-WindowsFeature -Name $evFeatureNames -ErrorAction SilentlyContinue | Select-Object Name,InstallState | Format-Table -AutoSize)
        }
        Add-Ev 'SMB server configuration' (Get-SmbServerConfiguration -ErrorAction SilentlyContinue | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,EnableSecuritySignature,RequireSecuritySignature | Format-List)
        Add-Ev 'RDP and Remote Assistance settings' (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server','HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction SilentlyContinue | Select-Object PSPath,fDenyTSConnections,fAllowToGetHelp | Format-List)
        if (-not $AuditOnly) { Info "Complete evidence snapshot generated at: $EvFile" }
    } catch {
        $EvidenceCollectionFailed = $true
        if ($AuditOnly) { Write-Host "Evidence collection encountered an issue: $($_.Exception.Message)" -ForegroundColor Yellow }
        else { Warn "Evidence collection encountered an issue: $($_.Exception.Message)" }
    } finally {
        Clear-Tick
    }
}

if ($AuditOnly) {
    if ($EvidenceCollectionFailed -or -not (Test-Path -LiteralPath $EvFile) -or (Get-Item -LiteralPath $EvFile).Length -eq 0) {
        Write-Error "Read-only audit did not produce a complete report."
        exit 1
    }
    Write-Host "Read-only audit complete. No remediation modules were run. Report: $EvFile" -ForegroundColor Green
    exit 0
}

# ---------------------------------------------------------------------
# STEP 0: INTERACTIVE AUTHORIZATION & README DETAILS
# ---------------------------------------------------------------------
Section "Step 0: Details, Accounts, and Options"

$autoDC = $false
try { $autoDC = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole -ge 4 } catch {}
if (-not $autoDC) {
    try { if (Get-Service -Name NTDS -ErrorAction SilentlyContinue) { $autoDC = $true } } catch {}
}

$rdpDetected  = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0)
$iisDetected  = [bool](Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
$ftpDetected  = [bool](Test-RequiredServiceInstalled 'FTP')
$sshInstalled = (Test-Path "$env:ProgramData\ssh\sshd_config") -or [bool](Get-Service -Name sshd -ErrorAction SilentlyContinue)

Write-Host "`nREADME questions only - everything else runs automatically." -ForegroundColor Cyan
Write-Host "Detected roles/services: DC=$autoDC | RDP=$rdpDetected | IIS=$iisDetected | FTP=$ftpDetected | SSH=$sshInstalled" -ForegroundColor Gray
if ($autoDC) { Write-Host "This server is a Domain Controller: users, admins and groups are managed in Active Directory." -ForegroundColor Yellow }

$AuthUsersInput = if ($Users) { $Users } else { '' }
$AuthAdminsInput = if ($Admins) { $Admins } else { '' }
if (-not $Users -and -not $Force -and -not $SelfTest) {
    Write-Host "Shortcut: copy the whole account list out of the README (administrators and users, with the headings), paste it here and press Enter." -ForegroundColor Cyan
    $cpNames = ConvertFrom-CpReadme (Read-CpLines "1) Authorized STANDARD users from README (e.g. alice, bob - or paste the whole list; Enter = none)") 'user'
    $AuthUsersInput = $cpNames.Users
    if (-not $Admins) { $AuthAdminsInput = $cpNames.Admins }
}
if (-not $AuthAdminsInput -and -not $Force -and -not $SelfTest) {
    $cpNames = ConvertFrom-CpReadme (Read-CpLines "2) Authorized ADMINISTRATORS from README (e.g. admin1, admin2)") 'admin'
    $AuthAdminsInput = $cpNames.Admins
    if (-not $Users) { $AuthUsersInput = @(@($AuthUsersInput) + @($cpNames.Users) | Where-Object { $_ }) }
}
$AuthorizedUsers = @(Split-CsvList $AuthUsersInput)
$AuthorizedAdmins = @(Split-CsvList $AuthAdminsInput)

$cpListsTyped = [bool](@($AuthorizedUsers).Count -gt 0 -or @($AuthorizedAdmins).Count -gt 0)
$sec = if ($Password) {
    $Password
} elseif ($cpListsTyped -and -not $KeepPasswords -and -not $Force -and -not $SelfTest) {
    Write-Host "Every authorized user except you gets a new strong password (a common scoring item)." -ForegroundColor Yellow
    Read-Host "3) Password to give them (Enter = a different random password each, saved in C:\CP-Notes\generated-passwords.txt)" -AsSecureString
} else {
    $null
}
if ($sec -and $sec.Length -eq 0) { $sec = $null }
# No typed password: authorized users get random strong passwords (-KeepPasswords skips this).
$script:CpRandomPasswords = [bool](-not $sec -and $cpListsTyped -and -not $KeepPasswords)

$PasswordResetUsers = @(Split-CsvList $ResetPasswordUsers)
$UsersToCreate = @()

$GroupMembershipsInput = if ($GroupMemberships) { $GroupMemberships } elseif (-not $Force -and -not $SelfTest) { Read-Host "4) Groups the README says to create or fill, as user:group (e.g. 'alice:Accounting, bob:Remote Desktop Users'; Enter = none)" } else { "" }
$RequiredGroupMemberships = @(Split-CsvList $GroupMembershipsInput)

$cpNonDefaultShares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notin @('IPC$','ADMIN$','C$','PRINT$','SYSVOL','NETLOGON') } | ForEach-Object { $_.Name })
if (-not $Keep -and -not $Force -and -not $SelfTest) {
    $cpRoles = @()
    if ($autoDC) { $cpRoles += 'Active Directory + DNS (Domain Controller - always kept)' }
    if ($rdpDetected) { $cpRoles += 'Remote Desktop (currently ON)' }
    if ($iisDetected) { $cpRoles += 'IIS web server' }
    if ($ftpDetected) { $cpRoles += 'FTP server' }
    if ($sshInstalled) { $cpRoles += 'OpenSSH server' }
    if ($cpNonDefaultShares.Count -gt 0) { $cpRoles += "file sharing ($($cpNonDefaultShares -join ', '))" }
    $cpRoleMap = [ordered]@{ 'DNS' = 'DNS server'; 'DHCPServer' = 'DHCP server'; 'SNMP' = 'SNMP'; 'WsusService' = 'WSUS'; 'CertSvc' = 'Certificate Services'; 'IAS' = 'NPS/RADIUS' }
    foreach ($cpRoleName in $cpRoleMap.Keys) {
        if (($cpRoleName -ne 'DNS' -or -not $autoDC) -and (Get-Service -Name $cpRoleName -ErrorAction SilentlyContinue)) { $cpRoles += $cpRoleMap[$cpRoleName] }
    }
    if ("$((Get-Service -Name RemoteAccess -ErrorAction SilentlyContinue).Status)" -eq 'Running') { $cpRoles += 'Routing/VPN (RemoteAccess running)' }
    $cpOtherSvc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MySQL|MariaDB|MSSQL|Apache|nginx|FileZilla|postgresql|Tomcat)' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    if ($cpOtherSvc.Count -gt 0) { $cpRoles += "other servers: $($cpOtherSvc -join ', ')" }
    Write-Host "Server roles / remote access on this machine: $(if ($cpRoles.Count -gt 0) { $cpRoles -join '; ' } else { 'none of the common ones' })" -ForegroundColor Cyan
    Write-Host "Only the critical services you type are kept; the others are turned off." -ForegroundColor Cyan
}
$KeepServicesInput = if ($Keep) { $Keep } elseif (-not $Force -and -not $SelfTest) { Read-Host "5) Critical SERVICES from the README (e.g. 'RDP, IIS, FTP, DNS, DHCP, SMB, SSH, Printing' or service names; Enter = none)" } else { "" }
$KeepServices = @(Expand-RequiredServiceList (Split-CsvList $KeepServicesInput))

$KeepSharesInput = if ($KeepShares) { $KeepShares } elseif ($cpNonDefaultShares.Count -gt 0 -and -not $Force -and -not $SelfTest) { Read-Host "6) Shared folders here: $($cpNonDefaultShares -join ', '). Which must be KEPT per the README? (comma-separated; Enter = none)" } else { "" }
$RequiredShares = @(Split-CsvList $KeepSharesInput)

$RequiredSoftwareInput = if ($RequiredSoftware) { $RequiredSoftware } elseif (-not $Force -and -not $SelfTest) { Read-Host "7) Software the README says to KEEP or INSTALL (e.g. 'Firefox, Notepad++, WinSCP'; Enter = none)" } else { "" }
$cpUnwanted = @(if (-not $Prohibited -and -not $Force -and -not $SelfTest) { Read-CpUnwantedPrograms '8)' @(Split-CsvList $RequiredSoftwareInput) })
$ProhibitedSoftInput = if ($Prohibited) { $Prohibited } else { "" }
$TimeZoneInput = if ($TimeZone) { $TimeZone } else { "" }
$AllowedPortsInput = if ($Ports) { $Ports } else { "" }
$PwOverridesInput = ""
if (-not $Force -and -not $SelfTest -and (Confirm-Prompt "9) Does the README have other specific instructions (extra ports, other prohibited programs, password policy, time zone, files to keep)?" $false)) {
    Write-Host "   Enter = not mentioned in the README" -ForegroundColor DarkGray
    $cpExtra = Read-Host "   Users whose passwords must be reset (comma-separated; Enter = every authorized user except you)"
    if ($cpExtra) { $PasswordResetUsers = @(Split-CsvList $cpExtra) }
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

# Domain Controller status is auto-detected (DomainRole / NTDS service).
$IsDomainController = [bool]$autoDC
# Required roles come from the critical-services answer (RDP, IIS, FTP, SSH, SMB ...).
$RDPRequired = [bool]($RDPRequired -or ('TermService' -in $KeepServices))
$IISRequired = [bool]($IISRequired -or ('W3SVC' -in $KeepServices))
$FTPRequired = [bool]($FTPRequired -or ('FTPSVC' -in $KeepServices) -or ('MSFTPSVC' -in $KeepServices))
$OpenSSHRequired = [bool]($SSHRequired -or ('sshd' -in $KeepServices) -or (Test-ExactAllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '22' -Protocol 6))
if ('WebDAV' -in $KeepServices -or 'Web-DAV-Publishing' -in $KeepServices -or 'WMSvc' -in $KeepServices) { $IISRequired = $true }
if ($FTPRequired) { $KeepServices = Expand-RequiredServiceList (@($KeepServices) + 'FTP') }

if ($IsDomainController) {
    $SMBSharingRequired = $true
    if (-not $Force -and -not $SelfTest) {
        Write-Host "[i] SMB sharing is required for a Domain Controller (SYSVOL/NETLOGON); keeping it enabled." -ForegroundColor Yellow
    }
} else {
    $SMBSharingRequired = [bool]($SmbRequired -or $RequiredShares.Count -gt 0 -or ('LanmanServer' -in $KeepServices))
}

# Aggressive, VM-safe defaults for universal settings (no redundant prompts)
$script:FAST_MODE = $true
$script:ALL_MODULES = $false
$DisableBuiltinAdmin = -not $KeepBuiltinAdministrator
$DisableIPv6 = -not $KeepIPv6
$EnableNTLMRestriction = [bool]$RestrictNTLM
$EnableDCOMRestriction = [bool]$RestrictDCOM
$RemoveAdminShares = if ($KeepAdminShares) { $false } elseif ($DisableAdminShares) { $true } else { (-not $IsDomainController -and -not $SMBSharingRequired) }
$HardenSharePermissions = $true
$DoAppUpdates = -not $SkipAppUpdates

# A Domain Controller always needs SMB for SYSVOL/NETLOGON, even when the README
# does not mention file sharing.
if ($IsDomainController) { $SMBSharingRequired = $true }

# Normalize names and lists. Strip DOMAIN\ prefixes so an entry such as
# "CONTOSO\alice" cannot be mistaken for an unauthorized account.
$AuthorizedUsers = @($AuthorizedUsers | ForEach-Object { Normalize-Sam $_ } | Where-Object { $_ } | Select-Object -Unique)
$AuthorizedAdmins = @($AuthorizedAdmins | ForEach-Object { Normalize-Sam $_ } | Where-Object { $_ } | Select-Object -Unique)
$PasswordResetUsers = @($PasswordResetUsers | ForEach-Object { Normalize-Sam $_ } | Where-Object { $_ } | Select-Object -Unique)
$KeepServices = @($KeepServices | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$RequiredShares = @($RequiredShares | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$KeepSoftware = @($KeepSoftware | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$AllowedPorts = @($AllowedPorts | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$ExtraProhibited = @($ExtraProhibited | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$RequiredGroupMemberships = @($RequiredGroupMemberships | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$UsersToCreate = @($UsersToCreate | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$KeepFiles = @($KeepFiles | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$TimeZone = if ($TimeZone) { $TimeZone.Trim() } else { '' }
$script:Aggressive = -not $Conservative

if ($DisableBuiltinAdmin -and ('Administrator' -in $AuthorizedAdmins -or 'Administrator' -in $AuthorizedUsers)) {
    $DisableBuiltinAdmin = $false
    Warn "'Administrator' is in your authorized lists; leaving built-in Administrator enabled."
}

# Track whether the operator actually supplied authorization lists. Without
# explicit lists, never prune accounts or shares; only preserve current state.
foreach ($name in $AuthorizedUsers + $AuthorizedAdmins + $PasswordResetUsers) {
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
    Warn "No authorized admins were supplied; preserving current user '$current' as admin."
    $AuthorizedAdmins = @($current)
}

$MinLen = 14; $MaxAge = 60; $MinAge = 1; $Lockout = 5
if ($PwOverridesInput) {
    $parts = @($PwOverridesInput -split '[,\s]+' | Where-Object { $_ })
    $tmp = 0
    if ($parts.Count -ge 1 -and [int]::TryParse($parts[0], [ref]$tmp)) { $MinLen = $tmp }
    $tmp = 0
    if ($parts.Count -ge 2 -and [int]::TryParse($parts[1], [ref]$tmp)) { $MaxAge = $tmp }
    $tmp = 0
    if ($parts.Count -ge 3 -and [int]::TryParse($parts[2], [ref]$tmp)) { $MinAge = $tmp }
    $tmp = 0
    if ($parts.Count -ge 4 -and [int]::TryParse($parts[3], [ref]$tmp)) { $Lockout = $tmp }
}

# A weak typed password is caught here, before anything changes.
if ($sec -and -not $Force -and -not $SelfTest) {
    $cpPwCheck = Test-PasswordStrength -Secure $sec -MinLength ([Math]::Max($MinLen, 12)) -Names (@(@($AuthorizedUsers) + @($AuthorizedAdmins) + @($current)) | Where-Object { $_ })
    if (-not $cpPwCheck.Ok) {
        Warn ("The password you typed is weak: " + ($cpPwCheck.Problems -join '; '))
        $cpUseWeak = Read-Host "Use it anyway? (N = give each user a random strong password instead) [y/N]"
        if ($cpUseWeak -and $cpUseWeak.Trim() -match '^(y|yes)$') {
            $script:CpWeakPwAccepted = $true
        } else {
            $sec = $null
            $script:CpRandomPasswords = [bool]($ListsProvided -and -not $KeepPasswords)
        }
    }
}

# Display Summary
Write-Host "`n====================================================" -ForegroundColor Green
Write-Host "               STEP 0 SUMMARY REVIEW                " -ForegroundColor Green
Write-Host "====================================================" -ForegroundColor Green
Write-Host "Authorized Lists     : $(if ($ListsProvided) { 'Supplied' } else { 'Defaults only' })"
Write-Host "Domain Controller    : $IsDomainController"
Write-Host "Authorized Users     : $($AuthorizedUsers -join ', ')"
Write-Host "Authorized Admins    : $($AuthorizedAdmins -join ', ')"
Write-Host "Keep Services        : $($KeepServices -join ', ')"
Write-Host "Keep SMB Shares      : $($RequiredShares -join ', ')"
Write-Host "Allowed Ports        : $($AllowedPorts -join ', ')"
$cpPwPlan = if ($PasswordResetUsers.Count -gt 0) { "only $($PasswordResetUsers -join ', ')" } elseif ($sec -or $script:CpRandomPasswords) { "every authorized user except $current" } else { '' }
$cpPwHow = if ($sec) { 'the password you typed' } else { 'random, saved in C:\CP-Notes\generated-passwords.txt' }
Write-Host "New Passwords        : $(if ($cpPwPlan) { "$cpPwPlan ($cpPwHow)" } else { 'none (passwords unchanged)' })"
Write-Host "Group Memberships    : $(if ($RequiredGroupMemberships) { $RequiredGroupMemberships -join ', ' } else { 'None' })"
Write-Host "Preserved Software   : $(if ($KeepSoftware) { $KeepSoftware -join ', ' } else { 'Standard Browsers/Apps' })"
Write-Host "Time Zone            : $(if ($TimeZone) { $TimeZone } else { 'Unchanged' })"
Write-Host "Password Policy      : MinLen=$MinLen | MaxAge=$MaxAge days | MinAge=$MinAge days | LockoutThreshold=$Lockout"
Write-Host "RDP Required         : $RDPRequired | IIS Required: $IISRequired | FTP Required: $FTPRequired | SSH Required: $OpenSSHRequired | SMB Sharing: $SMBSharingRequired"
Write-Host "Built-in Admin       : $(if ($DisableBuiltinAdmin) { 'Disable when safe' } else { 'Keep enabled' })"
Write-Host "IPv6                 : $(if ($DisableIPv6) { 'Disable on member server' } else { 'Keep enabled' })"
Write-Host "NTLM / DCOM restrict : $EnableNTLMRestriction / $EnableDCOMRestriction"
Write-Host "Admin shares         : $(if ($RemoveAdminShares) { 'Remove C$ and ADMIN$' } else { 'Keep' })"
Write-Host "Required share ACLs  : $(if ($HardenSharePermissions) { 'Administrators=Full, Everyone=Read' } else { 'Preserve existing' })"
Write-Host "Application updates  : $DoAppUpdates"
Write-Host "Run Mode             : FAST_MODE=$script:FAST_MODE | AUTO_ALL_MODULES=$(-not $StepByStep) | Aggressive=$($script:Aggressive)"
Write-Host "====================================================" -ForegroundColor Green

$builtin = @('Administrator','Guest','krbtgt','DefaultAccount','WDAGUtilityAccount')
$script:TypoProtected = @()
$script:TypoEntries = @()
if ($ListsProvided) {
    $allAuth = @(@($AuthorizedUsers) + @($AuthorizedAdmins) | Where-Object { $_ } | Select-Object -Unique)
    $existingNames = @()
    try {
        if ($IsDomainController) {
            if (Get-Module -ListAvailable ActiveDirectory) { $existingNames = @(Get-ADUser -Filter * -ErrorAction Stop | ForEach-Object { $_.SamAccountName }) }
        } else {
            $existingNames = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { $_.Name })
        }
    } catch {}
    if (-not $existingNames.Count -and -not $SelfTest) { throw 'Could not list accounts. Stopped before account cleanup.' }
    foreach ($name in $AuthorizedUsers + $AuthorizedAdmins) {
        if ($name -match '\s' -and $name -notin $existingNames) {
            throw "Unknown account '$name' contains spaces. Separate usernames with commas or create this account manually first."
        }
    }
    if ($existingNames.Count -gt 0) {
        $willRemove  = @($existingNames | Where-Object { $_ -notin $builtin -and $_ -notin $protectedAccounts -and $_ -notin $allAuth -and (-not $IsDomainController -or ($_ -notmatch '\$$' -and $_ -notlike 'krbtgt*')) })
        $missingAuth = @($allAuth | Where-Object { $_ -notin $existingNames -and $_ -notin $builtin })
        foreach ($w in $willRemove) {
            foreach ($m in $missingAuth) {
                $maxDist = if ($w.Length -ge 5 -and $m.Length -ge 5) { 2 } else { 1 }
                $near = ((Get-Levenshtein $w $m) -le $maxDist) -or ($w.Length -ge 4 -and $m.Length -ge 4 -and ($w.StartsWith($m, [StringComparison]::OrdinalIgnoreCase) -or $m.StartsWith($w, [StringComparison]::OrdinalIgnoreCase)))
                if ($near -and $w -notin $script:TypoProtected) { $script:TypoProtected += $w }
                if ($near -and $m -notin $script:TypoEntries) { $script:TypoEntries += $m }
            }
        }
        $removeText = if ($willRemove.Count -gt 0) { (@($willRemove | ForEach-Object { if ($_ -in $script:TypoProtected) { "$_ [PROTECTED: possible typo]" } else { $_ } })) -join ', ' } else { '(none)' }
        $admDemote = @()
        try {
            if ($IsDomainController) {
                if (Get-Module -ListAvailable ActiveDirectory) {
                    $admDemote = @(Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction Stop | Where-Object { $_.objectClass -eq 'user' } | ForEach-Object { $_.SamAccountName })
                }
            } else {
                $admDemote = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { ([string]$_.Name).Split('\')[-1] })
            }
        } catch { Warn "Preview could not enumerate current administrators: $($_.Exception.Message)" }
        $admDemote = @($admDemote | Where-Object { $_ -notin $builtin -and $_ -ne $current -and $_ -notin $AuthorizedAdmins })
        $shareRemove = @()
        if ($ShareListProvided) {
            $okSh = @('IPC$','SYSVOL','NETLOGON') + $RequiredShares
            if (-not $RemoveAdminShares) { $okSh += @('ADMIN$','C$') }
            $shareRemove = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $okSh } | ForEach-Object { $_.Name })
        }
        Write-Host "`n--- DESTRUCTIVE-ACTION PREVIEW (nothing has changed yet) ---" -ForegroundColor Yellow
        Write-Host "Accounts to DELETE             : $removeText" -ForegroundColor Yellow
        Write-Host "Admins losing admin rights     : $(if ($admDemote.Count -gt 0) { $admDemote -join ', ' } else { '(none)' })" -ForegroundColor Yellow
        Write-Host "SMB shares to REMOVE            : $(if ($shareRemove.Count -gt 0) { $shareRemove -join ', ' } else { '(none)' })" -ForegroundColor Yellow
        if ($missingAuth.Count -gt 0) { Write-Host "Accounts to CREATE (missing)   : $($missingAuth -join ', ')$(if ($script:TypoEntries.Count -gt 0) { " - NOT created, look like typos: $($script:TypoEntries -join ', ')" })" -ForegroundColor Red }
        Write-Host "Review these names against the README before continuing." -ForegroundColor Yellow
    }
}

if (-not $Force -and -not $SelfTest) {
    $proceedResp = Read-Host "Forensics answers saved and summary checked? Start hardening? [y/N]"
    if (-not $proceedResp -or $proceedResp.Trim() -notmatch '^(y|yes)$') {
        Write-Host "Aborted by user." -ForegroundColor Red
        exit
    }
}
$script:ALL_MODULES = if ($StepByStep -and -not $Force) { $false } else { $true }

# SELF-TEST SWITCH IMPLEMENTATION
if ($SelfTest) {
    Write-Host "`n=== RUNNING SCRIPT SELF-TEST (NO CHANGES MADE) ===" -ForegroundColor Green
    Write-Host "Target Configuration Files & Options to be Hardened:"
    Write-Host "  - Local Security Policy (secedit INF/SDB) & SID User Rights Assignment (MinLen=$MinLen, MinAge=$MinAge, MaxAge=$MaxAge, Lockout=$Lockout)"
    Write-Host "  - Active Directory Domain Policy & Domain Admins Group Enforcement (Domain Controller: $IsDomainController)"
    Write-Host "  - Local Administrators Group Enforcement (Member Server / Non-DC)"
    Write-Host "  - User Accounts & Group Memberships (preserving primary auto-login user '$current')"
    Write-Host "  - Windows Server Security Options (LSA, Kerberos AES, CredSSP, LDAP Signing/Integrity, Channel Binding, UAC Max, LegalNotice, PrintNightmare, DEP/SEHOP/ProcessMitigation, CIS Sec 18)"
    Write-Host "  - Audit Policy & Event Logs (auditpol all subcategories, cmdline auditing, Security=192MB, App/System/Setup=32MB)"
    Write-Host "  - TCP/IP Stack Hardening (SYN attack protection, source routing disabled, IPv4 forwarding disabled, LLMNR/mDNS/WPAD off)"
    Write-Host "  - SCHANNEL / TLS Hardening (SSL 2.0/3.0, TLS 1.0/1.1, RC4/DES/3DES/NULL/MD5 disabled; TLS 1.2+ enabled)"
    Write-Host "  - Time Zone: $(if ($TimeZone) { $TimeZone } else { 'Unchanged' })"
    Write-Host "  - IIS/FTP/DNS/SSH Hardening (IIS: $IISRequired | FTP: $FTPRequired | SSH: $OpenSSHRequired | DC: $IsDomainController)"
    Write-Host "  - SMB Share Hardening (only README-required shares preserved; read-only ACLs; weak-ACL audit)"
    Write-Host "  - Browser Policies (Edge/Chrome/Firefox HTTPS-Only, SmartScreen, SafeBrowsing, Autofill/PasswordMgr off) & App Updates"
    Write-Host "  - Defender (full protections, ASR rules, malicious exclusion cleanup, CCS exclusions) & Firewall (logging, explicit high-risk port blocks, inbound/outbound pruning)"
    Write-Host "  - Persistence & Backdoor Sweep (IFEO/SilentProcessExit, Sticky-Keys SFC restore, Winlogon/AppInit/AppCertDLLs/Netsh/LSA, BITS, Proxy, Root CAs, Unquoted Paths, PowerShell profiles, WMI, Tasks, Run keys, Services, Hosts)"
    Write-Host "  - Prohibited Software, Appx Bloatware, Hacking Tools, Media/Archive Cleanup & Suspicious Files Audit"
    Write-Host "  - Supplemental: privileged groups, built-in Admin/Guest/DefaultAccount safety, missing authorized accounts"
    Write-Host "  - Supplemental: SMB1 registry + mrxsmb10, UPnP/SSDP block, NetBIOS, IPv6 (disable=$DisableIPv6)"
    Write-Host "  - Health Checks: UAC, Defender, Firewall + Logging, SMB1, RDP, Password/Lockout Policy, Audit/EventLog, Shares, IPv6, WU, Spooler, LSA, SafeDll/MSDT/TLS1.0/LegalNotice"
    Write-Host "  - Built-in Administrator disable=$DisableBuiltinAdmin | NTLM/DCOM restriction=$EnableNTLMRestriction/$EnableDCOMRestriction | Admin shares removed=$RemoveAdminShares"
    Write-Host "`nSelf-test complete. Exiting without making modifications." -ForegroundColor Green
    exit 0
}

# ---------------------------------------------------------------------
# 0b. PRE-FLIGHT: password strength, rollback bundle, service accounts, CCS baseline
# ---------------------------------------------------------------------
Section "0b. Pre-flight (Password Strength, Rollback Bundle, Service Accounts, CCS Baseline)"

if ($sec) {
    $pwNames = @(@($AuthorizedUsers) + @($AuthorizedAdmins) | Where-Object { $_ })
    $pwCheck = Test-PasswordStrength -Secure $sec -MinLength ([Math]::Max($MinLen, 12)) -Names $pwNames
    if (-not $pwCheck.Ok -and -not $script:CpWeakPwAccepted) {
        Warn ("Supplied password rejected by pre-check ({0}). Using random strong passwords instead (C:\CP-Notes\generated-passwords.txt)." -f ($pwCheck.Problems -join '; '))
        $sec = $null
        $script:CpRandomPasswords = [bool]($ListsProvided -and -not $KeepPasswords)
    } elseif (-not $pwCheck.Ok) {
        Warn ("Using the weak password you confirmed ({0})." -f ($pwCheck.Problems -join '; '))
    } else {
        Info "Supplied password passes length/complexity pre-check"
    }
}

$script:RollbackDir = "C:\CP-Notes\rollback-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
try {
    New-Item -Path $script:RollbackDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
    $rb = $script:RollbackDir
    & secedit.exe /export /cfg (Join-Path $rb 'secpol-before.inf') /quiet 2>&1 | Out-Null
    & auditpol.exe /backup "/file:$(Join-Path $rb 'auditpol-before.csv')" 2>&1 | Out-Null
    & netsh.exe advfirewall export "$(Join-Path $rb 'firewall-before.wfw')" 2>&1 | Out-Null
    $regKeys = @(
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies', 'SOFTWARE\Policies',
        'SYSTEM\CurrentControlSet\Control\Lsa', 'SYSTEM\CurrentControlSet\Control\Terminal Server',
        'SYSTEM\CurrentControlSet\Control\SecurityProviders', 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
        'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters', 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',
        'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    )
    foreach ($rk in $regKeys) {
        $rf = Join-Path $rb (($rk -replace '[\\ ]', '_') + '.reg')
        & reg.exe export "HKLM\$rk" "$rf" /y 2>&1 | Out-Null
    }
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, State, StartMode, StartName, PathName | Export-Csv (Join-Path $rb 'services-before.csv') -NoTypeInformation
    # VM safety: remember how this machine starts and goes online, so the last check can put it back (Invoke-CpxSafetyCheck).
    $script:CpStartBefore = @{}
    try {
        foreach ($cpSk in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
            $cpSt = $cpSk.GetValue('Start', $null)
            if ($null -ne $cpSt) { $script:CpStartBefore["$($cpSk.PSChildName)"] = "$cpSt|$($cpSk.GetValue('Type', 0))" }
        }
        @('"Name","Start","Type"') + @($script:CpStartBefore.Keys | Sort-Object | ForEach-Object { '"{0}","{1}"' -f $_, ($script:CpStartBefore[$_] -replace '\|', '","') }) |
            Set-Content -LiteralPath (Join-Path $rb 'service-start-before.csv') -Encoding ASCII -ErrorAction Stop
    } catch { Warn "VM safety: could not save the service start types: $($_.Exception.Message)" }
    # The complete start-up settings of Windows. HOW_TO_RUN tells how to copy this file back when the VM does not start.
    try {
        $cpHive = Join-Path $rb 'SYSTEM.hiv'
        & reg.exe save 'HKLM\SYSTEM' $cpHive /y 2>&1 | Out-Null
        if (Test-Path -LiteralPath $cpHive) { & icacls.exe $cpHive /inheritance:r /grant '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' 2>&1 | Out-Null }
    } catch {}
    $script:CpRouteBefore = @(); $script:CpDnsBefore = @()
    try {
        $script:CpRouteBefore = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { "$($_.NextHop)" -ne '0.0.0.0' } | Select-Object InterfaceIndex, NextHop, RouteMetric)
        $script:CpDnsBefore = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { @($_.ServerAddresses).Count -gt 0 } | Select-Object InterfaceIndex, ServerAddresses)
        @($script:CpRouteBefore | ForEach-Object { "gateway $($_.NextHop) on interface $($_.InterfaceIndex)" }) + @($script:CpDnsBefore | ForEach-Object { "DNS $(@($_.ServerAddresses) -join ' ') on interface $($_.InterfaceIndex)" }) |
            Set-Content -LiteralPath (Join-Path $rb 'network-before.txt') -Encoding ASCII -ErrorAction SilentlyContinue
    } catch {}
    # A full disk or too little memory freezes a VM: leave the big downloads out then.
    $script:CpLowMemory = $false
    try {
        $cpFree = [math]::Round((New-Object System.IO.DriveInfo 'C').AvailableFreeSpace / 1GB, 1)
        if ($cpFree -lt 3) {
            $SkipWindowsUpdateInstall = $true; $SkipAppUpdates = $true; $DoAppUpdates = $false
            Warn "Only $cpFree GB free on drive C: update downloads are left out so the disk cannot fill up. Free some space, then install updates in Settings."
        }
    } catch {}
    try {
        $cpMem = [math]::Round([double](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory / 1GB, 1)
        if ($cpMem -gt 0 -and $cpMem -lt 2.5) {
            $script:CpLowMemory = $true
            Info "This VM has only $cpMem GB of memory: the background virus scan is left out (run a quick scan yourself when the updates are done)."
        }
    } catch {}
    # A click into this window would pause the script (QuickEdit), and a VM that goes to sleep looks frozen.
    try {
        if (-not ('CpConsole' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CpConsole {
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
    [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr h, out uint m);
    [DllImport("kernel32.dll")] static extern bool SetConsoleMode(IntPtr h, uint m);
    [DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint f);
    static uint old; static bool saved;
    public static void Begin() {
        SetThreadExecutionState(0x80000003);
        uint m; IntPtr h = GetStdHandle(-10);
        if (GetConsoleMode(h, out m)) { old = m; saved = true; SetConsoleMode(h, (m & ~0x40u) | 0x80u); }
    }
    public static void End() {
        SetThreadExecutionState(0x80000000);
        if (saved) SetConsoleMode(GetStdHandle(-10), old);
    }
}
'@
        }
        [CpConsole]::Begin()
    } catch {}
    & powercfg.exe /change standby-timeout-ac 0 2>&1 | Out-Null
    & powercfg.exe /change hibernate-timeout-ac 0 2>&1 | Out-Null
    Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path | Export-Csv (Join-Path $rb 'shares-before.csv') -NoTypeInformation
    if (-not $IsDomainController) {
        Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, SID | Export-Csv (Join-Path $rb 'local-users-before.csv') -NoTypeInformation
        Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object {
            $groupName = $_.Name
            Get-LocalGroupMember -Group $groupName -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Group = $groupName; Member = $_.Name }
            }
        } | Export-Csv (Join-Path $rb 'local-groups-before.csv') -NoTypeInformation
    }
    Copy-Item "$env:SystemRoot\System32\drivers\etc\hosts" (Join-Path $rb 'hosts-before.txt') -ErrorAction SilentlyContinue
    Info "Rollback bundle saved to $rb"
} catch {
    Warn "Rollback bundle incomplete: $($_.Exception.Message)"
}

$script:CpProcBefore = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -match '(?i)\\CyberPatriot\\|\\CCS' } | ForEach-Object { $_.Name } | Select-Object -Unique)
$script:CpSvcBefore = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' -and $_.PathName -match '(?i)CyberPatriot|\\CCS' } | ForEach-Object { $_.Name } | Select-Object -Unique)
Info ("Scoring-client baseline: processes=[{0}] services=[{1}]" -f ($script:CpProcBefore -join ','), ($script:CpSvcBefore -join ','))

# Resolve module availability once; a Domain Controller without RSAT must not fall
# through to local SAM logic, because its accounts live in Active Directory.
$adModuleAvailable = [bool](Get-Module -ListAvailable ActiveDirectory)
# Dynamically resolve WdiServiceHost SID
$wdiSID = "*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"
try {
    $sidMatch = (sc.exe showsid 'WdiServiceHost' | Select-String 'S-1-5-[0-9\-]+')
    if ($sidMatch) { $wdiSID = "*$($sidMatch.Matches[0].Value)" }
} catch {}

# ---------------------------------------------------------------------
# 1. ACCOUNTS & PRIVILEGES (LOCAL OR AD)
# ---------------------------------------------------------------------
Section "1. User Accounts & Group Memberships"

# Authorized accounts that do not exist yet are created (never a name flagged as a possible typo).
if ($ListsProvided -and -not $SelfTest) {
    foreach ($cpAuthName in @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)) {
        if (-not $cpAuthName -or $cpAuthName -in $builtin -or $cpAuthName -eq $current) { continue }
        if ($cpAuthName -in $script:TypoEntries) { Warn "Not creating '$cpAuthName': its name is close to an existing account (possible typo)"; continue }
        $cpExists = $true
        try {
            if ($IsDomainController -and $adModuleAvailable) { $cpExists = [bool](Get-ADUser -Filter "SamAccountName -eq '$cpAuthName'" -ErrorAction Stop) }
            elseif (-not $IsDomainController) { $cpExists = [bool](Get-LocalUser -Name $cpAuthName -ErrorAction SilentlyContinue) }
        } catch { $cpExists = $true }
        if (-not $cpExists -and $cpAuthName -notin $UsersToCreate) { $UsersToCreate += $cpAuthName }
    }
}

if ($sec -or ($UsersToCreate.Count -gt 0 -and -not $SelfTest)) {
    foreach ($item in $UsersToCreate) {
        $nu = $item
        $reqGroup = $null
        if ($item -match ':') {
            $nu = ($item -split ':')[0].Trim()
            $reqGroup = ($item -split ':')[1].Trim()
        }
        $nu = Normalize-Sam $nu
        if (-not $nu) { continue }
        if ($reqGroup) { $reqGroup = Normalize-Sam $reqGroup }

        if ($IsDomainController -and -not $adModuleAvailable) {
            Warn "Skipped creating '$nu' because this Domain Controller lacks the ActiveDirectory module."
            continue
        }
        if ($IsDomainController -and $adModuleAvailable) {
            try {
                if (-not (Get-ADUser -Filter "SamAccountName -eq '$nu'" -ErrorAction SilentlyContinue)) {
                    $nuSec = Get-CpPasswordFor $nu
                    if (-not $nuSec) { throw "no password could be recorded for $nu" }
                    try { New-ADUser -Name $nu -SamAccountName $nu -AccountPassword $nuSec -Enabled $true -PasswordNeverExpires $false -ChangePasswordAtLogon $true -ErrorAction Stop }
                    catch { if (-not $sec) { [void](Save-CpRandomPassword $nu '(NOT APPLIED - account was not created)') }; throw }
                    $script:CpCreatedUsers += $nu
                    Info "Created AD user $nu; require password change at next logon$(if (-not $sec) { ' (random password in C:\CP-Notes\generated-passwords.txt)' })"
                }
                if ($reqGroup) {
                    if (-not (Get-ADGroup -Filter "SamAccountName -eq '$reqGroup'" -ErrorAction SilentlyContinue)) {
                        New-ADGroup -Name $reqGroup -GroupScope Global -GroupCategory Security -ErrorAction Stop | Out-Null
                        Info "Created requested AD security group $reqGroup"
                    }
                    Add-ADGroupMember -Identity $reqGroup -Members $nu -ErrorAction Stop | Out-Null
                    Info "Added $nu to AD group $reqGroup"
                }
            } catch {
                Warn "Failed to create/update AD user '$nu': $($_.Exception.Message)"
            }
        } else {
            try {
                if (-not (Get-LocalUser -Name $nu -ErrorAction SilentlyContinue)) {
                    $nuSec = Get-CpPasswordFor $nu
                    if (-not $nuSec) { throw "no password could be recorded for $nu" }
                    try { New-LocalUser -Name $nu -Password $nuSec -PasswordNeverExpires:$false -ErrorAction Stop | Out-Null }
                    catch { if (-not $sec) { [void](Save-CpRandomPassword $nu '(NOT APPLIED - account was not created)') }; throw }
                    $script:CpCreatedUsers += $nu
                    & net.exe user $nu /logonpasswordchg:yes 2>&1 | Out-Null
                    Add-LocalGroupMember -Group 'Users' -Member $nu -ErrorAction SilentlyContinue | Out-Null
                    Info "Created local user $nu; require password change at next logon$(if (-not $sec) { ' (random password in C:\CP-Notes\generated-passwords.txt)' })"
                }
                if ($reqGroup) {
                    if (-not (Get-LocalGroup -Name $reqGroup -ErrorAction SilentlyContinue)) {
                        New-LocalGroup -Name $reqGroup -ErrorAction Stop | Out-Null
                        Info "Created requested local group $reqGroup"
                    }
                    Add-LocalGroupMember -Group $reqGroup -Member $nu -ErrorAction Stop | Out-Null
                    Info "Added $nu to local group $reqGroup"
                }
            } catch {
                Warn "Failed to create/update local user '$nu': $($_.Exception.Message)"
            }
        }
    }
} elseif ($UsersToCreate.Count -gt 0) {
    Warn "SelfTest: account creation skipped."
}

foreach ($gm in $RequiredGroupMemberships) {
    if ($gm -match ':') {
        $u = Normalize-Sam (($gm -split ':')[0].Trim())
        $g = Normalize-Sam (($gm -split ':')[1].Trim())
        $cpKnownNames = @(@($AuthorizedUsers) + @($AuthorizedAdmins) + @($UsersToCreate))
        if ($u -and $g -and $u -notin $cpKnownNames -and $g -in $cpKnownNames -and ($IsDomainController -or -not (Get-LocalUser -Name $u -ErrorAction SilentlyContinue))) {
            $cpSwap = $u; $u = $g; $g = $cpSwap
            Info "Read '$gm' as user '$u' in group '$g'"
        }
        if (-not $u -or -not $g) {
            Warn "Skipping invalid group membership request '$gm'. Expected 'user:group'."
            continue
        }
        if ($IsDomainController -and -not $adModuleAvailable) {
            Warn "Skipped group membership '$gm' because this Domain Controller lacks the ActiveDirectory module."
            continue
        }
        if ($IsDomainController -and $adModuleAvailable) {
            try {
                if (-not (Get-ADGroup -Filter "SamAccountName -eq '$g'" -ErrorAction SilentlyContinue)) {
                    New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -ErrorAction Stop | Out-Null
                    Info "Created requested AD security group $g"
                }
                Add-ADGroupMember -Identity $g -Members $u -ErrorAction Stop | Out-Null
                Info "Added requested group membership: $u to AD group $g"
            } catch {
                Warn "Failed to add AD group membership '$gm': $($_.Exception.Message)"
            }
        } else {
            try {
                if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) {
                    New-LocalGroup -Name $g -ErrorAction Stop | Out-Null
                    Info "Created requested local group $g"
                }
                Add-LocalGroupMember -Group $g -Member $u -ErrorAction Stop | Out-Null
                Info "Added requested group membership: $u to local group $g"
            } catch {
                Warn "Failed to add local group membership '$gm': $($_.Exception.Message)"
            }
        }
    }
}

# Ensure built-in non-user accounts (Guest, DefaultAccount, WDAGUtilityAccount) are disabled
if ($IsDomainController -and $adModuleAvailable) {
    Disable-ADAccount -Identity 'Guest' -ErrorAction SilentlyContinue
} else {
    foreach ($disAcct in @('Guest','DefaultAccount','WDAGUtilityAccount')) {
        if ($disAcct -ne $current) {
            $lu = Get-LocalUser -Name $disAcct -ErrorAction SilentlyContinue
            if ($lu -and $lu.Enabled) {
                Disable-LocalUser -Name $disAcct -ErrorAction SilentlyContinue
                Info "Disabled built-in account $disAcct"
            }
        }
    }
}
Info "Ensured built-in Guest / DefaultAccount / WDAGUtilityAccount are disabled"

if ($IsDomainController -and $adModuleAvailable) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $dom = Get-ADDomain -ErrorAction SilentlyContinue

    if (-not $dom) {
        Warn "Active Directory module is available but the domain could not be read; skipping AD-specific remediation."
    } else {
        if (Confirm-Prompt "Harden Active Directory Default Domain Password Policy?") {
            try {
                Set-ADDefaultDomainPasswordPolicy -Identity $dom.DNSRoot -ComplexityEnabled $true -ReversibleEncryptionEnabled $false -MinPasswordLength $MinLen -PasswordHistoryCount 24 -MaxPasswordAge (New-TimeSpan -Days $MaxAge) -MinPasswordAge (New-TimeSpan -Days $MinAge) -LockoutThreshold $Lockout -LockoutDuration (New-TimeSpan -Minutes 30) -LockoutObservationWindow (New-TimeSpan -Minutes 30) -ErrorAction Stop
                Info "Applied AD Default Domain Password Policy (MinLen=$MinLen, MinAge=$MinAge, MaxAge=$MaxAge, Lockout=$Lockout)"
            } catch {
                Warn "Failed to apply AD Default Domain Password Policy: $($_.Exception.Message)"
            }
        }

        if ($ListsProvided -and (Confirm-Prompt "Remove unauthorized AD domain accounts?")) {
            foreach ($u in Get-ADUser -Filter *) {
                $sam = $u.SamAccountName
                if ($sam -in $builtin -or $sam -in $protectedAccounts) { continue }
                if ($sam -match '\$$' -or $sam -like 'krbtgt*') { continue }
                if ($sam -in $script:TypoProtected) {
                    Warn "Skipped deleting AD user '$sam': its name is close to a missing authorized name (possible typo)."
                    continue
                }
                if ($sam -notin $AuthorizedUsers -and $sam -notin $AuthorizedAdmins) {
                    if ($script:FAST_MODE -or (Confirm-Prompt "Remove unauthorized AD User '$sam'?")) {
                        try { Remove-ADUser -Identity $u -Confirm:$false -ErrorAction Stop; Info "Removed AD User $sam" }
                        catch { Warn "Could not remove AD user ${sam}: $($_.Exception.Message)" }
                    }
                }
            }
        }

        if ($ListsProvided -and (Confirm-Prompt "Enforce AD privileged group memberships (Domain Admins, Enterprise Admins, Schema Admins, Operators, etc.)?")) {
            $adPrivGroups = @(
                'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
                'Account Operators','Backup Operators','Server Operators','Print Operators',
                'DnsAdmins','Group Policy Creator Owners','Remote Desktop Users'
            )
            foreach ($pg in $adPrivGroups) {
                $grpObj = Get-ADGroup -Filter "SamAccountName -eq '$pg'" -ErrorAction SilentlyContinue
                if (-not $grpObj) { continue }
                foreach ($m in @(Get-ADGroupMember -Identity $grpObj -ErrorAction SilentlyContinue)) {
                    $sam = $m.SamAccountName
                    if ($sam -in $builtin -or $sam -eq $current) { continue }
                    if ($sam -eq 'Domain Admins' -and $pg -eq 'Administrators') { continue }
                    if ($sam -eq 'Enterprise Admins' -and $pg -eq 'Administrators') { continue }
                    if ($sam -in $AuthorizedAdmins) { continue }
                    if ($sam -eq 'Remote Desktop Users' -and $RDPRequired -and ($sam -in $AuthorizedUsers)) { continue }
                    if ($pg -eq 'Remote Desktop Users' -and $RDPRequired -and ($sam -in $AuthorizedUsers)) { continue }
                    if (@($RequiredGroupMemberships | Where-Object { (Normalize-Sam (($_ -split ':', 2)[0])) -ieq $sam -and (Normalize-Sam (($_ -split ':', 2)[1])) -ieq $pg }).Count -gt 0) { continue }
                    if ($script:FAST_MODE -or (Confirm-Prompt "Remove '$sam' from AD group '$pg'?")) {
                        Remove-ADGroupMember -Identity $grpObj -Members $m -Confirm:$false -ErrorAction SilentlyContinue
                        Info "Removed $sam from AD privileged group $pg"
                    }
                }
            }
            foreach ($adm in $AuthorizedAdmins) {
                if ($adm -in $builtin) { continue }
                try {
                    $adAdm = Get-ADUser -Filter "SamAccountName -eq '$adm'" -ErrorAction SilentlyContinue
                    if ($adAdm) {
                        $inDA = Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $adm }
                        if (-not $inDA) {
                            Add-ADGroupMember -Identity 'Domain Admins' -Members $adAdm -ErrorAction Stop
                            Info "Added authorized admin $adm to Domain Admins"
                        }
                    }
                } catch {
                    Warn "Could not add '$adm' to Domain Admins: $($_.Exception.Message)"
                }
            }
        }

        # Ensure authorized AD accounts are enabled and clear dangerous Kerberos/password flags
        foreach ($u in Get-ADUser -Filter * -Properties PasswordNeverExpires,PasswordNotRequired,AllowReversiblePasswordEncryption,DoesNotRequirePreAuth,UseDESKeyOnly,TrustedForDelegation,PasswordLastSet) {
            $sam = $u.SamAccountName
            if ($sam -eq 'krbtgt') {
                if ($u.PasswordLastSet -and ((Get-Date) - $u.PasswordLastSet).TotalDays -gt 180) {
                    Warn "AD account 'krbtgt' password is older than 180 days ($($u.PasswordLastSet)). Consider rotating it carefully if scored."
                }
                continue
            }
            if ($sam -in $builtin) { continue }
            if ($u.TrustedForDelegation) {
                Warn "AD user '$sam' has TrustedForDelegation enabled (unconstrained delegation risk)!"
            }
            if ($sam -in $AuthorizedUsers -or $sam -in $AuthorizedAdmins) {
                if (-not $u.Enabled) {
                    Enable-ADAccount -Identity $u -ErrorAction SilentlyContinue
                    Info "Enabled authorized AD account $sam"
                }
                if ($u.PasswordNeverExpires -or $u.PasswordNotRequired -or $u.AllowReversiblePasswordEncryption -or $u.DoesNotRequirePreAuth -or $u.UseDESKeyOnly) {
                    try {
                        Set-ADAccountControl -Identity $u -PasswordNeverExpires $false -PasswordNotRequired $false -AllowReversiblePasswordEncryption $false -DoesNotRequirePreAuth $false -UseDESKeyOnly $false -ErrorAction Stop
                        Info "Hardened AD security flags on $sam (disabled PasswordNeverExpires/PasswordNotRequired/DES/PreAuthBypass/ReversibleEnc)"
                    } catch { Warn "Could not clear the weak AD account flags on ${sam}: $($_.Exception.Message)" }
                }
            }
        }

        if ($PasswordResetUsers.Count -gt 0) {
            if ($SelfTest) {
                Warn "SelfTest: AD password resets skipped."
            } else {
                foreach ($targetUser in $PasswordResetUsers) {
                    if ($targetUser -in @($current, $cpAutoLogon)) { Warn "Skipped password reset for sign-in account '$targetUser'"; continue }
                    $u = Get-ADUser -Filter "SamAccountName -eq '$targetUser'" -ErrorAction SilentlyContinue
                    if ($u) {
                        if (Set-CpAdPassword $u $targetUser) {
                            Set-ADUser -Identity $u -PasswordNotRequired $false -PasswordNeverExpires $false -ErrorAction SilentlyContinue
                            Info "Reset password, PasswordNotRequired=false, and PasswordNeverExpires=false for requested AD account $targetUser"
                        }
                    } else {
                        Warn "Requested password reset user '$targetUser' was not found in Active Directory"
                    }
                }
            }
        } else {
            if (Confirm-Prompt "Reset password for all authorized AD domain accounts (excluding current user '$current')?") {
                if (-not $sec -and -not $script:CpRandomPasswords) {
                    Warn "AD passwords left unchanged (no user list typed, or -KeepPasswords)."
                } else {
                    foreach ($u in Get-ADUser -Filter * | Where-Object { $_.Enabled }) {
                        $sam = $u.SamAccountName
                        if ($sam -eq $current -or $sam -in $builtin) { continue }
                        if ($cpAutoLogon -and $sam -ieq $cpAutoLogon) { Warn "Skipped password reset for automatic-logon account '$sam'"; continue }
                        if ($sam -in $script:CpCreatedUsers) { continue }
                        if ($sam -in $AuthorizedUsers -or $sam -in $AuthorizedAdmins) {
                            if ($sam -in $script:ServiceAccounts) { Warn "Skipped password reset for $sam (service logon account; pass -ResetPasswordUsers to force)"; continue }
                            if (Set-CpAdPassword $u $sam) {
                                Set-ADUser -Identity $u -PasswordNotRequired $false -PasswordNeverExpires $false -ErrorAction SilentlyContinue
                                Info "Updated password, PasswordNotRequired=false, and PasswordNeverExpires=false for AD account $sam"
                            }
                        }
                    }
                }
            }
        }
    }
} else {
    # Member server, or a Domain Controller whose ActiveDirectory module is missing.
    if ($IsDomainController -and -not $adModuleAvailable) {
        Warn "This server is a Domain Controller but the ActiveDirectory module is unavailable; skipping local SAM account remediation to avoid modifying domain accounts incorrectly."
    } else {
    # Ensure missing authorized local accounts are created before group/secedit enforcement
    # (normally already done at the start of this section; this is the fallback).
    if ($ListsProvided -and -not $SelfTest) {
        foreach ($acct in @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($acct) -or $acct -in $builtin -or $acct -eq $current -or $acct -in $script:TypoEntries) { continue }
            if (Get-LocalUser -Name $acct -ErrorAction SilentlyContinue) { continue }
            $acctSec = Get-CpPasswordFor $acct
            if (-not $acctSec) { continue }
            try {
                New-LocalUser -Name $acct -Password $acctSec -PasswordNeverExpires:$false -ErrorAction Stop | Out-Null
                $script:CpCreatedUsers += $acct
                & net.exe user "$acct" /logonpasswordchg:yes /passwordreq:yes /passwordchg:yes 2>&1 | Out-Null
                $targetGroup = if ($acct -in $AuthorizedAdmins) { 'Administrators' } else { 'Users' }
                Add-LocalGroupMember -Group $targetGroup -Member $acct -ErrorAction SilentlyContinue
                Info "Created missing authorized account $acct in $targetGroup"
            } catch {
                if (-not $sec) { [void](Save-CpRandomPassword $acct '(NOT APPLIED - account was not created)') }
                Warn "Could not create missing authorized account $acct : $($_.Exception.Message)"
            }
        }
    }

    if ($ListsProvided -and (Confirm-Prompt "Audit and remove unauthorized local users?")) {
        foreach ($u in Get-LocalUser) {
            if ($u.Name -in $builtin -or $u.Name -in $protectedAccounts) { continue }
            if ($u.Name -notin $AuthorizedUsers -and $u.Name -notin $AuthorizedAdmins) {
                if ($u.Name -in $script:TypoProtected) {
                    Warn "SKIPPED deleting '$($u.Name)': close to a missing authorized name (possible typo)."
                    continue
                }
                if (-not $u.PasswordRequired -or $u.PasswordNeverExpires) {
                    Warn "Unauthorized account $($u.Name) had weak flags: PasswordRequired=$($u.PasswordRequired), PasswordNeverExpires=$($u.PasswordNeverExpires)"
                }
                if ($script:FAST_MODE -or (Confirm-Prompt "Remove UNAUTHORIZED user '$($u.Name)'?")) {
                    try { Remove-LocalUser -Name $u.Name -ErrorAction Stop; Info "Removed user $($u.Name)" }
                    catch { Warn "Could not remove local user '$($u.Name)': $($_.Exception.Message)" }
                }
            }
        }
    }

    if ($ListsProvided -and (Confirm-Prompt "Enforce local Administrators group membership?")) {
        foreach ($m in Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue) {
            $n = ([string]$m.Name).Split('\')[-1]
            if ($n -in $builtin -or $n -eq $current) { continue }
            if ($n -notin $AuthorizedAdmins) {
                if ($script:FAST_MODE -or (Confirm-Prompt "Remove '$n' from local Administrators?")) {
                    Remove-LocalGroupMember -Group 'Administrators' -Member $m.Name -ErrorAction SilentlyContinue
                    Info "Removed $n from local Administrators group"
                }
            }
        }
        foreach ($a in $AuthorizedAdmins) {
            if ($a -in $builtin) { continue }
            $isAdm = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $a }
            if (-not $isAdm) {
                try {
                    Add-LocalGroupMember -Group 'Administrators' -Member $a -ErrorAction Stop
                    Info "Added $a to local Administrators group"
                } catch {
                    Warn "Could not add authorized admin '$a' to local Administrators (verify the account exists and is resolvable): $($_.Exception.Message)"
                }
            }
        }
    }

    # Ensure all authorized accounts are enabled and have secure password flags (without changing $current password)
    foreach ($u in Get-LocalUser) {
        if ($u.Name -in $AuthorizedUsers -or $u.Name -in $AuthorizedAdmins) {
            if (-not $u.Enabled) {
                Enable-LocalUser -Name $u.Name -ErrorAction SilentlyContinue
                Info "Enabled authorized user $($u.Name)"
            }
            Set-LocalUser -Name $u.Name -PasswordNeverExpires $false -AccountNeverExpires -ErrorAction SilentlyContinue
            net user "$($u.Name)" /passwordreq:yes /passwordchg:yes 2>$null | Out-Null
        } elseif (-not $ListsProvided -and $u.Name -notin $builtin -and $u.Name -ne $current) {
            Warn "Extra local account found while no user list was supplied: $($u.Name) (Enabled=$($u.Enabled))"
        }
    }

    if ($PasswordResetUsers.Count -gt 0) {
        if ($SelfTest) {
            Warn "SelfTest: local password resets skipped."
        } else {
            foreach ($targetUser in $PasswordResetUsers) {
                if ($targetUser -in @($current, $cpAutoLogon)) { Warn "Skipped password reset for sign-in account '$targetUser'"; continue }
                $u = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
                if ($u) {
                    [void](Set-LocalPasswordChecked $u.Name)
                } else {
                    Warn "Requested password reset user '$targetUser' was not found locally"
                }
            }
        }
    } else {
        if (Confirm-Prompt "Reset password for all authorized local accounts (excluding current auto-login user '$current')?") {
            if (-not $sec -and -not $script:CpRandomPasswords) {
                Warn "Local passwords left unchanged (no user list typed, or -KeepPasswords)."
            } else {
                foreach ($u in Get-LocalUser | Where-Object { $_.Enabled }) {
                    if ($u.Name -eq $current) { continue }
                    if ($cpAutoLogon -and $u.Name -ieq $cpAutoLogon) { Warn "Skipped password reset for automatic-logon account '$($u.Name)'"; continue }
                    if ($u.Name -in $script:CpCreatedUsers) { continue }
                    if ($u.Name -in $builtin -and -not ($u.Name -eq 'Administrator' -and -not $DisableBuiltinAdmin)) { continue }
                    if ($u.Name -in $AuthorizedUsers -or $u.Name -in $AuthorizedAdmins -or ($u.Name -eq 'Administrator' -and -not $DisableBuiltinAdmin)) {
                        if ($u.Name -in $script:ServiceAccounts) { Warn "Skipped password reset for $($u.Name) (service logon account; pass -ResetPasswordUsers to force)"; continue }
                        [void](Set-LocalPasswordChecked $u.Name)
                    }
                }
                Write-Host "[!] Password reset applied to authorized local accounts (preserved '$current')$(if (-not $sec) { ' - random passwords are in C:\CP-Notes\generated-passwords.txt' })." -ForegroundColor Yellow
            }
        }
    }
    }
}

# ---------------------------------------------------------------------
# 2. LOCAL SECURITY POLICY & USER RIGHTS ASSIGNMENT (SECEDIT SIDs)
# ---------------------------------------------------------------------
Section "2. Password, Lockout, and User Rights Assignment Policies"

if (Confirm-Prompt "Apply password complexity, lockout threshold ($Lockout), and SID-based user rights assignment?") {
    $netAccountsOutput = net accounts /minpwlen:$MinLen /minpwage:$MinAge /maxpwage:$MaxAge /uniquepw:24 /lockoutthreshold:$Lockout /lockoutduration:30 /lockoutwindow:30 2>&1
    if ($LASTEXITCODE -ne 0) {
        Warn "net accounts failed with status code $LASTEXITCODE"
        $netAccountsOutput | Select-Object -Last 5 | ForEach-Object { Warn "  [net accounts] $_" }
    } else {
        Info "Applied local password and lockout policy via net accounts"
    }

    $networkLogonSIDs = if ($IsDomainController) {
        "*S-1-5-32-544,*S-1-5-32-545,*S-1-5-11,*S-1-5-9"
    } elseif ($SMBSharingRequired -or $IISRequired) {
        "*S-1-5-32-544,*S-1-5-32-545,*S-1-5-11"
    } else {
        "*S-1-5-32-544"
    }
    $interactiveLogonSIDs = if ($IsDomainController) { "*S-1-5-32-544" } else { "*S-1-5-32-544,*S-1-5-32-545" }
    $denyNetworkSIDs  = if (($SMBSharingRequired -or $RDPRequired) -and -not $IsDomainController) { "*S-1-5-32-546" } else { "*S-1-5-32-546,*S-1-5-113" }
    $adminEnabledInInf = 1
    if (-not $IsDomainController -and $DisableBuiltinAdmin) {
        $otherEnabledAdm = @($AuthorizedAdmins | Where-Object {
            $lu = Get-LocalUser -Name $_ -ErrorAction SilentlyContinue
            $lu -and $lu.Enabled -and $lu.Name -ne 'Administrator'
        })
        if ($otherEnabledAdm.Count -gt 0) { $adminEnabledInInf = 0 }
    }

    $infPath = Join-Path $env:TEMP 'cp-secpol.inf'
    $sdb = Join-Path $env:TEMP 'cp-secpol.sdb'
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
SeTrustedCredManAccessPrivilege =
SeNetworkLogonRight = $networkLogonSIDs
SeTcbPrivilege =
SeMachineAccountPrivilege = *S-1-5-32-544
SeIncreaseQuotaPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20
SeInteractiveLogonRight = $interactiveLogonSIDs
SeRemoteInteractiveLogonRight = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeChangeNotifyPrivilege = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-11,*S-1-5-19,*S-1-5-20
SeSystemTimePrivilege = *S-1-5-32-544,*S-1-5-19
SeTimeZonePrivilege = *S-1-5-32-544,*S-1-5-19
SeCreateTokenPrivilege =
SeCreatePagefilePrivilege = *S-1-5-32-544
SeCreateGlobalPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeCreatePermanentPrivilege =
SeCreateSymbolicLinkPrivilege = *S-1-5-32-544
SeDebugPrivilege = *S-1-5-32-544
SeDenyNetworkLogonRight = $denyNetworkSIDs
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546,*S-1-5-113
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeIncreaseBasePriorityPrivilege = *S-1-5-32-544
SeIncreaseWorkingSetPrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20
SeLoadDriverPrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeBatchLogonRight = *S-1-5-32-544
SeServiceLogonRight = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-80-0
SeSystemEnvironmentPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = *S-1-5-32-544
SeProfileSingleProcessPrivilege = *S-1-5-32-544
SeSystemProfilePrivilege = *S-1-5-32-544,$wdiSID
SeAssignPrimaryTokenPrivilege = *S-1-5-19,*S-1-5-20
SeRestorePrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545
SeSyncAgentPrivilege =
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeUndockPrivilege = *S-1-5-32-544
SeDelegateSessionUserImpersonatePrivilege = *S-1-5-32-544
SeRelabelPrivilege =
SeLockMemoryPrivilege =
SeEnableDelegationPrivilege =
"@

    if ($RDPRequired) {
        $infContent = $infContent -replace 'SeNetworkLogonRight = .*', "SeNetworkLogonRight = $networkLogonSIDs,*S-1-5-32-555"
        $infContent = $infContent -replace 'SeRemoteInteractiveLogonRight = \*S-1-5-32-544', 'SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555'
        # Authorized local accounts must not be denied RDP/NLA network logon when RDP is required.
        $infContent = $infContent -replace 'SeDenyRemoteInteractiveLogonRight = \*S-1-5-32-546,\*S-1-5-113', 'SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546'
        $infContent = $infContent -replace 'SeDenyNetworkLogonRight = [^\r\n]*', 'SeDenyNetworkLogonRight = *S-1-5-32-546'
    }
    if ($IISRequired) {
        $infContent = $infContent.Replace('SeBatchLogonRight = *S-1-5-32-544', 'SeBatchLogonRight = *S-1-5-32-544,*S-1-5-32-568')
        $infContent = $infContent.Replace('SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6', 'SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6,*S-1-5-32-568')
    }

    $infContent | Out-File -FilePath $infPath -Encoding unicode -Force
    $secLog = Join-Path $env:TEMP 'secedit.log'
    Show-Tick "Applying Secedit local security policy and user rights assignments..."
    secedit /configure /db $sdb /cfg $infPath /areas SECURITYPOLICY USER_RIGHTS /log $secLog /quiet | Out-Null
    Clear-Tick
    if ($LASTEXITCODE -ne 0) {
        Warn "Secedit configuration completed with status code $LASTEXITCODE"
        if (Test-Path $secLog) { Get-Content $secLog -Tail 10 | ForEach-Object { Warn "  [secedit.log] $_" } }
    } else {
        Info "Secedit local security policy and user rights assignments applied"
    }
}

# ---------------------------------------------------------------------
# 3. AUDIT POLICY & ALL SECURITY REGISTRY OPTIONS (40+)
# ---------------------------------------------------------------------
Section "3. Audit Policy & Security Registry Options"

if (Confirm-Prompt "Enable full audit logging across all subcategories?") {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { Warn "auditpol failed with status code $LASTEXITCODE" }
    else { Info "Enabled full auditpol logging" }

    # Prevent non-administrators from installing printer drivers
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1

    # Disable AutoAdminLogon and clear cached logon credentials
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon' '0' 'String'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultPassword' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultUserName' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultDomainName' -ErrorAction SilentlyContinue | Out-Null

    # Disable OneDrive Startup and Sync Policy
    Remove-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive' -ErrorAction SilentlyContinue | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' -Name 'OneDrive' -ErrorAction SilentlyContinue | Out-Null
    Get-ScheduledTask -TaskName '*OneDrive*' -ErrorAction SilentlyContinue | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null
    if (-not (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive')) { New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Force -ErrorAction SilentlyContinue | Out-Null }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' 'DisableFileSyncNGSC' 1
    Info "Disabled OneDrive startup entries, scheduled tasks, and sync policy"

    # Windows Event Collector (Wecsvc)
    $wecsvc = Get-Service -Name Wecsvc -ErrorAction SilentlyContinue
    if ($wecsvc) {
        Set-Service -Name Wecsvc -StartupType Automatic -ErrorAction SilentlyContinue
        if ((Get-Service -Name Wecsvc).Status -ne 'Running') {
            Start-Service -Name Wecsvc -ErrorAction SilentlyContinue
        }
        if ((Get-Service -Name Wecsvc).Status -eq 'Running') {
            Info "Configured Windows Event Collector (Wecsvc) to Automatic and Running"
        } else {
            Warn "Wecsvc is set to Automatic but is not running. Check the service and its dependencies."
        }
    }
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1

    # Event Log service, sizes (CIS L1) & retention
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
    wevtutil sl Security /ms:201326592 2>$null | Out-Null
    wevtutil sl Application /ms:33554432 2>$null | Out-Null
    wevtutil sl System /ms:33554432 2>$null | Out-Null
    wevtutil sl Setup /ms:33554432 2>$null | Out-Null
    Info "Configured Event Log sizes (Security=192MB, App/System/Setup=32MB) and command-line process auditing"
}

if (Confirm-Prompt "Apply Windows Server Security Options, LSA, CAD & LDAP Hardening?") {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lsv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $lws = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $nl  = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $wl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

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
    Set-RegProperty $lsa 'FullPrivilegeAuditing' ([byte[]](0)) 'Binary'
    Set-RegProperty $lsa 'UseMachineId' 1
    Set-RegProperty $lsa 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'
    Set-RegProperty "$lsa\MSV1_0" 'allownullsessionfallback' 0
    Set-RegProperty "$lsa\MSV1_0" 'NTLMMinClientSec' 537395200
    Set-RegProperty "$lsa\MSV1_0" 'NTLMMinServerSec' 537395200
    Set-RegProperty "$lsa\MSV1_0" 'AuditReceivingNTLMTraffic' 2
    Set-RegProperty "$lsa\pku2u" 'AllowOnlineID' 0
    Set-RegProperty "$lsa\Kerberos\Parameters" 'SupportedEncryptionTypes' 2147483640
    Set-RegProperty "$lsa\FIPSAlgorithmPolicy" 'Enabled' 0
    $srpKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
    if (Test-Path $srpKey) { Set-RegProperty $srpKey 'AuthenticodeEnabled' 0 }
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' 'AllowEncryptionOracle' 0

    # UAC max, Legal Notice & CAD
    Set-RegProperty $sys 'EnableLUA' 1
    Set-RegProperty $sys 'ConsentPromptBehaviorAdmin' 2
    Set-RegProperty $sys 'ConsentPromptBehaviorUser' 0
    Set-RegProperty $sys 'PromptOnSecureDesktop' 1
    Set-RegProperty $sys 'DontDisplayLastUserName' 1
    Set-RegProperty $sys 'DontDisplayLockedUserId' 3
    Set-RegProperty $sys 'DisableCAD' 0
    Set-RegProperty $sys 'InactivityTimeoutSecs' 900
    Set-RegProperty $sys 'MaxDevicePasswordFailedAttempts' 10
    Set-RegProperty $sys 'ShutdownWithoutLogon' 0
    Set-RegProperty $sys 'UndockWithoutLogon' 0
    Set-RegProperty $sys 'FilterAdministratorToken' 1
    Set-RegProperty $sys 'EnableUIADesktopToggle' 0
    Set-RegProperty $sys 'EnableInstallerDetection' 1
    Set-RegProperty $sys 'ValidateAdminCodeSignatures' 0
    Set-RegProperty $sys 'EnableSecureUIAPaths' 1
    Set-RegProperty $sys 'EnableVirtualization' 1
    Set-RegProperty $sys 'LegalNoticeCaption' 'Authorized Access Only' 'String'
    Set-RegProperty $sys 'LegalNoticeText' 'This system is restricted to authorized users for authorized purposes. All activities may be monitored and logged.' 'String'
    $tsPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    Set-RegProperty $tsPolicy 'fAllowToGetHelp' 0
    Set-RegProperty $tsPolicy 'fAllowUnsolicited' 0
    Set-RegProperty $tsPolicy 'fAllowUnsolicitedFullControl' 0

    # Ensure Action Center / Security Center notifications are not suppressed
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' 'DisableNotifications' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'HideSCAHealth' 0
    $wsc = Get-Service -Name wscsvc -ErrorAction SilentlyContinue
    if ($wsc) {
        Set-Service -Name wscsvc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name wscsvc -ErrorAction SilentlyContinue
        Info "Ensured Security Center (wscsvc) is running"
    }

    # AutoRun, Explorer, Attachments & SmartScreen
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    Set-RegProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoDataExecutionPrevention' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoHeapTerminationOnCorruption' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'PreXPSP2ShellProtocolBehavior' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'ScanWithAntiVirus' 3
    Set-RegProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Warn' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter' 'EnabledV9' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter' 'PreventOverride' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftEdge\PhishingFilter' 'PreventOverrideAppRepUnknown' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost' 'EnableWebContentEvaluation' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost' 'PreventOverride' 1
    # IE Enhanced Security Configuration ON (Server only) & .NET strong crypto
    foreach ($escId in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
        $escKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$escId"
        if (Test-Path $escKey) { Set-RegProperty $escKey 'IsInstalled' 1 }
    }
    foreach ($netKey in @(
        'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319',
        'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727'
    )) {
        Set-RegProperty $netKey 'SchUseStrongCrypto' 1
        Set-RegProperty $netKey 'SystemDefaultTlsVersions' 1
    }

    # PrintNightmare / Point and Print hardening (full CIS + Microsoft guidance)
    $pnp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    Set-RegProperty $pnp 'RestrictDriverInstallationToAdministrators' 1
    Set-RegProperty $pnp 'NoWarningNoElevationOnInstall' 0
    Set-RegProperty $pnp 'UpdatePromptSettings' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
    Set-RegProperty $sys 'LocalAccountTokenFilterPolicy' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI' 'DisablePasswordReveal' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' 90
    if ($script:Aggressive) {
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled' 0
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'TrustPolicy' 2
        Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' 'Deny_Execute' 1
    }

    # DEP (OptOut), SEHOP, DLL Search Hardening, ELAM & System Objects
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'CWDIllegalInDllSearch' 2
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'ObCaseInsensitive' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3
    try { bcdedit /set nx OptOut 2>$null | Out-Null } catch {}
    if (Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue) {
        try { Set-ProcessMitigation -System -Enable DEP,EmulateAtlThunks,BottomUp,HighEntropy,SEHOP -ErrorAction SilentlyContinue } catch {}
    }

    # SMB Hardening (SMBv1 disabled, SMBv2/3 signing & encryption)
    $smbSrvParams = @{ EnableSMB1Protocol = $false; EnableSMB2Protocol = $true; RequireSecuritySignature = $true; EnableSecuritySignature = $true; Force = $true }
    $smbSrvCmd = Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ($smbSrvCmd -and $smbSrvCmd.Parameters.ContainsKey('EncryptData')) { $smbSrvParams['EncryptData'] = $true }
    Set-SmbServerConfiguration @smbSrvParams -ErrorAction SilentlyContinue
    $smbClientParams = @{ RequireSecuritySignature = $true; EnableSecuritySignature = $true; Force = $true }
    $smbClientCmd = Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue
    if ($smbClientCmd -and $smbClientCmd.Parameters.ContainsKey('EnableInsecureGuestLogons')) { $smbClientParams['EnableInsecureGuestLogons'] = $false }
    Set-SmbClientConfiguration @smbClientParams -ErrorAction SilentlyContinue
    Set-RegProperty $lsv 'AutoDisconnect' 15
    Set-RegProperty $lsv 'RequireSecuritySignature' 1
    Set-RegProperty $lsv 'EnableSecuritySignature' 1
    Set-RegProperty $lsv 'DisableCompression' 1
    Set-RegProperty $lsv 'SmbServerNameHardeningLevel' 1
    Set-RegProperty $lsv 'RestrictNullSessAccess' 1
    Set-RegProperty $lsv 'EnableAuthenticateUserSharing' 0
    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionPipes'
    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'NullSessionShares'

    Set-RegProperty $lws 'RequireSecuritySignature' 1
    Set-RegProperty $lws 'EnableSecuritySignature' 1
    Set-RegProperty $lws 'EnablePlainTextPassword' 0
    Set-RegProperty $lws 'AllowInsecureGuestAuth' 0

    # WDigest & Remote Assistance
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fAllowToGetHelp' 0

    # UPnP, NetBIOS, LLMNR, mDNS & WPAD
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\DirectplayNATHelp\DPNHUPnP' 'UPnPMode' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMDNS' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad' 'WpadOverride' 1

    # PowerShell Logging (ScriptBlock, Module, Transcription)
    if (-not (Test-Path 'C:\CP-Notes\PSTranscripts')) { New-Item -Path 'C:\CP-Notes\PSTranscripts' -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscripting' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'OutputDirectory' 'C:\CP-Notes\PSTranscripts' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableInvocationHeader' 1

    # Winlogon / Devices / Recovery Console / Screen Saver / Power
    $cachedLogons = if ($IsDomainController) { '0' } else { '4' }
    Set-RegProperty $wl 'CachedLogonsCount' $cachedLogons 'String'
    Set-RegProperty $wl 'PasswordExpiryWarning' 14
    Set-RegProperty $wl 'ScRemoveOption' '1' 'String'
    Set-RegProperty $wl 'ForceUnlockLogon' 0
    Set-RegProperty $wl 'AllocateCDRoms' '1' 'String'
    Set-RegProperty $wl 'AllocateFloppies' '1' 'String'
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SetCommand' 0

    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaveActive' '1' 'String'
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaveTimeOut' '600' 'String'
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure' '1' 'String'
    Set-RegProperty 'HKCU:\Control Panel\Desktop' 'SCRNSAVE.EXE' 'scrnsave.scr' 'String'
    Set-RegProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaveActive' '1' 'String'
    Set-RegProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaveTimeOut' '600' 'String'
    Set-RegProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaverIsSecure' '1' 'String'
    Set-RegProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'SCRNSAVE.EXE' 'scrnsave.scr' 'String'
    Set-RegProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt' 0
    Set-RegProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'Hidden' 1
    foreach ($accRoot in @('HKCU:', 'Registry::HKEY_USERS\.DEFAULT')) {
        Set-RegProperty "$accRoot\Control Panel\Accessibility\StickyKeys" 'Flags' '506' 'String'
        Set-RegProperty "$accRoot\Control Panel\Accessibility\Keyboard Response" 'Flags' '122' 'String'
        Set-RegProperty "$accRoot\Control Panel\Accessibility\ToggleKeys" 'Flags' '58' 'String'
    }
    Invoke-UserHives -IncludeDefault -Action {
        param($hive, $hiveName)
        $scr = "$env:SystemRoot\System32\scrnsave.scr"
        foreach ($base in @("$hive\Control Panel\Desktop", "$hive\Software\Policies\Microsoft\Windows\Control Panel\Desktop")) {
            Set-RegProperty $base 'ScreenSaveActive' '1' 'String'
            Set-RegProperty $base 'ScreenSaveTimeOut' '600' 'String'
            Set-RegProperty $base 'ScreenSaverIsSecure' '1' 'String'
            if (Test-Path $scr) { Set-RegProperty $base 'SCRNSAVE.EXE' $scr 'String' }
        }
        Set-RegProperty "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'HideFileExt' 0
        Set-RegProperty "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'Hidden' 1
        Set-RegProperty "$hive\Control Panel\Accessibility\StickyKeys" 'Flags' '506' 'String'
        Set-RegProperty "$hive\Control Panel\Accessibility\Keyboard Response" 'Flags' '122' 'String'
        Set-RegProperty "$hive\Control Panel\Accessibility\ToggleKeys" 'Flags' '58' 'String'
    }
    try {
        powercfg /change standby-timeout-ac 0 2>$null | Out-Null
        powercfg /change hibernate-timeout-ac 0 2>$null | Out-Null
        powercfg /hibernate off 2>$null | Out-Null
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled' 0
    } catch {}

    # Netlogon
    Set-RegProperty $nl 'RequireSignOrSeal' 1
    Set-RegProperty $nl 'SealSecureChannel' 1
    Set-RegProperty $nl 'SignSecureChannel' 1
    Set-RegProperty $nl 'DisablePasswordChange' 0
    Set-RegProperty $nl 'MaximumPasswordAge' 30
    Set-RegProperty $nl 'RequireStrongKey' 1
    Set-RegProperty $nl 'FullSecureChannelProtection' 1

    # WinRM, Telemetry, Privacy, CIS Sec-18 Templates & Installer
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
    Set-RegProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowBasic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowUnencryptedTraffic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowCredSSP' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowCredSSP' 0
    if ('WinRM' -notin $KeepServices -and -not (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5985' -Protocol 6) -and -not (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5986' -Protocol 6)) {
        Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS' 'AllowRemoteShellAccess' 0
    }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowDomainPINLogon' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableCdp' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'PublishUserActivities' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'UploadUserActivities' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnumerateLocalUsers' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontDisplayNetworkSelectionUI' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'BlockDomainPicturePassword' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableFontProviders' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowDefaultCredentials' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowSavedCredentials' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowFreshCredentials' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowFreshCredentialsWhenNTLMOnly' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableWindowsConsumerFeatures' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' 'DisableSoftLanding' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCortana' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'DisableWebSearch' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'ConnectedSearchUseWeb' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowCloudSearch' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search' 'AllowIndexingEncryptedStoresOrItems' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo' 'DisabledByGroupPolicy' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' 'DODownloadMode' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenCamera' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenSlideshow' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' 'NoToastApplicationNotificationOnLockScreen' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnostics' 'EnableDiagnostics' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting' 'DontSendAdditionalData' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting' 'AutoApproveOSDumps' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' 'AllowGameDVR' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' 'DisableLocation' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' 'DisableWindowsLocationProvider' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' 'DisableLocationScripting' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Messaging' 'AllowMessageSync' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' 'DisableSettingSync' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync' 'DisableSettingSyncUserOverride' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_AllowNetBridge_NLA' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_ShowSharedAccessUI' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections' 'NC_StdDomainUserSetLocation' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' 'fMinimizeConnections' 3
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' 'fBlockNonDomain' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' 'EnableRegistrars' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI' 'DisableWcnUi' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'EnableLLTDIO' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'AllowLLTDIOOnDomain' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'AllowLLTDIOOnPublicNet' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'EnableRspndr' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'AllowRspndrOnDomain' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD' 'AllowRspndrOnPublicNet' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Peernet' 'Disabled' 1
    foreach ($appCap in @('LetAppsAccessAccountInfo','LetAppsAccessCallHistory','LetAppsAccessContacts','LetAppsAccessEmail','LetAppsAccessLocation','LetAppsAccessMessaging','LetAppsAccessMotion','LetAppsSyncWithDevices','LetAppsGetDiagnosticInfo')) {
        Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' $appCap 2
    }
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Main' 'DisableFirstRunCustomize' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\PhishingFilter' 'EnabledV9' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\PhishingFilter' 'PreventOverride' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'DisablePasswordCaching' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'PreventIgnoreCertErrors' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'DisableBasicOverClearText' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'CertificateRevocation' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'WarnOnBadCertRecving' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'WarnOnPostRedirect' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'SecureProtocols' 2048

    # TCP/IP & Network Protocol Hardening
    $tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    Set-RegProperty $tcpip 'SynAttackProtect' 1
    Set-RegProperty $tcpip 'IPEnableRouter' 0
    Set-RegProperty $tcpip 'EnableICMPRedirect' 0
    Set-RegProperty $tcpip 'PerformRouterDiscovery' 0
    Set-RegProperty $tcpip 'DisableTaskOffload' 1
    Set-RegProperty $tcpip 'DisableIPSourceRouting' 2
    Set-RegProperty $tcpip 'EnableDeadGWDetect' 0
    Set-RegProperty $tcpip 'KeepAliveTime' 300000
    Set-RegProperty $tcpip 'NoNameReleaseOnDemand' 1
    Set-RegProperty $tcpip 'TcpMaxDataRetransmissions' 3
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'TcpMaxDataRetransmissions' 3
    Info "Configured TCP/IP stack hardening (SYN attack protection, source routing disabled, IPv4 forwarding disabled)"

    if ($IsDomainController) {
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2
        Info "LDAP Signing and Channel Binding enforced on Domain Controller"
    }
}

# Required README time zone. Leaving it blank preserves the current setting.
if ($TimeZone) {
    try {
        Set-TimeZone -Id $TimeZone -ErrorAction Stop
        Info "Set system time zone to '$TimeZone'"
    } catch {
        Warn "Failed to set time zone to '$TimeZone': $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------
# 4. REMOTE DESKTOP (RDP) HARDENING
# ---------------------------------------------------------------------
Section "4. Remote Desktop (RDP) Hardening"

$ts       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tsPol    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$rdp      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'

if ($RDPRequired) {
    if (Confirm-Prompt "Configure required Remote Desktop (Enable RDP, NLA, SSL, encryption, and Firewall rules)?") {
        Set-RegProperty $ts 'fDenyTSConnections' 0
        Set-RegProperty $tsPol 'fDenyTSConnections' 0
        Set-RegProperty $ts 'fAllowToGetHelp' 0
        Set-RegProperty $tsPol 'fAllowToGetHelp' 0
        Set-RegProperty $tsPol 'fAllowUnsolicited' 0
        Set-RegProperty $tsPol 'fEncryptRPCTraffic' 1
        Set-RegProperty $tsPol 'MinEncryptionLevel' 3
        Set-RegProperty $tsPol 'fPromptForPassword' 1
        Set-RegProperty $tsPol 'fDisableCdm' 1
        Set-RegProperty $tsPol 'DisablePasswordSaving' 1
        Set-RegProperty $tsPol 'DeleteTempDirsOnExit' 1
        Set-RegProperty $tsPol 'PerSessionTempDir' 1
        Set-RegProperty $rdp 'UserAuthentication' 1
        Set-RegProperty $rdp 'SecurityLayer' 2
        Set-RegProperty $rdp 'MinEncryptionLevel' 3
        Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Info "Remote Desktop enabled with NLA, TLS/SSL, High Encryption, Drive Redirection disabled, and firewall rules"
    }
} else {
    if (Confirm-Prompt "Disable Remote Desktop (RDP) and Remote Assistance?") {
        Set-RegProperty $ts 'fDenyTSConnections' 1
        Set-RegProperty $tsPol 'fDenyTSConnections' 1
        Set-RegProperty $ts 'fAllowToGetHelp' 0
        Set-RegProperty $tsPol 'fAllowToGetHelp' 0
        Set-RegProperty $tsPol 'fAllowUnsolicited' 0
        Set-RegProperty $tsPol 'DisablePasswordSaving' 1
        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Disable-NetFirewallRule -DisplayGroup 'Remote Assistance' -ErrorAction SilentlyContinue
        Info "Remote Desktop and Remote Assistance disabled"
    }
}

# ---------------------------------------------------------------------
# 5. WINDOWS DEFENDER & FIREWALL (WITH CCS CLIENT EXCLUSION)
# ---------------------------------------------------------------------
Section "5. Windows Defender & Firewall Settings"

if (Confirm-Prompt "Enable Windows Defender Real-Time Protection, Clean Suspicious Exclusions, and Harden Firewall on all profiles?") {
    # Remove policies that disable Windows Defender
    $defPolRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($dp in @(
        @{Path=$defPolRoot; Name='DisableAntiSpyware'},
        @{Path=$defPolRoot; Name='DisableAntiVirus'},
        @{Path=$defPolRoot; Name='DisableRoutinelyTakingAction'},
        @{Path=$defPolRoot; Name='DisablePrivacyMode'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableRealtimeMonitoring'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableBehaviorMonitoring'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableOnAccessProtection'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableIOAVProtection'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableScriptScanning'},
        @{Path="$defPolRoot\Real-Time Protection"; Name='DisableScanOnRealtimeEnable'},
        @{Path="$defPolRoot\Spynet"; Name='DisableBlockAtFirstSight'}
    )) {
        Remove-ItemProperty -Path $dp.Path -Name $dp.Name -ErrorAction SilentlyContinue | Out-Null
    }
    Info "Cleared Defender-disable Group Policy overrides"

    # Audit and remove malicious/broad Defender exclusions while protecting CCS Client
    $ccsPaths = @('C:\CyberPatriot', 'C:\CCS', "$env:ProgramFiles\CyberPatriot", "${env:ProgramFiles(x86)}\CyberPatriot")
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        $curPref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($curPref) {
            foreach ($ep in @($curPref.ExclusionPath)) {
                if (-not $ep) { continue }
                if ($ep -match '(?i)CyberPatriot|\\CCS($|\\)') { continue }
                if ($ep -match '(?i)^[A-Z]:\\?$|\\Users|\\Temp|\\AppData|\\ProgramData|\\Downloads|\\Desktop') {
                    Remove-MpPreference -ExclusionPath $ep -ErrorAction SilentlyContinue
                    Info "Removed suspicious Defender exclusion path: $ep"
                }
            }
            foreach ($ee in @($curPref.ExclusionExtension)) {
                if ($ee -and $ee -match '(?i)^\.?(\*|exe|bat|cmd|ps1|vbs|js|hta|dll|scr|pif)$') {
                    Remove-MpPreference -ExclusionExtension $ee -ErrorAction SilentlyContinue
                    Info "Removed dangerous Defender exclusion extension: $ee"
                }
            }
            foreach ($eproc in @($curPref.ExclusionProcess)) {
                if ($eproc -and $eproc -notmatch '(?i)ccsclient') {
                    if ($eproc -match '(?i)powershell|cmd\.exe|wscript|cscript|mshta|\bnc\.exe|ncat|netcat|mimikatz|python') {
                        Remove-MpPreference -ExclusionProcess $eproc -ErrorAction SilentlyContinue
                        Info "Removed dangerous Defender exclusion process: $eproc"
                    }
                }
            }
        }
        foreach ($pk in 'Paths', 'Extensions', 'Processes') {
            $polEx = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$pk"
            if (Test-Path $polEx) {
                $pv = Get-ItemProperty $polEx -ErrorAction SilentlyContinue
                foreach ($prop in @($pv.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Name -notmatch '(?i)CyberPatriot|\\CCS|ccs' })) {
                    Remove-ItemProperty -Path $polEx -Name $prop.Name -ErrorAction SilentlyContinue
                    Info "Removed policy-based Defender exclusion ($pk): $($prop.Name)"
                }
            }
        }
    }
    $defLocal = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    if ((Test-Path $defLocal) -and $null -ne (Get-ItemProperty $defLocal -ErrorAction SilentlyContinue).DisableAntiSpyware -and (Get-ItemProperty $defLocal).DisableAntiSpyware -ne 0) {
        Set-ItemProperty -Path $defLocal -Name 'DisableAntiSpyware' -Value 0 -ErrorAction SilentlyContinue
        Info "Cleared DisableAntiSpyware in local Defender registry key"
    }

    # Protect CyberPatriot CCS Client from false-positive AV quarantine
    foreach ($cp in $ccsPaths) {
        if (Test-Path $cp) {
            if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
                Add-MpPreference -ExclusionPath $cp -ErrorAction SilentlyContinue
            }
            Info "Added Defender exclusion path for CCS Client: $cp"
        }
    }
    if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
        Add-MpPreference -ExclusionProcess 'ccsclient.exe' -ErrorAction SilentlyContinue
    }

    if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
        $mpCmdParams = (Get-Command Set-MpPreference).Parameters
        $mpParams = @{
            DisableRealtimeMonitoring   = $false
            DisableBehaviorMonitoring   = $false
            DisableIOAVProtection       = $false
            DisableScriptScanning       = $false
            DisableArchiveScanning      = $false
            DisableIntrusionPreventionSystem = $false
            SubmitSamplesConsent        = 1
        }
        if ($mpCmdParams.ContainsKey('PUAProtection')) { $mpParams['PUAProtection'] = 'Enabled' }
        if ($mpCmdParams.ContainsKey('EnableNetworkProtection')) { $mpParams['EnableNetworkProtection'] = 'Enabled' }
        if ($mpCmdParams.ContainsKey('MAPSReporting')) { $mpParams['MAPSReporting'] = 'Advanced' }
        Set-MpPreference @mpParams -ErrorAction SilentlyContinue
        if ($mpCmdParams.ContainsKey('AttackSurfaceReductionRules_Ids')) {
            $asrIds = @(
                'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550',
                'D4F940AB-401B-4EFC-AADC-AD5F3C50688A',
                '3B576869-A4EC-4529-8536-B80A7769E899',
                '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84',
                'D3E037E1-3EB8-44C8-A917-57927947596D',
                '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC',
                '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2',
                '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C',
                'E6DB77E5-3DF2-4CF1-B95A-636979351E5B',
                'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4',
                '56A863A9-875E-4185-98A7-B882C64B5CE5',
                'D1E49AAC-8F56-4280-B9BA-993A6D77406C',
                '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'
            )
            $asrActions = @('Enabled') * $asrIds.Count
            try { Set-MpPreference -AttackSurfaceReductionRules_Ids $asrIds -AttackSurfaceReductionRules_Actions $asrActions -ErrorAction SilentlyContinue } catch {}
        }
        Info "Enabled full Microsoft Defender protections (Realtime, Behavior, IOAV, Script, Archive, PUA, Network, MAPS, ASR)"
    }
    foreach ($defSvc in @('WinDefend','WdNisSvc','SecurityHealthService')) {
        if (Get-Service -Name $defSvc -ErrorAction SilentlyContinue) {
            Set-Service -Name $defSvc -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $defSvc -ErrorAction SilentlyContinue
            Info "Ensured Defender service $defSvc is Automatic"
        }
    }
    # Signature updates are handled once in section 12, where they have a timeout and can be skipped.
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes 16384 -LogFileName '%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log' -NotifyOnListen False -ErrorAction SilentlyContinue
    Set-Service mpssvc -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service mpssvc -ErrorAction SilentlyContinue

    $keepIIS  = $IISRequired -or ('W3SVC' -in $KeepServices)
    $keepFTP  = $FTPRequired -or ('FTPSVC' -in $KeepServices) -or ('MSFTPSVC' -in $KeepServices)
    $keepDNS  = $IsDomainController -or ('DNS' -in $KeepServices)
    $keepDHCP = 'DHCPServer' -in $KeepServices
    $keepSSH  = $OpenSSHRequired
    $keepWinRM = ('WinRM' -in $KeepServices) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5985' -Protocol 6) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5986' -Protocol 6)

    if ($keepIIS) {
        Enable-NetFirewallRule -DisplayGroup 'World Wide Web Services' -ErrorAction SilentlyContinue
        Info "Enabled firewall rules for World Wide Web Services (IIS)"
    }
    if ($SMBSharingRequired) {
        Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue
        Enable-NetFirewallRule -DisplayName 'File and Printer Sharing (SMB-In)' -ErrorAction SilentlyContinue
        Info "Enabled firewall rule for File and Printer Sharing (SMB-In)"
    }
    if ($keepFTP) {
        Enable-NetFirewallRule -DisplayGroup 'FTP Server' -ErrorAction SilentlyContinue
        Info "Enabled firewall rules for FTP Server"
    }
    if ($keepDNS) {
        Enable-NetFirewallRule -DisplayGroup 'DNS Service' -ErrorAction SilentlyContinue
        Info "Enabled firewall rules for DNS Service"
    }
    if ($keepDHCP) {
        Enable-NetFirewallRule -DisplayGroup 'DHCP Server' -ErrorAction SilentlyContinue
        Info "Enabled firewall rules for DHCP Server"
    }
    if ($keepSSH) {
        Enable-NetFirewallRule -DisplayGroup 'OpenSSH Server' -ErrorAction SilentlyContinue
        Info "Preserved firewall rules for OpenSSH Server"
    }
    foreach ($ap in $AllowedPorts) { Add-PortAllowRule $ap }

    $riskyGroups = @(
        'Remote Assistance', 'Remote Event Log Management', 'Remote Event Monitor', 'Remote Scheduled Tasks Management',
        'Remote Service Management', 'Remote Volume Management', 'Windows Remote Management', 'Windows Management Instrumentation (WMI)',
        'Routing and Remote Access', 'Secure Socket Tunneling Protocol', 'Network Discovery', 'Performance Logs and Alerts',
        'Windows Firewall Remote Management', 'Telnet Server', 'Wi-Fi Direct Network Discovery', 'Wireless Portable Devices',
        'Cast to Device functionality', 'mDNS', 'AllJoyn Router', 'Connected Devices Platform', 'DIAL protocol server',
        'Proximity sharing', 'Windows Peer to Peer Collaboration Foundation', 'Delivery Optimization', 'iSCSI Service',
        'TPM Virtual Smart Card Management', 'COM+ Network Access', 'COM+ Remote Administration'
    )
    foreach ($rg in $riskyGroups) {
        if ($rg -eq 'Windows Remote Management' -and $keepWinRM) { continue }
        $grpRules = @(Get-NetFirewallRule -DisplayGroup $rg -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Direction)" -eq 'Inbound' })
        if ($grpRules.Count -gt 0) {
            $grpRules | Disable-NetFirewallRule -ErrorAction SilentlyContinue
            Info "Disabled $($grpRules.Count) inbound firewall rule(s) in group '$rg'"
        }
    }

    # Prune non-required inbound rules
    Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | ForEach-Object {
        $rule = $_
        $dName = $rule.DisplayName
        $dGroup = $rule.DisplayGroup

        if ($RDPRequired -and ($dGroup -match 'Remote Desktop' -or $dName -match 'Remote Desktop')) { return }
        if ($keepIIS -and ($dGroup -match 'World Wide Web Services' -or $dName -match 'World Wide Web|IIS|HTTP')) { return }
        if ($keepFTP -and ($dGroup -match 'FTP' -or $dName -match 'FTP')) { return }
        if ($SMBSharingRequired -and ($dGroup -match 'File and Printer Sharing' -or $dName -match 'File and Printer Sharing|SMB')) { return }
        if ($keepDNS -and ($dGroup -match 'DNS Service|Kerberos' -or $dName -match 'DNS|Kerberos|LDAP')) { return }
        if ($keepDHCP -and ($dGroup -match 'DHCP' -or $dName -match 'DHCP')) { return }
        if ($keepSSH -and ($dGroup -match 'OpenSSH' -or $dName -match 'OpenSSH|SSH')) { return }
        if ($keepWinRM -and ($dGroup -match 'Windows Remote Management' -or $dName -match 'Windows Remote Management|WinRM')) { return }
        if ($IsDomainController -and ($dGroup -match 'Active Directory Domain Services' -or $dName -match 'Active Directory')) { return }

        if ($AllowedPorts.Count -gt 0) {
            $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
            if ($portFilter) {
                $locPorts = @($portFilter.LocalPort)
                $allPortsAllowed = ($locPorts.Count -gt 0)
                foreach ($localPort in $locPorts) {
                    if (-not (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort ([string]$localPort) -Protocol $portFilter.Protocol)) { $allPortsAllowed = $false; break }
                }
                if ($allPortsAllowed) { return }
            }
        }

        if ($dName -match 'Microsoft Edge|Search|MSN|Money|Sports|News|Weather|Photos|Xbox|Cortana|Skype|Remote Assistance|Telnet|TFTP|VNC|TeamViewer|AnyDesk|Netcat|Ncat|Wireshark|Nmap|mDNS|SSDP|UPnP|BitTorrent|uTorrent|qBittorrent') {
            Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
            Info "Disabled unauthorized inbound firewall rule: $dName"
            return
        }
        if (-not $keepWinRM -and ($dGroup -match 'Windows Remote Management' -or $dName -match 'Windows Remote Management')) {
            Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
            Info "Disabled WinRM inbound firewall rule: $dName"
            return
        }
        if (-not $SMBSharingRequired -and ($dGroup -match 'File and Printer Sharing' -or $dName -match 'File and Printer Sharing')) {
            Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
            Info "Disabled SMB/File Sharing inbound firewall rule: $dName"
            return
        }
        if (-not $keepFTP -and ($dGroup -match 'FTP Server' -or $dName -match '\bFTP\b')) {
            Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
            Info "Disabled FTP inbound firewall rule: $dName"
            return
        }

        $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
        if ($appFilter -and $appFilter.Program) {
            if ($appFilter.Program -match '(?i)C:\\Users|\\AppData\\|\\Temp\\|\bnc\.exe|ncat\.exe|netcat|powershell\.exe|cmd\.exe|wscript\.exe|cscript\.exe|mshta\.exe') {
                if ($appFilter.Program -notmatch 'CyberPatriot|CCS') {
                    Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
                    Info "Disabled suspicious inbound firewall rule '$dName' ($($appFilter.Program))"
                    return
                }
            }
        }

        if ($rule.PolicyStoreSourceType -eq 'Local' -and $rule.Action -eq 'Allow' -and $dGroup -notmatch 'Core Networking') {
            $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
            if ($pf -and $pf.LocalPort -eq 'Any' -and $pf.Protocol -eq 'Any') {
                Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
                Info "Disabled overly permissive local Any/Any inbound firewall rule: $dName"
            }
        }
    }

    # Refresh explicit inbound port-block rules for common high-risk ports not required by README
    Get-NetFirewallRule -DisplayName 'CP-Block-*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -ne 'CP-Block-UPnP-1900' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    $portBlocks = @(
        @{Name='CP-Block-Telnet-23'; Proto='TCP'; Port='23'; Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '23' -Protocol 6)},
        @{Name='CP-Block-TFTP-69'; Proto='UDP'; Port='69'; Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '69' -Protocol 17)},
        @{Name='CP-Block-Finger-79'; Proto='TCP'; Port='79'; Skip=(Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '79' -Protocol 6)},
        @{Name='CP-Block-SNMP-161-162'; Proto='UDP'; Port='161-162'; Skip=(('SNMP' -in $KeepServices) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '161' -Protocol 17) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '162' -Protocol 17))},
        @{Name='CP-Block-NetBIOS-UDP-137-138'; Proto='UDP'; Port='137-138'; Skip=($SMBSharingRequired -or $IsDomainController -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '137' -Protocol 17) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '138' -Protocol 17))},
        @{Name='CP-Block-NetBIOS-TCP-139'; Proto='TCP'; Port='139'; Skip=($SMBSharingRequired -or $IsDomainController -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '139' -Protocol 6))},
        @{Name='CP-Block-SMB-445'; Proto='TCP'; Port='445'; Skip=($SMBSharingRequired -or $IsDomainController -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '445' -Protocol 6))},
        @{Name='CP-Block-RDP-3389'; Proto='TCP'; Port='3389'; Skip=($RDPRequired -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '3389' -Protocol 6))},
        @{Name='CP-Block-WinRM-5985-5986'; Proto='TCP'; Port='5985-5986'; Skip=($keepWinRM)},
        @{Name='CP-Block-VNC-5900-5902'; Proto='TCP'; Port='5900-5902'; Skip=((Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5900' -Protocol 6) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5901' -Protocol 6) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '5902' -Protocol 6))},
        @{Name='CP-Block-Backdoor-4444-31337'; Proto='TCP'; Port='4444,31337'; Skip=((Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '4444' -Protocol 6) -or (Test-AllowedPortFilter -AllowedSpecs $AllowedPorts -LocalPort '31337' -Protocol 6))}
    )
    foreach ($pb in $portBlocks) {
        if (-not $pb.Skip) {
            netsh advfirewall firewall add rule name="$($pb.Name)" dir=in action=block protocol=$($pb.Proto) localport=$($pb.Port) 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { Info "Added explicit inbound firewall block: $($pb.Name) ($($pb.Proto)/$($pb.Port))" }
        }
    }

    # Disable suspicious outbound allow rules pointing to user/temp paths or backdoors
    Get-NetFirewallRule -Direction Outbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | ForEach-Object {
        $rule = $_
        $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
        if ($appFilter -and $appFilter.Program) {
            if ($appFilter.Program -match '(?i)C:\\Users|\\AppData\\|\\Temp\\|\bnc\.exe|ncat\.exe|netcat' -and $appFilter.Program -notmatch 'CyberPatriot|CCS|Chrome|Firefox|Edge') {
                Disable-NetFirewallRule -InputObject $rule -ErrorAction SilentlyContinue
                Info "Disabled suspicious outbound firewall rule '$($rule.DisplayName)' ($($appFilter.Program))"
            }
        }
    }

    Info "Windows Defender and Firewall configured with logging and pruned unauthorized rules"
}

# ---------------------------------------------------------------------
# 6. NETWORK ADAPTER BINDINGS HARDENING
# ---------------------------------------------------------------------
Section "6. Network Adapter Bindings Hardening"

if (Confirm-Prompt "Disable insecure network adapter component bindings?") {
    $badBindings = @('ms_lltdio', 'ms_rspndr', 'ms_lldp', 'ms_implat', 'ms_pacer')
    if (-not $SMBSharingRequired) { $badBindings += @('ms_server', 'ms_msclient') }
    if ($DisableIPv6 -and -not $IsDomainController) { $badBindings += 'ms_tcpip6' }
    foreach ($b in @(Get-NetAdapterBinding -ErrorAction SilentlyContinue | Where-Object { $_.ComponentID -in $badBindings -and $_.Enabled })) {
        Disable-NetAdapterBinding -Name $b.Name -ComponentID $b.ComponentID -ErrorAction SilentlyContinue
        Info "Disabled adapter binding $($b.ComponentID) on $($b.Name)"
    }
    Info "Adapter bindings hardened (SMB Sharing Kept: $SMBSharingRequired; IPv6 disabled: $($DisableIPv6 -and -not $IsDomainController))"
}

# ---------------------------------------------------------------------
# 7. PERSISTENCE SWEEP (IFEO, WMI, Tasks, Run Keys, Startup Folders, Services, Hosts)
# ---------------------------------------------------------------------
Section "7. Persistence Sweep (IFEO, WMI, Scheduled Tasks, Run Keys, Startup Folders, Services, Hosts)"

if (Confirm-Prompt "Sweep IFEO debugger hijacks, Winlogon/AppInit/LSA, Accessibility backdoors, WMI, Scheduled Tasks, Run keys, Startup folders, Services, and Hosts file?") {
    $accessBinaries = @('sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe','displayswitch.exe','atbroker.exe','taskmgr.exe')
    foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {
            $childName = $_.PSChildName
            $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger
            if ($d -and ($childName -in $accessBinaries -or $d -match '(?i)cmd\.exe|powershell|pwsh|\bnc\.exe|ncat|netcat|wscript|cscript|mshta|rundll32|regsvr32|python|\\Users\\|\\Temp\\|AppData')) {
                Remove-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue
                Info "Cleaned IFEO debugger hijack on $childName ($d)"
            }
        }
        $silentExitBase = $base -replace 'Image File Execution Options$', 'SilentProcessExit'
        Get-ChildItem $silentExitBase -ErrorAction SilentlyContinue | ForEach-Object {
            $mp = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess
            if ($mp) {
                Remove-ItemProperty $_.PSPath -Name MonitorProcess -ErrorAction SilentlyContinue
                Info "Removed SilentProcessExit MonitorProcess hijack on $($_.PSChildName) ($mp)"
            }
        }
    }

    # Check System32 Accessibility binaries for Sticky-Keys / Utilman file replacement (hash + signature) & auto-restore
    $cmdHash = (Get-FileHash -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    foreach ($ab in @('sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe','displayswitch.exe','atbroker.exe')) {
        $abPath = Join-Path "$env:SystemRoot\System32" $ab
        if (Test-Path -LiteralPath $abPath) {
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($abPath)
                $hh = (Get-FileHash -LiteralPath $abPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                $sig = Get-AuthenticodeSignature -LiteralPath $abPath -ErrorAction SilentlyContinue
                $isCmdCopy = ($cmdHash -and $hh -eq $cmdHash) -or ($vi.OriginalFilename -and $vi.OriginalFilename -match '(?i)cmd\.exe|powershell|pwsh|wscript|cscript')
                if ($isCmdCopy -or ($sig -and "$($sig.Status)" -ne 'Valid')) {
                    Warn "CRITICAL BACKDOOR DETECTED: $abPath looks replaced/unsigned (cmdCopy=$isCmdCopy, sig=$($sig.Status)). Running SFC restore..."
                    & sfc.exe /scanfile="$abPath" 2>&1 | Out-Null
                }
            } catch {}
        }
    }

    # Winlogon Shell / Userinit / Taskman / AppInit_DLLs / AppCertDLLs / Netsh persistence check
    $wlPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $wlProps = Get-ItemProperty $wlPath -ErrorAction SilentlyContinue
    $installType = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).InstallationType
    if ($wlProps) {
        if ($wlProps.Shell -and $wlProps.Shell.Trim() -ne 'explorer.exe' -and $installType -ne 'Server Core') {
            Warn "Winlogon Shell was hijacked ('$($wlProps.Shell)') -> resetting to 'explorer.exe'"
            Set-RegProperty $wlPath 'Shell' 'explorer.exe' 'String'
        }
        if ($wlProps.Userinit -and $wlProps.Userinit -notmatch '^(?i)(C:\\Windows\\system32\\)?userinit\.exe,?$') {
            Warn "Winlogon Userinit was hijacked ('$($wlProps.Userinit)') -> resetting to '$env:SystemRoot\system32\userinit.exe,'"
            Set-RegProperty $wlPath 'Userinit' "$env:SystemRoot\system32\userinit.exe," 'String'
        }
        foreach ($extraWl in @('Taskman','AppSetup')) {
            if ($wlProps.$extraWl) {
                Remove-ItemProperty -Path $wlPath -Name $extraWl -ErrorAction SilentlyContinue
                Info "Removed suspicious Winlogon $extraWl value ($($wlProps.$extraWl))"
            }
        }
    }
    foreach ($appInitPath in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        if (Test-Path $appInitPath) {
            Set-RegProperty $appInitPath 'LoadAppInit_DLLs' 0
            Set-RegProperty $appInitPath 'AppInit_DLLs' '' 'String'
        }
    }
    $appCertKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDLLs'
    if (Test-Path $appCertKey) {
        $acProps = Get-ItemProperty $appCertKey -ErrorAction SilentlyContinue
        foreach ($p in $acProps.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            Remove-ItemProperty -Path $appCertKey -Name $p.Name -ErrorAction SilentlyContinue
            Info "Removed AppCertDLLs persistence entry '$($p.Name)' ($($p.Value))"
        }
    }
    $netshKey = 'HKLM:\SOFTWARE\Microsoft\Netsh'
    if (Test-Path $netshKey) {
        $nsProps = Get-ItemProperty $netshKey -ErrorAction SilentlyContinue
        foreach ($p in $nsProps.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            if ($p.Value -match '(?i)\\Users\\|\\Temp\\|\\AppData\\') {
                Remove-ItemProperty -Path $netshKey -Name $p.Name -ErrorAction SilentlyContinue
                Info "Removed suspicious Netsh Helper DLL '$($p.Name)' ($($p.Value))"
            }
        }
    }
    $lsaPackages = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    if ($lsaPackages) {
        foreach ($pkgProp in @('Notification Packages','Security Packages','Authentication Packages')) {
            $vals = @($lsaPackages.$pkgProp | Where-Object { $_ -and $_ -notmatch '^(scecli|rassfm|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|""|"")$' })
            if ($vals.Count -gt 0) {
                Warn "Non-standard LSA $pkgProp found (inspect manually): $($vals -join ', ')"
            }
        }
    }

    # Audit PowerShell profiles for persistence
    $psProfiles = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\*profile*.ps1") + @(Get-ChildItem "$env:SystemDrive\Users\*\Documents\WindowsPowerShell\*profile*.ps1" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    foreach ($pf in $psProfiles) {
        Get-Item $pf -ErrorAction SilentlyContinue | ForEach-Object {
            Warn "PowerShell profile persistence candidate found (inspect/remove if unauthorized): $($_.FullName)"
        }
    }

    foreach ($cls in '__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding') {
        Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue | ForEach-Object {
            $obj = $_
            if ($cls -eq '__FilterToConsumerBinding') {
                $refs = "$($obj.Filter) $($obj.Consumer)"
                if ($refs -match 'SCM Event Log') { return }
                Remove-CimInstance -InputObject $obj -ErrorAction SilentlyContinue
                Info "Removed WMI subscription binding: $refs"
            } else {
                if ($obj.Name -notmatch '^SCM Event Log') {
                    Remove-CimInstance -InputObject $obj -ErrorAction SilentlyContinue
                    Info "Removed WMI subscription $($obj.Name)"
                }
            }
        }
    }

    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '\\Microsoft\\' -and $_.TaskName -notmatch 'CCS|CyberPatriot|Engine|GoogleUpdate|MicrosoftEdgeUpdate|Optimize Start Menu|User_Feed|VMware|VBox' -and $_.TaskPath -notmatch 'CCS|CyberPatriot' } | ForEach-Object {
        $task = $_
        if ($script:FAST_MODE -or (Confirm-Timed "Unregister non-Microsoft Scheduled Task '$($task.TaskName)'?")) {
            try {
                $tbDir = Join-Path $script:RollbackDir 'tasks'
                New-Item -Path $tbDir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
                Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-File (Join-Path $tbDir (($task.TaskName -replace '[^A-Za-z0-9_.-]', '_') + '.xml')) -Encoding unicode
            } catch {}
            $actionText = (@($task.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
            Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction SilentlyContinue
            Info "Unregistered task $($task.TaskName) (action: $actionText)"
        }
    }
    # Also inspect/disable obvious backdoor tasks placed inside \Microsoft\
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -match '\\Microsoft\\' } | ForEach-Object {
        $t = $_
        foreach ($act in $t.Actions) {
            $cmdLine = "$($act.Execute) $($act.Arguments)"
            if ($cmdLine -match '(?i)\\Temp\\|\\AppData\\|\bnc\.exe|ncat|netcat|mimikatz|[A-Za-z0-9+/=]{80,}') {
                Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
                Info "Disabled suspicious Microsoft-path Scheduled Task: $($t.TaskPath)$($t.TaskName) -> $cmdLine"
            } elseif ($cmdLine -match '(?i)\\Users\\') {
                Warn "Suspicious Microsoft-path Scheduled Task detected: $($t.TaskPath)$($t.TaskName) -> $cmdLine"
            }
        }
    }

    # Clear unauthorized BITS transfer jobs (common persistence/exfil mechanism)
    if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) {
        Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
            $b = $_
            if ($b.DisplayName -notmatch '(?i)Windows Update|Microsoft|CCleaner|Edge|Chrome|Defender') {
                Remove-BitsTransfer -BitsJob $b -ErrorAction SilentlyContinue
                Info "Removed suspicious BITS transfer job: $($b.DisplayName)"
            }
        }
    }

    # Check for rogue localhost / hijack HTTP proxies breaking Windows Update or sniffing traffic
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $inetProps = Get-ItemProperty $inetKey -ErrorAction SilentlyContinue
    if ($inetProps -and $inetProps.ProxyEnable -eq 1 -and $inetProps.ProxyServer -match '^(127\.0\.0\.1|localhost):') {
        Set-RegProperty $inetKey 'ProxyEnable' 0
        Warn "Disabled suspicious localhost proxy hijack ($($inetProps.ProxyServer)) in Internet Settings"
    }

    # Audit LocalMachine Root Certificate Store for MITM/attacker root CAs
    if (Test-Path 'Cert:\LocalMachine\Root') {
        $badCerts = @(Get-ChildItem 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object {
            $_.Subject -match '(?i)Fiddler|PortSwigger|Burp|mitmproxy|Charles|Superfish|DO_NOT_TRUST|CyberPatriot-Evil'
        })
        if ($badCerts.Count -gt 0) {
            $certLog = "C:\CP-Notes\SuspiciousCerts.txt"
            $badCerts | Select-Object Subject,Thumbprint,NotAfter | Out-File $certLog -Encoding UTF8 -Force
            Warn "Suspicious Root CA certificates detected! Review $certLog immediately."
        }
    }

    $startupPaths = @(
        "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    Get-ChildItem $startupPaths -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' -and $_.Name -notmatch 'CCS|CyberPatriot' } | ForEach-Object {
        Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
        Info "Deleted startup item: $($_.FullName)"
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
    # Also include all loaded user SID hives under HKEY_USERS
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' -and $_.PSChildName -match '^S-1-5-21-' } | ForEach-Object {
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($rk in ($runKeys | Select-Object -Unique)) {
        $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
        if ($props) {
            foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
                if ($p.Value -match '(?i)\\Users\\|\\Temp\\|AppData|\.vbs|\.bat|\.ps1|\.hta|cmd\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|\bnc\.exe|ncat|netcat|python' -and $p.Value -notmatch 'CCS|CyberPatriot|OneDrive') {
                    Remove-ItemProperty -Path $rk -Name $p.Name -ErrorAction SilentlyContinue
                    Info "Removed suspicious startup run entry '$($p.Name)' from $rk"
                }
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
                if ("$($pp.Value)" -match '(?i)\\Users\\|\\Temp\\|AppData|\.vbs|\.bat|\.ps1|\.hta|cmd\.exe|powershell|pwsh|wscript|cscript|mshta|\bnc\.exe|ncat|netcat' -and "$($pp.Value)" -notmatch 'CCS|CyberPatriot|OneDrive') {
                    Remove-ItemProperty -LiteralPath $kp -Name $pp.Name -ErrorAction SilentlyContinue
                    Info "Removed run entry '$($pp.Name)' from offline profile $hiveName"
                }
            }
        }
    }

    $VMServices = @('xenagent','xensvc','prl_tools','prl_tools_service','spice-agent','vdservice','VSS','swprv','VMTools','VGAuthService','VBoxService','vmicvss','vmicguestinterface','vmicheartbeat','vmicshutdown','vmictimesync','vmicvmsession','vmicrdv','vmickvpexchange','vmms','vmcompute','vm3dservice','vmware-vmci','qemu-ga','QEMU-GA','spice-vdagent','CCSClient')
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '(?i)\\Users\\|\\Temp\\|AppData|\bnc\.exe|ncat|netcat|mimikatz|tftpd|cmd\.exe\s+/c|powershell|pwsh|mshta|wscript' } | ForEach-Object {
        if ($_.Name -notin $KeepServices -and $_.Name -notin $VMServices -and $_.Name -notmatch 'CCS|CyberPatriot') {
            Set-Service -Name $_.Name -StartupType Disabled -ErrorAction SilentlyContinue
            Stop-Service -Name $_.Name -Force -NoWait -ErrorAction SilentlyContinue
            Info "Disabled service with suspicious image path: $($_.Name) ($($_.PathName))"
        }
    }

    # Fix unquoted service paths containing spaces outside quotes (CVE / CIS privilege escalation fix)
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
        $p = $_.PathName
        if ($p -and $p -notmatch '^\s*"' -and $p -notmatch '(?i)^\\SystemRoot\\|^C:\\Windows\\system32\\') {
            if ($p -match '^(?i)([A-Z]:\\[^"]*\s[^"]*\.exe)(\s+.*)?$') {
                $exePart = $Matches[1].Trim()
                $argPart = if ($Matches[2]) { $Matches[2] } else { '' }
                if (Test-Path -LiteralPath $exePart -ErrorAction SilentlyContinue) {
                    $newPath = "`"$exePart`"$argPart"
                    $svcReg = "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)"
                    if (Test-Path $svcReg) {
                        Set-RegProperty $svcReg 'ImagePath' $newPath 'ExpandString'
                        Info "Quoted unquoted service path for $($_.Name)"
                    }
                }
            }
        }
    }

    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        try { Copy-Item -Path $hostsPath -Destination "C:\CP-Notes\hosts.bak" -Force -ErrorAction SilentlyContinue } catch {}
        $hostsContent = Get-Content $hostsPath -ErrorAction SilentlyContinue
        $cleanHosts = $hostsContent | Where-Object { $_ -match '^\s*#' -or $_ -match '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' -or [string]::IsNullOrWhiteSpace($_) }
        $cleanHosts | Set-Content $hostsPath -Force -ErrorAction SilentlyContinue
        Info "Backed up and cleaned hosts file to localhost defaults"
    }
    if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } else {
        ipconfig /flushdns 2>$null | Out-Null
    }

    # Audit LSA Packages, OpenSSH authorized_keys, Netsh PortProxy & WinHTTP Proxy
    $lsaPackagesCheck = @()
    $knownLsa = @('msv1_0','wdigest','tspkg','pku2u','cloudap','negoexts','kerberos','schannel','scecli','rassfm','""','')
    foreach ($lsaVal in @('Authentication Packages','Notification Packages','Security Packages')) {
        $vals = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name $lsaVal -ErrorAction SilentlyContinue).$lsaVal
        foreach ($v in @($vals)) {
            if ($v -and $v.Trim() -notin $knownLsa) { $lsaPackagesCheck += "$lsaVal = $v" }
        }
    }
    if ($lsaPackagesCheck.Count -gt 0) {
        $lsaPackagesCheck | Set-Content 'C:\CP-Notes\SuspiciousLSA.txt' -Encoding UTF8 -Force
        Warn "Non-standard LSA packages found (review C:\CP-Notes\SuspiciousLSA.txt): $($lsaPackagesCheck -join '; ')"
    }

    foreach ($sshKeyFile in @(Get-ChildItem "$env:SystemDrive\Users\*\.ssh\authorized_keys", "$env:ProgramData\ssh\administrators_authorized_keys" -Force -ErrorAction SilentlyContinue)) {
        if (-not $OpenSSHRequired) {
            Remove-FileLogged $sshKeyFile.FullName 'Unauthorized SSH key (SSH not required)' | Out-Null
        } else {
            Warn "OpenSSH key file found: $($sshKeyFile.FullName) -- verify against README"
        }
    }

    $ppOut = (& netsh.exe interface portproxy show all 2>&1 | Out-String)
    if ($ppOut -match '\d+\.\d+\.\d+\.\d+') {
        Warn "Netsh portproxy listener detected; resetting portproxy rules!"
        & netsh.exe interface portproxy reset 2>&1 | Out-Null
    }
    $whProxy = (& netsh.exe winhttp show proxy 2>&1 | Out-String)
    if ($whProxy -match '127\.0\.0\.1|localhost') {
        & netsh.exe winhttp reset proxy 2>&1 | Out-Null
        Info "Reset suspicious WinHTTP localhost proxy"
    }
}

# ---------------------------------------------------------------------
# 8. SERVER ROLES HARDENING (DNS, DHCP, IIS, BROWSERS, BUSINESS APPS) & UPDATES
# ---------------------------------------------------------------------
Section "8. Server Roles, Features, Browsers, Software Updates & Services Hardening"

if (Confirm-Prompt "Configure automatic Windows Updates, Browser Policies (Edge/Chrome/Firefox), and Business App Updates?") {
    # Remove rogue WSUS / Windows Update block policies
    foreach ($wuKey in @(
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='DisableWindowsUpdateAccess'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='DoNotConnectToWindowsUpdateInternetLocations'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='WUServer'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Name='WUStatusServer'},
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name='UseWUServer'}
    )) {
        Remove-ItemProperty -Path $wuKey.Path -Name $wuKey.Name -ErrorAction SilentlyContinue | Out-Null
    }
    Info "Cleared Windows Update block/rogue WSUS policies"

    # Make sure the Windows Update stack can actually run when UsoClient is invoked.
    foreach ($wuSvc in @('wuauserv','bits','cryptsvc','UsoSvc')) {
        $svc = Get-Service -Name $wuSvc -ErrorAction SilentlyContinue
        if ($svc) {
            try {
                Set-Service -Name $wuSvc -StartupType Manual -ErrorAction Stop
                if ((Get-Service -Name $wuSvc).Status -ne 'Running') {
                    Start-Service -Name $wuSvc -ErrorAction SilentlyContinue
                }
                if ((Get-Service -Name $wuSvc).Status -eq 'Running') {
                    Info "Ensured Windows Update dependency service '$wuSvc' is available"
                } else {
                    Warn "Windows Update dependency service '$wuSvc' is not running"
                }
            } catch {
                Warn "Could not configure Windows Update dependency service '$wuSvc': $($_.Exception.Message)"
            }
        }
    }

    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions' 4
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'ScheduledInstallDay' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'ScheduledInstallTime' 3
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'DetectionFrequencyEnabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'DetectionFrequency' 24
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoRebootWithLoggedOnUsers' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AlwaysAutoRebootAtScheduledTime' 0

    # Edge Hardening
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'DefaultPopupsSetting' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'PasswordManagerEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'AutofillAddressEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'AutofillCreditCardEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SyncDisabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'HttpsOnlyMode' 'force_enabled' 'String'

    # Chrome Hardening (keeping JavaScript enabled per CyberPatriot Scoring Report requirement)
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'DefaultPopupsSetting' 2
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'PasswordManagerEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'AutofillAddressEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'AutofillCreditCardEnabled' 0
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SyncDisabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'DefaultBrowserSettingEnabled' 1
    Set-RegProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'HttpsOnlyMode' 'force_enabled' 'String'

    # Firefox Enterprise Policies
    $ff = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
    $ffPrefs = "$ff\Preferences"
    Set-RegProperty $ff 'DontCheckDefaultBrowser' 1
    Set-RegProperty $ff 'OfferToSaveLogins' 0
    Set-RegProperty $ff 'PasswordManagerEnabled' 0
    Set-RegProperty $ff 'DisableTelemetry' 1
    Set-RegProperty $ff 'EnableTrackingProtection' 1
    Set-RegProperty $ff 'HttpsOnlyMode' 'enabled' 'String'
    Set-RegProperty $ffPrefs 'browser.safebrowsing.malware.enabled' 'true' 'String'
    Set-RegProperty $ffPrefs 'browser.safebrowsing.phishing.enabled' 'true' 'String'
    Set-RegProperty $ffPrefs 'dom.disable_open_during_load' 'true' 'String'
    Set-RegProperty $ffPrefs 'privacy.trackingprotection.enabled' 'true' 'String'
    Set-RegProperty $ffPrefs 'privacy.trackingprotection.socialtracking.enabled' 'true' 'String'
    Set-RegProperty $ffPrefs 'dom.security.https_only_mode' 'true' 'String'
    Set-RegProperty $ffPrefs 'browser.download.manager.alertOnEXEOpen' 'true' 'String'
    Set-RegProperty $ffPrefs 'browser.urlbar.suggest.searches' 'false' 'String'

    # Firefox may not honor typed policy-registry values consistently; enforce these preferences in each profile.
    $ffUser = @(
        'user_pref("privacy.donottrackheader.enabled", true);',
        'user_pref("privacy.donottrackheader.value", 1);',
        'user_pref("browser.safebrowsing.malware.enabled", true);',
        'user_pref("browser.safebrowsing.phishing.enabled", true);',
        'user_pref("browser.safebrowsing.downloads.enabled", true);',
        'user_pref("browser.safebrowsing.downloads.remote.block_potentially_unwanted", true);',
        'user_pref("browser.safebrowsing.downloads.remote.block_uncommon", true);',
        'user_pref("dom.security.https_only_mode", true);',
        'user_pref("browser.contentblocking.category", "strict");',
        'user_pref("dom.disable_open_during_load", true);'
    )
    $ffPrefNames = @($ffUser | ForEach-Object { if ($_ -match 'user_pref\("([^"]+)"') { $Matches[1] } })
    foreach ($fp in @(Get-ChildItem "$env:SystemDrive\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*" -Directory -ErrorAction SilentlyContinue)) {
        $uj = Join-Path $fp.FullName 'user.js'
        $existing = @()
        if (Test-Path -LiteralPath $uj) { $existing = @(Get-Content -LiteralPath $uj -ErrorAction SilentlyContinue) }
        $keep = @($existing | Where-Object { $ln = $_; -not ($ffPrefNames | Where-Object { $ln -match ('user_pref\("' + [regex]::Escape($_) + '"') }) })
        try { Set-Content -LiteralPath $uj -Value ($keep + $ffUser) -Encoding ASCII -ErrorAction Stop; Info "Wrote Firefox checklist preferences to $uj" }
        catch { Warn "Could not write $uj : $($_.Exception.Message)" }
    }

    # Business Software Audit & Upgrade
    $installedApps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName }
    $chromeApp     = $installedApps | Where-Object { $_.DisplayName -match 'Google Chrome' } | Select-Object -First 1
    $firefoxApp    = $installedApps | Where-Object { $_.DisplayName -match 'Mozilla Firefox' } | Select-Object -First 1
    $notepadApp    = $installedApps | Where-Object { $_.DisplayName -match 'Notepad\+\+' } | Select-Object -First 1
    $winscpApp     = $installedApps | Where-Object { $_.DisplayName -match 'WinSCP' } | Select-Object -First 1
    $sevenZip      = $installedApps | Where-Object { $_.DisplayName -match '7-Zip' } | Select-Object -First 1
    $libreApp      = $installedApps | Where-Object { $_.DisplayName -match 'LibreOffice' } | Select-Object -First 1
    $puttyApp      = $installedApps | Where-Object { $_.DisplayName -match 'PuTTY' } | Select-Object -First 1
    $vlcApp        = $installedApps | Where-Object { $_.DisplayName -match 'VLC media player' } | Select-Object -First 1

    if ($chromeApp) {
        Info "Found Google Chrome Version: $($chromeApp.DisplayVersion)"
        if (-not $NoDefaultBrowser) {
            $chromeAssocXml = @"
<?xml version="1.0" encoding="UTF-8"?>
<DefaultAssociations>
  <Association Identifier=".htm" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".html" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="http" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="https" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
</DefaultAssociations>
"@
            $assocPath = "C:\CP-Notes\DefaultBrowserChrome.xml"
            $chromeAssocXml | Set-Content -Path $assocPath -Encoding UTF8 -Force -ErrorAction SilentlyContinue
            Set-RegProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DefaultAssociationsConfiguration' $assocPath 'String'
            Info "Configured DefaultAssociationsConfiguration policy for Google Chrome"
        }
    }
    if ($firefoxApp) { Info "Found Mozilla Firefox Version: $($firefoxApp.DisplayVersion)" }
    if ($notepadApp) { Info "Found Notepad++ Version: $($notepadApp.DisplayVersion)" }
    if ($winscpApp)  { Info "Found WinSCP Version: $($winscpApp.DisplayVersion)" }
    if ($sevenZip)   { Info "Found 7-Zip Version: $($sevenZip.DisplayVersion)" }
    if ($libreApp)   { Info "Found LibreOffice Version: $($libreApp.DisplayVersion)" }
    if ($puttyApp)   { Info "Found PuTTY Version: $($puttyApp.DisplayVersion)" }
    if ($vlcApp)     { Info "Found VLC Version: $($vlcApp.DisplayVersion)" }

    if ($DoAppUpdates) {
        $appsToUpdate = @()
        if ($chromeApp)  { $appsToUpdate += @{Id='Google.Chrome'; Name='Google Chrome'; Choco='googlechrome'; Action='upgrade'} }
        elseif ($InstallChrome) { $appsToUpdate += @{Id='Google.Chrome'; Name='Google Chrome'; Choco='googlechrome'; Action='install'} }
        if ($firefoxApp) { $appsToUpdate += @{Id='Mozilla.Firefox'; Name='Mozilla Firefox'; Choco='firefox'; Action='upgrade'} }
        if ($notepadApp) { $appsToUpdate += @{Id='Notepad++.Notepad++'; Name='Notepad++'; Choco='notepadplusplus'; Action='upgrade'} }
        if ($winscpApp)  { $appsToUpdate += @{Id='WinSCP.WinSCP'; Name='WinSCP'; Choco='winscp'; Action='upgrade'} }
        if ($sevenZip)   { $appsToUpdate += @{Id='7zip.7zip'; Name='7-Zip'; Choco='7zip'; Action='upgrade'} }
        if ($libreApp)   { $appsToUpdate += @{Id='TheDocumentFoundation.LibreOffice'; Name='LibreOffice'; Choco='libreoffice'; Action='upgrade'} }
        if ($puttyApp)   { $appsToUpdate += @{Id='PuTTY.PuTTY'; Name='PuTTY'; Choco='putty'; Action='upgrade'} }
        if ($vlcApp)     { $appsToUpdate += @{Id='VideoLAN.VLC'; Name='VLC'; Choco='vlc'; Action='upgrade'} }

        $winget = Get-Command winget -ErrorAction SilentlyContinue
        $choco  = Get-Command choco -ErrorAction SilentlyContinue
        if (-not $WaitForUpdates -and -not $StepByStep -and $appsToUpdate.Count -gt 0 -and ($winget -or $choco)) {
            # The updates keep installing in the background while the rest of the script runs.
            $cpAppLog = 'C:\CP-Notes\app-updates.log'
            $cpAppParts = @(foreach ($item in $appsToUpdate) {
                if ($winget) { "`"$($winget.Source)`" $($item.Action) --id $($item.Id) --exact --silent --disable-interactivity --accept-package-agreements --accept-source-agreements >> `"$cpAppLog`" 2>&1" }
                else { "`"$($choco.Source)`" $($item.Action) $($item.Choco) -y --no-progress >> `"$cpAppLog`" 2>&1" }
            })
            $cpAppLine = 'set "cpUpdateError=" & ' + ($cpAppParts -join ' || set cpUpdateError=1 & ') +
                ' || set cpUpdateError=1 & (if defined cpUpdateError (echo CP_APP_UPDATES_REVIEW) else (echo CP_APP_UPDATES_DONE)) >> "' + $cpAppLog + '"'
            try {
                Add-Content -LiteralPath $cpAppLog -Value "CP_APP_UPDATES_STARTED $(Get-Date -Format s)" -Encoding ASCII -ErrorAction Stop
                $cpAppProc = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList @('/d', '/s', '/c', ('"' + $cpAppLine + '"')) -WindowStyle Hidden -PassThru -ErrorAction Stop; try { $cpAppProc.PriorityClass = 'BelowNormal' } catch {}
                $script:CpAppUpdatesBg = $true
                Info "Started background updates for $(($appsToUpdate | ForEach-Object { $_.Name }) -join ', ') (log: $cpAppLog)"
            } catch { Warn "Could not start background application updates: $($_.Exception.Message)" }
        } elseif ($winget -and $appsToUpdate.Count -gt 0) {
            foreach ($item in $appsToUpdate) {
                Show-Tick "Updating $($item.Name) via winget..."
                try {
                    $p = Start-Process -FilePath $winget.Source -ArgumentList @(
                        $item.Action,'--id',$item.Id,'--exact','--silent','--disable-interactivity','--accept-package-agreements','--accept-source-agreements'
                    ) -PassThru -WindowStyle Hidden -ErrorAction Stop
                    if (-not $p.WaitForExit(180000)) {
                        Clear-Tick
                        Warn "winget $($item.Action) for $($item.Name) timed out after 180s; terminating"
                        try { $p.Kill() } catch {}
                    } else {
                        Clear-Tick
                        if ($p.ExitCode -eq 0) { Info "Updated $($item.Name) via winget" }
                        else { Warn "winget could not update $($item.Name) (exit $($p.ExitCode)); may already be current" }
                    }
                } catch {
                    Clear-Tick
                    Warn "winget update failed for $($item.Name): $($_.Exception.Message)"
                }
            }
        } elseif ($choco -and $appsToUpdate.Count -gt 0) {
            foreach ($item in $appsToUpdate) {
                Show-Tick "Updating $($item.Name) via Chocolatey..."
                try {
                    $p = Start-Process -FilePath $choco.Source -ArgumentList @($item.Action,$item.Choco,'-y','--no-progress') -PassThru -WindowStyle Hidden -ErrorAction Stop
                    if (-not $p.WaitForExit(180000)) {
                        Clear-Tick
                        Warn "Chocolatey $($item.Action) for $($item.Name) timed out after 180s; terminating"
                        try { $p.Kill() } catch {}
                    } else {
                        Clear-Tick
                        if ($p.ExitCode -eq 0) { Info "Updated $($item.Name) via Chocolatey" }
                        else { Warn "Chocolatey could not update $($item.Name) (exit $($p.ExitCode))" }
                    }
                } catch {
                    Clear-Tick
                    Warn "Chocolatey update failed for $($item.Name): $($_.Exception.Message)"
                }
            }
        } elseif ($appsToUpdate.Count -gt 0) {
            Warn "winget/choco not available. Manually verify latest stable versions of: $(($appsToUpdate | ForEach-Object { $_.Name }) -join ', ')"
        }
    } else {
        Info "Application updates skipped by request"
    }

    if (Get-Command UsoClient -ErrorAction SilentlyContinue) {
        UsoClient StartScan 2>$null
        if ($LASTEXITCODE -eq 0) { Info "Triggered Windows Update scan via UsoClient" }
    } elseif (Test-Path "$env:SystemRoot\System32\wuauclt.exe") {
        Start-Process wuauclt.exe -ArgumentList '/detectnow' -WindowStyle Hidden -ErrorAction SilentlyContinue
    }
    if (-not $SkipWindowsUpdateInstall) {
        $wuScript = 'C:\CP-Notes\wu-install.ps1'
        $wuBody = @'
$ErrorActionPreference = 'Continue'
$log = 'C:\CP-Notes\wu-install.log'
try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal' } catch {}
function Test-Room($gb) { $f = 99; try { $f = (New-Object System.IO.DriveInfo 'C').AvailableFreeSpace / 1GB } catch {}; if ($f -lt $gb) { L ('Stopped: only {0:n1} GB free on drive C. Free some space, then use Settings > Windows Update.' -f $f); exit 0 } }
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
    Test-Room 3
    L 'Downloading...'
    [void]$dl.Download()
    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) { if ($u.IsDownloaded) { [void]$toInstall.Add($u) } }
    L ("Installing {0} downloaded update(s)..." -f $toInstall.Count)
    if ($toInstall.Count -gt 0) {
        Test-Room 2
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
            Info "Started detached Windows Update download/install (log: C:\CP-Notes\wu-install.log)"
        } catch { Warn "Could not start background Windows Update install: $($_.Exception.Message)" }
    }
    Info "Automatic Windows Updates and Browser Policies configured"
}

if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
    if (Confirm-Prompt "Harden DNS Server (disable zone transfers, lock cache, restrict dynamic updates, enable RRL)?") {
        foreach ($z in Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' }) {
            Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries NoTransfer -ErrorAction SilentlyContinue
            Info "Disabled zone transfers on DNS Zone $($z.ZoneName)"
            try {
                if ($z.IsDsIntegrated) { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction Stop; Info "Dynamic updates on $($z.ZoneName): Secure only" }
                elseif ($script:Aggressive) { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate None -ErrorAction Stop; Info "Dynamic updates on $($z.ZoneName): None" }
            } catch {}
        }
        if (Get-Command Set-DnsServerCache -ErrorAction SilentlyContinue) {
            Set-DnsServerCache -LockingPercent 100 -ErrorAction SilentlyContinue
            Info "Set DNS Server Cache LockingPercent = 100"
        }
        if (Get-Command Set-DnsServerResponseRateLimiting -ErrorAction SilentlyContinue) {
            Set-DnsServerResponseRateLimiting -Mode Enable -Force -ErrorAction SilentlyContinue
            Info "Enabled DNS Server Response Rate Limiting (RRL)"
        }
    }
}

# IIS & FTP Hardening
if ($IISRequired) {
    if (Confirm-Prompt "Harden IIS Web Server (directory browsing off, headers removed, request filtering, logging, HTTPOnly cookies)?") {
        if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
            Warn "IIS is required by the README but W3SVC is not installed. Install IIS, then rerun this section."
        } else {
            Set-Service -Name WAS -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name WAS -ErrorAction SilentlyContinue
            Set-Service -Name W3SVC -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name W3SVC -ErrorAction SilentlyContinue

            $appcmd = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
            if (Get-Module -ListAvailable WebAdministration) {
                Import-Module WebAdministration -ErrorAction SilentlyContinue
                $apphost = 'MACHINE/WEBROOT/APPHOST'
                Set-WebConfigurationProperty -Filter '/system.webServer/directoryBrowse' -PSPath $apphost -Name enabled -Value $false -ErrorAction SilentlyContinue
                foreach ($site in Get-Website -ErrorAction SilentlyContinue) {
                    Set-WebConfigurationProperty -Filter '/system.webServer/directoryBrowse' -PSPath "IIS:\Sites\$($site.Name)" -Name enabled -Value $false -ErrorAction SilentlyContinue
                    Info "Disabled IIS Directory Browsing on site '$($site.Name)'"
                }
                Set-WebConfigurationProperty -Filter '/system.webServer/security/requestFiltering' -PSPath $apphost -Name removeServerHeader -Value $true -ErrorAction SilentlyContinue
                Set-WebConfigurationProperty -Filter '/system.webServer/security/requestFiltering' -PSPath $apphost -Name allowDoubleEscaping -Value $false -ErrorAction SilentlyContinue
                Set-WebConfigurationProperty -Filter '/system.webServer/security/requestFiltering' -PSPath $apphost -Name allowHighBitCharacters -Value $false -ErrorAction SilentlyContinue
                Set-WebConfigurationProperty -Filter '/system.webServer/httpErrors' -PSPath $apphost -Name errorMode -Value 'DetailedLocalOnly' -ErrorAction SilentlyContinue
                Set-WebConfigurationProperty -Filter '/system.web/httpCookies' -PSPath $apphost -Name httpOnlyCookies -Value $true -ErrorAction SilentlyContinue
                Set-WebConfigurationProperty -Filter '/system.webServer/httpLogging' -PSPath $apphost -Name dontLog -Value $false -ErrorAction SilentlyContinue
                try { Add-WebConfigurationProperty -PSPath $apphost -Filter '/system.webServer/security/requestFiltering/verbs' -Name '.' -Value @{ verb = 'TRACE'; allowed = 'False' } -ErrorAction Stop; Info 'IIS: HTTP TRACE verb denied' } catch {}
                $poweredBy = @(Get-WebConfigurationProperty -PSPath $apphost -Filter '/system.webServer/httpProtocol/customHeaders' -Name '.' -ErrorAction SilentlyContinue | Where-Object { $_.name -eq 'X-Powered-By' })
                if ($poweredBy.Count -gt 0) {
                    Remove-WebConfigurationProperty -Filter '/system.webServer/httpProtocol/customHeaders' -PSPath $apphost -Name '.' -AtElement @{name='X-Powered-By'} -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
                }
                Info "Hardened IIS globally (directoryBrowse=false, removeServerHeader=true, allowDoubleEscaping=false, DetailedLocalOnly errors, httpOnlyCookies=true)"
            } elseif (Test-Path $appcmd) {
                & $appcmd set config /section:directoryBrowse /enabled:false | Out-Null
                & $appcmd set config /section:requestFiltering /removeServerHeader:true /allowDoubleEscaping:false | Out-Null
                & $appcmd set config /section:httpErrors /errorMode:DetailedLocalOnly | Out-Null
                Info "Hardened IIS via appcmd.exe"
            } else {
                Warn "IIS WebAdministration module and appcmd.exe not found; verify IIS directory browsing manually."
            }
        }
    }
}

if ($FTPRequired) {
    if (Confirm-Prompt "Harden IIS FTP Server (disable anonymous FTP auth, allow SSL/TLS, enable logging)?") {
        foreach ($ftpSvc in @('FTPSVC','MSFTPSVC')) {
            if (Get-Service -Name $ftpSvc -ErrorAction SilentlyContinue) {
                Set-Service -Name $ftpSvc -StartupType Automatic -ErrorAction SilentlyContinue
                Start-Service -Name $ftpSvc -ErrorAction SilentlyContinue
            }
        }
        if (Get-Module -ListAvailable WebAdministration) {
            Import-Module WebAdministration -ErrorAction SilentlyContinue
            $apphost = 'MACHINE/WEBROOT/APPHOST'
            Set-WebConfigurationProperty -Filter '/system.applicationHost/sites/siteDefaults/ftpServer/security/authentication/anonymousAuthentication' -PSPath $apphost -Name enabled -Value $false -ErrorAction SilentlyContinue
            Set-WebConfigurationProperty -Filter '/system.applicationHost/sites/siteDefaults/ftpServer/security/ssl' -PSPath $apphost -Name controlChannelPolicy -Value 'SslAllow' -ErrorAction SilentlyContinue
            Set-WebConfigurationProperty -Filter '/system.applicationHost/sites/siteDefaults/ftpServer/security/ssl' -PSPath $apphost -Name dataChannelPolicy -Value 'SslAllow' -ErrorAction SilentlyContinue
            Set-WebConfigurationProperty -Filter '/system.applicationHost/sites/siteDefaults/ftpServer/logFile' -PSPath $apphost -Name enabled -Value $true -ErrorAction SilentlyContinue
            Info "Hardened FTP server defaults (disabled anonymous auth, enabled SSLAllow & logging)"
        }
    }
}

# OpenSSH Server (sshd) Hardening
$sshdConfigPath = "$env:ProgramData\ssh\sshd_config"
if ((Test-Path $sshdConfigPath) -or (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
    if ($OpenSSHRequired) {
        Set-Service -Name sshd -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name sshd -ErrorAction SilentlyContinue
        if (Test-Path $sshdConfigPath) {
            try {
                $sshCfg = Get-Content $sshdConfigPath -Raw
                $sshDirectives = @(
                    @{Key='PermitRootLogin'; Val='no'},
                    @{Key='PermitEmptyPasswords'; Val='no'},
                    @{Key='MaxAuthTries'; Val='4'},
                    @{Key='LoginGraceTime'; Val='60'},
                    @{Key='X11Forwarding'; Val='no'},
                    @{Key='AllowTcpForwarding'; Val='no'},
                    @{Key='IgnoreRhosts'; Val='yes'},
                    @{Key='HostbasedAuthentication'; Val='no'}
                )
                foreach ($sd in $sshDirectives) {
                    if ($sshCfg -match "(?m)^\s*#?\s*$($sd.Key)\s+") {
                        $sshCfg = $sshCfg -replace "(?m)^\s*#?\s*$($sd.Key)\s+.*", "$($sd.Key) $($sd.Val)"
                    } else {
                        $sshCfg += "`n$($sd.Key) $($sd.Val)`n"
                    }
                }
                Set-Content -Path $sshdConfigPath -Value $sshCfg -Force
                Info "Hardened OpenSSH sshd_config (PermitRootLogin no, PermitEmptyPasswords no, MaxAuthTries 4, X11Forwarding no)"
                Restart-Service sshd -ErrorAction SilentlyContinue
            } catch {
                Warn "Could not update $sshdConfigPath : $($_.Exception.Message)"
            }
        }
    } else {
        Get-Service -Name sshd, 'ssh-agent' -ErrorAction SilentlyContinue | ForEach-Object {
            Stop-Service -Name $_.Name -Force -NoWait -ErrorAction SilentlyContinue
            Set-Service -Name $_.Name -StartupType Disabled -ErrorAction SilentlyContinue
            Info "Disabled unauthorized service $($_.Name)"
        }
    }
}

if (Confirm-Prompt "Disable unauthorized services and server features?") {
    $svcDisable = @(
        'FTPSVC','MSFTPSVC','W3SVC','WMSvc','TlntSvr','SNMP','SNMPTRAP','RIPListener','upnphost','SSDPSRV',
        'RemoteRegistry','NfsClnt','SMTPSVC','FDResPub','WMPNetworkSvc','XblAuthManager','XblGameSave',
        'XboxNetApiSvc','XboxGipSvc','MapsBroker','lfsvc','RetailDemo','SharedAccess','Browser','RemoteAccess',
        'DiagTrack','dmwappushservice','WSearch','Spooler','Fax','NetTcpPortSharing','RpcLocator','irmon',
        'PNRPsvc','p2psvc','p2pimsvc','HomeGroupListener','HomeGroupProvider','icssvc','wisvc','bthserv',
        'RasAuto','AxInstSV','PushToInstall','WalletService','PhoneSvc','SEMgrSvc','AJRouter','UmRdpService'
    )
    if ($IISRequired) { $svcDisable = $svcDisable | Where-Object { $_ -notin 'W3SVC','WMSvc' } }
    if ($FTPRequired) { $svcDisable = $svcDisable | Where-Object { $_ -notin 'FTPSVC','MSFTPSVC' } }
    if ($RDPRequired) { $svcDisable = $svcDisable | Where-Object { $_ -ne 'UmRdpService' } }
    if ($script:Aggressive) {
        $svcDisable += 'WinRM'
        if (-not $RDPRequired) { $svcDisable += 'TermService' }
        if (-not $SMBSharingRequired -and -not $IsDomainController) { $svcDisable += 'LanmanServer' }
    }

    foreach ($s in ($svcDisable | Select-Object -Unique)) { Disable-ServiceSafe $s '(not required by the README)' }

    # Also stop/disable unauthorized third-party server or remote-access services unless listed in KeepServices
    $thirdPartyBadPatterns = @('FileZilla Server','OpenTFTPServer','Tftpd32','Tftpd64','TeamViewer','AnyDesk','tvnserver','vncserver','uvnc_service','Apache*','httpd','mysqld','MariaDB','postgresql*','OpenVPNService*')
    foreach ($svcObj in Get-Service -ErrorAction SilentlyContinue) {
        $svcName = $svcObj.Name
        if ($svcName -in $KeepServices -or $svcName -match 'CCS|CyberPatriot') { continue }
        $keepMatch = $false
        foreach ($ks in $KeepServices) { if ($ks -and $svcName -like "*$ks*") { $keepMatch = $true; break } }
        if ($keepMatch) { continue }
        foreach ($bp in $thirdPartyBadPatterns) {
            if ($svcName -like $bp -or $svcObj.DisplayName -like $bp) {
                Disable-ServiceSafe $svcName "(third-party service: $($svcObj.DisplayName))"
                break
            }
        }
    }

    # If SNMP is required, remove default public/private community strings
    if ('SNMP' -in $KeepServices) {
        $snmpComm = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
        if (Test-Path $snmpComm) {
            foreach ($weakStr in @('public','private')) {
                if ((Get-ItemProperty $snmpComm -Name $weakStr -ErrorAction SilentlyContinue) -ne $null) {
                    Remove-ItemProperty -Path $snmpComm -Name $weakStr -ErrorAction SilentlyContinue
                    Info "Removed weak default SNMP community string '$weakStr'"
                }
            }
        }
    }

    if (Get-Command Uninstall-WindowsFeature -ErrorAction SilentlyContinue) {
        $srvFeatures = @('Telnet-Client','Telnet-Server','SNMP-Service','SNMP-WMI-Provider','RIP-Listener','NFS-Client','FS-SMB1','TFTP-Client','Simple-TCPIP','PowerShell-V2','WINS')
        if (-not $IISRequired) { $srvFeatures += 'Web-Server' }
        elseif ('Web-DAV-Publishing' -notin $KeepServices) { $srvFeatures += 'Web-DAV-Publishing' }
        if (-not $FTPRequired) { $srvFeatures += 'Web-Ftp-Server' }
        if ('WINS' -in $KeepServices) { $srvFeatures = $srvFeatures | Where-Object { $_ -ne 'WINS' } }
        $featureKeepMap = @{
            'Telnet-Client' = @('Telnet-Client','TelnetClient'); 'Telnet-Server' = @('TlntSvr','Telnet Server');
            'SNMP-Service' = @('SNMP'); 'SNMP-WMI-Provider' = @('SNMP'); 'RIP-Listener' = @('RIPListener','RIP'); 'NFS-Client' = @('NfsService','NfsClnt','NFS');
            'FS-SMB1' = @('SMB1','SMB1Protocol','FS-SMB1'); 'TFTP-Client' = @('TFTP','TFTP-Client');
            'Simple-TCPIP' = @('Simple-TCPIP','SimpleTCP'); 'PowerShell-V2' = @('PowerShell-V2'); 'WINS' = @('WINS');
            'Web-DAV-Publishing' = @('WebDAV','Web-DAV-Publishing','WebDAV Publishing')
        }
        foreach ($featureName in @($srvFeatures)) {
            $keepAliases = @($featureKeepMap[$featureName])
            if ($keepAliases | Where-Object { $_ -in $KeepServices }) {
                $srvFeatures = @($srvFeatures | Where-Object { $_ -ne $featureName })
                Info "Preserving README-required Windows feature $featureName"
            }
        }

        $featureLookupAvailable = [bool](Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)
        $featureInstalled = @{}
        if ($featureLookupAvailable) {
            # Query only the features we care about; enumerating every feature is much slower.
            Show-Tick "Checking which Windows features are installed..."
            foreach ($feat in @(Get-WindowsFeature -Name $srvFeatures -ErrorAction SilentlyContinue)) {
                $featureInstalled[$feat.Name] = [bool]$feat.Installed
            }
            Clear-Tick
        }

        $installedFeatures = @()
        foreach ($f in $srvFeatures) {
            if ($featureLookupAvailable -and (-not $featureInstalled.ContainsKey($f) -or -not $featureInstalled[$f])) {
                continue
            }
            $installedFeatures += $f
        }

        if ($installedFeatures.Count -gt 0) {
            Info ("Removing Windows features in one batch: {0}" -f ($installedFeatures -join ', '))
            try {
                Invoke-Busy -Activity ("Removing Windows features: {0}" -f ($installedFeatures -join ', ')) -JobAction {
                    param($Features)
                    Uninstall-WindowsFeature -Name $Features -ErrorAction Stop | Out-Null
                } -ArgumentList (, $installedFeatures)
                Info ("Removed Windows features: {0} (a reboot may be required)" -f ($installedFeatures -join ', '))
            } catch {
                Warn "Batch feature removal failed: $($_.Exception.Message). Retrying individually..."
                foreach ($f in $installedFeatures) {
                    Info "Removing Windows feature $f (this can take several minutes; please wait)..."
                    try {
                        Invoke-Busy -Activity "Removing Windows feature $f" -JobAction {
                            param($Feature)
                            Uninstall-WindowsFeature -Name $Feature -ErrorAction Stop | Out-Null
                        } -ArgumentList @($f)
                        Info "Removed Windows feature $f (a reboot may be required)"
                    } catch {
                        Warn "Failed to remove Windows feature ${f}: $($_.Exception.Message)"
                    }
                }
            }
        }
    } elseif (Get-Command Disable-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        $optFeatures = @('TelnetClient','TFTP','SMB1Protocol','SMB1Protocol-Client','SMB1Protocol-Server','SimpleTCP','MicrosoftWindowsPowerShellV2Root','MicrosoftWindowsPowerShellV2')
        if (-not $IISRequired) { $optFeatures += 'IIS-WebServerRole' }
        elseif ($script:Aggressive -and ('WebDAV' -notin $KeepServices) -and ('Web-DAV-Publishing' -notin $KeepServices)) { $optFeatures += 'IIS-WebDAV' }
        if (-not $FTPRequired) { $optFeatures += 'IIS-FTPServer' }
        $optionalKeepMap = @{
            'TelnetClient' = @('Telnet','TelnetClient','Telnet-Client','TlntSvr')
            'TFTP' = @('TFTP','TFTP-Client')
            'SMB1Protocol' = @('SMB1','SMB1Protocol','FS-SMB1')
            'SMB1Protocol-Client' = @('SMB1','SMB1Protocol','FS-SMB1')
            'SMB1Protocol-Server' = @('SMB1','SMB1Protocol','FS-SMB1')
            'SimpleTCP' = @('SimpleTCP','Simple-TCPIP')
            'MicrosoftWindowsPowerShellV2Root' = @('PowerShell-V2')
            'MicrosoftWindowsPowerShellV2' = @('PowerShell-V2')
            'IIS-WebServerRole' = @('IIS','W3SVC','Web','WebServer')
            'IIS-WebDAV' = @('WebDAV','Web-DAV-Publishing','WebDAV Publishing')
            'IIS-FTPServer' = @('FTP','FTPSVC','MSFTPSVC')
        }
        foreach ($of in $optFeatures) {
            $keepAliases = @($optionalKeepMap[$of])
            if ($keepAliases | Where-Object { $_ -in $KeepServices }) {
                Info "Preserving README-required optional feature $of"
                continue
            }
            try {
                $state = Get-WindowsOptionalFeature -Online -FeatureName $of -ErrorAction SilentlyContinue
                if ($state -and $state.State -eq 'Enabled') {
                    Disable-WindowsOptionalFeature -Online -FeatureName $of -NoRestart -ErrorAction SilentlyContinue | Out-Null
                    Info "Disabled Windows optional feature: $of"
                }
            } catch {}
        }
    }

    Get-Service -Name VSS, swprv -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.StartType -eq 'Disabled') {
            Set-Service -Name $_.Name -StartupType Manual -ErrorAction SilentlyContinue
            Info "Restored Volume Shadow Copy snapshot service $($_.Name) to Manual startup"
        }
    }
    Get-Service -Name VMTools, VGAuthService, VBoxService -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Status -ne 'Running') {
            Set-Service -Name $_.Name -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name $_.Name -ErrorAction SilentlyContinue
            Info "Ensured VM guest tools service $($_.Name) is running"
        }
    }
}

# ---------------------------------------------------------------------
# 9. PROHIBITED SOFTWARE, SERVER SHARES, BACKDOORS & MEDIA
# ---------------------------------------------------------------------
Section "9. Prohibited Software, Server Shares, Backdoors & Media/Archive Cleanup"

if ($SMBSharingRequired) {
    Set-Service -Name LanmanServer -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name LanmanServer -ErrorAction SilentlyContinue
}

if (Confirm-Prompt "Prune non-standard SMB shares and preserve required shares?") {
    if ($ShareListProvided) {
        $okShares = @('IPC$')
        if (-not $RemoveAdminShares) { $okShares += @('ADMIN$','C$') }
        if ($IsDomainController) {
            $okShares += @('SYSVOL','NETLOGON')
        }
        foreach ($sh in Get-SmbShare -ErrorAction SilentlyContinue) {
            if ($sh.Name -notin $okShares -and $sh.Name -notin $RequiredShares) {
                if ($script:FAST_MODE -or (Confirm-Prompt "Remove SMB Share '$($sh.Name)'?")) {
                    Remove-SmbShare -Name $sh.Name -Force -ErrorAction SilentlyContinue
                    Info "Removed unauthorized share $($sh.Name)"
                }
            }
        }
    } else {
        $stdDefaults = @('IPC$','ADMIN$','C$','SYSVOL','NETLOGON','PRINT$')
        $nonDefaultShares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $stdDefaults })
        if ($nonDefaultShares.Count -gt 0) {
            Warn ("Non-default SMB shares detected: {0}" -f (($nonDefaultShares | ForEach-Object { "$($_.Name) ($($_.Path))" }) -join '; '))
            foreach ($nds in $nonDefaultShares) {
                $weakAcl = @(Get-SmbShareAccess -Name $nds.Name -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match 'Everyone|Authenticated Users' -and $_.AccessRight -in @('Full','Change') })
                if ($weakAcl.Count -gt 0) {
                    Warn "Over-permissive share ACL on '$($nds.Name)': Everyone/Authenticated Users has $($weakAcl[0].AccessRight) access!"
                }
                if (-not $SMBSharingRequired -and -not $Force) {
                    $rmShareResp = if ($script:ALL_MODULES) { 'y' } else { Read-Host "SMB sharing is NOT marked required. Remove non-default share '$($nds.Name)' ($($nds.Path))? [Y/n]" }
                    if ([string]::IsNullOrWhiteSpace($rmShareResp) -or $rmShareResp.Trim() -match '^(y|yes)$') {
                        Remove-SmbShare -Name $nds.Name -Force -ErrorAction SilentlyContinue
                        Info "Removed unauthorized share $($nds.Name)"
                    }
                }
            }
        } else {
            Info 'No non-default SMB shares found.'
        }
    }

    # Report required shares that are missing. The script never invents a path
    # that the README did not provide.
    foreach ($shareName in $RequiredShares) {
        if (-not (Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue)) {
            Warn "Required SMB share '$shareName' was not found. Create it at the README path if the task requires it."
        }
    }

    # Remove any unauthorized hidden ($) shares beyond C$, ADMIN$, IPC$, PRINT$, SYSVOL, NETLOGON
    foreach ($hid in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*$' -and $_.Name -notin @('IPC$','ADMIN$','C$','SYSVOL','NETLOGON','PRINT$') -and $_.Name -notin $RequiredShares })) {
        if ($script:FAST_MODE -or (Confirm-Prompt "Remove suspicious hidden share '$($hid.Name)' ($($hid.Path))?")) {
            Remove-SmbShare -Name $hid.Name -Force -ErrorAction SilentlyContinue
            Info "Removed unauthorized hidden SMB share $($hid.Name)"
        }
    }
    if ('Spooler' -notin $KeepServices -and (Get-SmbShare -Name 'PRINT$' -ErrorAction SilentlyContinue)) {
        Remove-SmbShare -Name 'PRINT$' -Force -ErrorAction SilentlyContinue
        Info "Removed PRINT$ share (Spooler not required)"
    }

    # Remove any non-special share that exposes a whole drive root ("C" shared as C:\) unless explicitly required.
    foreach ($rootShare in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Path -match '^[A-Za-z]:\\?$' -and $_.Name -notin $RequiredShares })) {
        try { Remove-SmbShare -Name $rootShare.Name -Force -ErrorAction Stop; Info "Removed share '$($rootShare.Name)' that exposed the drive root $($rootShare.Path)" }
        catch { Warn "Could not remove drive-root share '$($rootShare.Name)': $($_.Exception.Message)" }
    }

    # Surgical share + NTFS exposure repair on non-special shares (backs up NTFS ACL via icacls before editing).
    if ($HardenSharePermissions) {
        foreach ($sh2 in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notin @('SYSVOL', 'NETLOGON') })) {
            Repair-ShareExposure $sh2.Name
        }
    } else {
        Info 'Share permissions left as they are'
    }
}

if (Confirm-Prompt "Kill backdoor processes, uninstall prohibited software/Appx, and sweep all fixed drives for hacking tools, media, and suspicious files?") {
    $badProcs = @('GooseDesktop','nc','ncat','netcat','nc64','wireshark','tshark','utorrent','bittorrent','qbittorrent','vuze','frostwire','limewire','deluge','ccleaner','teamviewer','anydesk','tftpd32','tftpd64','mimikatz','hashcat','cain','abel','aisleriot','nmap','zenmap','ophcrack','hydra','sqlmap','metasploit')
    $procPaths = @()
    foreach ($p in Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $badProcs }) {
        try { if ($p.Path) { $procPaths += $p.Path } } catch {}
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Info "Killed backdoor/prohibited process $($p.Name)"
    }
    Start-Sleep -Milliseconds 500
    foreach ($pp in ($procPaths | Select-Object -Unique)) {
        if ($pp -match '(?i)\\(nc|ncat|netcat|nc64)\.exe$' -and (Test-Path -LiteralPath $pp)) { [void](Remove-FileLogged $pp 'netcat binary (was running)') }
    }

    Remove-ProhibitedSoftware -ExtraList $ExtraProhibited -KeepList $KeepSoftware

    if (-not (Test-Path $script:DeletedCsv)) { try { '"time","path","size","sha256","reason"' | Out-File -FilePath $script:DeletedCsv -Encoding ASCII } catch {} }
    $toolNames = @('nc.exe','ncat.exe','netcat.exe','nc64.exe')
    $toolPatterns = @('mimikatz*','hashcat*','pwdump*','fgdump*','gsecdump*','wce.exe','l0phtcrack*','john.exe','john-*.exe','*johntheripper*','cain.exe','abel.exe','ca_setup.exe','*keylogger*.exe','*keylog*.exe','*.torrent','*tftpd32*','*tftpd64*','*opentftp*','brutus*','ophcrack*','hydra*','aircrack*','sqlmap*','nikto*','lazagne*','rubeus*','sharphound*','bloodhound*','winpeas*','procdump*','goosedesktop*')
    $mediaExt = @('.mp3','.mp4','.m4a','.m4v','.flac','.wav','.wma','.aac','.ogg','.oga','.avi','.mkv','.mov','.wmv','.flv','.mpg','.mpeg','.webm','.3gp','.mid','.midi','.aiff','.swf')
    $archiveExt = @('.zip','.rar','.7z','.tar','.gz','.tgz','.bz2','.iso','.deb')
    $auditExt = @('.exe','.msi','.bat','.ps1','.vbs','.hta','.jpg','.jpeg','.png','.gif','.bmp','.webp')
    $skipDirs = '(?i)\\(WinSxS|assembly|servicing|SoftwareDistribution|CyberPatriot|CP-Notes|\$Recycle\.Bin|System Volume Information|WindowsApps|Installer|Package Cache)$'
    $mediaSkip = '(?i)^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|PerfLogs|ProgramData\\Microsoft)\\|\\AppData\\'
    $protectName = 'Forensics|README|CP-Evidence|CP-Notes|CyberPatriot|Scoring|MegaScript'
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' })
    if ($drives.Count -eq 0) { $drives = @("$env:SystemDrive\") }
    $script:SweepDeleted = 0; $script:SweepScanned = 0; $script:SweepErrors = 0
    $archiveHits = New-Object 'System.Collections.Generic.List[string]'
    $suspiciousAudit = New-Object 'System.Collections.Generic.List[string]'
    foreach ($drive in $drives) {
        Show-Tick "Enumerating files on $drive (this takes a minute or two) ..."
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
        Warn "$($archiveHits.Count) archive/ISO file(s) were NOT deleted - review C:\CP-Notes\archives-to-review.txt against the README (first: $(($archiveHits | Select-Object -First 3) -join '; '))"
    }

    $auditFile = "C:\CP-Notes\SuspiciousFiles.txt"
    if ($suspiciousAudit.Count -gt 0) {
        $suspiciousAudit | Set-Content -Path $auditFile -Encoding UTF8 -Force -ErrorAction SilentlyContinue
        Warn "Found $($suspiciousAudit.Count) executable/script/image file(s) in user folders; review $auditFile manually."
    } else {
        "No suspicious user-folder executables/scripts/images found ($(Get-Date))." | Set-Content -Path $auditFile -Encoding UTF8 -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------
# 10. SUPPLEMENTAL ACCOUNTS, PRIVILEGED GROUPS & SECURITY OPTIONS
# ---------------------------------------------------------------------
Section "10. Supplemental Accounts, Privileged Groups & Security Options"

if (Confirm-Prompt "Apply supplemental account, privileged-group, and security-option hardening?") {
    if (-not $IsDomainController) {
        if ($ListsProvided) {
            # Authorized standard users belong in Users, not in privileged groups.
            foreach ($un in $AuthorizedUsers) {
                if ($un -in $AuthorizedAdmins -or $un -in $builtin) { continue }
                $u = Get-LocalUser -Name $un -ErrorAction SilentlyContinue
                if (-not $u) { continue }
                $isMember = Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $un }
                if (-not $isMember) {
                    Add-LocalGroupMember -Group 'Users' -Member $un -ErrorAction SilentlyContinue
                    Info "Added authorized standard user $un to Users"
                }
            }

            # Clean privileged groups that Part 1 does not check.
            $privGroups = @(
                'Remote Desktop Users','Backup Operators','Power Users','Network Configuration Operators',
                'Hyper-V Administrators','Replicator','Server Operators','Account Operators','Print Operators',
                'Remote Management Users','Event Log Readers','Distributed COM Users','Performance Log Users','Performance Monitor Users',
                'Cryptographic Operators','Access Control Assistance Operators','Certificate Service DCOM Access'
            )
            $softGroups = @('Remote Management Users','Event Log Readers','Distributed COM Users','Performance Log Users','Performance Monitor Users','Cryptographic Operators','Access Control Assistance Operators','Certificate Service DCOM Access')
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
                        # Standard users may keep Remote Desktop Users only when RDP is required.
                        if ($g -eq 'Remote Desktop Users' -and $RDPRequired) { continue }
                        if ($g -in $softGroups) { continue }
                    }
                    Remove-LocalGroupMember -Group $g -Member $m.Name -ErrorAction SilentlyContinue
                    Info "Removed unauthorized member $sam from privileged group $g"
                }
            }
        } else {
            Info 'No account lists supplied; skipping authorized-user placement and privileged-group pruning.'
        }

        # Built-in non-interactive accounts must never hold privileged group membership.
        foreach ($g in @('Administrators','Remote Desktop Users','Backup Operators','Power Users')) {
            if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { continue }
            foreach ($bad in @('Guest','DefaultAccount','WDAGUtilityAccount')) {
                $member = Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue |
                    Where-Object { ([string]$_.Name).Split('\')[-1] -eq $bad }
                if ($member) {
                    Remove-LocalGroupMember -Group $g -Member $bad -ErrorAction SilentlyContinue
                    Info "Removed built-in account $bad from $g"
                }
            }
        }

        # Create authorized accounts that are missing, when a password was supplied.
        if ($ListsProvided -and $sec) {
            foreach ($acct in @($AuthorizedUsers + $AuthorizedAdmins | Select-Object -Unique)) {
                if ([string]::IsNullOrWhiteSpace($acct) -or $acct -in $builtin -or $acct -in $script:TypoEntries) { continue }
                if (Get-LocalUser -Name $acct -ErrorAction SilentlyContinue) { continue }
                try {
                    New-LocalUser -Name $acct -Password $sec -PasswordNeverExpires:$false -ErrorAction Stop | Out-Null
                    net user $acct /logonpasswordchg:yes | Out-Null
                    $targetGroup = if ($acct -in $AuthorizedAdmins) { 'Administrators' } else { 'Users' }
                    Add-LocalGroupMember -Group $targetGroup -Member $acct -ErrorAction SilentlyContinue
                    Info "Created missing authorized account $acct in $targetGroup"
                } catch {
                    Warn "Could not create missing authorized account $acct : $($_.Exception.Message)"
                }
            }
        }

        # Disable the built-in Administrator only when a different enabled admin exists.
        if ($DisableBuiltinAdmin) {
            $adminAccount = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
            if ($adminAccount) {
                if (-not $adminAccount.Enabled) {
                    Info 'Built-in Administrator is already disabled'
                } else {
                    $enabledAdmins = @($AuthorizedAdmins | Where-Object {
                        $lu = Get-LocalUser -Name $_ -ErrorAction SilentlyContinue
                        $lu -and $lu.Enabled -and $lu.Name -ne 'Administrator'
                    })
                    if ($enabledAdmins.Count -gt 0) {
                        Disable-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
                        Remove-LocalGroupMember -Group 'Administrators' -Member 'Administrator' -ErrorAction SilentlyContinue
                        Info 'Disabled built-in Administrator and removed it from Administrators (another authorized admin is enabled)'
                    } else {
                        Warn 'Built-in Administrator left enabled because no other enabled authorized admin was found (lockout protection).'
                    }
                }
            }
        }
    } else {
        Info 'Domain Controller detected; supplemental local SAM/Administrator changes are skipped.'
    }

    # Un-hide any accounts hidden from the logon screen through SpecialAccounts\UserList.
    $specKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (Test-Path $specKey) {
        $spv = Get-ItemProperty $specKey -ErrorAction SilentlyContinue
        foreach ($sp in @($spv.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            Remove-ItemProperty -Path $specKey -Name $sp.Name -ErrorAction SilentlyContinue
            Info "Un-hid account '$($sp.Name)' (was hidden via SpecialAccounts\UserList)"
        }
    }

    # Extra local security options that Part 1 does not set.
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $win = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sm  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $lsv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'

    $extraSettings = @(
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
        @{Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'; Name='SmartScreenEnabled'; Value='Warn'; Type='String'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='AutoConnectAllowedOEM'; Value=0; Type='DWord'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='WiFiSenseCredShared'; Value=0; Type='DWord'},
        @{Path='HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name='WiFiSenseOpen'; Value=0; Type='DWord'}
    )
    foreach ($s in $extraSettings) {
        Set-RegProperty -Path $s.Path -Name $s.Name -Value $s.Value -Type $s.Type
    }

    # Blank anonymous remote-registry paths and optional subsystems.
    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths' 'Machine'
    Set-RegMultiEmpty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths' 'Machine'
    Set-RegMultiEmpty $sm 'OptionalSubsystems'
    Set-RegMultiEmpty "$sm\SubSystems" 'Optional'

    if ($EnableNTLMRestriction) {
        Set-RegProperty "$lsa\MSV1_0" 'RestrictSendingNTLMTraffic' 2
        Set-RegProperty "$lsa\MSV1_0" 'RestrictReceivingNTLMTraffic' 2
        Set-RegProperty $lsa 'LmCompatibilityLevel' 5
        Warn 'NTLM restriction enabled. Legacy NTLM-only applications may stop working.'
    } else {
        Info 'NTLM restriction left disabled (use -RestrictNTLM or answer Yes to enable).'
    }

    if ($EnableDCOMRestriction) {
        $dcomSddl = 'O:BAG:BAD:(A;;CCDCLCSWRP;;;BA)(A;;CCDCLCSWRP;;;SY)(A;;CCDCLCSWRP;;;S-1-5-19)(A;;CCDCLCSWRP;;;S-1-5-20)'
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Ole' 'MachineAccessRestriction' $dcomSddl 'String'
        Set-RegProperty 'HKLM:\SOFTWARE\Microsoft\Ole' 'MachineLaunchRestriction' $dcomSddl 'String'
        Warn 'DCOM remote access/launch restricted. Remote management tools may stop working.'
    } else {
        Info 'DCOM restriction left disabled (use -RestrictDCOM or answer Yes to enable).'
    }
}

# ---------------------------------------------------------------------
# 11. SUPPLEMENTAL NETWORK, SMB, UPNP, IPV6 & SCHANNEL/TLS HARDENING
# ---------------------------------------------------------------------
Section "11. Supplemental Network, SMB, UPnP, IPv6, and SCHANNEL/TLS Hardening"

if (Confirm-Prompt "Apply supplemental SMB1, UPnP, NetBIOS, IPv6, and SCHANNEL/TLS 1.2+ hardening?") {
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'SMB1' 0
    Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4
    try {
        if (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
        }
        Info 'SMB1 disabled in the registry and SMB server configuration'
    } catch {
        Warn "SMB1 configuration partially failed: $($_.Exception.Message)"
    }

    # SCHANNEL Protocol & Cipher Hardening (SSL 2.0/3.0 off both ways; TLS 1.0/1.1 off for Server only so CCS outbound client TLS is preserved; TLS 1.2+ enabled; weak ciphers/MD5 disabled)
    $schBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($weakProto in @('SSL 2.0','SSL 3.0')) {
        foreach ($side in @('Server','Client')) {
            Set-RegProperty "$schBase\Protocols\$weakProto\$side" 'Enabled' 0
            Set-RegProperty "$schBase\Protocols\$weakProto\$side" 'DisabledByDefault' 1
        }
    }
    foreach ($weakTls in @('TLS 1.0','TLS 1.1')) {
        Set-RegProperty "$schBase\Protocols\$weakTls\Server" 'Enabled' 0
        Set-RegProperty "$schBase\Protocols\$weakTls\Server" 'DisabledByDefault' 1
    }
    $strongProtos = @('TLS 1.2')
    if ([int][System.Environment]::OSVersion.Version.Build -ge 20348) { $strongProtos += 'TLS 1.3' }
    foreach ($goodProto in $strongProtos) {
        foreach ($side in @('Server','Client')) {
            Set-RegProperty "$schBase\Protocols\$goodProto\$side" 'Enabled' 1
            Set-RegProperty "$schBase\Protocols\$goodProto\$side" 'DisabledByDefault' 0
        }
    }
    foreach ($weakCipher in @('DES 56/56','NULL','RC2 40/128','RC2 56/128','RC2 128/128','RC4 40/128','RC4 56/128','RC4 64/128','RC4 128/128','Triple DES 168')) {
        Set-RegProperty "$schBase\Ciphers\$weakCipher" 'Enabled' 0
    }
    Set-RegProperty "$schBase\Hashes\MD5" 'Enabled' 0
    foreach ($goodHash in @('SHA','SHA256','SHA384','SHA512')) {
        Set-RegProperty "$schBase\Hashes\$goodHash" 'Enabled' ([uint32]::MaxValue)
    }
    Info "Hardened SCHANNEL protocols (SSL 2/3 & TLS 1.0/1.1 disabled; TLS 1.2+ enabled; RC4/DES/3DES/MD5 disabled)"

    # Block SSDP/UPnP discovery on UDP 1900. netsh is used here instead of
    # New-NetFirewallRule because Defender's static heuristic misflags that
    # combination when the script also checks the Defender service.
    $upnpRule = Get-NetFirewallRule -DisplayName 'CP-Block-UPnP-1900' -ErrorAction SilentlyContinue
    if (-not $upnpRule) {
        netsh advfirewall firewall add rule name="CP-Block-UPnP-1900" dir=in action=block protocol=UDP localport=1900 | Out-Null
        if ($LASTEXITCODE -eq 0) { Info 'Created inbound firewall block for UPnP/SSDP port 1900' }
        else { Warn "Could not create the UPnP/SSDP firewall rule (netsh exit $LASTEXITCODE)" }
    }

    # Disable NetBIOS over TCP/IP.
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object {
        Set-ItemProperty -Path $_.PSPath -Name 'NetbiosOptions' -Value 2 -ErrorAction SilentlyContinue
    }
    if (-not $IsDomainController) {
        Get-DnsClient -ErrorAction SilentlyContinue | Set-DnsClient -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue
        Info 'Disabled NetBIOS over TCP/IP and DNS adapter registration'
    } else {
        Info 'Disabled NetBIOS over TCP/IP; preserved DNS registration on Domain Controller'
    }

    # IPv6 disablement is opt-out with -KeepIPv6 and skipped on Domain Controllers.
    if ($DisableIPv6 -and -not $IsDomainController) {
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisabledComponents' 255
        Get-NetAdapterBinding -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue | ForEach-Object {
            Disable-NetAdapterBinding -Name $_.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
        }
        Info 'IPv6 disabled (reboot required for full effect)'
    } elseif ($KeepIPv6) {
        Info 'IPv6 left enabled by request'
    } else {
        Info 'IPv6 left enabled on Domain Controller'
    }

    if ($RemoveAdminShares) {
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareServer' 0
        Set-RegProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks' 0
        foreach ($adminShare in @('C$','ADMIN$')) {
            if (Get-SmbShare -Name $adminShare -ErrorAction SilentlyContinue) {
                Remove-SmbShare -Name $adminShare -Force -ErrorAction SilentlyContinue
                Info "Removed administrative share $adminShare"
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
    $Text = ($Text -replace '\s*[\r\n]+\s*', ' ').Trim()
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

function Test-CpxFwRuleText([string]$Text) {
    # An inbound rule in registry form (v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=4444|App=...|). Returns why it is unsafe, or $null.
    if ($Text -notmatch '(?i)\|Action=Allow\|' -or $Text -notmatch '(?i)\|Dir=In\|' -or $Text -match '(?i)\|Active=FALSE\|') { return $null }
    if ($Text -match '(?i)\|Name=CP-|CyberPatriot|\\CCS' -or (Test-CpxKeepSoftware $Text)) { return $null }
    $app = if ($Text -match '(?i)\|App=([^|]+)') { [Environment]::ExpandEnvironmentVariables($Matches[1]) } else { '' }
    if ($app -match '(?i)\\(nc|nc64|ncat|netcat|socat|psexec|psexec64|psexesvc|paexec|chisel|ngrok|frpc|frps|tvnserver|winvnc|vncserver|radmin|anydesk|teamviewer|tftpd32|tftpd64)\.exe$') { return 'hacking/remote-access tool' }
    if ($app -match '(?i)^[a-z]:\\(users\\|temp\\|windows\\temp\\|perflogs\\|\$recycle\.bin\\)') { return 'program in a user-writable folder' }
    $proto = if ($Text -match '(?i)\|Protocol=(\d+)\|') { $Matches[1] } else { '' }
    $ports = @([regex]::Matches($Text, '(?i)\|LPort(?:2_10)?=([^|]+)') | ForEach-Object { $_.Groups[1].Value })
    if (-not $app -and $ports.Count -eq 0 -and $proto -in @('', '6', '17') -and $Text -notmatch '(?i)\|(Svc|AppPkgId|RA4|RA42|RMauth|TTK)=') { return 'opens every inbound port' }
    $allowed = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $bad = @($ports | Where-Object { $_ -in @('23', '69', '512', '513', '514', '1337', '4444', '5554', '5800', '5900', '5901', '6666', '6667', '12345', '31337') -and -not (Test-AllowedPortFilter -AllowedSpecs $allowed -LocalPort $_ -Protocol $proto) })
    if ($bad.Count -gt 0 -and $bad.Count -eq $ports.Count) { return "opens insecure port $($bad -join ', ')" }
    return $null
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
    if ($k -eq 'software\policies\microsoft\windowsfirewall\firewallrules') { $fwWhy = Test-CpxFwRuleText "$Data"; if ($fwWhy) { return "policy firewall rule: $fwWhy" } }
    if ($k -match '^software\\policies\\microsoft\\windowsfirewall\\\w+profile\\(authorizedapplications|globallyopenports)\\list$' -and -not (Test-CpxKeepSoftware "$Name")) {
        $fp = "$Name" -split ':'
        if ($k -notmatch 'globallyopenports' -or $fp.Count -lt 2 -or -not (Test-AllowedPortFilter -AllowedSpecs @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ }) -LocalPort $fp[0] -Protocol $fp[1])) { return 'policy lets a program or port through the firewall' }
    }
    if ($k -eq 'software\policies\microsoft\edge' -and $n -in @('smartscreenenabled', 'smartscreenpuaenabled') -and $num -eq 0) { return 'policy disables Edge SmartScreen' }
    if ($k -eq 'software\policies\google\chrome' -and $n -eq 'safebrowsingprotectionlevel' -and $num -eq 0) { return 'policy disables Chrome Safe Browsing' }
    if ($k -eq 'software\policies\microsoft\windows nt\terminal services' -and $n -in @('fallowunsolicited', 'fallowunsolicitedfullcontrol', 'fallowtogethelp', 'fallowfullcontrol') -and $num -eq 1) { return 'policy enables Remote Assistance' }
    if ($k -eq 'software\policies\microsoft\windows\installer' -and $n -eq 'alwaysinstallelevated' -and $num -eq 1) { return 'policy enables AlwaysInstallElevated' }
    if ($k -eq 'software\microsoft\windows\currentversion\policies\system' -and $n -eq 'enablelua' -and $num -eq 0) { return 'policy disables UAC' }
    if ($k -eq 'software\microsoft\windows\currentversion\policies\system' -and $n -in @('disabletaskmgr', 'disableregistrytools', 'disablechangepassword', 'disablelockworkstation') -and $num -ge 1) { return 'policy blocks an administration tool' }
    if ($k -match '^software\\microsoft\\windows\\currentversion\\policies\\explorer(\\(disallowrun|restrictrun))?$' -and ($k -match 'run$' -or ($n -in @('disallowrun', 'restrictrun', 'nosecuritytab', 'nocontrolpanel', 'nodrives', 'noviewondrive', 'nowindowsupdate') -and $num -ge 1))) { return 'policy blocks programs or settings' }
    if ($k -eq 'software\policies\microsoft\windows\system' -and $n -eq 'disablecmd' -and $num -ge 1) { return 'policy blocks the command prompt' }
    if ($k -eq 'software\policies\microsoft\windows\control panel\desktop' -and $n -in @('screensaveactive', 'screensaverissecure') -and $num -eq 0) { return 'policy switches the screen lock off' }
    if ($k -eq 'software\microsoft\windows\currentversion\policies\attachments' -and $n -eq 'savezoneinformation' -and $num -eq 1) { return 'policy removes the mark of downloaded files' }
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
        } elseif ($section -eq 'Kerberos Policy' -and $ln -match '^\s*(?<k>\w+)\s*=\s*(?<v>-?\d+)\s*$') {
            # Log-on tickets: 10 hours, renewable for 7 days, service tickets 600 minutes, clocks 5 minutes apart
            $k = $Matches['k']; $v = [int64]$Matches['v']; $new = $null
            if ($k -ieq 'MaxTicketAge' -and ($v -le 0 -or $v -gt 10)) { $new = 10 }
            elseif ($k -ieq 'MaxRenewAge' -and ($v -le 0 -or $v -gt 7)) { $new = 7 }
            elseif ($k -ieq 'MaxServiceAge' -and ($v -le 0 -or $v -gt 600)) { $new = 600 }
            elseif ($k -ieq 'MaxClockSkew' -and ($v -lt 0 -or $v -gt 5)) { $new = 5 }
            elseif ($k -ieq 'TicketValidateClient' -and $v -ne 1) { $new = 1 }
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
    $dangerSvcRights = @('DC', 'SD', 'WD', 'WO', 'GA', 'GW', 'KA', 'FA')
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

# ---------------------------------------------------------------------
# VM safety check: can this machine still start, log in and go online?
# Runs last and repairs what is broken. It never restarts the VM.
# ---------------------------------------------------------------------
$script:CpxDriversOff = @()
$script:CpxSafeFixed = @()
$script:CpxSafeBad = @()

function Add-CpxSafe([bool]$Ok, [string]$Text) {
    if ($Ok) { $script:CpxSafeFixed += $Text; Add-CpxChange 'VM-Safety' "Repaired: $Text" } else { $script:CpxSafeBad += $Text; Add-CpxTodo "VM SAFETY, fix this before you restart: $Text" }
}

function Repair-CpxStart([string]$Name, [int]$Want, [string]$Why) {
    # A service or driver Windows needs that is switched off gets its start type back.
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if ("$(Get-CpxRegValue $key 'Start')" -ne '4') { return }
    if ($Want -eq 2 -or $Want -eq 3) {
        $mode = if ($Want -eq 2) { 'Automatic' } else { 'Manual' }
        try { Set-Service -Name $Name -StartupType $mode -ErrorAction Stop } catch {}
    }
    if ("$(Get-CpxRegValue $key 'Start')" -eq '4') { try { Set-ItemProperty -LiteralPath $key -Name 'Start' -Value $Want -Type DWord -ErrorAction Stop } catch {} }
    Add-CpxSafe ("$(Get-CpxRegValue $key 'Start')" -ne '4') "$Name was switched off ($Why)"
}

function Invoke-CpxSafetyCheck {
    if (-not $script:CpxRan) { return }
    $script:CpxSafeFixed = @(); $script:CpxSafeBad = @()
    Write-Host "`nVM safety check: can this machine still start, log in and go online?" -ForegroundColor Cyan
    $before = @{}
    $snap = Get-CpxVar 'CpStartBefore' $null
    if ($snap -is [hashtable]) { $before = $snap }
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $smK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $winDir = "$env:SystemRoot"

    # 1. Services without which Windows does not start, does not log in or does not go online, with what they need
    try {
        $must = [ordered]@{
            RpcSs = 2; DcomLaunch = 2; RpcEptMapper = 2; LSM = 2; Power = 2; PlugPlay = 3; gpsvc = 2; ProfSvc = 2; Winmgmt = 2; nsi = 2; BFE = 2; mpssvc = 2
            Dhcp = 2; Dnscache = 2; SamSs = 2; EventLog = 2; EventSystem = 2; CryptSvc = 2; UserManager = 2; CoreMessagingRegistrar = 2; SystemEventsBroker = 2
            BrokerInfrastructure = 2; TimeBrokerSvc = 3; Schedule = 2; LanmanWorkstation = 2; StateRepository = 3; AppXSvc = 3; TrustedInstaller = 3; msiserver = 3
            Appinfo = 3; NlaSvc = 2; netprofm = 3; KeyIso = 3; VaultSvc = 3; sppsvc = 2; ClipSVC = 3; camsvc = 3; DeviceInstall = 3; DsmSvc = 3; hidserv = 3
            TextInputManagementService = 2; TabletInputService = 3; Wcmsvc = 2; netman = 3
        }
        if ($script:CpxIsDC) { foreach ($sn in @('NTDS', 'Kdc', 'Netlogon', 'DNS', 'DFSR', 'ADWS', 'W32Time', 'IsmServ')) { $must[$sn] = 2 } }
        # Virtual machine tools, required services and the scoring client: only when they were on before
        $extra = @($before.Keys | Where-Object { $_ -match '^(?i)(VMTools|VGAuthService|vm3dservice|VBoxService|vmic\w+|qemu-ga|spice-agent|vdservice|xenagent|xensvc|prl_\w+|CCS\w*|CyberPatriot\w*)$' })
        $extra += @(Get-CpxVar 'CpSvcBefore' @()) + @(Get-CpxVar 'KeepServices' @())
        foreach ($sn in @($extra | Where-Object { $_ })) {
            $old = "$($before["$sn"])" -replace '\|.*$', ''
            if ($old -and $old -ne '4' -and -not $must.Contains("$sn")) { $must["$sn"] = [int]$old }
        }
        $driverStart = @{ Afd = 1; Tdx = 1; nsiproxy = 1; mpsdrv = 3; HTTP = 3; rdbss = 1; mrxsmb = 3; mrxsmb20 = 3; bowser = 3; srvnet = 3; srv2 = 3; NetBT = 1; condrv = 3; ndisuio = 3 }
        $seen = @{}
        $queue = [System.Collections.Generic.Queue[string]]::new()
        foreach ($sn in @($must.Keys)) { $queue.Enqueue("$sn|") }
        while ($queue.Count -gt 0) {
            $sn, $for = $queue.Dequeue() -split '\|', 2
            if (-not $sn -or $seen.ContainsKey($sn)) { continue }
            $seen[$sn] = $true
            $key = "$svcRoot\$sn"
            $now = Get-CpxRegValue $key 'Start'
            if ($null -eq $now) {
                if ($before.ContainsKey($sn) -and -not $for) { Add-CpxSafe $false "the service entry of $sn is gone" }
                continue
            }
            $want = "$($before[$sn])" -replace '\|.*$', ''
            if (-not $want -or $want -eq '4') { $want = if ($must.Contains($sn)) { $must[$sn] } elseif ($driverStart.ContainsKey($sn)) { $driverStart[$sn] } else { 3 } }
            Repair-CpxStart $sn ([int]$want) $(if ($for) { "$for needs it" } else { 'Windows needs it' })
            $deps = @(Get-CpxRegValue $key 'DependOnService' | ForEach-Object { $_ } | Where-Object { "$_".Trim() })
            if ($sn -eq 'LanmanWorkstation' -and @($deps | Where-Object { $_ -ieq 'MRxSmb10' }).Count -gt 0) {
                $smb1 = "$(Get-CpxRegValue "$svcRoot\mrxsmb10" 'Start')"
                if ($smb1 -eq '4' -or -not $smb1) {
                    # SMB1 is off for good: without this change the network client would wait for it and not start.
                    $deps = @($deps | Where-Object { $_ -ine 'MRxSmb10' })
                    Set-CpxReg $key 'DependOnService' ([string[]]$deps) 'MultiString' -Area 'VM-Safety'
                }
            }
            foreach ($d in $deps) { if ("$d" -notmatch '^\+' -and "$d" -ine 'mrxsmb10') { $queue.Enqueue("$d|$sn") } }
        }
    } catch { Warn "VM safety step 1 (services) error: $($_.Exception.Message)" }

    # 2. Drivers that load at start-up (disk, network, screen ...) and were on before
    try {
        foreach ($dn in @($before.Keys)) {
            $st, $ty = $before[$dn] -split '\|'
            if ($st -notin @('0', '1') -or $ty -notin @('1', '2', '8')) { continue }
            if ($dn -match '^(?i)mrxsmb10$' -or $dn -in $script:CpxDriversOff) { continue }
            $now = Get-CpxRegValue "$svcRoot\$dn" 'Start'
            if ($null -eq $now) { Add-CpxSafe $false "the entry of the start-up driver $dn is gone (saved in service-start-before.csv)"; continue }
            if ("$now" -eq '4') { Repair-CpxStart $dn ([int]$st) 'start-up driver' }
        }
    } catch { Warn "VM safety step 2 (drivers) error: $($_.Exception.Message)" }

    # 3. Log-on: desktop shell, userinit, authentication packages, start-up check, search path
    try {
        $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $hasExplorer = Test-Path -LiteralPath "$winDir\explorer.exe"
        $core = "$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'InstallationType')" -eq 'Server Core'
        $shell = "$(Get-CpxRegValue $wl 'Shell')".Trim()
        if ($hasExplorer -and -not $core -and $shell -ne 'explorer.exe') {
            Set-CpxReg $wl 'Shell' 'explorer.exe' 'String' -Area 'VM-Safety'
            Add-CpxSafe ("$(Get-CpxRegValue $wl 'Shell')" -eq 'explorer.exe') "the desktop program was '$shell'"
        } elseif (-not $hasExplorer -and $shell -notmatch '(?i)\b(cmd|powershell|sconfig)(\.exe|\.cmd)?\b' -and (Test-Path -LiteralPath "$winDir\System32\cmd.exe")) {
            # Server Core has no desktop: explorer.exe or an unknown program as shell would show a black screen.
            Set-CpxReg $wl 'Shell' 'cmd.exe /c "cd /d "%USERPROFILE%" & start cmd.exe /k runonce.exe /AlternateShellStartup"' 'String' -Area 'VM-Safety'
            Add-CpxSafe ("$(Get-CpxRegValue $wl 'Shell')" -notmatch '^(?i)explorer') 'this Windows has no desktop program, the command window is the shell again'
        }
        $ui = "$(Get-CpxRegValue $wl 'Userinit')"
        if ($ui -notmatch '(?i)userinit\.exe') {
            Set-CpxReg $wl 'Userinit' "$winDir\system32\userinit.exe," 'String' -Area 'VM-Safety'
            Add-CpxSafe ("$(Get-CpxRegValue $wl 'Userinit')" -match '(?i)userinit\.exe') "the log-on program was '$ui'"
        }
        $lsaK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        foreach ($pk in @(@('Authentication Packages', 'msv1_0'), @('Notification Packages', 'scecli'))) {
            $have = @(Get-CpxRegValue $lsaK $pk[0] | ForEach-Object { $_ } | Where-Object { "$_".Trim() })
            if (@($have | Where-Object { $_ -ieq $pk[1] }).Count -eq 0) {
                Set-CpxReg $lsaK $pk[0] ([string[]](@($pk[1]) + $have)) 'MultiString' -Area 'VM-Safety'
                Add-CpxSafe (@(Get-CpxRegValue $lsaK $pk[0] | ForEach-Object { $_ }) -contains $pk[1]) "$($pk[1]) was missing in '$($pk[0])', nobody could log in"
            }
        }
        $be = @(Get-CpxRegValue $smK 'BootExecute' | ForEach-Object { $_ } | Where-Object { "$_".Trim() })
        if (@($be | Where-Object { $_ -match '^(?i)autocheck\s+autochk' }).Count -eq 0) { Set-CpxReg $smK 'BootExecute' ([string[]](@('autocheck autochk *') + $be)) 'MultiString' -Area 'VM-Safety' }
        foreach ($sb in @('Minimal', 'Network')) {
            if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$sb")) { Add-CpxTodo "Safe Mode ($sb) is broken: the key HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\$sb is missing. Copy it from a healthy Windows of the same version." }
        }
        $envK = "$smK\Environment"
        $pathNow = "$(Get-CpxRegValue $envK 'Path')"
        $pathDirs = @($pathNow -split ';' | ForEach-Object { ($_ -replace '(?i)%SystemRoot%|%windir%', $winDir).Trim().Trim('"').TrimEnd('\') } | Where-Object { $_ })
        $pathAdd = @(foreach ($pd in @('%SystemRoot%\system32', '%SystemRoot%', '%SystemRoot%\System32\Wbem', '%SystemRoot%\System32\WindowsPowerShell\v1.0\')) { if ($pathDirs -notcontains ($pd -replace '%SystemRoot%', $winDir).TrimEnd('\')) { $pd } })
        if ($pathAdd.Count -gt 0) { Set-CpxReg $envK 'Path' ((@($pathAdd) + @($pathNow -split ';' | Where-Object { $_.Trim() })) -join ';') 'ExpandString' -Area 'VM-Safety' }
        if ("$(Get-CpxRegValue $envK 'ComSpec')" -notmatch '(?i)\\system32\\cmd\.exe$') { Set-CpxReg $envK 'ComSpec' '%SystemRoot%\system32\cmd.exe' 'ExpandString' -Area 'VM-Safety' }
        # A command left in the Setup key runs instead of the log-on screen at the next start
        $setK = 'HKLM:\SYSTEM\Setup'
        $setCmd = "$(Get-CpxRegValue $setK 'CmdLine')".Trim()
        if ("$(Get-CpxRegValue $setK 'SetupType')" -notin @('', '0') -and "$(Get-CpxRegValue $setK 'SystemSetupInProgress')" -in @('', '0')) {
            Set-CpxReg $setK 'SetupType' 0 -Area 'VM-Safety'
            if ($setCmd) { Set-CpxReg $setK 'CmdLine' '' 'String' -Area 'VM-Safety' }
            Add-CpxSafe ("$(Get-CpxRegValue $setK 'SetupType')" -eq '0') "the next start would have run '$setCmd' instead of the log-on screen"
        }
        # Smart cards only: nobody could log in with a password any more
        if ("$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ScForceOption')" -eq '1') {
            Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ScForceOption' 0 -Area 'VM-Safety'
            Add-CpxSafe $true 'log-on was allowed with a smart card only'
        }
    } catch { Warn "VM safety step 3 (log-on settings) error: $($_.Exception.Message)" }

    # 4. Rights: a "deny" for everybody, or administrators missing from the log-on right, locks all people out
    try {
        $rf = Join-Path $script:CpxBackupDir 'safety-rights.inf'
        & secedit.exe /export /cfg $rf /areas USER_RIGHTS /quiet 2>&1 | Out-Null
        $rights = @{}
        foreach ($ln in @(Get-Content -LiteralPath $rf -ErrorAction Stop)) { if ($ln -match '^\s*(Se\w+)\s*=\s*(.*)$') { $rights[$Matches[1]] = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } }
        $all = '^(?i)(\*S-1-1-0|\*S-1-5-11|\*S-1-5-4|\*S-1-5-32-544|\*S-1-5-32-545|Everyone|Users|Administrators|Authenticated Users|INTERACTIVE)$'
        $new = [ordered]@{}
        foreach ($dr in @('SeDenyInteractiveLogonRight', 'SeDenyServiceLogonRight', 'SeDenyBatchLogonRight')) {
            if (@($rights[$dr] | Where-Object { $_ -match $all }).Count -gt 0) { $new[$dr] = @($rights[$dr] | Where-Object { $_ -notmatch $all }) -join ',' }
        }
        if ($rights.Count -gt 0) {
            if (@($rights['SeInteractiveLogonRight'] | Where-Object { $_ -match '^(?i)(\*S-1-5-32-544|Administrators)$' }).Count -eq 0) { $new['SeInteractiveLogonRight'] = (@('*S-1-5-32-544') + @($rights['SeInteractiveLogonRight'] | Where-Object { $_ })) -join ',' }
            if (@($rights['SeImpersonatePrivilege'] | Where-Object { $_ -match '^(?i)(\*S-1-5-6|SERVICE)$' }).Count -eq 0) { $new['SeImpersonatePrivilege'] = (@('*S-1-5-19', '*S-1-5-20', '*S-1-5-32-544', '*S-1-5-6') + @($rights['SeImpersonatePrivilege'] | Where-Object { $_ }) | Select-Object -Unique) -join ',' }
            if (@($rights['SeChangeNotifyPrivilege'] | Where-Object { $_ -match '^(?i)(\*S-1-1-0|Everyone|\*S-1-5-11|\*S-1-5-32-545|Users|Authenticated Users)$' }).Count -eq 0) { $new['SeChangeNotifyPrivilege'] = '*S-1-1-0,*S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-32-545' }
        }
        if ($new.Count -gt 0) {
            $rn = Join-Path $script:CpxBackupDir 'safety-rights-new.inf'
            Set-Content -LiteralPath $rn -Encoding Unicode -ErrorAction Stop -Value (@('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]') + @($new.Keys | ForEach-Object { "$_ = $($new[$_])" }))
            & secedit.exe /configure /db (Join-Path $script:CpxBackupDir 'safety-rights.sdb') /cfg $rn /areas USER_RIGHTS /quiet 2>&1 | Out-Null
            Add-CpxSafe ($LASTEXITCODE -eq 0) "user rights that lock people or services out ($(@($new.Keys) -join ', '))"
        }
    } catch { Warn "VM safety step 4 (user rights) error: $($_.Exception.Message)" }

    # 5. At least one administrator who can log in, and the person at the keyboard is not switched off
    if (-not $script:CpxIsDC) {
        try {
            $me = "$env:USERNAME"
            $mine = Get-LocalUser -Name $me -ErrorAction SilentlyContinue
            if ($mine -and -not $mine.Enabled) { Enable-LocalUser -Name $me -ErrorAction SilentlyContinue; Add-CpxSafe ([bool](Get-LocalUser -Name $me -ErrorAction SilentlyContinue).Enabled) "your own account $me was switched off" }
            $admGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
            $adm = @()
            try { $adm = @(Get-LocalGroupMember -Group $admGroup.Name -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) } catch {
                # One deleted account in the group makes the normal command fail.
                $adm = @(& net.exe localgroup "$($admGroup.Name)" 2>$null | Select-Object -Skip 6 | Where-Object { "$_".Trim() -and "$_" -notmatch '^The command' } | ForEach-Object { "$_".Trim() })
            }
            $live = @(foreach ($a in $adm) {
                $dom, $leaf = if ($a -match '^(.+)\\(.+)$') { $Matches[1], $Matches[2] } else { '', $a }
                if ($dom -and $dom -ine $env:COMPUTERNAME) { $a; continue }
                $lu = Get-LocalUser -Name $leaf -ErrorAction SilentlyContinue
                if ($lu -and $lu.Enabled) { $lu.Name }
            })
            if ($live.Count -eq 0 -and $mine) {
                Add-LocalGroupMember -Group $admGroup.Name -Member $me -ErrorAction SilentlyContinue
                Add-CpxSafe (@(Get-LocalGroupMember -Group $admGroup.Name -ErrorAction SilentlyContinue | Where-Object { ("$($_.Name)" -split '\\')[-1] -ieq $me }).Count -gt 0) "no administrator could log in any more, $me is an administrator again"
            }
        } catch { Warn "VM safety step 5 (administrators) error: $($_.Exception.Message)" }
    }

    # 6. Network: programs may go out, TCP/IP is on, gateway and DNS server are still there
    try {
        foreach ($fp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { "$($_.DefaultOutboundAction)" -eq 'Block' })) {
            Set-NetFirewallProfile -Profile $fp.Name -DefaultOutboundAction Allow -ErrorAction SilentlyContinue
            Add-CpxSafe ("$((Get-NetFirewallProfile -Profile $fp.Name -ErrorAction SilentlyContinue).DefaultOutboundAction)" -ne 'Block') "the $($fp.Name) firewall blocked everything that goes out"
        }
        foreach ($nb in @(Get-NetAdapterBinding -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $false })) {
            Enable-NetAdapterBinding -Name $nb.Name -ComponentID 'ms_tcpip' -ErrorAction SilentlyContinue
            Add-CpxSafe $true "TCP/IP was off on the network card '$($nb.Name)'"
        }
        $routes = @(Get-CpxVar 'CpRouteBefore' @())
        if ($routes.Count -gt 0) {
            $getRoute = { @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { "$($_.NextHop)" -ne '0.0.0.0' }).Count -gt 0 }
            if (-not (& $getRoute)) {
                try { Start-Service -Name Dhcp -ErrorAction SilentlyContinue } catch {}
                $rp = Start-Process -FilePath "$winDir\System32\ipconfig.exe" -ArgumentList '/renew' -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
                if ($rp) { [void]$rp.WaitForExit(30000) }
                if (-not (& $getRoute)) { foreach ($r in $routes) { New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $r.InterfaceIndex -NextHop "$($r.NextHop)" -ErrorAction SilentlyContinue | Out-Null } }
                Add-CpxSafe (& $getRoute) "the way to the internet (gateway $($routes[0].NextHop)) was gone"
            }
        }
        foreach ($dn in @(Get-CpxVar 'CpDnsBefore' @())) {
            $nowDns = @((Get-DnsClientServerAddress -InterfaceIndex $dn.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
            if ($nowDns.Count -eq 0 -and $dn.InterfaceIndex) {
                Set-DnsClientServerAddress -InterfaceIndex $dn.InterfaceIndex -ServerAddresses @($dn.ServerAddresses) -ErrorAction SilentlyContinue
                Add-CpxSafe (@((Get-DnsClientServerAddress -InterfaceIndex $dn.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ }).Count -gt 0) "the DNS server ($(@($dn.ServerAddresses) -join ' ')) was gone"
            }
        }
    } catch { Warn "VM safety step 6 (network) error: $($_.Exception.Message)" }

    # 7. Normal users can still read the Windows and program folders
    try {
        foreach ($fd in @($winDir, "$winDir\System32", "$env:ProgramFiles")) {
            if (-not $fd -or -not (Test-Path -LiteralPath $fd)) { continue }
            $acl = Get-Acl -LiteralPath $fd -ErrorAction Stop
            $read = @($acl.Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.IdentityReference)" -match '(?i)\\Users$|^Everyone$|Authenticated Users$|S-1-5-32-545|S-1-1-0|S-1-5-11' })
            if ($read.Count -gt 0 -or @($acl.Access).Count -eq 0) { continue }
            & icacls.exe $fd /grant '*S-1-5-32-545:(OI)(CI)(RX)' /C /Q 2>&1 | Out-Null
            Add-CpxSafe ($LASTEXITCODE -eq 0) "normal users could not read $fd"
        }
    } catch { Warn "VM safety step 7 (folder rights) error: $($_.Exception.Message)" }

    # 8. Room left on the system drive
    try {
        $freeNow = [math]::Round((New-Object System.IO.DriveInfo 'C').AvailableFreeSpace / 1GB, 1)
        if ($freeNow -lt 1) { Add-CpxTodo "Only $freeNow GB free on drive C. Empty the recycle bin and run Disk Cleanup before you install anything, a full disk can stop Windows from starting." }
    } catch {}

    $fixedN = @($script:CpxSafeFixed).Count; $badN = @($script:CpxSafeBad).Count
    $rep = @("VM safety check $(Get-Date -Format 's')", "Repaired: $fixedN   Still broken: $badN", '') + @($script:CpxSafeFixed | ForEach-Object { "[repaired] $_" }) + @($script:CpxSafeBad | ForEach-Object { "[STILL BROKEN] $_" })
    if ($fixedN + $badN -eq 0) { $rep += 'Nothing that Windows needs to start, log in or go online was broken.' }
    try { Set-Content -LiteralPath (Join-Path $script:CpxNotes 'VM-Safety.txt') -Value $rep -Encoding UTF8 -ErrorAction Stop } catch {}
    if ($badN -gt 0) {
        if (Get-Command Update-CpxChecklist -ErrorAction SilentlyContinue) { Update-CpxChecklist }
        else { try { Add-Content -LiteralPath $script:CpxChecklist -Value @($script:CpxSafeBad | ForEach-Object { "[ ] VM SAFETY, fix this before you restart: $_" }) -Encoding UTF8 -ErrorAction Stop } catch {} }
    }
    Check-Health "VM safety check: Windows can start, log in and go online ($fixedN repaired)" ($badN -eq 0)
    try { [CpConsole]::End() } catch {}
}

function Invoke-CpxHealth {
    # Called from Section 13 (after the Group Policy refresh and the base re-assertion).
    if (-not $script:CpxRan) { return }
    if (-not (Get-Command Check-Health -ErrorAction SilentlyContinue)) { return }
    Write-Host "  --- Extension Pack read-back ---" -ForegroundColor Cyan
    $reasserted = [System.Collections.Generic.List[string]]::new()
    $bad = [System.Collections.Generic.List[string]]::new()
    $total = 0; $ok = 0
    $latest = [ordered]@{}
    foreach ($e in $script:CpxExpect) { $latest["$($e.Path)|$($e.Name)".ToLowerInvariant()] = $e }
    foreach ($e in $latest.Values) {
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
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2 -Area 'DomainController'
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
    } catch { Warn "EXT step G (services) error: $($_.Exception.Message)" }
    try {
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
    } catch { Warn "EXT step R2 (start-up values) error: $($_.Exception.Message)" }
    try {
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
    } catch { Warn "EXT step R2 (start-up values) error: $($_.Exception.Message)" }
    try {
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
    } catch { Warn "EXT step R5 (planted policies) error: $($_.Exception.Message)" }
    try {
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
    } catch { Warn "EXT step S (more benchmark settings) error: $($_.Exception.Message)" }
    try {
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
# SECTION 11Y-11T: MORE EXTENSION PACKS (same text in Desktop and Server-Combined)
# =====================================================================
# Shared helpers for the packs below. They build on the Section 11X functions.
$script:CpxInfoNotes = Join-Path $script:CpxNotes 'CP-Info-Notes.txt'
$script:CpxNoteList = [System.Collections.Generic.List[string]]::new()
$script:CpxDeepCache = @{}
$script:CpxSigSeen = @{}
$script:CpxSigWorks = $null
$script:CpxSecretHits = @()
$script:CpxBadPathRx = '(?i)\\(Users\\|Temp\\|PerfLogs\\|\$Recycle\.Bin\\|AppData\\)'
$script:CpxSys32 = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }

function Add-CpxNote([string]$Text) {
    # Good to know, nothing to fix: goes to CP-Info-Notes.txt and the log, not to the checklist.
    $Text = ($Text -replace '\s*[\r\n]+\s*', ' ').Trim()
    if (-not $Text -or $script:CpxNoteList.Contains($Text)) { return }
    $script:CpxNoteList.Add($Text)
    try { "$((Get-Date).ToString('T')) [NOTE] $Text" | Out-File $LogFile -Append -ErrorAction SilentlyContinue } catch {}
}

function Add-CpxTodoList([string]$Title, $Items, [int]$Show = 10) {
    # One checklist line for many findings of the same kind; the complete list goes to the notes file.
    $u = @($Items | Where-Object { $_ } | Select-Object -Unique)
    if ($u.Count -eq 0) { return }
    $line = "$Title ($($u.Count)): $((@($u | Select-Object -First $Show)) -join '; ')"
    if ($u.Count -gt $Show) {
        $line += "; ... the rest is in $($script:CpxInfoNotes)"
        Add-CpxNote "$Title : $($u -join '; ')"
    }
    Add-CpxTodo $line
}

function Get-CpxDeepFiles([string]$Root, [int]$Depth = 6) {
    # Walks a folder tree once; the later steps use the same list again.
    $key = "$Root|$Depth".ToLowerInvariant()
    if (-not $script:CpxDeepCache.ContainsKey($key)) {
        $script:CpxDeepCache[$key] = @(Get-ChildItem -LiteralPath $Root -Recurse -Depth $Depth -File -Force -ErrorAction SilentlyContinue)
    }
    return $script:CpxDeepCache[$key]
}

function Test-CpxSigWorks {
    # Signature checks mean nothing while the certificate service is broken: test them on Windows itself first.
    if ($null -eq $script:CpxSigWorks) {
        $s = ''
        try { $s = "$((Get-AuthenticodeSignature -LiteralPath (Join-Path $script:CpxSys32 'kernel32.dll') -ErrorAction Stop).Status)" } catch {}
        $script:CpxSigWorks = ($s -eq 'Valid')
        if (-not $script:CpxSigWorks) { Add-CpxNote 'File signatures could not be checked on this computer, so unsigned files were not judged.' }
    }
    return $script:CpxSigWorks
}

function Test-CpxModuleOk([string]$Spec) {
    # $true when the file a registry entry points to is missing (nothing can load), belongs to Windows, or is validly signed.
    $fp = [Environment]::ExpandEnvironmentVariables("$Spec").Trim()
    if (-not $fp) { return $true }
    if ($fp -match '^"([^"]+)"') { $fp = $Matches[1] }
    elseif ($fp -match '(?i)^(.+?\.(dll|exe|ocx|cpl|sys|tsp|acm|ax|drv))(?=[\s,]|$)') { $fp = $Matches[1] }
    $fp = $fp -replace '^\\\?\?\\', '' -replace '(?i)^\\SystemRoot\\', "$env:SystemRoot\" -replace '(?i)^system32\\', "$($script:CpxSys32)\"
    if ($fp -match '^\\\\') { return $false }
    if ($fp -notmatch '^[A-Za-z]:\\') { $fp = Join-Path $script:CpxSys32 $fp }
    if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { return $true }
    if (-not (Test-CpxSigWorks)) { return $true }
    # Checking a signature takes a moment and many entries name the same file, so each file is checked once.
    if (-not $script:CpxSigSeen.ContainsKey($fp)) { $script:CpxSigSeen[$fp] = ("$((Get-AuthenticodeSignature -LiteralPath $fp -ErrorAction SilentlyContinue).Status)" -eq 'Valid') }
    if ($script:CpxSigSeen[$fp]) { return $true }
    if ($fp -like "$env:SystemRoot\*") {
        try { if ("$((Get-Acl -LiteralPath $fp -ErrorAction Stop).Owner)" -match 'TrustedInstaller') { return $true } } catch {}
    }
    return $false
}

function Remove-CpxRegKey([string]$Path, [string]$Area, [string]$Why) {
    # Saves the key to a .reg file in the backup folder, then deletes it with everything below it.
    try {
        $native = ConvertTo-CpxNativeKey $Path
        $leaf = $native -replace '[^\w.-]+', '_'
        if ($leaf.Length -gt 100) { $leaf = $leaf.Substring($leaf.Length - 100) }
        $out = Join-Path $script:CpxBackupDir ("key_{0}_{1}.reg" -f (Get-Date -Format 'HHmmss'), $leaf)
        & reg.exe export $native $out /y 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'it could not be saved first' }
        $cut = $native.LastIndexOf('\')
        $k = Open-CpxRegKey $native.Substring(0, $cut) $true
        if ($null -eq $k) { throw 'the key cannot be opened' }
        try { $k.DeleteSubKeyTree($native.Substring($cut + 1)) } finally { $k.Close() }
        Add-CpxChange $Area "Removed $native ($Why)" 'present' $out
        return $true
    } catch {
        Warn "EXT: could not remove $Path : $($_.Exception.Message)"
        return $false
    }
}

function Resolve-CpxBadModule {
    # A file that Windows or Explorer loads by itself, from a user/temp folder or without a valid signature:
    # unhook it (aggressive mode) or report it. With -Value only that value goes, otherwise the whole key.
    param([string]$What, [string]$Module, [string]$Key, [string]$Value = '', [string]$Area = 'Persistence')
    if (-not "$Module".Trim() -or (Test-CpxKeepSoftware "$What $Module")) { return }
    if ([Environment]::ExpandEnvironmentVariables($Module) -notmatch $script:CpxBadPathRx -and (Test-CpxModuleOk $Module)) { return }
    if ($script:CpxAggressive) {
        if ($Value) { Remove-CpxRegValue $Key $Value $Area; if ($null -eq (Get-CpxRegValue $Key $Value)) { return } }
        elseif (Remove-CpxRegKey $Key $Area "$What loads $Module") { return }
    }
    Add-CpxTodo "$What loads a suspicious or unsigned file: $Module (key $Key)"
}

function Update-CpxChecklist {
    # Section 11X writes the checklist before these packs run, so what they found is added to its list here.
    try {
        $notes = [System.Collections.Generic.List[string]]::new()
        $notes.Add("Things worth knowing, nothing here needs a fix ($(Get-Date -Format 's'))")
        foreach ($n in $script:CpxNoteList) { $notes.Add("- $n") }
        Set-Content -LiteralPath $script:CpxInfoNotes -Value $notes -Encoding UTF8 -ErrorAction Stop
    } catch {}
    try {
        $old = @(Get-Content -LiteralPath $script:CpxChecklist -Encoding UTF8 -ErrorAction Stop)
        $have = @{}
        foreach ($l in $old) { $have["$l"] = $true }
        $new = @($script:CpxTodo | Where-Object { -not $have.ContainsKey("[ ] $_") } | ForEach-Object { "[ ] $_" })
        $at = [Array]::IndexOf([string[]]$old, 'Always-manual items:')
        if ($at -lt 1) { $at = $old.Count }
        $cl = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $at; $i++) {
            if ($i -eq $at - 1 -and -not $old[$i].Trim()) { continue }
            if ($new.Count -gt 0 -and $old[$i] -eq '  (none)') { continue }
            $cl.Add($old[$i])
        }
        foreach ($l in $new) { $cl.Add($l) }
        $cl.Add('')
        for ($i = $at; $i -lt $old.Count; $i++) { $cl.Add($old[$i]) }
        if (-not $have.ContainsKey('Other files made by this script:')) {
            $cl.Add('')
            $cl.Add('Other files made by this script:')
            $cl.Add("  - $($script:CpxInfoNotes) (extra details, nothing to fix)")
            foreach ($rf in @($script:Cpx3Surface, $script:Cpx4Forensics, $script:Cpx5Report)) { if ($rf -and (Test-Path -LiteralPath $rf)) { $cl.Add("  - $rf") } }
        }
        Set-Content -LiteralPath $script:CpxChecklist -Value $cl -Encoding UTF8 -ErrorAction Stop
        Info "EXT: checklist now has $($script:CpxTodo.Count) item(s) for you: $($script:CpxChecklist)"
    } catch { Warn "EXT: could not add the last findings to the checklist: $($_.Exception.Message)" }
}

function Invoke-CpxPackHealth {
    # Read-back of the packs. Their registry values are checked together with those of Section 11X.
    if (-not (Get-Variable -Name Cpx2Ran -Scope Script -ValueOnly -ErrorAction SilentlyContinue)) { return }
    $guest501 = $null
    try { $guest501 = @(if ($script:CpxIsDC) { Get-ADUser -Identity "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)-501" -ErrorAction Stop } else { Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { "$($_.SID)" -match '-501$' } })[0] } catch {}
    if ($guest501) { Check-Health "EXT built-in Guest account ('$($guest501.Name)') disabled" (-not $guest501.Enabled) }
    $bcdNow = (@(& bcdedit.exe /enum '{current}' 2>$null) -join "`n")
    if ($bcdNow) { Check-Health 'EXT Windows only starts signed drivers (test signing is off)' ($bcdNow -notmatch '(?im)^\s*(testsigning|nointegritychecks)\s+Yes\b') }
    if ($script:CpxIsDC) {
        Check-Health 'EXT DC requires LDAP channel binding' ("$(Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding')" -eq '2')
    }
    $pp = (@(& netsh.exe interface portproxy show all 2>$null) -join '')
    Check-Health 'EXT no port forwarding (netsh portproxy)' ($pp -notmatch '\d+\.\d+\.\d+\.\d+')
    if (Get-Command Invoke-Cpx6Health -ErrorAction SilentlyContinue) { Invoke-Cpx6Health }
    if (Get-Command Invoke-Cpx7Health -ErrorAction SilentlyContinue) { Invoke-Cpx7Health }
}

# ---------------------------------------------------------------------
# 11Y. Pack 2
# ---------------------------------------------------------------------
Section "11Y. Extension Pack v2 (AD/DC deep, IIS/FTP/3rd-party stacks, CIS/VBS/CFA/browser/PS7, stealth persistence, drivers, ADS, spoofed EXEs)"

$script:Cpx2Ran = $false
function Test-Cpx2PeHeader([string]$FilePath) {
    # Returns $true only when file carries both MZ header and valid PE\0\0 signature at e_lfanew.
    $fs = $null
    try {
        $fi = New-Object System.IO.FileInfo($FilePath)
        if ($fi.Length -lt 68 -or $fi.Length -gt 209715200) { return $false }
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $hdr = New-Object byte[] 64
        if ($fs.Read($hdr, 0, 64) -lt 64) { return $false }
        if ($hdr[0] -ne 0x4D -or $hdr[1] -ne 0x5A) { return $false }
        $peOff = [BitConverter]::ToInt32($hdr, 60)
        if ($peOff -lt 64 -or ($peOff + 4) -gt $fi.Length) { return $false }
        [void]$fs.Seek([int64]$peOff, [System.IO.SeekOrigin]::Begin)
        $sig = New-Object byte[] 4
        if ($fs.Read($sig, 0, 4) -lt 4) { return $false }
        return ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0x00 -and $sig[3] -eq 0x00)
    } catch {
        return $false
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

& {
    $cpx2Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx2Run -and -not $script:CpxRan) {
        $cpx2Run = Confirm-Prompt "Run Extension Pack v2 (CPX2: AD/DC deep, IIS/FTP/3rd-party stacks, VBS/CFA/browser/PS7, stealth persistence, drivers, ADS, spoofed EXEs)?" $true
    }
    if (-not $cpx2Run) { return }

    $script:Cpx2Ran = $true
    try { if (-not (Test-Path -LiteralPath $script:CpxBackupDir)) { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null } } catch {}
    $c2Agg = [bool]$script:CpxAggressive
    $c2AllowedPorts = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $c2AuthUsers = @(@(Get-CpxVar 'AuthorizedUsers' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $c2AuthAdmins = @(@(Get-CpxVar 'AuthorizedAdmins' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $c2AllAuth = @(@($c2AuthUsers) + @($c2AuthAdmins) | Select-Object -Unique)
    $c2ListsProvided = [bool](Get-CpxVar 'ListsProvided' $false)
    $c2Current = [string](Get-CpxVar 'current' $env:USERNAME)
    $c2ServiceAccts = @(@(Get-CpxVar 'ServiceAccounts' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $c2KeepFiles = @(@(Get-CpxVar 'KeepFiles' @()) | Where-Object { $_ })
    $c2IIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')
    $c2FTP = [bool](Get-CpxVar 'FTPRequired' $false) -or (Test-CpxKeep 'FTPSVC')
    $c2SSH = [bool](Get-CpxVar 'OpenSSHRequired' $false) -or [bool](Get-CpxVar 'SSHRequired' $false) -or (Test-CpxKeep 'sshd')
    $c2PrintNeeded = [bool](Get-CpxVar 'PrintingRequired' $false) -or (Test-CpxKeep 'Spooler')
    $c2MinLen = Get-CpxInt 'MinLen' 14
    $c2MaxAge = Get-CpxInt 'MaxAge' 60
    $c2Lockout = Get-CpxInt 'Lockout' 5
    $c2IsDomainJoined = [bool](Get-CpxVar 'IsDomainJoined' $false)
    if (-not $c2IsDomainJoined) { try { $c2IsDomainJoined = [bool]((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) } catch {} }
    $c2DisableBuiltinAdmin = [bool](Get-CpxVar 'DisableBuiltinAdmin' $false)
    $c2Sys32 = $script:CpxSys32

    # -----------------------------------------------------------------
    # T. Active Directory, DC, DNS Server & DHCP Server Deep Hardening
    # -----------------------------------------------------------------
    if ($script:CpxIsDC) {
        try {
            # Strict LDAP channel binding (2 = Always) & KDC AES-only enc types (24 = AES128 + AES256).
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2 -Area 'AD2'
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' 'DefaultDomainSupportedEncTypes' 24 -Area 'AD2'
            Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RejectMD5Clients' 1 -Area 'AD2'
            if (-not $c2PrintNeeded) {
                Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 2 -Area 'AD2'
                Disable-CpxService 'Spooler' 'PrintNightmare defense on Domain Controller'
            }
            if (Get-Service -Name 'CertSvc' -ErrorAction SilentlyContinue) {
                try {
                    $tpls = (@(& certutil.exe -catemplates 2>$null) -join "`n")
                    if ($tpls) { Add-CpxTodo 'ADCS (CertSvc) is installed on this DC - audit certificate templates for ESC1-ESC8 (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT / weak ACLs).' }
                } catch {}
            }
            if (Get-Module -ListAvailable ActiveDirectory) {
                Import-Module ActiveDirectory -ErrorAction SilentlyContinue
                $dom = Get-ADDomain -ErrorAction SilentlyContinue
                if ($dom) {
                    # Fine-Grained Password Policies (PSOs / FGPP).
                    foreach ($pso in @(Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue)) {
                        $pFix = @{}
                        if ($pso.MinPasswordLength -lt $c2MinLen) { $pFix['MinPasswordLength'] = $c2MinLen }
                        if (-not $pso.ComplexityEnabled) { $pFix['ComplexityEnabled'] = $true }
                        if ($pso.ReversibleEncryptionEnabled) { $pFix['ReversibleEncryptionEnabled'] = $false }
                        if ($pso.PasswordHistoryCount -lt 24) { $pFix['PasswordHistoryCount'] = 24 }
                        if ($pso.LockoutThreshold -eq 0 -or $pso.LockoutThreshold -gt $c2Lockout) { $pFix['LockoutThreshold'] = $c2Lockout }
                        if ($pso.MaxPasswordAge.TotalDays -le 0 -or $pso.MaxPasswordAge.TotalDays -gt $c2MaxAge) { $pFix['MaxPasswordAge'] = (New-TimeSpan -Days $c2MaxAge) }
                        if ($pFix.Count -gt 0) {
                            try {
                                Set-ADFineGrainedPasswordPolicy -Identity $pso @pFix -ErrorAction Stop
                                Add-CpxChange 'AD2' "Tightened FGPP '$($pso.Name)'" 'weak policy' (($pFix.Keys | Sort-Object) -join ',')
                            } catch { Add-CpxTodo "FGPP '$($pso.Name)' has weak settings ($(($pFix.Keys) -join ', ')) - fix manually." }
                        }
                    }

                    # AD Recycle Bin (safe when domain mode >= 2008 R2).
                    try {
                        $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue
                        if ($rb -and (@($rb.EnabledScopes).Count -eq 0)) {
                            $f = Get-ADForest -ErrorAction SilentlyContinue
                            if ($f -and "$($f.ForestMode)" -match '2008R2|2012|2016|2019|2022|2025') {
                                Enable-ADOptionalFeature -Identity $rb.DistinguishedName -Scope ForestOrConfigurationSet -Target $f.Name -Confirm:$false -ErrorAction Stop
                                Add-CpxChange 'AD2' 'Enabled AD Recycle Bin Feature' 'disabled' 'enabled'
                            }
                        }
                    } catch { Add-CpxTodo "Could not enable AD Recycle Bin automatically: $($_.Exception.Message)" }

                    # krbtgt status + double-reset guidance (never auto-reset to avoid breaking active Kerberos!).
                    try {
                        $krb = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet, Enabled -ErrorAction SilentlyContinue
                        if ($krb) {
                            if ($krb.Enabled) { Disable-ADAccount -Identity $krb -ErrorAction Stop; Add-CpxChange 'AD2' 'Disabled krbtgt account' 'enabled' 'disabled' }
                            if (-not $krb.PasswordLastSet -or ((Get-Date) - $krb.PasswordLastSet).TotalDays -gt 180) {
                                Add-CpxNote "The krbtgt password is from '$($krb.PasswordLastSet)'. Only when the README talks about a golden ticket: reset it twice, at least 10 hours apart."
                            }
                        }
                    } catch {}

                    # Constrained delegation & RBCD on non-DC accounts + Kerberoastable SPNs + SIDHistory + stale adminCount.
                    $dcNames = @(Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
                    foreach ($obj in @(Get-ADObject -LDAPFilter '(|(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))' -Properties SamAccountName, ObjectClass, 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity' -ErrorAction SilentlyContinue)) {
                        $osam = "$(Get-CpxProp $obj 'SamAccountName')"
                        $ocls = "$(Get-CpxProp $obj 'ObjectClass')"
                        $oname = ($osam -replace '\$$', '')
                        if ($ocls -eq 'computer' -and $oname -in $dcNames) { continue }
                        if ($osam -in $c2AllAuth -or $osam -in $c2ServiceAccts) { Add-CpxTodo "AD object '$osam' has constrained delegation/RBCD configured - verify README requires it."; continue }
                        if ($c2Agg) {
                            $delVals = @(Get-CpxProp $obj 'msDS-AllowedToDelegateTo')
                            if ($delVals.Count -gt 0) {
                                try {
                                    Set-ADObject -Identity $obj.DistinguishedName -Clear 'msDS-AllowedToDelegateTo' -ErrorAction Stop
                                    Add-CpxChange 'AD2' "Cleared constrained delegation on $osam" ($delVals -join '; ') '(cleared)'
                                } catch {}
                            }
                            if ($null -ne (Get-CpxProp $obj 'msDS-AllowedToActOnBehalfOfOtherIdentity')) {
                                try {
                                    Set-ADObject -Identity $obj.DistinguishedName -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity' -ErrorAction Stop
                                    Add-CpxChange 'AD2' "Cleared RBCD attribute on $osam" 'present' '(cleared)'
                                } catch {}
                            }
                        } else {
                            Add-CpxTodo "AD object '$osam' has constrained delegation or RBCD configured."
                        }
                    }
                    foreach ($sidObj in @(Get-ADObject -LDAPFilter '(sidHistory=*)' -Properties SamAccountName, sIDHistory -ErrorAction SilentlyContinue)) {
                        $shWho = "$(Get-CpxProp $sidObj 'SamAccountName')"
                        $shOld = (@(Get-CpxProp $sidObj 'sIDHistory') -join ', ')
                        if ($c2Agg) {
                            try {
                                Set-ADObject -Identity $sidObj.DistinguishedName -Clear 'sIDHistory' -ErrorAction Stop
                                Add-CpxChange 'AD2' "Cleared SID history of $shWho (extra hidden group rights)" $shOld '(cleared)'
                                continue
                            } catch {}
                        }
                        Add-CpxTodo "AD object '$shWho' has a SID history (extra hidden group rights): $shOld - clear it."
                    }
                    $spnUsers = @(Get-ADUser -LDAPFilter '(&(servicePrincipalName=*)(!(samAccountName=krbtgt)))' -Properties servicePrincipalName -ErrorAction SilentlyContinue | Where-Object { $_.Enabled })
                    Add-CpxTodoList 'AD users with a service principal name can be Kerberoasted; give each a random password of 25+ characters, or remove the SPN with setspn -D' @($spnUsers | ForEach-Object { "$($_.SamAccountName) [$(@($_.servicePrincipalName) -join ', ')]" })
                    $staleAdm = @(Get-ADUser -LDAPFilter '(adminCount=1)' -ErrorAction SilentlyContinue | Where-Object { "$($_.SamAccountName)" -notin @('Administrator', 'krbtgt') -and ($_.SamAccountName -notin $c2AuthAdmins) })
                    if ($staleAdm.Count -gt 0) { Add-CpxNote "Accounts that are or were in an admin group (adminCount=1): $(($staleAdm | ForEach-Object { $_.SamAccountName }) -join ', ')" }

                    # AdminSDHolder: whoever can write here becomes able to change every admin account within the hour.
                    try {
                        $sdPath = "AD:\CN=AdminSDHolder,CN=System,$($dom.DistinguishedName)"
                        $sdAcl = Get-Acl -Path $sdPath -ErrorAction SilentlyContinue
                        $sdBad = @()
                        if ($sdAcl) {
                            foreach ($ace in @($sdAcl.Access | Where-Object { -not $_.IsInherited -and "$($_.AccessControlType)" -eq 'Allow' })) {
                                $who = "$($ace.IdentityReference)"
                                $rights = "$($ace.ActiveDirectoryRights)"
                                $canWrite = $rights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|CreateChild|DeleteTree' -or
                                    ($rights -match 'ExtendedRight' -and "$($ace.ObjectType)" -ne 'ab721a53-1e2f-11d0-9819-00aa0040529b')
                                if (-not $canWrite) { continue }
                                $broad = $who -match '(?i)(Authenticated Users|Everyone|Domain Users|Domain Guests|\\Users$|ANONYMOUS)'
                                if (-not $broad -and $who -match '(?i)(Domain Admins|Enterprise Admins|\\Administrators|SYSTEM|\\SELF|Cert Publishers|Terminal Server License Servers|Windows Authorization Access|Pre-Windows 2000|Key Admins|ENTERPRISE DOMAIN CONTROLLERS|Exchange|Organization Management|MSOL_)') { continue }
                                $sdBad += $ace
                            }
                        }
                        if ($sdBad.Count -gt 0) {
                            $sdText = (@($sdBad | ForEach-Object { "$($_.IdentityReference): $($_.ActiveDirectoryRights)" }) -join '; ')
                            if ($c2Agg) {
                                try { [IO.File]::WriteAllText((Join-Path $script:CpxBackupDir 'adminsdholder-acl.sddl.txt'), $sdAcl.Sddl) } catch {}
                                foreach ($ace in $sdBad) { $sdAcl.RemoveAccessRuleSpecific($ace) }
                                Set-Acl -Path $sdPath -AclObject $sdAcl -ErrorAction Stop
                                Add-CpxChange 'AD2' 'Removed write rights on AdminSDHolder (hidden way back to domain admin)' $sdText '(removed)'
                            } else { Add-CpxTodo "AdminSDHolder can be changed by: $sdText - remove these rights." }
                        }
                    } catch { Add-CpxTodo "AdminSDHolder rights could not be repaired: $($_.Exception.Message)" }

                    # SYSVOL / NETLOGON write ACL audit + GPO inventory.
                    $svRoot = [string](Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol')
                    if ($svRoot) { $svRoot = [Environment]::ExpandEnvironmentVariables($svRoot) }
                    if (-not $svRoot -or -not (Test-Path -LiteralPath $svRoot)) { $svRoot = Join-Path $env:windir 'SYSVOL\sysvol' }
                    if (Test-Path -LiteralPath $svRoot) {
                        foreach ($svDir in @($svRoot, (Join-Path $env:windir 'SYSVOL\domain'), (Join-Path $env:windir 'SYSVOL\domain\Policies'), (Join-Path $env:windir 'SYSVOL\domain\scripts'))) {
                            if (-not (Test-Path -LiteralPath $svDir)) { continue }
                            $svWeak = @(Get-CpxWeakWriters $svDir)
                            if ($svWeak.Count -eq 0) { continue }
                            if ($c2Agg) {
                                & icacls.exe $svDir /inheritance:d 2>&1 | Out-Null
                                & icacls.exe $svDir /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-5-4' '*S-1-5-7' 2>&1 | Out-Null
                                & icacls.exe $svDir /grant '*S-1-5-11:(OI)(CI)(RX)' '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' 2>&1 | Out-Null
                                if (@(Get-CpxWeakWriters $svDir).Count -eq 0) { Add-CpxChange 'AD2' "Removed write access of normal users on $svDir (logon scripts and policies)" ($svWeak -join ', ') 'read only'; continue }
                            }
                            Add-CpxTodo "Normal users can write to $svDir ($($svWeak -join ', ')): every computer runs what is stored there."
                        }
                    }
                    if (Get-Command Get-GPO -ErrorAction SilentlyContinue) {
                        $gpos = @(Get-GPO -All -ErrorAction SilentlyContinue)
                        if ($gpos.Count -gt 0) { Add-CpxNote "Domain Group Policy objects: $(($gpos | ForEach-Object { $_.DisplayName }) -join '; ')" }
                    }
                }
            }

        } catch { Warn "CPX2 step T (AD/DC/DNS/DHCP deep) error: $($_.Exception.Message)" }
        try {
            # DNS Server deep hardening.
            if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                try {
                    Set-DnsServerScavenging -ScavengingState $true -NoRefreshInterval (New-TimeSpan -Days 7) -RefreshInterval (New-TimeSpan -Days 7) -ScavengingInterval (New-TimeSpan -Days 7) -ErrorAction Stop
                    Add-CpxChange 'DNS2' 'Enabled DNS scavenging policy (7d/7d/7d)' 'default' 'enabled'
                } catch {}
                try {
                    Set-DnsServerDiagnostics -Queries $true -ZoneTransfer $true -Update $true -SaveLogsToPersistentStorage $true -ErrorAction Stop
                    Add-CpxChange 'DNS2' 'Enabled DNS diagnostics (Queries/ZoneTransfer/Update)' 'default' 'enabled'
                } catch {}
                try {
                    $sp = (@(& dnscmd.exe /info /SocketPoolSize 2>$null) -join ' ')
                    if ($sp -notmatch '2500') {
                        & dnscmd.exe /config /SocketPoolSize 2500 2>&1 | Out-Null
                        if ($LASTEXITCODE -eq 0) { Add-CpxChange 'DNS2' 'DNS SocketPoolSize' 'default' '2500' }
                    }
                } catch {}
                try {
                    $rec = Get-DnsServerRecursion -ErrorAction SilentlyContinue
                    if ($rec -and $rec.Enable) { Add-CpxNote 'DNS recursion is on. That is normal on a domain controller; turn it off only when the README says so.' }
                } catch {}
            }

        } catch { Warn "CPX2 step T (AD/DC/DNS/DHCP deep) error: $($_.Exception.Message)" }
        try {
            # DHCP Server deep hardening.
            if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
                try {
                    Set-DhcpServerv4DnsSetting -DynamicUpdates OnClientRequest -DeleteDnsRRonLeaseExpiry $true -NameProtection $true -ErrorAction Stop
                    Add-CpxChange 'DHCP2' 'Enabled DHCP DNS Name Protection' 'default' 'enabled'
                } catch {}
                try {
                    $authDhcp = @(Get-DhcpServerInDC -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DnsName) ($($_.IPAddress))" })
                    if ($authDhcp.Count -gt 0) { Add-CpxNote "DHCP servers authorized in this domain: $($authDhcp -join '; ')" }
                    foreach ($sc in @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
                        $wpad = Get-DhcpServerv4OptionValue -ScopeId $sc.ScopeId -OptionId 252 -ErrorAction SilentlyContinue
                        if (-not $wpad) { continue }
                        $wpText = (@($wpad.Value) -join ',')
                        if ($c2Agg -and -not (Test-CpxKeepSoftware $wpText)) {
                            try { Remove-DhcpServerv4OptionValue -ScopeId $sc.ScopeId -OptionId 252 -ErrorAction Stop; Add-CpxChange 'DHCP2' "Removed the proxy script (WPAD, option 252) of scope $($sc.ScopeId)" $wpText '(removed)'; continue } catch {}
                        }
                        Add-CpxTodo "DHCP scope $($sc.ScopeId) sends every client a proxy script (option 252): $wpText - remove it."
                    }
                } catch {}
            }
        } catch { Warn "CPX2 step T (AD/DC/DNS/DHCP deep) error: $($_.Exception.Message)" }
    }

    # -----------------------------------------------------------------
    # U. IIS / FTP Deep Hardening & Third-Party Web / DB / RAT Stacks
    # -----------------------------------------------------------------
    try {
        $appcmd = Join-Path $c2Sys32 'inetsrv\appcmd.exe'
        if ($c2IIS -and (Test-Path -LiteralPath $appcmd)) {
            # Security response headers & version hiding.
            foreach ($hdr in @(
                @('X-Content-Type-Options', 'nosniff'),
                @('X-Frame-Options', 'SAMEORIGIN'),
                @('Referrer-Policy', 'strict-origin-when-cross-origin')
            )) {
                & $appcmd set config /section:system.webServer/httpProtocol "/-customHeaders.[name='$($hdr[0])']" /commit:apphost 2>&1 | Out-Null
                & $appcmd set config /section:system.webServer/httpProtocol "/+customHeaders.[name='$($hdr[0])',value='$($hdr[1])']" /commit:apphost 2>&1 | Out-Null
            }
            & $appcmd set config /section:system.webServer/httpProtocol "/-customHeaders.[name='X-Powered-By']" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.web/httpRuntime /enableVersionHeader:false /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/webdav/authoring /enabled:false /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/asp /enableParentPaths:false /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.web/httpCookies /httpOnlyCookies:true /commit:apphost 2>&1 | Out-Null
            # Register the FastCGI programs in use (PHP) before unlisted CGI programs are refused.
            foreach ($fcLine in @(& $appcmd list config /section:system.webServer/fastCgi 2>$null)) {
                if ("$fcLine" -notmatch '(?i)<application\s+fullPath="([^"]+)"') { continue }
                & $appcmd set config /section:system.webServer/security/isapiCgiRestriction "/+[path='$($Matches[1])',allowed='true',description='FastCGI']" /commit:apphost 2>&1 | Out-Null
            }
            & $appcmd set config /section:system.webServer/security/isapiCgiRestriction /notListedIsapisAllowed:false /notListedCgisAllowed:false /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/requestFiltering /allowHighBitCharacters:false /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/requestFiltering /requestLimits.maxAllowedContentLength:30000000 /requestLimits.maxUrl:4096 /requestLimits.maxQueryString:2048 /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/authentication/anonymousAuthentication '/userName:' /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/requestFiltering "/+verbs.[verb='DEBUG',allowed='false']" /commit:apphost 2>&1 | Out-Null
            foreach ($hs in @('.git', '.svn', '.env', 'web.config', 'App_Data', 'bin')) {
                & $appcmd set config /section:system.webServer/security/requestFiltering "/+hiddenSegments.[segment='$hs']" /commit:apphost 2>&1 | Out-Null
            }
            foreach ($ext in @('.bak', '.old', '.sql', '.mdb', '.accdb', '.ps1', '.bat', '.cmd', '.sh', '.env')) {
                & $appcmd set config /section:system.webServer/security/requestFiltering "/+fileExtensions.[fileExtension='$ext',allowed='false']" /commit:apphost 2>&1 | Out-Null
            }
            foreach ($pool in @(& $appcmd list apppool /text:name 2>$null)) {
                if (-not $pool -or $pool -match '(?i)Wsus|MSExchange|SharePoint|SecurityTokenService|ReportServer|CertSrv') { continue }
                $idType = "$(& $appcmd list apppool "$pool" /text:processModel.identityType 2>$null)".Trim()
                if ($idType -in @('LocalSystem', 'LocalService', 'NetworkService')) {
                    & $appcmd set apppool "$pool" /processModel.identityType:ApplicationPoolIdentity 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS2' "App pool '$pool' identity" $idType 'ApplicationPoolIdentity' }
                }
            }
            Add-CpxChange 'IIS2' 'Applied deep IIS headers, WebDAV off, requestFiltering, ISAPI/CGI lock, cookies, app pool isolation' '' 'applied'
            $sitesOut = @(& $appcmd list site 2>$null)
            foreach ($sLine in $sitesOut) {
                if ($sLine -match 'bindings:http/' -and $sLine -notmatch 'https/') {
                    Add-CpxNote "This web site only uses plain HTTP; add an HTTPS binding if the README provides a certificate: $sLine"
                }
            }
        }
        if ($c2FTP -and (Test-Path -LiteralPath $appcmd)) {
            & $appcmd set config /section:system.applicationHost/sites "/siteDefaults.ftpServer.messages.suppressDefaultBanner:true" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.applicationHost/sites "/siteDefaults.ftpServer.security.dataChannelSecurity.matchClientAddressForPort:true" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.applicationHost/sites "/siteDefaults.ftpServer.security.dataChannelSecurity.matchClientAddressForPasv:true" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.applicationHost/sites "/siteDefaults.ftpServer.security.authentication.anonymousAuthentication.enabled:false" /commit:apphost 2>&1 | Out-Null
            Add-CpxChange 'FTP2' 'Hardened IIS FTP defaults (banner hidden, data channel tied to the client address, anonymous logon off)' '' 'applied'
            Add-CpxTodo 'Verify IIS FTP SSL policy (SslRequire if FTPS cert bound) and FTP authorization rules (no Anonymous/Everyone write).'
        }

    } catch { Warn "CPX2 step U (IIS/FTP/3rd-party stacks) error: $($_.Exception.Message)" }
    try {
        # Third-party risky/server services (both Desktop AND Server unless kept).
        $tpSvcRx = '(?i)^(MSSQL|SQLSERVERAGENT|SQLAgent\$|SQLBrowser|Tomcat|Apache|httpd|nginx|mysql|MariaDB|wampapache|wampmysqld|wampmariadb|postgresql|redis|mongod|Memcached|RabbitMQ|Elasticsearch|WAMP|XAMPP|OpenVPN|ZeroTier|Tailscale|WireGuard|RustDesk|NoMachine|nxserver|dwservice|AeroAdmin|UltraViewer|Hamachi|OpenTFTP|tftpd|WinSSHD|Bitvise|cloudflared|ngrok|frpc|frps|chisel|ligolo|LxssManager|WSLService)'
        foreach ($sv in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name)" -match $tpSvcRx })) {
            # MICROSOFT##WID is the built-in database of WSUS, AD FS and the RDS broker, not a server somebody installed.
            if ($sv.Name -match '(?i)MICROSOFT##' -or (Test-CpxKeep $sv.Name) -or (Test-CpxKeepSoftware "$($sv.Name) $($sv.DisplayName)")) { continue }
            Disable-CpxService $sv.Name 'third-party server/tunnel/remote/WSL service not required by README'
        }

    } catch { Warn "CPX2 step U (IIS/FTP/3rd-party stacks) error: $($_.Exception.Message)" }
    try {
        # Third-party Apache/XAMPP, PHP, MySQL, Tomcat hardening (when present on disk).
        $webEdited = $false
        foreach ($hc in @('C:\xampp\apache\conf\httpd.conf', 'C:\Apache24\conf\httpd.conf') + @(Get-ChildItem 'C:\wamp*\bin\apache\*\conf\httpd.conf', 'C:\Program Files*\Apache*\conf\httpd.conf', 'C:\Program Files*\Apache Software Foundation\Apache*\conf\httpd.conf' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
            if (-not (Test-Path -LiteralPath $hc)) { continue }
            $hi = Read-CpxText $hc; $ht = $hi.Text
            foreach ($hd in @(@('ServerTokens', 'Prod'), @('ServerSignature', 'Off'), @('TraceEnable', 'Off'))) { $ht = [regex]::Replace($ht, "(?im)^([ \t]*)$($hd[0])[ \t]+[^\r\n]+", "`${1}$($hd[0]) $($hd[1])") }
                if ($ht -notmatch '(?im)^\s*ServerTokens\s+Prod') { $ht += "$($hi.NewLine)ServerTokens Prod$($hi.NewLine)" }
            if ($ht -notmatch '(?im)^\s*ServerSignature\s+Off') { $ht += "ServerSignature Off$($hi.NewLine)" }
            if ($ht -notmatch '(?im)^\s*TraceEnable\s+Off') { $ht += "TraceEnable Off$($hi.NewLine)" }
            # "Options Indexes FollowSymLinks" may not be mixed with "-Indexes": take the word out, or turn "+Indexes" into "-Indexes".
            $ht = [regex]::Replace($ht, '(?im)^([ \t]*Options)[ \t]+([^\r\n#]+)', {
                param($m)
                $toks = @($m.Groups[2].Value.Trim() -split '\s+')
                if (@($toks | Where-Object { $_ -match '^(?i)\+?Indexes$' }).Count -eq 0) { return $m.Value }
                if (@($toks | Where-Object { $_ -match '^[+-]' }).Count -gt 0) { $toks = @($toks | ForEach-Object { if ($_ -match '^(?i)\+?Indexes$') { '-Indexes' } else { $_ } }) }
                else { $toks = @($toks | Where-Object { $_ -notmatch '^(?i)Indexes$' }); if ($toks.Count -eq 0) { $toks = @('None') } }
                "$($m.Groups[1].Value) $($toks -join ' ')"
            })
            if ($ht -ne $hi.Text) {
                [void](Backup-CpxFile $hc 'httpd')
                Write-CpxText $hc $hi $ht
                $hexe = Join-Path (Split-Path -Parent (Split-Path -Parent $hc)) 'bin\httpd.exe'
                if (Test-Path -LiteralPath $hexe) {
                    & $hexe -t -f $hc 2>&1 | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        Write-CpxText $hc $hi $hi.Text
                        Add-CpxTodo "Apache did not accept the hardened $hc, so the old file was put back. Set by hand: ServerTokens Prod, ServerSignature Off, TraceEnable Off, no Indexes."
                        continue
                    }
                }
                $webEdited = $true
                Add-CpxChange 'Web2' "Hardened Apache config $hc" 'default' 'ServerTokens Prod, Signature Off, TraceEnable Off, no directory listing'
            }
        }
        foreach ($pi in @('C:\xampp\php\php.ini', 'C:\php\php.ini') + @(Get-ChildItem 'C:\wamp*\bin\php\*\php.ini', 'C:\wamp*\bin\php\*\phpForApache.ini', 'C:\Program Files*\PHP\php.ini', 'C:\Program Files*\PHP\*\php.ini', 'C:\tools\php*\php.ini', 'C:\php*\php.ini' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $pi)) { continue }
            $pInfo = Read-CpxText $pi; $pt = $pInfo.Text
            foreach ($kv in @(@('expose_php', 'Off'), @('allow_url_include', 'Off'), @('allow_url_fopen', 'Off'), @('display_errors', 'Off'), @('display_startup_errors', 'Off'), @('log_errors', 'On'), @('session.cookie_httponly', '1'), @('session.use_strict_mode', '1'), @('session.use_only_cookies', '1'))) {
                if ($pt -match ('(?im)^[ \t]*;?[ \t]*' + [regex]::Escape($kv[0]) + '\s*=')) {
                    $pt = [regex]::Replace($pt, ('(?im)^[ \t]*;?[ \t]*' + [regex]::Escape($kv[0]) + '\s*=[^\r\n]*'), "$($kv[0]) = $($kv[1])")
                } else {
                    $pt += "$($pInfo.NewLine)$($kv[0]) = $($kv[1])"
                }
            }
            # Shell functions are what web shells need. Only an empty list is filled in.
            if ($pt -notmatch '(?im)^\s*disable_functions\s*=\s*\S') {
                $pt = [regex]::Replace($pt, '(?im)^\s*;?\s*disable_functions\s*=[^\r\n]*', '')
                $pt = [regex]::Replace($pt, '(?im)^(\[PHP\][^\r\n]*)', "`$1$($pInfo.NewLine)disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec")
                if ($pt -notmatch '(?im)^disable_functions') { $pt += "$($pInfo.NewLine)[PHP]$($pInfo.NewLine)disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec$($pInfo.NewLine)" }
            }
            if ($pt -ne $pInfo.Text) {
                $webEdited = $true
                [void](Backup-CpxFile $pi 'phpini')
                Write-CpxText $pi $pInfo $pt
                Add-CpxChange 'Web2' "Hardened PHP config $pi" 'default' 'hardened'
            }
        }
        foreach ($mi in @('C:\xampp\mysql\bin\my.ini') + @(Get-ChildItem 'C:\ProgramData\MySQL\*\my.ini', 'C:\wamp*\bin\mysql\*\my.ini' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
            if (-not (Test-Path -LiteralPath $mi)) { continue }
            $mInfo = Read-CpxText $mi; $mt = $mInfo.Text
            if ($mt -match '(?im)^\[mysqld\]') {
                if ($mt -notmatch '(?im)^\s*local[-_]infile\s*=\s*0') { $mt = [regex]::Replace($mt, '(?im)^(\[mysqld\]\r?\n)', "`$1local-infile=0$($mInfo.NewLine)") }
                if ($mt -notmatch '(?im)^\s*skip[-_]show[-_]database') { $mt = [regex]::Replace($mt, '(?im)^(\[mysqld\]\r?\n)', "`$1skip-show-database$($mInfo.NewLine)") }
                if (-not (Test-AllowedPortFilter -AllowedSpecs $c2AllowedPorts -LocalPort '3306' -Protocol 'TCP') -and $mt -notmatch '(?im)^\s*bind[-_]address\s*=\s*127\.0\.0\.1') {
                    if ($mt -match '(?im)^\s*bind[-_]address\s*=') { $mt = [regex]::Replace($mt, '(?im)^\s*bind[-_]address\s*=[^\r\n]*', 'bind-address=127.0.0.1') }
                    else { $mt = [regex]::Replace($mt, '(?im)^(\[mysqld\]\r?\n)', "`$1bind-address=127.0.0.1$($mInfo.NewLine)") }
                }
                if ($mt -ne $mInfo.Text) {
                    [void](Backup-CpxFile $mi 'myini')
                    Write-CpxText $mi $mInfo $mt
                    Add-CpxChange 'DB2' "Hardened MySQL config $mi" 'default' 'local-infile=0, skip-show-database, loopback bind'
                }
            }
        }
        if ($webEdited) {
            foreach ($was in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(Apache|httpd|wampapache)' -and "$($_.Status)" -eq 'Running' })) {
                try { Restart-Service -Name $was.Name -Force -ErrorAction Stop; Info "EXT: restarted $($was.Name) with the new settings" }
                catch { Add-CpxTodo "Web server $($was.Name) did not restart after its settings changed: $($_.Exception.Message)" }
            }
        }
        foreach ($tc in @(Get-ChildItem 'C:\Tomcat*', 'C:\xampp\tomcat', 'C:\Program Files\Apache Software Foundation\Tomcat*' -Directory -ErrorAction SilentlyContinue)) {
            foreach ($app in @('examples', 'docs', 'host-manager')) {
                $ap = Join-Path $tc.FullName "webapps\$app"
                if ((Test-Path -LiteralPath $ap) -and $c2Agg) { [void](Move-CpxQuarantine $ap 'unneeded Tomcat sample/admin webapp') }
            }
            $sxml = Join-Path $tc.FullName 'conf\server.xml'
            if (Test-Path -LiteralPath $sxml) {
                $si = Read-CpxText $sxml
                if ($si.Text -match 'autoDeploy="true"') {
                    [void](Backup-CpxFile $sxml 'tomcat')
                    Write-CpxText $sxml $si ($si.Text -replace 'autoDeploy="true"', 'autoDeploy="false"')
                    Add-CpxChange 'Web2' "Disabled Tomcat autoDeploy in $sxml" 'true' 'false'
                }
            }
        }
        if ($c2SSH -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'ssh'))) {
            foreach ($sf in @(Get-ChildItem (Join-Path $env:ProgramData 'ssh') -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'sshd_config' -or $_.Name -match '^ssh_host_.*_key$' })) {
                if (@(Get-CpxWeakWriters $sf.FullName).Count -gt 0) {
                    & icacls.exe $sf.FullName /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' 2>&1 | Out-Null
                    Add-CpxChange 'OpenSSH2' "Restricted ACL on $($sf.FullName)" 'weak' 'Admins/SYSTEM only'
                }
            }
        }
    } catch { Warn "CPX2 step U (IIS/FTP/3rd-party stacks) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # V. CIS/STIG, VBS/BitLocker/CFA, WinRM/RDP/W32Time/DNS, PS7,
    #    Browser Extras, Privacy/AI, TLS/.NET, Shared Printers
    # -----------------------------------------------------------------
    try {
        # Safe exploit/driver/DMA hardening + BCD integrity checks.
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable' 1 -Area 'CIS2'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' 'DeviceEnumerationPolicy' 0 -Area 'CIS2'

        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'TurnOffAnonymousBlock' 0 -Area 'CIS2'
    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Test signing lets unsigned kernel drivers load. It is only switched off when Windows can start without it.
        $bcdText = (@(& bcdedit.exe /enum '{current}' 2>$null) -join "`n")
        $bcdWeak = @(@('testsigning', 'nointegritychecks') | Where-Object { $bcdText -match "(?im)^\s*$_\s+Yes\b" })
        if ($bcdWeak.Count -gt 0) {
            $unsDrv = @()
            if (Test-CpxSigWorks) {
                $unsDrv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { "$($_.StartMode)" -in @('Boot', 'System') -and -not (Test-CpxModuleOk "$($_.PathName)") } | ForEach-Object { $_.Name })
            } else { $unsDrv = @('driver signatures could not be checked') }
            $blOn = $false
            try { if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { $blOn = @(Get-BitLockerVolume -ErrorAction SilentlyContinue | Where-Object { "$($_.VolumeType)" -eq 'OperatingSystem' -and "$($_.ProtectionStatus)" -eq 'On' }).Count -gt 0 } } catch {}
            if ($unsDrv.Count -eq 0 -and -not $blOn) {
                foreach ($bw in $bcdWeak) {
                    & bcdedit.exe /set $bw off 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Boot2' "Turned off boot option $bw (it lets unsigned drivers load)" 'Yes' 'off' }
                }
            } else {
                Add-CpxTodo "Windows accepts unsigned drivers ($($bcdWeak -join ', ')). Not changed because it could stop Windows from starting ($(if ($blOn) { 'BitLocker is on' } else { "unsigned: $($unsDrv -join ', ')" })). By hand, after a snapshot: bcdedit /set testsigning off"
            }
        }
        if ($bcdText -match '(?im)^\s*debug\s+Yes\b') { Add-CpxTodo 'Kernel debugging is on. After a snapshot run: bcdedit /debug off' }
        if ($bcdText -match '(?im)^\s*nx\s+AlwaysOff\b') { Add-CpxTodo 'Data Execution Prevention is off for the whole system. After a snapshot run: bcdedit /set nx OptOut' }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Defender extras: catch-up scans, restore points before cleaning, Tamper Protection check.
        if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
            $mp2 = Get-MpPreference -ErrorAction SilentlyContinue
            if ($mp2) {
                foreach ($pair in @(@('DisableCatchupFullScan', $false), @('DisableCatchupQuickScan', $false), @('DisableRestorePoint', $false), @('ScanAvgCPULoadFactor', 50), @('EnableLowCpuPriority', $true))) {
                    try {
                        $sp = @{}; $sp[$pair[0]] = $pair[1]
                        Set-MpPreference @sp -ErrorAction Stop
                    } catch {}
                }
            }
            $mpc2 = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if ($mpc2 -and $mpc2.PSObject.Properties['IsTamperProtected'] -and -not $mpc2.IsTamperProtected) {
                Add-CpxTodo 'Defender Tamper Protection is OFF - turn it on in Windows Security > Virus & threat protection settings.'
            }
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # WinRM extras: scrub TrustedHosts wildcard, AllowAutoConfig=0, AllowCredSSP=0.
        if (-not (Test-CpxKeep 'WinRM')) { Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowAutoConfig' 0 -Area 'WinRM2' }
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowCredSSP' 0 -Area 'WinRM2'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowCredSSP' 0 -Area 'WinRM2'
        if ((Get-Service -Name WinRM -ErrorAction SilentlyContinue).Status -eq 'Running') {
            try {
                $th = "$(Get-Item 'WSMan:\localhost\Client\TrustedHosts' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Value)"
                if ($th -eq '*' -or ($th -and -not (Test-CpxKeepSoftware $th))) {
                    Set-Item 'WSMan:\localhost\Client\TrustedHosts' -Value '' -Force -ErrorAction Stop
                    Add-CpxChange 'WinRM2' 'Cleared WinRM TrustedHosts' $th '(empty)'
                }
            } catch {}
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # RDP extras.
        $ts2 = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        foreach ($kv in @(@('fDisableClip', 1), @('fDisableAudioCapture', 1), @('fDisableCam', 1), @('Shadow', 0), @('SelectTransport', 1))) {
            Set-CpxReg $ts2 $kv[0] $kv[1] -Area 'RDP2' -Quiet
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # W32Time / NTP.
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient' 'Enabled' 1 -Area 'Time2'
        if (-not $script:CpxIsDC) { Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpServer' 'Enabled' 0 -Area 'Time2' }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # DNS Client / NRPT / WU / Network / Firewall extras.
        if (Get-Command Get-DnsClientNrptRule -ErrorAction SilentlyContinue) {
            foreach ($nr in @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue)) {
                $nrText = "$($nr.Namespace -join ',') -> $($nr.NameServers -join ',')"
                if ($c2Agg -and -not $c2IsDomainJoined -and -not (Test-CpxKeepSoftware $nrText)) {
                    try { Remove-DnsClientNrptRule -Name $nr.Name -Force -ErrorAction Stop; Add-CpxChange 'Network2' 'Removed a rule that sends DNS names to another server (NRPT)' $nrText '(removed)'; continue } catch {}
                }
                Add-CpxTodo "A DNS rule (NRPT) sends names to a chosen server: $nrText"
            }
        }
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' 'DODownloadMode' 0 -Area 'WU2'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DeferFeatureUpdates' 0 -Area 'WU2'
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'DeferQualityUpdates' 0 -Area 'WU2'
        foreach ($pv in @('PauseFeatureUpdatesEndTime', 'PauseQualityUpdatesEndTime', 'TargetReleaseVersion', 'TargetReleaseVersionInfo')) {
            if ($null -ne (Get-CpxRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' $pv)) {
                Remove-CpxRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' $pv 'WU2'
            }
        }
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoWindowsUpdate' 0 -Area 'WU2'
        if (-not (Test-CpxKeep 'RemoteAccess')) { Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'IPEnableRouter' 0 -Area 'Network2' }
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'UseDomainNameDevolution' 0 -Area 'Network2'
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'EnableICMPRedirect' 0 -Area 'Network2'
        foreach ($fwp in @('DomainProfile', 'PrivateProfile', 'PublicProfile')) {
            Set-CpxReg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$fwp" 'DisableUnicastResponsesToMulticastBroadcast' 1 -Area 'Firewall2' -Quiet
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # PowerShell 7 logging + lock down C:\CP-Notes\PSTranscripts and generated-passwords.txt ACLs!
        $psc = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore'
        Set-CpxReg "$psc\ScriptBlockLogging" 'EnableScriptBlockLogging' 1 -Area 'PS2'
        Set-CpxReg "$psc\ModuleLogging" 'EnableModuleLogging' 1 -Area 'PS2'
        Set-CpxReg "$psc\ModuleLogging\ModuleNames" '*' '*' 'String' -Area 'PS2' -NoVerify
        Set-CpxReg "$psc\Transcription" 'EnableTranscripting' 1 -Area 'PS2'
        Set-CpxReg "$psc\Transcription" 'OutputDirectory' 'C:\CP-Notes\PSTranscripts' 'String' -Area 'PS2' -NoVerify
    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Transcripts of all users land here: everybody may add files, only administrators may read them.
        $psTr = 'C:\CP-Notes\PSTranscripts'
        if (Test-Path -LiteralPath $psTr) {
            & icacls.exe $psTr /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' '*S-1-3-0:(OI)(CI)(IO)(M)' '*S-1-5-11:(CI)(WD,AD,X,RA,S)' 2>&1 | Out-Null
            Add-CpxChange 'ACL2' "Locked $psTr (users can add transcripts, only administrators can read them)" 'inherited' 'restricted'
        }
        if (Test-Path -LiteralPath $script:CpxPwFile) {
            & icacls.exe $script:CpxPwFile /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' 2>&1 | Out-Null
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Additional operational event logs (64 MB).
        foreach ($el2 in @(
            'Microsoft-Windows-PrintService/Operational',
            'Microsoft-Windows-Bits-Client/Operational',
            'Microsoft-Windows-CAPI2/Operational',
            'Microsoft-Windows-SMBServer/Security',
            'Microsoft-Windows-SMBClient/Security',
            'Microsoft-Windows-WinRM/Operational',
            'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
            'Microsoft-Windows-CodeIntegrity/Operational'
        )) {
            $li = (@(& wevtutil.exe gl $el2 2>$null) -join "`n")
            if (-not $li) { continue }
            if ($li -notmatch '(?im)^enabled:\s*true' -or ($li -match '(?im)^\s*maxSize:\s*(\d+)' -and [int64]$Matches[1] -lt 67108864)) {
                & wevtutil.exe sl $el2 /e:true /ms:67108864 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Logging2' "Enabled $el2 (64 MB)" '' 'enabled' -Quiet }
            }
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Browser enterprise extras (Chrome/Edge + Firefox policies.json merge + addon inventory).
        foreach ($bk in @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
            foreach ($kv in @(
                @('HttpsOnlyMode', 'force_enabled', 'String'),
                @('SyncDisabled', 1, 'DWord'),
                @('RemoteDebuggingAllowed', 0, 'DWord'),
                @('BlockThirdPartyCookies', 1, 'DWord'),
                @('AllowOutdatedPlugins', 0, 'DWord'),
                @('BackgroundModeEnabled', 0, 'DWord'),
                @('UrlKeyedAnonymizedDataCollectionEnabled', 0, 'DWord'),
                @('MetricsReportingEnabled', 0, 'DWord'),
                @('RelaunchNotification', 2, 'DWord'),
                @('DnsOverHttpsMode', 'automatic', 'String'),
                @('DefaultGeolocationSetting', 2, 'DWord'),
                @('DefaultNotificationsSetting', 2, 'DWord')
            )) { Set-CpxReg $bk $kv[0] $kv[1] $kv[2] -Area 'Browser2' -Quiet }
            foreach ($rkBad in @('PopupsAllowedForUrls', 'InsecureContentAllowedForUrls', 'SafeBrowsingAllowlistDomains')) {
                $rkPath = "$bk\$rkBad"
                if (Test-Path -LiteralPath $rkPath) {
                    try { Remove-Item -LiteralPath $rkPath -Recurse -Force -ErrorAction Stop; Add-CpxChange 'Browser2' "Removed rogue browser allowlist $rkPath" 'present' '(removed)' } catch {}
                }
            }
        }
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingProtectionLevel' 2 -Area 'Browser2' -Quiet
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'SafeBrowsingForTrustedSourcesEnabled' 1 -Area 'Browser2' -Quiet
        foreach ($ek in @(@('EnhanceSecurityMode', 1), @('EdgeCollectionsEnabled', 0), @('HubsSidebarEnabled', 0), @('UserFeedbackAllowed', 0), @('ComponentUpdatesEnabled', 1))) {
            Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' $ek[0] $ek[1] -Area 'Browser2' -Quiet
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Privacy / AI / Biometrics / AppPrivacy / WinINET TLS / .NET StrongCrypto.
        $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        foreach ($pv in @(
            @("$pw\System", 'AllowClipboardHistory', 0),
            @("$pw\System", 'EnableMmx', 0),
            @("$pw\WindowsAI", 'TurnOffSavingSnapshots', 1),
            @("$pw\WindowsAI", 'DisableClickToDo', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Biometrics', 'Enabled', 0),
            @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace', 'AllowWindowsInkWorkspace', 1),
            @("$pw\CloudContent", 'DisableWindowsSpotlightFeatures', 1),
            @("$pw\CloudContent", 'DisableThirdPartySuggestions', 1),
            @("$pw\DataCollection", 'AllowTelemetry', 0),
            @("$pw\LocationAndSensors", 'DisableLocation', 1),
            @("$pw\AppPrivacy", 'LetAppsAccessAccountInfo', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessCallHistory', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessContacts', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessEmail', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessMessaging', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessMotion', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessRadios', 2),
            @("$pw\AppPrivacy", 'LetAppsSyncWithDevices', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessDiagnosticInfo', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessMicrophone', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessCamera', 2),
            @('HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization', 'RestrictImplicitInkCollection', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization', 'RestrictImplicitTextCollection', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports', 'PreventHandwritingDataSharing', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\FindMyDevice', 'AllowFindMyDevice', 0),
            @('HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config', 'AutoConnectAllowedOEM', 0),
            @("$pw\Explorer", 'NoNewAppAlert', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableFirstLogonAnimation', 0)
        )) { Set-CpxReg $pv[0] $pv[1] $pv[2] -Area 'Privacy2' -Quiet }

        foreach ($dn in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319')) {
            Set-CpxReg $dn 'SchUseStrongCrypto' 1 -Area 'TLS2' -Quiet
            Set-CpxReg $dn 'SystemDefaultTlsVersions' 1 -Area 'TLS2' -Quiet
        }
        $iePol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
        foreach ($ik in @(@('DisablePasswordCaching', 1), @('PreventIgnoreCertErrors', 1), @('DisableBasicOverClearText', 1), @('CertificateRevocation', 1), @('WarnOnBadCertRecving', 1), @('WarnOnPostRedirect', 1), @('SecureProtocols', 10240))) {
            Set-CpxReg $iePol $ik[0] $ik[1] -Area 'TLS2' -Quiet
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # User hive extras: Hidden/ShowSuperHidden + Office DDE/PackagerPrompt.
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            Set-CpxReg "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'Hidden' 1 -Area 'UserPolicy2' -NoVerify -Quiet
            Set-CpxReg "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'ShowSuperHidden' 1 -Area 'UserPolicy2' -NoVerify -Quiet
            foreach ($ov in @('15.0', '16.0')) {
                if (Test-Path -LiteralPath "$root\Software\Microsoft\Office\$ov") {
                    foreach ($oa in @('word', 'excel', 'powerpoint')) {
                        Set-CpxReg "$root\Software\Policies\Microsoft\Office\$ov\$oa\Security" 'PackagerPrompt' 2 -Area 'Office2' -NoVerify -Quiet
                    }
                    Set-CpxReg "$root\Software\Policies\Microsoft\Office\$ov\excel\Security" 'DisableDDEServerLaunch' 1 -Area 'Office2' -NoVerify -Quiet
                    Set-CpxReg "$root\Software\Policies\Microsoft\Office\$ov\word\Options" 'DontUpdateLinks' 1 -Area 'Office2' -NoVerify -Quiet
                }
            }
        }

    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }
    try {
        # Shared printers audit.
        if (Get-Command Get-Printer -ErrorAction SilentlyContinue) {
            foreach ($pr in @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Shared })) {
                if ($c2Agg -and -not $c2PrintNeeded) {
                    try { Set-Printer -Name $pr.Name -Shared $false -ErrorAction Stop; Add-CpxChange 'Printers2' "Stopped sharing printer '$($pr.Name)'" "$($pr.ShareName)" 'not shared'; continue } catch {}
                }
                Add-CpxTodo "Printer '$($pr.Name)' is shared as '$($pr.ShareName)'. Stop sharing it unless the README needs it."
            }
        }
    } catch { Warn "CPX2 step V (CIS/VBS/CFA/browser/PS7/privacy) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # W. Stealth Persistence, Hijacks, Drivers, Scheduled Task XML,
    #    BITS Deep Inspection, Shortcuts, Docker/WSL
    # -----------------------------------------------------------------
    try {
        $sigOk = { param($p) Test-CpxModuleOk "$p" }
        $badPathRx = $script:CpxBadPathRx

        # Session Manager extra execute values & .NET profiling hijack env vars.
        $sm2 = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        foreach ($sv in @('SetupExecute', 'S0InitialCommand', 'Execute')) {
            $txt = "$(@(Get-CpxRegValue $sm2 $sv) -join ' ')".Trim()
            # Windows Update and disk checks use these values too; removing theirs would break the next start.
            if (-not $txt -or $txt -match '(?i)(poqexec|pending\.xml|autochk|autoconv|autofmt|setupcl|smss|WinSxS|bootdelete)' -or (Test-CpxKeepSoftware $txt)) { continue }
            if ($c2Agg -and $sv -ne 'S0InitialCommand') { Remove-CpxRegValue $sm2 $sv 'Persistence2' }
            else { Add-CpxTodo "This runs before Windows starts (Session Manager $sv): $txt - remove it if you do not know it." }
        }
        foreach ($evName in @('COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'DOTNET_STARTUP_HOOKS')) {
            $ek = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
            $ev = Get-CpxRegValue $ek $evName
            if ($null -ne $ev -and "$ev" -ne '') {
                if ($c2Agg) { Remove-CpxRegValue $ek $evName 'Persistence2' }
                else { Add-CpxTodo ".NET profiling hijack env var HKLM\$evName = $ev" }
            }
        }

        # Winlogon GPExtensions & Credential Providers unsigned DLL check.
        $gpExt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
        $gpKey = Open-CpxRegKey $gpExt $false
        if ($gpKey) {
            try { $gNames = @($gpKey.GetSubKeyNames()) } finally { $gpKey.Close() }
            foreach ($gn in $gNames) {
                $dll = "$(Get-CpxRegValue "$gpExt\$gn" 'DllName')"
                Resolve-CpxBadModule "Group Policy extension $gn" $dll "$gpExt\$gn"
            }
        }
        foreach ($cpRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters')) {
            $ck = Open-CpxRegKey $cpRoot $false
            if (-not $ck) { continue }
            try { $cIds = @($ck.GetSubKeyNames()) } finally { $ck.Close() }
            foreach ($cid in $cIds) {
                $dll = "$(Get-CpxRegValue "HKLM:\SOFTWARE\Classes\CLSID\$cid\InprocServer32" '')"
                if ($dll -and ($dll -match $badPathRx -or -not (& $sigOk $dll)) -and -not (Test-CpxKeepSoftware $dll)) {
                    if ($c2Agg -and $cpRoot -match 'Credential Providers$') { Set-CpxReg "$cpRoot\$cid" 'Disabled' 1 -Area 'Persistence2'; continue }
                    if ($c2Agg -and (Remove-CpxRegKey "$cpRoot\$cid" 'Persistence2' "the logon screen loads $dll")) { continue }
                    Add-CpxTodo "The logon screen loads a suspicious or unsigned file ($cid): $dll"
                }
            }
        }

        # Browser Helper Objects & NativeMessagingHosts.
        foreach ($bhoRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects')) {
            $bk = Open-CpxRegKey $bhoRoot $false
            if (-not $bk) { continue }
            try { $bIds = @($bk.GetSubKeyNames()) } finally { $bk.Close() }
            foreach ($bid in $bIds) {
                $dll = "$(Get-CpxRegValue "HKLM:\SOFTWARE\Classes\CLSID\$bid\InprocServer32" '')"
                Resolve-CpxBadModule "Internet Explorer add-on $bid" $dll "$bhoRoot\$bid"
            }
        }
        foreach ($nmRoot in @(
            'HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts',
            'HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts',
            'HKLM:\SOFTWARE\Mozilla\NativeMessagingHosts'
        )) {
            $nk = Open-CpxRegKey $nmRoot $false
            if (-not $nk) { continue }
            try { $nNames = @($nk.GetSubKeyNames()) } finally { $nk.Close() }
            foreach ($nn in $nNames) {
                $mp = "$(Get-CpxRegValue "$nmRoot\$nn" '')"
                if ($mp -and $mp -match $badPathRx -and -not (Test-CpxKeepSoftware $mp)) {
                    Add-CpxTodo "Suspicious browser NativeMessagingHost '$nn' -> $mp"
                }
            }
        }

        # Print Processors (non-winprint unsigned DLLs).
        $ppRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments'
        foreach ($arch in @(Get-ChildItem -LiteralPath $ppRoot -ErrorAction SilentlyContinue)) {
            $pdir = Join-Path $arch.PSPath 'Print Processors'
            foreach ($pproc in @(Get-ChildItem -LiteralPath $pdir -ErrorAction SilentlyContinue)) {
                $dr = "$(Get-CpxRegValue $pproc.PSPath 'Driver')"
                if (-not $dr -or $dr -ieq 'winprint.dll') { continue }
                $prDir = if ($arch.PSChildName -match 'x64') { 'x64' } elseif ($arch.PSChildName -match 'ARM64') { 'arm64' } else { 'w32x86' }
                if ($dr -notmatch '[\\/]') { $dr = Join-Path $c2Sys32 "spool\prtprocs\$prDir\$dr" }
                Resolve-CpxBadModule "Print processor '$($pproc.PSChildName)'" $dr "$($pproc.PSPath)"
            }
        }

        # Explorer ShellExecuteHooks / SharedTaskScheduler.
        foreach ($shK in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler')) {
            $sk = Open-CpxRegKey $shK $false
            if (-not $sk) { continue }
            try { $sNames = @($sk.GetValueNames() | Where-Object { $_ }) } finally { $sk.Close() }
            foreach ($sn in $sNames) {
                $dll = "$(Get-CpxRegValue "HKLM:\SOFTWARE\Classes\CLSID\$sn\InprocServer32" '')"
                Resolve-CpxBadModule 'Explorer' $dll $shK $sn
            }
        }

        # User-hive COM hijacks (TreatAs / ScriptletURL / unsigned InprocServer32) + .NET env vars.
        Invoke-UserHives -Action {
            param($root, $sid)
            foreach ($evName in @('COR_ENABLE_PROFILING', 'COR_PROFILER', 'DOTNET_STARTUP_HOOKS')) {
                if ($null -ne (Get-CpxRegValue "$root\Environment" $evName)) {
                    if ($c2Agg) { Remove-CpxRegValue "$root\Environment" $evName 'Persistence2' }
                }
            }
            $cl = Open-CpxRegKey "$root\Software\Classes\CLSID" $false
            if ($cl) {
                try { $cIds = @($cl.GetSubKeyNames()) } finally { $cl.Close() }
                foreach ($cid in $cIds) {
                    $ta = Get-CpxRegValue "$root\Software\Classes\CLSID\$cid\TreatAs" ''
                    $cKey = "$root\Software\Classes\CLSID\$cid"
                    if ($ta -and -not ($c2Agg -and (Remove-CpxRegKey "$cKey\TreatAs" 'Persistence2' "redirects a Windows component of $sid to $ta"))) { Add-CpxTodo "A Windows component of user $sid is redirected (TreatAs) $cid -> $ta" }
                    $sc = Get-CpxRegValue "$root\Software\Classes\CLSID\$cid\ScriptletURL" ''
                    if ($sc -and -not ($c2Agg -and (Remove-CpxRegKey $cKey 'Persistence2' "runs the script $sc for $sid"))) { Add-CpxTodo "A Windows component of user $sid runs a script: $cid -> $sc" }
                    foreach ($sub in @('InprocServer32', 'LocalServer32')) {
                        $dv = "$(Get-CpxRegValue "$root\Software\Classes\CLSID\$cid\$sub" '')"
                        if ($dv -and ($dv -match $badPathRx) -and -not (& $sigOk $dv) -and -not (Test-CpxKeepSoftware $dv)) {
                            if (-not ($c2Agg -and (Remove-CpxRegKey "$cKey\$sub" 'Persistence2' "loads the unsigned file $dv for $sid"))) { Add-CpxTodo "User $sid loads an unsigned file as a Windows component: $cid -> $dv" }
                        }
                    }
                }
            }
        }

        # Office startup macro persistence (XLSTART / Word\STARTUP / PowerPoint AddIns).
        $offHits = @()
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($sub in @('AppData\Roaming\Microsoft\Excel\XLSTART', 'AppData\Roaming\Microsoft\Word\STARTUP', 'AppData\Roaming\Microsoft\AddIns')) {
                $op = Join-Path $ud.FullName $sub
                if (-not (Test-Path -LiteralPath $op)) { continue }
                foreach ($of in @(Get-ChildItem -LiteralPath $op -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(dotm|xlam|xla|ppam|docm|xlsm|vbs|js|exe|dll)$' })) {
                    $offHits += $of.FullName
                }
            }
        }
        Add-CpxTodoList 'Files that Word or Excel opens by itself at every start (delete the ones nobody needs)' $offHits

        # Kernel drivers sweep: BYOVD vulnerable drivers & suspicious-path drivers.
        $byovdRx = '(?i)\\(RTCore64|iqvw64e|dbutil_2_3|capcom|gdrv|ene|procexp\d*|mhyprot2|zam64|asrdrv\d*|kprocesshacker)\.sys$'
        foreach ($drv in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { "$($_.StartMode)" -ne 'Disabled' })) {
            $dp = [Environment]::ExpandEnvironmentVariables("$($drv.PathName)").Trim('"') -replace '^\\\?\?\\', '' -replace '^(?i)\\SystemRoot\\', "$env:SystemRoot\"
            if (-not $dp) { continue }
            $hit = ($dp -match $byovdRx) -or ($dp -match $badPathRx)
            if (-not $hit) { continue }
            if ("$($drv.StartMode)" -eq 'Boot') {
                Add-CpxTodo "Suspicious/vulnerable BOOT-start driver '$($drv.Name)' ($dp) - not auto-disabled (boot safety); review manually!"
            } elseif ($c2Agg -and -not (Test-CpxKeepSoftware "$($drv.Name) $dp")) {
                # Services of the driver kind are invisible to Get-Service, so this uses sc.exe. It works from the next start on.
                & sc.exe config "$($drv.Name)" start= disabled 2>&1 | Out-Null
                $script:CpxDriversOff += "$($drv.Name)"
                if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Drivers2' "Disabled driver '$($drv.Name)' ($dp)" "$($drv.StartMode)" 'Disabled' }
                else { Add-CpxTodo "Known vulnerable driver '$($drv.Name)' ($dp) could not be disabled" }
            } else {
                Add-CpxTodo "Suspicious/vulnerable driver '$($drv.Name)' ($dp)"
            }
        }

    } catch { Warn "CPX2 step W (stealth persistence/drivers/tasks/BITS/shortcuts) error: $($_.Exception.Message)" }
    try {
        # Scheduled Tasks deep XML check (<ComHandler> & Hidden non-Microsoft tasks).
        foreach ($tk in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { "$($_.State)" -ne 'Disabled' -and "$($_.TaskPath)" -notlike '\Microsoft\*' })) {
            $full = "$($tk.TaskPath)$($tk.TaskName)"
            if ($full -match '(?i)CyberPatriot|CCS|VMware|VirtualBox|QEMU' -or (Test-CpxKeepSoftware $full)) { continue }
            try {
                $xml = Export-ScheduledTask -TaskName $tk.TaskName -TaskPath $tk.TaskPath -ErrorAction Stop
                $hasCom = ($xml -match '<ComHandler\b')
                $isHid = ($tk.Settings -and $tk.Settings.Hidden)
                if ($hasCom -or $isHid) {
                    $xf = Join-Path $script:CpxBackupDir ("task2_{0}.xml" -f ($full -replace '[\\/:*?"<>|]', '_'))
                    Set-Content -LiteralPath $xf -Value $xml -Encoding UTF8 -ErrorAction SilentlyContinue
                    if ($hasCom -and $c2Agg) {
                        Disable-ScheduledTask -TaskName $tk.TaskName -TaskPath $tk.TaskPath -ErrorAction Stop | Out-Null
                        Add-CpxChange 'Persistence2' "Disabled non-MS ComHandler scheduled task $full" 'enabled' 'disabled'
                    } elseif ($isHid) {
                        Add-CpxTodo "Hidden non-Microsoft scheduled task '$full' (backup in $xf) - review!"
                    }
                }
            } catch {}
        }

    } catch { Warn "CPX2 step W (stealth persistence/drivers/tasks/BITS/shortcuts) error: $($_.Exception.Message)" }
    try {
        # BITS jobs deep inspection (FileList & NotifyCmdLine regardless of DisplayName).
        if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) {
            foreach ($bj in @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue)) {
                $urls = (@($bj.FileList | ForEach-Object { "$($_.RemoteName) -> $($_.LocalName)" }) -join '; ')
                $isBad = ($urls -match '(?i)(\\Users\\Public\\|\\Temp\\|\\PerfLogs\\|\.(ps1|bat|cmd|vbs|hta|exe|dll)\b)') -and
                    $urls -notmatch '(?i)https?://([^/\s]+\.)?(microsoft|windowsupdate|windows|google|googleapis|gvt1|mozilla|adobe|digicert|office)\.(com|net|org)[:/]'
                if ($isBad) {
                    if ($c2Agg -and -not (Test-CpxKeepSoftware $urls)) {
                        try { Remove-BitsTransfer -BitsJob $bj -ErrorAction Stop; Add-CpxChange 'Persistence2' "Removed suspicious BITS job '$($bj.DisplayName)'" $urls '(removed)' } catch {}
                    } else {
                        Add-CpxTodo "Suspicious BITS transfer '$($bj.DisplayName)': $urls"
                    }
                }
            }
        }

    } catch { Warn "CPX2 step W (stealth persistence/drivers/tasks/BITS/shortcuts) error: $($_.Exception.Message)" }
    try {
        # Malicious shortcuts (.lnk) on Desktop / Start Menu.
        $wsh = $null
        try { $wsh = New-Object -ComObject WScript.Shell } catch {}
        if ($wsh) {
            $lnkRoots = @("$env:SystemDrive\Users\Public\Desktop", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
            foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
                $lnkRoots += (Join-Path $ud.FullName 'Desktop')
                $lnkRoots += (Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs')
            }
            $lnkBadRx = '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|downloadstring|iex\b|mshta|certutil.*-urlcache|bitsadmin.*/transfer|rundll32.*javascript:|\\Temp\\|\\PerfLogs\\|\$Recycle\.Bin)'
            foreach ($lr in @($lnkRoots | Sort-Object -Unique)) {
                if (-not (Test-Path -LiteralPath $lr)) { continue }
                foreach ($lf in @(Get-ChildItem -LiteralPath $lr -Recurse -Depth 3 -File -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
                    try {
                        $sc = $wsh.CreateShortcut($lf.FullName)
                        $spec = "$($sc.TargetPath) $($sc.Arguments)"
                        if ($spec -match $lnkBadRx -and -not (Test-CpxKeepSoftware $spec)) {
                            if ($c2Agg) { [void](Move-CpxQuarantine $lf.FullName "malicious shortcut -> $spec") }
                            else { Add-CpxTodo "Suspicious shortcut $($lf.FullName) -> $spec" }
                        }
                    } catch {}
                }
            }
        }

    } catch { Warn "CPX2 step W (stealth persistence/drivers/tasks/BITS/shortcuts) error: $($_.Exception.Message)" }
    try {
        # Docker daemon TCP 2375 & WSL / Hyper-V audit.
        $dcfg = 'C:\ProgramData\docker\config\daemon.json'
        if (Test-Path -LiteralPath $dcfg) {
            try {
                $dt = [IO.File]::ReadAllText($dcfg)
                if ($dt -match '2375') { Add-CpxTodo "Docker daemon config ($dcfg) references unencrypted port 2375 - remove it!" }
            } catch {}
        }
        if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
            $vms = @(Get-VM -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) ($($_.State))" })
            if ($vms.Count -gt 0) { Add-CpxTodo "Hyper-V VMs present (verify README requires): $($vms -join '; ')" }
        }
        if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
            $wslOut = (@(& wsl.exe --list --quiet 2>$null) -join ', ').Replace("$([char]0)", '').Trim()
            if ($wslOut) { Add-CpxTodo "WSL distro(s) installed (verify README allows): $wslOut" }
        }
    } catch { Warn "CPX2 step W (stealth persistence/drivers/tasks/BITS/shortcuts) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # X. Accounts (SID-500/501 renamed, custom groups), Weak App ACLs,
    #    Credential Artifacts, ADS, Spoofed PE Files, Hidden/Zip/Media,
    #    Listening Ports & Patch Age
    # -----------------------------------------------------------------
    try {
        # Renamed built-in SID -501 (Guest) and -500 (Administrator).
        if (-not $script:CpxIsDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
            $allLocal = @(Get-LocalUser -ErrorAction SilentlyContinue)
            foreach ($lu in $allLocal) {
                $sidStr = "$($lu.SID)"
                if ($sidStr -match '-501$' -and $lu.Enabled) {
                    Disable-LocalUser -Name $lu.Name -ErrorAction SilentlyContinue
                    Add-CpxChange 'Accounts2' "Disabled renamed built-in Guest account '$($lu.Name)' ($sidStr)" 'enabled' 'disabled'
                }
                if ($sidStr -match '-500$' -and $lu.Name -ine 'Administrator') {
                    if ($c2DisableBuiltinAdmin -and $lu.Enabled -and $lu.Name -ine $c2Current) {
                        Disable-LocalUser -Name $lu.Name -ErrorAction SilentlyContinue
                        Add-CpxChange 'Accounts2' "Disabled renamed built-in Administrator '$($lu.Name)' ($sidStr)" 'enabled' 'disabled'
                    } elseif ($lu.Enabled) {
                        Add-CpxNote "The built-in Administrator account is called '$($lu.Name)' on this computer."
                    }
                }
                if ($lu.Enabled -and $lu.PSObject.Properties['PasswordRequired'] -and -not $lu.PasswordRequired) {
                    & net.exe user "$($lu.Name)" /passwordreq:yes 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'Accounts2' "Enforced PasswordRequired on '$($lu.Name)'" 'no' 'yes' }
                }
                if ($lu.Enabled -and $lu.Name -in $c2AllAuth -and $lu.Name -notin $c2ServiceAccts -and $lu.PSObject.Properties['PasswordNeverExpires'] -and $lu.PasswordNeverExpires) {
                    try { Set-LocalUser -Name $lu.Name -PasswordNeverExpires $false -ErrorAction Stop; Add-CpxChange 'Accounts2' "Cleared PasswordNeverExpires on '$($lu.Name)'" 'true' 'false' } catch {}
                }
            }
            # Non-standard local groups nested in Administrators or with custom members.
            $stdGroups = @('Administrators', 'Backup Operators', 'Cryptographic Operators', 'Device Owners', 'Distributed COM Users', 'Event Log Readers', 'Guests', 'Hyper-V Administrators', 'IIS_IUSRS', 'Network Configuration Operators', 'Performance Log Users', 'Performance Monitor Users', 'Power Users', 'Print Operators', 'RDS Endpoint Servers', 'RDS Management Servers', 'RDS Remote Access Servers', 'Remote Desktop Users', 'Remote Management Users', 'Replicator', 'Storage Replica Administrators', 'System Managed Accounts Group', 'Users', 'Access Control Assistance Operators', 'OpenSSH Users')
            foreach ($lg in @(Get-LocalGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $stdGroups })) {
                $gm = @()
                try { $gm = @(Get-LocalGroupMember -Group $lg.Name -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) } catch {}
                if ($gm.Count -gt 0) { Add-CpxNote "Local group '$($lg.Name)' was made by somebody and has these members: $($gm -join ', ')" }
            }
            try {
                foreach ($admM in @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { "$($_.ObjectClass)" -eq 'Group' })) {
                    if ("$($admM.Name)" -notmatch '(?i)\\(Domain Admins|Enterprise Admins)$') { Add-CpxTodo "The group '$($admM.Name)' is inside the local Administrators group: all its members are administrators. Take it out if the README does not ask for it." }
                }
            } catch {}
        }

    } catch { Warn "CPX2 step X (accounts/ACLs/creds/ADS/spoof/zip/ports) error: $($_.Exception.Message)" }
    try {
        # Weak ACLs on custom C:\ root dirs & Program Files / ProgramData subfolders holding binaries.
        foreach ($top in @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -ErrorAction SilentlyContinue)) {
            if ($top.Name -match '(?i)^(Windows|Users|Program Files|Program Files \(x86\)|ProgramData|PerfLogs|CP-Notes|Recovery|System Volume Information|\$Recycle\.Bin|inetpub|Config\.Msi|MSOCache)$') { continue }
            if ($top.Name -match '(?i)CyberPatriot|CCS') { continue }
            if (@(Get-CpxWeakWriters $top.FullName).Count -gt 0 -and (Get-ChildItem -LiteralPath $top.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|ps1|bat)$' } | Select-Object -First 1)) {
                if ($c2Agg -and -not (Test-CpxKeepSoftware $top.Name)) { [void](Remove-CpxWeakWrite $top.FullName 'custom root program folder') }
                else { Add-CpxTodo "Custom root folder '$($top.FullName)' has weak write ACLs." }
            }
        }

    } catch { Warn "CPX2 step X (accounts/ACLs/creds/ADS/spoof/zip/ports) error: $($_.Exception.Message)" }
    try {
        # Files that may hold passwords or keys. Copies of the Windows password database are moved away, the rest is listed once.
        $credRoots = @("$env:SystemDrive\Users", "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs", "$env:ProgramData")
        $credRx = '(?i)^(SAM\.(bak|old|save)|SYSTEM\.(bak|old|save)|NTDS\.dit|sitemanager\.xml|recentservers\.xml|id_rsa|id_ed25519|id_ecdsa|id_dsa|(pass(word|wd)?s?|creds?|credentials|logins?)\.(txt|csv|docx?|xlsx?|rtf)|\.git-credentials|\.pypirc|_netrc|winscp\.ini|.*\.(kdbx?|ppk|pfx|p12|jks|ovpn))$'
        foreach ($cr in $credRoots) {
            if (-not (Test-Path -LiteralPath $cr)) { continue }
            foreach ($cf in @(Get-CpxDeepFiles $cr | Where-Object { $_.Name -match $credRx })) {
                if ($cf.FullName -match '(?i)\\(WinSxS|Package Cache|CyberPatriot|CCS|CP-Notes|Microsoft)\\') { continue }
                if ($cf.Name -match '(?i)^((SAM|SYSTEM)\.(bak|old|save)|NTDS\.dit)$' -and -not $script:CpxIsDC -and $c2Agg) {
                    [void](Move-CpxQuarantine $cf.FullName 'copy of the Windows password database')
                } else { $script:CpxSecretHits += $cf.FullName }
            }
        }
        $c2UserDirs = @()
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($sub in @('Desktop', 'Downloads', 'Documents', 'Pictures', 'Music', 'Videos')) { $c2UserDirs += (Join-Path $ud.FullName $sub) }
        }

        # Alternate data streams: files hidden behind other files.
        $adsIgnore = @(':$DATA', 'Zone.Identifier', 'SmartScreen', 'OECustomProperty', 'ms-properties', 'WofCompressedData', 'encryptable', 'favicon')
        $adsHits = @()
        foreach ($ar in @($c2UserDirs) + @('C:\inetpub\wwwroot', "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs")) {
            if (-not (Test-Path -LiteralPath $ar)) { continue }
            foreach ($af in @(Get-ChildItem -LiteralPath $ar -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Select-Object -First 3000)) {
                if ($af.FullName -match '(?i)\\(CyberPatriot|CCS)\\') { continue }
                try {
                    foreach ($st in @(Get-Item -LiteralPath $af.FullName -Stream * -ErrorAction Stop)) {
                        if ($st.Stream -in $adsIgnore -or $st.Stream -like 'AFP_*') { continue }
                        $adsHits += "$($af.FullName):$($st.Stream) ($($st.Length) bytes)"
                    }
                } catch {}
            }
        }
        Add-CpxTodoList 'Data hidden behind other files (read it with: Get-Content -LiteralPath <file> -Stream <name>; it may answer a forensics question)' $adsHits

        # Portable hacking tools / miners / tunnels hidden inside AppData, ProgramData, Windows\Temp, PerfLogs.
        $tool2Rx = '(?i)^(chisel|ligolo|ligolo-ng|ngrok|frpc|frps|cloudflared|xmrig|minerd|cpuminer|nc|nc64|ncat|netcat|socat|mimikatz|rubeus|certify|seatbelt|sharpup|winpeas|lazagne|procdump|procdump64|psexec|psexec64|bloodhound|sharphound|responder|sliver|meterpreter|tor|psiphon)(\.exe)?$'
        foreach ($tr in @("$env:SystemDrive\Users", $env:ProgramData, (Join-Path $env:windir 'Temp'), "$env:SystemDrive\PerfLogs")) {
            if (-not (Test-Path -LiteralPath $tr)) { continue }
            foreach ($tf in @(Get-CpxDeepFiles $tr | Where-Object { $_.Extension -ieq '.exe' })) {
                if ($tf.FullName -match '(?i)\\(Microsoft|Package Cache|CyberPatriot|CCS|VMware|VirtualBox)\\') { continue }
                if ($tf.Name -match $tool2Rx -and -not (Test-CpxKeepSoftware $tf.FullName) -and (Test-Path -LiteralPath $tf.FullName)) {
                    if ($c2Agg) { [void](Move-CpxQuarantine $tf.FullName 'hacking tool/miner/tunnel hidden in user/temp/ProgramData folder') }
                    else { Add-CpxTodo "Suspicious tool EXE: $($tf.FullName)" }
                }
            }
        }

        # Extension spoofing (real PE MZ+PE\0\0 header disguised as image/doc/text/media).
        $spoofExts = @('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.pdf', '.txt', '.doc', '.docx', '.mp3', '.mp4', '.log', '.csv', '.wav')
        $scanDirs = @($c2UserDirs) + @('C:\inetpub\wwwroot', "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs")
        $hidHits = @(); $zipHits = @()
        $zipLoaded = $false
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; $zipLoaded = $true } catch {}
        $extraMedia = @('.opus', '.m2ts', '.vob', '.asf', '.rm', '.rmvb', '.divx', '.f4v', '.ac3', '.dts', '.amr', '.ape', '.wv', '.mka', '.torrent')
        foreach ($sd in @($scanDirs | Sort-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $sd)) { continue }
            foreach ($sf in @(Get-ChildItem -LiteralPath $sd -Recurse -Depth 5 -File -Force -ErrorAction SilentlyContinue)) {
                if ($sf.FullName -match '(?i)(CyberPatriot|\\CCS|Forensics|README)') { continue }
                $keepHit = $false
                foreach ($kf in $c2KeepFiles) { if ($kf -and $sf.FullName -like "*$kf*") { $keepHit = $true; break } }
                if ($keepHit) { continue }
                $extL = "$($sf.Extension)".ToLowerInvariant()
                if ($extL -in $spoofExts -and (Test-Cpx2PeHeader $sf.FullName)) {
                    if ($c2Agg) { [void](Move-CpxQuarantine $sf.FullName "spoofed Windows PE executable disguised as $extL") }
                    else { Add-CpxTodo "Spoofed PE executable disguised as ${extL}: $($sf.FullName)" }
                    continue
                }
                if ($extL -in $extraMedia) {
                    if ($c2Agg) { [void](Move-CpxQuarantine $sf.FullName "prohibited extra media/torrent file ($extL)") }
                    else { Add-CpxTodo "Extra media/torrent file: $($sf.FullName)" }
                    continue
                }
                if (($sf.Attributes -band [System.IO.FileAttributes]::Hidden) -and $sf.Name -notmatch '(?i)^(desktop\.ini|thumbs\.db|ntuser\..*|~\$.*)$') {
                    $hidHits += $sf.FullName
                }
                if ($zipLoaded -and $extL -eq '.zip' -and $sf.Length -lt 100MB) {
                    $z = $null
                    try {
                        $z = [System.IO.Compression.ZipFile]::OpenRead($sf.FullName)
                        $badEntries = @($z.Entries | Where-Object { $_.Name -match '(?i)(^(nc|ncat|netcat|mimikatz|rubeus|lazagne|xmrig|chisel|ngrok|winpeas)\b|\.(exe|dll|ps1|bat|vbs|hta|php|aspx)$)' } | Select-Object -First 5 -ExpandProperty FullName)
                        if ($badEntries.Count -gt 0) { $zipHits += "$($sf.FullName) [$($badEntries -join ', ')]" }
                    } catch {} finally { if ($z) { $z.Dispose() } }
                }
            }
        }
        Add-CpxTodoList 'Hidden files in user or web folders' $hidHits
        Add-CpxTodoList 'ZIP files with programs or scripts inside' $zipHits

    } catch { Warn "CPX2 step X (accounts/ACLs/creds/ADS/spoof/zip/ports) error: $($_.Exception.Message)" }
    try {
        # Unexpected listening TCP ports mapped to owning executable path.
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            foreach ($conn in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique)) {
                $lp = "$($conn.LocalPort)"
                if (Test-AllowedPortFilter -AllowedSpecs $c2AllowedPorts -LocalPort $lp -Protocol 'TCP') { continue }
                $pr = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
                $pname = if ($pr) { $pr.ProcessName } else { '?' }
                if ($pname -in @('System', 'Idle', 'svchost', 'services', 'lsass', 'wininit', 'spoolsv', 'csrss')) { continue }
                $ppath = ''; try { $ppath = "$($pr.Path)" } catch {}
                if ($ppath -match $badPathRx -and -not (& $sigOk $ppath) -and $c2Agg -and $ppath -notmatch '(?i)CyberPatriot|\\CCS' -and -not (Test-CpxKeepSoftware "$pname $ppath")) {
                    try { Stop-Process -Id $conn.OwningProcess -Force -ErrorAction Stop; Add-CpxChange 'Processes2' "Stopped unsigned program '$pname' that waited for connections on port $lp" $ppath 'stopped' } catch {}
                    if (Move-CpxQuarantine $ppath "unsigned program in a user/temp folder that listened on port $lp") { continue }
                }
                if ($ppath -match $badPathRx -or $lp -in @('1337', '4444', '4445', '5555', '6666', '6667', '12345', '31337', '2375', '5900', '5901', '5800')) {
                    Add-CpxTodo "Program '$pname' ($ppath) waits for connections on port $lp. Remove it if the README does not need it."
                }
            }
        }

    } catch { Warn "CPX2 step X (accounts/ACLs/creds/ADS/spoof/zip/ports) error: $($_.Exception.Message)" }
    try {
        # Patch age check.
        try {
            $lastPatch = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
            if ($lastPatch -and ((Get-Date) - $lastPatch.InstalledOn).TotalDays -gt 180) {
                Add-CpxTodo "Latest installed HotFix ($($lastPatch.HotFixID)) is from $($lastPatch.InstalledOn.ToString('yyyy-MM-dd')) (>180 days old) - verify Windows Update finishes!"
            }
        } catch {}
    } catch { Warn "CPX2 step X (accounts/ACLs/creds/ADS/spoof/zip/ports) error: $($_.Exception.Message)" }

    Info 'EXT: pack 2 finished'
}
# ================= END OF EXTENSION PACK V2 (CPX2) ===================

# ---------------------------------------------------------------------
# 11Z. Pack 3
# ---------------------------------------------------------------------
Section "11Z. Extension Pack v3 (ADCS/LAPS/trusts, SQL/PG/Redis/Nginx/FileZilla, TLS/SCHANNEL/AMSI/WU, SIP/SSODL/TaskCache/WMI, HKCU apps, double-ext, surface snapshot)"

$script:Cpx3Ran = $false
$script:Cpx3Surface = 'C:\CP-Notes\cpx3-surface.txt'

& {
    $cpx3Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx3Run -and -not $script:CpxRan -and -not $script:Cpx2Ran) {
        $cpx3Run = Confirm-Prompt "Run Extension Pack v3 (CPX3: ADCS/LAPS/trusts, DB/Nginx/FileZilla, SCHANNEL/AMSI/WU, SIP/TaskCache/WMI, HKCU apps, surface snapshot)?" $true
    }
    if (-not $cpx3Run) { return }

    $script:Cpx3Ran = $true
    try { if (-not (Test-Path -LiteralPath $script:CpxBackupDir)) { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null } } catch {}
    $c3Agg = [bool]$script:CpxAggressive
    $c3AllowedPorts = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $c3KeepFiles = @(@(Get-CpxVar 'KeepFiles' @()) | Where-Object { $_ })
    $c3IIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')
    $c3FTP = [bool](Get-CpxVar 'FTPRequired' $false) -or (Test-CpxKeep 'FTPSVC')
    $c3RDP = [bool](Get-CpxVar 'RDPRequired' $false)
    $c3SMB = [bool](Get-CpxVar 'SMBSharingRequired' $false)
    $c3WinRM = (Test-CpxKeep 'WinRM') -or (@($c3AllowedPorts | Where-Object { "$_" -match '(^|\D)598[56](\D|$)' }).Count -gt 0)
    $c3IsDomainJoined = [bool](Get-CpxVar 'IsDomainJoined' $false)
    if (-not $c3IsDomainJoined) { try { $c3IsDomainJoined = [bool]((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain) } catch {} }
    $c3Sys32 = $script:CpxSys32

    # -----------------------------------------------------------------
    # Y. Deep AD / Trusts / Shadow Credentials / ADCS / LAPS / Member DC
    # -----------------------------------------------------------------
    try {
        if (-not $script:CpxIsDC -and $c3IsDomainJoined) {
            try {
                if (-not (Test-ComputerSecureChannel -ErrorAction SilentlyContinue)) {
                    Add-CpxTodo 'This computer has lost its trust with the domain. Run: Test-ComputerSecureChannel -Repair'
                }
            } catch {}
        }
        if ($script:CpxIsDC) {
            if (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS') -and -not (Test-Path 'C:\Program Files\LAPS\CSE\AdmPwd.dll')) {
                Add-CpxNote 'LAPS (random local administrator passwords for the domain) is not set up.'
            }
            # Certificate services: with this flag anybody may ask for a certificate in the name of an administrator.
            if (Get-Service -Name 'CertSvc' -ErrorAction SilentlyContinue) {
                $ef = (@(& certutil.exe -getreg policy\EditFlags 2>$null) -join "`n")
                if ($ef -match '(?i)EDITF_ATTRIBUTESUBJECTALTNAME2') {
                    & certutil.exe -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        Restart-Service -Name CertSvc -Force -ErrorAction SilentlyContinue
                        Add-CpxChange 'AD3' 'Certificate requests can no longer choose another name (EDITF_ATTRIBUTESUBJECTALTNAME2)' 'on' 'off'
                    } else { Add-CpxTodo 'Certificate services let anybody ask for an administrator certificate. Run: certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 and restart CertSvc' }
                }
                & certutil.exe -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST 2>&1 | Out-Null
                if (Test-Path 'C:\Windows\System32\CertSrv') {
                    Add-CpxTodo 'Web enrollment (CertSrv) is installed with certificate services: allow only HTTPS with Extended Protection in IIS, or remove it if the README does not need it.'
                }
            }
            if (Get-Module -ListAvailable ActiveDirectory) {
                Import-Module ActiveDirectory -ErrorAction SilentlyContinue
                # Shadow Credentials (msDS-KeyCredentialLink) & AccountNotDelegated on admins & stale computers.
                $keyCred = @(Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties SamAccountName -ErrorAction SilentlyContinue | ForEach-Object { "$(Get-CpxProp $_ 'SamAccountName')" })
                Add-CpxTodoList 'Accounts with a sign-in key stored in AD (msDS-KeyCredentialLink; fine for Windows Hello, otherwise a hidden way in)' $keyCred
                foreach ($admG in @('Domain Admins', 'Enterprise Admins', 'Schema Admins')) {
                    foreach ($am in @(Get-ADGroupMember -Identity $admG -ErrorAction SilentlyContinue | Where-Object { "$($_.objectClass)" -eq 'user' })) {
                        try {
                            $au = Get-ADUser -Identity $am -Properties AccountNotDelegated -ErrorAction Stop
                            if (-not $au.AccountNotDelegated) {
                                Set-ADAccountControl -Identity $au -AccountNotDelegated $true -ErrorAction Stop
                                Add-CpxChange 'AD3' "Set AccountNotDelegated on '$($au.SamAccountName)' ($admG)" 'false' 'true'
                            }
                        } catch {}
                    }
                }
                $staleCmp = @(Get-ADComputer -Filter * -Properties PasswordLastSet, Enabled -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and (-not $_.PasswordLastSet -or ((Get-Date) - $_.PasswordLastSet).TotalDays -gt 180) })
                if ($staleCmp.Count -gt 0) {
                    Add-CpxNote "Computer accounts that have not been used for 180 days: $(($staleCmp | Select-Object -First 15 | ForEach-Object { $_.Name }) -join ', ')"
                }
                # AD Trust SID filtering check.
                foreach ($tr in @(Get-ADTrust -Filter * -ErrorAction SilentlyContinue)) {
                    if (-not (Get-CpxProp $tr 'SIDFilteringQuarantined') -and -not (Get-CpxProp $tr 'IntraForest')) {
                        Add-CpxTodo "AD trust '$($tr.Name)' does NOT have SID filtering quarantined - review!"
                    }
                }
                # Wildcard DNS records check.
                if (Get-Command Get-DnsServerResourceRecord -ErrorAction SilentlyContinue) {
                    foreach ($zn in @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not (Get-CpxProp $_ 'IsAutoCreated') -and "$($_.ZoneType)" -eq 'Primary' })) {
                        $wild = @(Get-DnsServerResourceRecord -ZoneName $zn.ZoneName -ErrorAction SilentlyContinue | Where-Object { $_.HostName -eq '*' })
                        if ($wild.Count -gt 0) { Add-CpxTodo "Wildcard DNS record '*' found in zone '$($zn.ZoneName)' - verify legitimate." }
                    }
                }
            }
        }
    } catch { Warn "CPX3 step Y (AD3/ADCS/LAPS/trusts) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # Z. Deep IIS Modules/ACLs, SQL Server, PostgreSQL, Redis, Nginx, FileZilla
    # -----------------------------------------------------------------
    try {
        $appcmd = Join-Path $c3Sys32 'inetsrv\appcmd.exe'
        if ($c3IIS -and (Test-Path -LiteralPath $appcmd)) {
            & $appcmd set config /section:system.webServer/httpProtocol "/-customHeaders.[name='Permissions-Policy']" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/httpProtocol "/+customHeaders.[name='Permissions-Policy',value='geolocation=(), microphone=(), camera=()']" /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.web/sessionState /cookieless:UseCookies /timeout:00:20:00 /commit:apphost 2>&1 | Out-Null
            & $appcmd set config /section:system.webServer/security/authentication/windowsAuthentication /extendedProtection.tokenChecking:Allow /commit:apphost 2>&1 | Out-Null
            # Native modules run inside every site: an unsigned one can be a backdoor.
            foreach ($modLine in @(& $appcmd list config /section:system.webServer/globalModules 2>$null)) {
                if ("$modLine" -notmatch '(?i)<add\s+name="([^"]+)"\s+image="([^"]+)"') { continue }
                $mName = $Matches[1]; $mPath = [Environment]::ExpandEnvironmentVariables($Matches[2])
                if (Test-CpxModuleOk $mPath) { continue }
                if ($c3Agg -and $mPath -match $script:CpxBadPathRx) {
                    & $appcmd uninstall module "$mName" 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS3' "Removed IIS module '$mName'" $mPath '(removed)'; continue }
                }
                Add-CpxTodo "The web server loads the unsigned module '$mName' from $mPath. Remove it if it does not belong to a program the README names."
            }
            # Lock down IIS log folder & config ACLs.
            foreach ($iDir in @('C:\inetpub\logs\LogFiles', (Join-Path $c3Sys32 'inetsrv\config'))) {
                if ((Test-Path -LiteralPath $iDir) -and @(Get-CpxWeakWriters $iDir).Count -gt 0 -and $c3Agg) {
                    [void](Remove-CpxWeakWrite $iDir 'IIS log/config folder')
                }
            }
            if ($c3FTP) {
                $ftpAuth = (@(& $appcmd list config /section:system.ftpServer/security/authorization 2>$null) -join ' ')
                if ($ftpAuth -match '(?i)users="\*"|roles=""' -and $ftpAuth -match '(?i)permissions="[^"]*Write') {
                    Add-CpxTodo 'IIS FTP authorization grants Write to all users (*) - restrict immediately!'
                }
            }
        }

    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }
    try {
        # SQL Server registry/config hardening (audit + safe ForceEncryption/HideInstance/AuditLevel).
        foreach ($sqlBase in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server')) {
            if (-not (Test-Path -LiteralPath $sqlBase)) { continue }
            foreach ($inst in @(Get-ChildItem -LiteralPath $sqlBase -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^MSSQL\d+\.' })) {
                $ms = Join-Path $inst.PSPath 'MSSQLServer'
                if (Test-Path -LiteralPath $ms) {
                    Set-CpxReg $ms 'AuditLevel' 3 -Area 'SQL3' -NoVerify
                    $lm = Get-CpxRegValue $ms 'LoginMode'
                    if ("$lm" -eq '2') { Add-CpxTodo "SQL Server instance '$($inst.PSChildName)' accepts SQL logins (mixed mode). Switch to Windows logins only if the README application allows it." }
                    $ss = Join-Path $ms 'SuperSocketNetLib'
                    if ((Test-Path -LiteralPath $ss) -and -not (Test-AllowedPortFilter -AllowedSpecs $c3AllowedPorts -LocalPort '1433' -Protocol 'TCP')) {
                        Set-CpxReg $ss 'HideInstance' 1 -Area 'SQL3' -NoVerify
                    }
                }
            }
        }

    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }
    try {
        # PostgreSQL pg_hba.conf & postgresql.conf (if installed on Windows).
        foreach ($pgDir in @(Get-ChildItem 'C:\Program Files\PostgreSQL\*\data' -Directory -ErrorAction SilentlyContinue)) {
            $hba = Join-Path $pgDir.FullName 'pg_hba.conf'
            if (Test-Path -LiteralPath $hba) {
                $hi = Read-CpxText $hba
                # Old password hashes only work with md5, which also accepts the newer ones.
                $pgAuth = if ($hi.Text -match '(?im)^\s*(host|local)\b[^\r\n#]*\smd5\s*$') { 'md5' } else { 'scram-sha-256' }
                $ht = [regex]::Replace($hi.Text, '(?im)^((?!\s*#)(?:hostssl|hostnossl|host|local)[ \t]+\S+[ \t]+\S+[ \t]+(?:\S+[ \t]+){0,2})(trust|password)[ \t]*(?=\r?$)', ('${1}' + $pgAuth))
                if ($ht -ne $hi.Text) {
                    [void](Backup-CpxFile $hba 'pghba')
                    Write-CpxText $hba $hi $ht
                    Add-CpxChange 'PG3' "PostgreSQL logins need a password now ($hba)" 'trust/password' $pgAuth
                }
            }
            $pgc = Join-Path $pgDir.FullName 'postgresql.conf'
            if (Test-Path -LiteralPath $pgc) {
                $pi = Read-CpxText $pgc; $pt = $pi.Text
                foreach ($kv in @(@('log_connections', 'on'), @('log_disconnections', 'on'), @('log_statement', "'ddl'"))) {
                    if ($pt -notmatch ('(?im)^\s*' + [regex]::Escape($kv[0]) + '\s*=')) {
                        $pt += "$($pi.NewLine)$($kv[0]) = $($kv[1])"
                    }
                }
                if (-not (Test-AllowedPortFilter -AllowedSpecs $c3AllowedPorts -LocalPort '5432' -Protocol 'TCP')) {
                    $pt = [regex]::Replace($pt, "(?im)^\s*listen_addresses\s*=\s*'(\*|0\.0\.0\.0)'", "listen_addresses = 'localhost'")
                }
                if ($pt -ne $pi.Text) {
                    [void](Backup-CpxFile $pgc 'pgconf')
                    Write-CpxText $pgc $pi $pt
                    Add-CpxChange 'PG3' "Hardened PostgreSQL config $pgc" 'default' 'logging/loopback'
                }
            }
        }

    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }
    try {
        # Redis on Windows.
        foreach ($rc in @(Get-ChildItem 'C:\Program Files\Redis\redis*.conf', 'C:\Redis\redis*.conf' -File -ErrorAction SilentlyContinue)) {
            $ri = Read-CpxText $rc.FullName; $rt = $ri.Text
            $rt = [regex]::Replace($rt, '(?im)^[ \t]*protected-mode[ \t]+no\b[^\r\n]*', 'protected-mode yes')
            if ($rt -notmatch '(?im)^\s*protected-mode\s+yes') { $rt += "$($ri.NewLine)protected-mode yes" }
            if (-not (Test-AllowedPortFilter -AllowedSpecs $c3AllowedPorts -LocalPort '6379' -Protocol 'TCP')) {
                $rt = [regex]::Replace($rt, '(?im)^\s*bind\s+(0\.0\.0\.0|\*|::).*$', 'bind 127.0.0.1')
            }
            foreach ($cmd in @('FLUSHALL', 'FLUSHDB', 'DEBUG')) {
                if ($rt -notmatch "(?im)^\s*rename-command\s+$cmd\s+""""") { $rt += "$($ri.NewLine)rename-command $cmd `"`"" }
            }
            if ($rt -ne $ri.Text) {
                [void](Backup-CpxFile $rc.FullName 'redis')
                Write-CpxText $rc.FullName $ri $rt
                Add-CpxChange 'Redis3' "Hardened Redis config $($rc.FullName)" 'default' 'protected-mode/bind/rename-command'
            }
        }

    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }
    try {
        # Nginx on Windows.
        foreach ($nx in @(Get-ChildItem 'C:\nginx\conf\nginx.conf', 'C:\nginx*\conf\nginx.conf' -File -ErrorAction SilentlyContinue)) {
            $ni = Read-CpxText $nx.FullName; $nt = $ni.Text
            $nt = [regex]::Replace($nt, '(?im)\bautoindex\s+on\s*;', 'autoindex off;')
            $nt = [regex]::Replace($nt, '(?im)\bssl_protocols\s+[^;]*(SSLv3|TLSv1(\s|;)|TLSv1\.1)[^;]*;', 'ssl_protocols TLSv1.2 TLSv1.3;')
            $nt = [regex]::Replace($nt, '(?im)\bserver_tokens\s+[^;]+;', 'server_tokens off;')
            if ($nt -notmatch '(?im)^[^#\r\n]*\bserver_tokens\s+off\s*;') { $nt = ([regex]'(?im)^(\s*http\s*\{)').Replace($nt, "`$1$($ni.NewLine)    server_tokens off;", 1) }
            if ($nt -ne $ni.Text) {
                [void](Backup-CpxFile $nx.FullName 'nginx')
                Write-CpxText $nx.FullName $ni $nt
                $nHome = Split-Path -Parent (Split-Path -Parent $nx.FullName)
                $nExe = Join-Path $nHome 'nginx.exe'
                if (Test-Path -LiteralPath $nExe) {
                    & $nExe -t -p "$nHome" 2>&1 | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        Write-CpxText $nx.FullName $ni $ni.Text
                        Add-CpxTodo "Nginx did not accept the hardened $($nx.FullName), so the old file was put back. Set by hand: server_tokens off; autoindex off; ssl_protocols TLSv1.2 TLSv1.3;"
                        continue
                    }
                }
                Add-CpxChange 'Nginx3' "Hardened Nginx config $($nx.FullName)" 'default' 'server_tokens/autoindex/TLS'
            }
        }

    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }
    try {
        # FileZilla Server: switch the anonymous user off (0.9 keeps users in one XML file, 1.x in users.xml).
        foreach ($fz in @(Get-ChildItem 'C:\Program Files*\FileZilla Server\FileZilla Server.xml', 'C:\ProgramData\filezilla-server\users.xml', "$env:windir\System32\config\systemprofile\AppData\Local\filezilla-server\users.xml", 'C:\xampp\FileZillaFTP\FileZilla Server.xml' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } | Select-Object -Unique)) {
            $fInfo = Read-CpxText $fz
            $ft = [regex]::Replace($fInfo.Text, '(?is)(<User\s+Name="anonymous"(?:(?!</User>).)*?<Option\s+Name="Enabled">)1(</Option>)', '${1}0${2}')
            $ft = [regex]::Replace($ft, '(?i)(<user\s+name="anonymous"\s+enabled=")true(")', '${1}false${2}')
            $ft = [regex]::Replace($ft, '(?i)(<Item\s+name="Enable logging"[^>]*>)0(<)', '${1}1${2}')
            if ($ft -ne $fInfo.Text) {
                [void](Backup-CpxFile $fz 'filezilla')
                $fzSvc = @(Get-Service -Name 'FileZilla Server', 'filezilla-server' -ErrorAction SilentlyContinue | Where-Object { "$($_.Status)" -eq 'Running' })
                foreach ($s in $fzSvc) { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue }
                Write-CpxText $fz $fInfo $ft
                foreach ($s in $fzSvc) { Start-Service -Name $s.Name -ErrorAction SilentlyContinue }
                Add-CpxChange 'FTP3' "FileZilla Server: anonymous user off, logging on ($fz)" 'default' 'hardened'
            }
            if ($ft -match '(?i)<Item\s+name="(Enable TLS|Use TLS|Enable SSL)"[^>]*>0<') { Add-CpxTodo "FileZilla Server sends passwords unencrypted: turn on FTP over TLS in its settings (it can create a certificate itself). File: $fz" }
        }
    } catch { Warn "CPX3 step Z (IIS/SQL/PG/Redis/Nginx/FileZilla) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AA. Firewall Role Hygiene, SCHANNEL Client+Server, AMSI, Features,
    #     Services, WU/WER/CEIP, Service Recovery, EventLog ACLs, Browsers
    # -----------------------------------------------------------------
    try {
        # Disable legacy inbound allow rule groups when roles are not required.
        if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
            if (-not $c3SMB -and -not $script:CpxIsDC) {
                foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayGroup -match '(?i)^File and Printer Sharing' -and $_.DisplayName -notlike 'CP-*' })) {
                    try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; Add-CpxChange 'Firewall3' "Disabled unneeded File & Printer Sharing rule '$($r.DisplayName)'" 'enabled' 'disabled' -Quiet } catch {}
                }
            }
            if (-not $c3RDP) {
                foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayGroup -match '(?i)^Remote Desktop' -and $_.DisplayName -notlike 'CP-*' })) {
                    try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; Add-CpxChange 'Firewall3' "Disabled unneeded Remote Desktop rule '$($r.DisplayName)'" 'enabled' 'disabled' -Quiet } catch {}
                }
            }
            if (-not $c3WinRM -and -not $script:CpxIsServer) {
                foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayGroup -match '(?i)^Windows Remote Management' -and $_.DisplayName -notlike 'CP-*' })) {
                    try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; Add-CpxChange 'Firewall3' "Disabled unneeded WinRM rule '$($r.DisplayName)'" 'enabled' 'disabled' -Quiet } catch {}
                }
            }
            foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayGroup -match '(?i)^(Network Discovery|Cast to Device|mDNS)' -and $_.DisplayName -notlike 'CP-*' })) {
                try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; Add-CpxChange 'Firewall3' "Disabled discovery/cast rule '$($r.DisplayName)'" 'enabled' 'disabled' -Quiet } catch {}
            }
        }
    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Disable IPv6 transition interfaces via netsh & audit persistent routes/static ARP.
        foreach ($ti in @('teredo', '6to4', 'isatap')) {
            & netsh.exe interface $ti set state disabled 2>&1 | Out-Null
        }
        $pr = Get-CimInstance Win32_IP4PersistedRouteTable -ErrorAction SilentlyContinue
        if ($pr) { Add-CpxTodo "Persistent static IPv4 route(s) present: $(($pr | ForEach-Object { "$($_.Destination)/$($_.Mask)->$($_.NextHop)" }) -join '; ')" }
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableAutoDoh' 2 -Area 'DNS3' -Quiet

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Complete SCHANNEL Client & Server hardening (no SSL2/3, TLS 1.0/1.1, RC2/RC4/DES/3DES/NULL, MD5, weak DH).
        $sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
        foreach ($p in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) {
            foreach ($side in @('Client', 'Server')) {
                Set-CpxReg "$sch\Protocols\$p\$side" 'Enabled' 0 -Area 'TLS3' -Quiet
                Set-CpxReg "$sch\Protocols\$p\$side" 'DisabledByDefault' 1 -Area 'TLS3' -Quiet
            }
        }
        foreach ($p in @('TLS 1.2', 'TLS 1.3')) {
            foreach ($side in @('Client', 'Server')) {
                Set-CpxReg "$sch\Protocols\$p\$side" 'Enabled' 1 -Area 'TLS3' -Quiet
                Set-CpxReg "$sch\Protocols\$p\$side" 'DisabledByDefault' 0 -Area 'TLS3' -Quiet
            }
        }
        foreach ($cip in @('DES 56/56', 'NULL', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168')) {
            Set-CpxReg "$sch\Ciphers\$cip" 'Enabled' 0 -Area 'TLS3' -Quiet
        }
        Set-CpxReg "$sch\Hashes\MD5" 'Enabled' 0 -Area 'TLS3' -Quiet
        Set-CpxReg "$sch\KeyExchangeAlgorithms\Diffie-Hellman" 'ServerMinKeyBitLength' 2048 -Area 'TLS3' -Quiet

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # LSA / IFEO / AMSI tampering checks.

        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe' 'AuditLevel' 8 -Area 'Audit3' -Quiet
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\IPSec' 'NoDefaultExempt' 1 -Area 'Network3' -Quiet
        foreach ($amsiK in @('HKLM:\SOFTWARE\Microsoft\Windows Script\Settings', 'HKCU:\Software\Microsoft\Windows Script\Settings')) {
            if ("$(Get-CpxRegValue $amsiK 'AmsiEnable')" -eq '0') {
                Set-CpxReg $amsiK 'AmsiEnable' 1 -Area 'Defender3' -NoVerify
            }
        }
    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Clear IFEO debuggers on core security/admin tools if planted.
        foreach ($secBin in @('MsMpEng.exe', 'MpCmdRun.exe', 'SecurityHealthService.exe', 'SecHealthUI.exe', 'SmartScreen.exe', 'taskmgr.exe', 'regedit.exe', 'cmd.exe', 'powershell.exe', 'mmc.exe')) {
            $ik = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$secBin"
            if ($null -ne (Get-CpxRegValue $ik 'Debugger')) {
                Remove-CpxRegValue $ik 'Debugger' 'Defender3'
            }
        }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Service crash-recovery auto-restart for EventLog, mpssvc, WinDefend.
        foreach ($rs in @('EventLog', 'mpssvc', 'WinDefend')) {
            if (Get-Service -Name $rs -ErrorAction SilentlyContinue) {
                & sc.exe failure $rs reset= 86400 actions= restart/5000/restart/5000/restart/5000 2>&1 | Out-Null
            }
        }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Extra risky services (safe non-boot, skipped if in KeepServices).
        foreach ($sv3 in @('WbioSrvc', 'stisvc', 'CscService', 'TrkWks', 'SensorService', 'SensrSvc', 'NaturalAuthentication', 'WalletService', 'SharedRealitySvc', 'spectrum', 'lltdsvc', 'wercplsupport')) {
            Disable-CpxService $sv3 'extra unneeded surface service'
        }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Optional risky features (workstation & server safe check).
        $badFeats = @('SMB1Protocol', 'SMB1Protocol-Client', 'SMB1Protocol-Server', 'TelnetClient', 'TFTP', 'SimpleTCP', 'MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root', 'Printing-LPRPortMonitor', 'Printing-LPDPrintService', 'DirectPlay', 'WorkFolders-Client')
        if (Get-Command Disable-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
            foreach ($fObj in @(Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | Where-Object { "$($_.State)" -eq 'Enabled' -and $_.FeatureName -in $badFeats })) {
                $bf = "$($fObj.FeatureName)"
                if (Test-CpxKeep $bf) { continue }
                try {
                    Disable-WindowsOptionalFeature -Online -FeatureName $bf -NoRestart -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
                    Add-CpxChange 'Features3' "Disabled optional feature $bf" 'Enabled' 'Disabled'
                } catch { Add-CpxTodo "Windows feature $bf could not be switched off: $($_.Exception.Message)" }
            }
        }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # WER / CEIP / AppCompat / WU / OneDrive / Power policies.
        $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        foreach ($kv3 in @(
            @("$pw\Windows Error Reporting", 'Disabled', 1),
            @("$pw\Windows Error Reporting", 'DontSendAdditionalData', 1),
            @("$pw\Windows Error Reporting", 'AutoApproveOSDumps', 0),
            @('HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows', 'CEIPEnable', 0),
            @("$pw\AppCompat", 'AITEnable', 0),
            @("$pw\AppCompat", 'DisableUAR', 1),
            @("$pw\WindowsUpdate\AU", 'NoAutoRebootWithLoggedOnUsers', 1),
            @("$pw\WindowsUpdate\AU", 'AUPowerManagement', 0),
            @("$pw\WindowsUpdate\AU", 'DetectionFrequencyEnabled', 1),
            @("$pw\WindowsUpdate\AU", 'DetectionFrequency', 4),
            @("$pw\CloudContent", 'DisableSoftLanding', 1),
            @("$pw\HotspotAuthentication", 'Enabled', 0),
            @("$pw\Network Connections", 'NC_PersonalFirewallConfig', 0),
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Power', 'HibernateEnabled', 0),
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power', 'HiberbootEnabled', 0)
        )) { Set-CpxReg $kv3[0] $kv3[1] $kv3[2] -Area 'CIS3' -Quiet }
        if (-not (Test-CpxKeepSoftware 'OneDrive')) {
            Set-CpxReg "$pw\OneDrive" 'DisableFileSyncNGSC' 1 -Area 'CIS3' -Quiet
            Set-CpxReg "$pw\OneDrive" 'DisableLibrariesDefaultSaveToOneDrive' 1 -Area 'CIS3' -Quiet
        }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Event log directory ACLs + additional forensic channels (64 MB).
        $evDir = Join-Path $c3Sys32 'winevt\Logs'
        if ((Test-Path -LiteralPath $evDir) -and @(Get-CpxWeakWriters $evDir).Count -gt 0) {
            & icacls.exe $evDir /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' 2>&1 | Out-Null
            Add-CpxChange 'ACL3' "Removed low-privilege write access from $evDir" 'weak' 'restricted'
        }
        foreach ($ev3 in @(
            'Microsoft-Windows-Security-Mitigations/KernelMode',
            'Microsoft-Windows-Security-Mitigations/UserMode',
            'Microsoft-Windows-Sysmon/Operational',
            'Microsoft-Windows-SMBServer/Audit',
            'Microsoft-Windows-NTLM/Operational',
            'Microsoft-Windows-WMI-Activity/Operational',
            'Microsoft-Windows-PowerShell/Admin',
            'Microsoft-Windows-AppLocker/EXE and DLL',
            'Microsoft-Windows-AppLocker/MSI and Script',
            'Microsoft-Windows-DNS-Client/Operational'
        )) {
            $li3 = (@(& wevtutil.exe gl $ev3 2>$null) -join "`n")
            if (-not $li3) { continue }
            if ($li3 -notmatch '(?im)^enabled:\s*true' -or ($li3 -match '(?im)^\s*maxSize:\s*(\d+)' -and [int64]$Matches[1] -lt 67108864)) {
                & wevtutil.exe sl $ev3 /e:true /ms:67108864 2>&1 | Out-Null
            }
        }
        $wec = (@(& wecutil.exe es 2>$null) -join ', ').Trim()
        if ($wec) { Add-CpxTodo "Windows Event Collector subscriptions active (verify authorized): $wec" }

    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }
    try {
        # Deep Chrome/Edge/Brave extension manifest audit + Brave policy + Thunderbird + VS Code tasks.
        foreach ($brPol in @('HKLM:\SOFTWARE\Policies\BraveSoftware\Brave')) {
            if (Test-Path 'C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe') {
                foreach ($kvb in @(@('SafeBrowsingProtectionLevel', 2), @('PasswordManagerEnabled', 0), @('DefaultPopupsSetting', 2), @('SSLErrorOverrideAllowed', 0), @('SitePerProcess', 1))) {
                    Set-CpxReg $brPol $kvb[0] $kvb[1] -Area 'Browser3' -Quiet
                }
            }
        }
        $extHits = @(); $vsHits = @()
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($bRel in @('AppData\Local\Google\Chrome\User Data', 'AppData\Local\Microsoft\Edge\User Data', 'AppData\Local\BraveSoftware\Brave-Browser\User Data')) {
                $bRoot = Join-Path $ud.FullName $bRel
                if (-not (Test-Path -LiteralPath $bRoot)) { continue }
                foreach ($mf in @(Get-ChildItem -LiteralPath $bRoot -Recurse -Depth 5 -File -Filter 'manifest.json' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\Extensions\\' })) {
                    try {
                        $mj = [IO.File]::ReadAllText($mf.FullName) | ConvertFrom-Json -ErrorAction Stop
                        $perms = @(@($mj.permissions) + @($mj.host_permissions) | Where-Object { $_ } | ForEach-Object { "$_" })
                        $risky = @($perms | Where-Object { $_ -in @('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', 'cookies', 'webRequestBlocking', 'debugger', 'proxy', 'nativeMessaging') } | Select-Object -Unique)
                        if ($risky.Count -gt 0) {
                            $extName = "$($mj.name)"
                            if ($extName -match '^__MSG_') { $extName = "id $($mf.Directory.Parent.Name)" }
                            $extHits += "$extName [$($risky -join ', ')] in $($mf.FullName.Substring(0, $mf.FullName.IndexOf('\Extensions\')))"
                        }
                    } catch {}
                }
            }
            # Thunderbird hardening.
            $tbRoot = Join-Path $ud.FullName 'AppData\Roaming\Thunderbird\Profiles'
            if ((Test-Path -LiteralPath $tbRoot) -and -not (Get-Process -Name thunderbird -ErrorAction SilentlyContinue)) {
                foreach ($tp in @(Get-ChildItem -LiteralPath $tbRoot -Directory -ErrorAction SilentlyContinue)) {
                    $tuj = Join-Path $tp.FullName 'user.js'
                    $tbTxt = if (Test-Path -LiteralPath $tuj) { [IO.File]::ReadAllText($tuj) } else { '' }
                    if ($tbTxt -notmatch 'CPX3 Thunderbird') {
                        $addTb = "`r`n// CPX3 Thunderbird hardening`r`nuser_pref(`"mailnews.message_display.disable_remote_image`", true);`r`nuser_pref(`"security.tls.version.min`", 3);`r`nuser_pref(`"signon.rememberSignons`", false);`r`nuser_pref(`"mail.phishing.detection.enabled`", true);`r`n"
                        Add-Content -LiteralPath $tuj -Value $addTb -Encoding UTF8 -ErrorAction SilentlyContinue
                        Add-CpxChange 'Browser3' "Hardened Thunderbird profile $tuj" 'default' 'no remote images, TLS 1.2+, no saved passwords, phishing warnings'
                    }
                }
            }
            # VS Code auto-run task check.
            foreach ($vt in @(Get-ChildItem -LiteralPath $ud.FullName -Recurse -Depth 4 -File -Filter 'tasks.json' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\\.vscode\\tasks\.json$' })) {
                try {
                    if ([IO.File]::ReadAllText($vt.FullName) -match '(?i)"runOn"\s*:\s*"folderOpen"') {
                        $vsHits += $vt.FullName
                    }
                } catch {}
            }
        }
        Add-CpxTodoList 'Browser extensions that can read or change every page (remove the ones nobody asked for)' $extHits
        Add-CpxTodoList 'VS Code projects that run a command as soon as they are opened' $vsHits
    } catch { Warn "CPX3 step AA (firewall/SCHANNEL/AMSI/features/logs/browsers) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AB. Deep Persistence (SIP/SSODL/ShellExt/AppVerifier/TaskCache/WMI),
    #     HKCU Uninstall, Double-Ext/LOLBins, Extra Secrets, Orphan Profiles,
    #     Attack-Surface Snapshot
    # -----------------------------------------------------------------
    try {
        $sigOk3 = { param($p) Test-CpxModuleOk "$p" }
        $badPath3 = $script:CpxBadPathRx

        # Winlogon extra values.
        $wl3 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        foreach ($wn in @('VMApplet', 'UIHost', 'System', 'AppSetup')) {
            $wv = "$(Get-CpxRegValue $wl3 $wn)".Trim()
            Resolve-CpxBadModule "The logon process (Winlogon\$wn)" $wv $wl3 $wn
        }
        # Windows\IconServiceLib DLL persistence.
        $isl = "$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'IconServiceLib')".Trim()
        if ($isl -and $isl -ine 'IconCodecService.dll' -and ($isl -match $badPath3 -or -not (& $sigOk3 $isl))) {
            Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'IconServiceLib' 'IconCodecService.dll' 'String' -Area 'Persistence3'
        }
        # IFEO VerifierDlls (AppVerifier) & SilentProcessExit subkeys directly.
        $ifeo3 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        $ifk3 = Open-CpxRegKey $ifeo3 $false
        if ($ifk3) {
            try { $ifn3 = @($ifk3.GetSubKeyNames()) } finally { $ifk3.Close() }
            foreach ($n3 in $ifn3) {
                $vd = "$(Get-CpxRegValue "$ifeo3\$n3" 'VerifierDlls')".Trim()
                if (-not $vd -or (Test-CpxKeepSoftware $vd)) { continue }
                if ($c3Agg) { Remove-CpxRegValue "$ifeo3\$n3" 'VerifierDlls' 'Persistence3'; Remove-CpxRegValue "$ifeo3\$n3" 'GlobalFlag' 'Persistence3' }
                else { Add-CpxTodo "Every start of '$n3' also loads $vd (IFEO VerifierDlls)" }
            }
        }
        $spe3 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        $spk3 = Open-CpxRegKey $spe3 $false
        if ($spk3) {
            try { $spn3 = @($spk3.GetSubKeyNames()) } finally { $spk3.Close() }
            foreach ($n3 in $spn3) {
                $mp = "$(Get-CpxRegValue "$spe3\$n3" 'MonitorProcess')".Trim()
                if ($mp) {
                    if ($c3Agg -and -not (Test-CpxKeepSoftware $mp)) { Remove-CpxRegValue "$spe3\$n3" 'MonitorProcess' 'Persistence3' }
                    else { Add-CpxTodo "SilentProcessExit MonitorProcess on '$n3': $mp" }
                }
            }
        }
        # Explorer IconOverlays, SSODL, ContextMenuHandlers, PROTOCOLS Handlers/Filters.
        $shHits = @()
        foreach ($ek3 in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers',
            'HKLM:\SOFTWARE\Classes\*\shellex\ContextMenuHandlers',
            'HKLM:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers'
        )) {
            $ekObj = Open-CpxRegKey $ek3 $false
            if (-not $ekObj) { continue }
            try { $subN = @($ekObj.GetSubKeyNames()) } finally { $ekObj.Close() }
            foreach ($sn in $subN) {
                $clsid = "$(Get-CpxRegValue "$ek3\$sn" '')".Trim()
                if ($clsid -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
                $dll = "$(Get-CpxRegValue "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" '')"
                if (-not $dll -or (& $sigOk3 $dll)) { continue }
                if ($dll -match $badPath3) { Resolve-CpxBadModule "Explorer add-on '$sn'" $dll "$ek3\$sn" }
                elseif (-not (Test-CpxKeepSoftware $dll)) { $shHits += "$sn -> $dll" }
            }
        }
        if ($shHits.Count -gt 0) { Add-CpxNote "Explorer add-ons without a signature (often normal, for example 7-Zip): $($shHits -join '; ')" }
        $ssodl = Open-CpxRegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad' $false
        if ($ssodl) {
            try { $sn3 = @($ssodl.GetValueNames() | Where-Object { $_ }) } finally { $ssodl.Close() }
            foreach ($n3 in $sn3) {
                $clsid = "$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad' $n3)"
                $dll = "$(Get-CpxRegValue "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" '')"
                Resolve-CpxBadModule "Explorer start-up entry '$n3'" $dll 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad' $n3
            }
        }
        # SIP / Trust Provider hijack audit (can defeat Get-AuthenticodeSignature!).
        foreach ($sipK in @('HKLM:\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData', 'HKLM:\SOFTWARE\Microsoft\Cryptography\Providers\Trust\FinalPolicy')) {
            $skObj = Open-CpxRegKey $sipK $false
            if (-not $skObj) { continue }
            try { $sids = @($skObj.GetSubKeyNames()) } finally { $skObj.Close() }
            foreach ($sid3 in $sids) {
                $dll = "$(Get-CpxRegValue "$sipK\$sid3" 'Dll')"
                if (-not $dll) { $dll = "$(Get-CpxRegValue "$sipK\$sid3" '$DLL')" }
                if ($dll -and $dll -match $badPath3) {
                    Add-CpxTodo "CRITICAL SIP/TrustProvider hijack at $sipK\$sid3 -> $dll!"
                }
            }
        }
    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Ghost scheduled tasks (Tarrask technique: missing SD value under TaskCache\Tree).
        $tcRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
        $tck = Open-CpxRegKey $tcRoot $false
        if ($tck) {
            try { $tNames = @($tck.GetSubKeyNames()) } finally { $tck.Close() }
            foreach ($tn in $tNames) {
                if ($tn -eq 'Microsoft') { continue }
                $sdv = Get-CpxRegValue "$tcRoot\$tn" 'SD'
                if ($null -eq $sdv) { Add-CpxTodo "Ghost/hidden scheduled task (missing SD in TaskCache\Tree): \$tn" }
            }
        }
    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Additional WMI event consumers (LogFile, NTEventLog, SMTP).
        foreach ($wCls in @('LogFileEventConsumer', 'NTEventLogEventConsumer', 'SMTPEventConsumer')) {
            foreach ($wc in @(Get-CimInstance -Namespace 'root\subscription' -ClassName $wCls -ErrorAction SilentlyContinue)) {
                if ("$($wc.Name)" -match '(?i)SCM Event Log Consumer') { continue }
                Add-CpxTodo "Unusual WMI event consumer ($wCls): '$($wc.Name)'"
            }
        }

        $uqDrv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { "$($_.PathName)" -match '^[A-Za-z]:\\.*\s+.*\.sys' } | ForEach-Object { "$($_.Name) ($($_.PathName))" })
        if ($uqDrv.Count -gt 0) { Add-CpxNote "Drivers whose path contains spaces without quotes (harmless for drivers): $($uqDrv -join '; ')" }

    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Per-user HKCU installed programs audit (often missed by HKLM-only sweeps!).
        Invoke-UserHives -Action {
            param($root, $sid)
            $uk = Open-CpxRegKey "$root\Software\Microsoft\Windows\CurrentVersion\Uninstall" $false
            if (-not $uk) { return }
            try { $apps = @($uk.GetSubKeyNames()) } finally { $uk.Close() }
            foreach ($ap in $apps) {
                $dn = "$(Get-CpxRegValue "$root\Software\Microsoft\Windows\CurrentVersion\Uninstall\$ap" 'DisplayName')".Trim()
                if (-not $dn -or (Test-CpxKeepSoftware $dn)) { continue }
                $uaKey = "$root\Software\Microsoft\Windows\CurrentVersion\Uninstall\$ap"
                if ($dn -match '(?i)(Discord|Telegram|Spotify|Steam|Epic Games|Minecraft|Roblox|qBittorrent|uTorrent|BitTorrent|Deluge|Transmission|Tor Browser|TeamViewer|AnyDesk|RustDesk|\bNmap|Zenmap|Wireshark|Hashcat|John the Ripper|Metasploit|Burp Suite|Fiddler|Cheat Engine|Process Hacker|xmrig|NiceHash|Opera GX|\bTor\b|Popcorn Time|Medal|Battle\.net|LimeWire)') {
                    # Its own uninstaller needs that user to be logged on, so the program folder is moved away instead.
                    $uaDir = "$(Get-CpxRegValue $uaKey 'InstallLocation')".Trim().Trim('"').TrimEnd('\')
                    if (-not $uaDir) {
                        $uaExe = "$(Get-CpxRegValue $uaKey 'UninstallString')"
                        if ($uaExe -match '^"?([A-Za-z]:\\Users\\[^"]+?)\\[^\\"]+\.exe') { $uaDir = $Matches[1] }
                    }
                    if ($c3Agg -and $uaDir -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData\\(Local|Roaming)\\[^\\]+' -and $uaDir -notmatch '(?i)\\AppData\\(Local|Roaming)\\(Programs|Microsoft|Packages|Temp)$' -and (Test-Path -LiteralPath $uaDir)) {
                        foreach ($uaP in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -like "$uaDir\*" })) { try { Stop-Process -Id $uaP.Id -Force -ErrorAction Stop } catch {} }
                        if (Move-CpxQuarantine $uaDir "program '$dn' installed only for one user") { [void](Remove-CpxRegKey $uaKey 'Software3' "uninstall entry of $dn"); continue }
                    }
                    Add-CpxTodo "'$dn' is installed only for the user $sid. Log on as that user and uninstall it if it is not allowed."
                }
            }
        }

    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Double-extension files, suspicious script types, extra secret files, programs in user folders.
        $dblRx = '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp[34]|wav|csv)\.(exe|dll|ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|cpl|msi)$'
        $dropExt = @('.sct', '.wsf', '.jse', '.vbe', '.hta', '.cpl', '.xll', '.wll', '.scr')
        $secNameRx = '(?i)^(\.env|\.npmrc|credentials\.xml|.*\.pem)$'
        $dropHits = @(); $exeHits = @()
        $fileRoots = @('C:\inetpub\wwwroot', "$env:SystemDrive\Temp", "$env:SystemDrive\PerfLogs", "$env:ProgramData")
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            $fileRoots += (Join-Path $ud.FullName 'Desktop')
            $fileRoots += (Join-Path $ud.FullName 'Downloads')
            $fileRoots += (Join-Path $ud.FullName 'Documents')

        }
        foreach ($fr in @($fileRoots | Sort-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $fr)) { continue }
            foreach ($ff in @(Get-CpxDeepFiles $fr)) {
                if ($ff.FullName -match '(?i)\\(Microsoft|Package Cache|CyberPatriot|CCS|VMware|VirtualBox|WindowsPowerShell\\Modules)\\') { continue }
                $keepHit = $false
                foreach ($kf in $c3KeepFiles) { if ($kf -and $ff.FullName -like "*$kf*") { $keepHit = $true; break } }
                if ($keepHit) { continue }
                if ($ff.Name -match $dblRx -and (Test-Path -LiteralPath $ff.FullName)) {
                    if ($c3Agg) { [void](Move-CpxQuarantine $ff.FullName 'double-extension disguised executable/script') }
                    else { Add-CpxTodo "Double-extension file: $($ff.FullName)" }
                    continue
                }
                $fx = "$($ff.Extension)".ToLowerInvariant()
                if ($fx -in $dropExt -and -not (Test-CpxKeepSoftware $ff.FullName)) {
                    $dropHits += $ff.FullName
                } elseif ($ff.Name -match $secNameRx) {
                    $script:CpxSecretHits += $ff.FullName
                } elseif ($fx -eq '.exe' -and $fr -notmatch '(?i)ProgramData' -and -not (Test-CpxModuleOk "`"$($ff.FullName)`"")) {
                    $exeHits += $ff.FullName
                }
            }
        }
        Add-CpxTodoList 'Programs without a signature in user, temp or web folders (delete the ones nobody needs)' $exeHits
        Add-CpxTodoList 'Script and add-in types that attackers like (.hta, .wsf, .scr, .xll ...)' $dropHits
        Add-CpxTodoList 'Files that may hold passwords or keys (check the forensics questions first, then delete or protect them)' $script:CpxSecretHits

    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Folders in C:\Users that belong to no account.
        $profDirs = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object { [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)") })
        $orphans = @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Default', 'Default User', 'Public', 'All Users', 'defaultuser0') -and $profDirs -notcontains $_.FullName } | ForEach-Object { $_.FullName })
        if ($orphans.Count -gt 0) { Add-CpxNote "Folders left over from deleted accounts (they may answer forensics questions): $($orphans -join ', ')" }

    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }
    try {
        # Final Attack-Surface Snapshot for rapid manual double-check.
        $snap = [System.Collections.Generic.List[string]]::new()
        $snap.Add("=== CPX3 Attack-Surface Snapshot ($(Get-Date -Format 's')) | Host: $env:COMPUTERNAME ===")
        $snap.Add('--- Listening TCP Ports ---')
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique)) {
            $pr = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            $pn = if ($pr) { $pr.ProcessName } else { '?' }
            $pp = ''; try { $pp = "$($pr.Path)" } catch {}
            $snap.Add(("  TCP/{0,-6} PID={1,-6} {2} ({3})" -f $c.LocalPort, $c.OwningProcess, $pn, $pp))
        }
        $snap.Add('--- Local Users (Name | Enabled | SID) ---')
        foreach ($lu in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
            $snap.Add(("  {0,-24} Enabled={1,-5} SID={2}" -f $lu.Name, $lu.Enabled, $lu.SID))
        }
        $snap.Add('--- Non-MS Running Services ---')
        foreach ($sv in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.State)" -eq 'Running' -and "$($_.PathName)" -notmatch '(?i)^"?[a-z]:\\Windows\\' })) {
            $snap.Add(("  {0,-28} {1}" -f $sv.Name, $sv.PathName))
        }
        $snap.Add('--- Enabled Non-MS Scheduled Tasks ---')
        foreach ($tk in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { "$($_.State)" -ne 'Disabled' -and "$($_.TaskPath)" -notlike '\Microsoft\*' })) {
            $snap.Add(("  {0}{1}" -f $tk.TaskPath, $tk.TaskName))
        }
        $snap.Add('--- Active SMB Shares ---')
        foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
            $snap.Add(("  {0,-20} {1}" -f $sh.Name, $sh.Path))
        }
        Set-Content -LiteralPath $script:Cpx3Surface -Value $snap -Encoding UTF8 -Force -ErrorAction Stop
        Info "CPX3: attack-surface snapshot written to $($script:Cpx3Surface)"
    } catch { Warn "CPX3 step AB (deep persistence/HKCU/files/snapshot) error: $($_.Exception.Message)" }

    Info 'EXT: pack 3 finished'
}
# ================= END OF EXTENSION PACK V3 (CPX3) ===================

# ---------------------------------------------------------------------
# 11W. Pack 4
# ---------------------------------------------------------------------
Section "11W. Extension Pack v4 (AD/SYSVOL/DNS/DHCP deep, Shims/Drivers32/KnownDLLs/PSModules/TaskACLs, Spectre/Defender/Browser/Widgets/Copilot, EventLog Forensics, ARP/WPAD/Shadow/Recycle)"

$script:Cpx4Ran = $false
$script:Cpx4Forensics = 'C:\CP-Notes\cpx4-forensics.txt'

& {
    $cpx4Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx4Run -and -not $script:CpxRan -and -not $script:Cpx2Ran -and -not $script:Cpx3Ran) {
        $cpx4Run = Confirm-Prompt "Run Extension Pack v4 (CPX4: AD/SYSVOL/DNS/DHCP deep, Shims/Drivers32/KnownDLLs/TaskACLs, Spectre/Defender/Browser/Edge/Copilot, EventLog forensics)?" $true
    }
    if (-not $cpx4Run) { return }

    $script:Cpx4Ran = $true
    try { if (-not (Test-Path -LiteralPath $script:CpxBackupDir)) { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null } } catch {}
    $c4Agg = [bool]$script:CpxAggressive
    $c4AllowedPorts = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $c4IIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')
    $c4RDP = [bool](Get-CpxVar 'RDPRequired' $false)
    $c4SMB = [bool](Get-CpxVar 'SMBSharingRequired' $false)
    $c4WinRM = (Test-CpxKeep 'WinRM') -or (@($c4AllowedPorts | Where-Object { "$_" -match '(^|\D)598[56](\D|$)' }).Count -gt 0)
    $c4Sys32 = $script:CpxSys32

    # -----------------------------------------------------------------
    # AC. Deep AD / dsHeuristics / SYSVOL Scripts / DNS Forwarders / DHCP Options
    # -----------------------------------------------------------------
    if ($script:CpxIsDC) {
        try {
            if (Get-Module -ListAvailable ActiveDirectory) {
                Import-Module ActiveDirectory -ErrorAction SilentlyContinue
                # Who is in the powerful groups. The account sections already took out everybody who is not on the admin list.
                foreach ($pg in @('Schema Admins', 'Enterprise Admins', 'Group Policy Creator Owners', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'DHCP Administrators')) {
                    $ms = @()
                    try { $ms = @(Get-ADGroupMember -Identity $pg -ErrorAction Stop | Where-Object { "$($_.SamAccountName)" -ine 'Administrator' } | ForEach-Object { "$($_.SamAccountName)" }) } catch { continue }
                    if ($ms.Count -eq 0) { continue }
                    if ($pg -match 'Operators$|^DnsAdmins$') { Add-CpxTodo "The group '$pg' can take over the domain and should be empty. Members: $($ms -join ', ')" }
                    else { Add-CpxNote "Members of '$pg': $($ms -join ', ')" }
                }
                # Targeted Kerberoast check on privileged built-in accounts (Administrator, krbtgt).
                foreach ($pa in @('Administrator')) {
                    try {
                        $pu = Get-ADUser -Identity $pa -Properties servicePrincipalName -ErrorAction Stop
                        if (@($pu.servicePrincipalName).Count -gt 0) {
                            Add-CpxTodo "CRITICAL: '$pa' has SPN(s) attached (targeted Kerberoasting risk): $(@($pu.servicePrincipalName) -join ', ')"
                        }
                    } catch {}
                }

            }
        } catch { Warn "CPX4 step AC (AD/SYSVOL/DNS/DHCP) error: $($_.Exception.Message)" }
        try {
            # Scan SYSVOL logon/startup scripts for malicious download/account commands.
            $svRoot = [string](Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol')
            if ($svRoot) { $svRoot = [Environment]::ExpandEnvironmentVariables($svRoot) }
            if (-not $svRoot -or -not (Test-Path -LiteralPath $svRoot)) { $svRoot = Join-Path $env:windir 'SYSVOL\sysvol' }
            if (Test-Path -LiteralPath $svRoot) {
                $svRx = '(?i)(downloadstring|downloadfile|\biex\b|invoke-expression|mimikatz|net\s+user\s+\S+\s+\S+|nc(at|64)?\.exe|certutil.*-urlcache|bitsadmin.*/transfer|-enc\s+[A-Za-z0-9+/=]{20,})'
                foreach ($sf in @(Get-ChildItem -LiteralPath $svRoot -Recurse -Depth 8 -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(bat|cmd|ps1|vbs|vbe|js|hta)$' -and $_.Length -lt 2MB })) {
                    try {
                        $txt = [IO.File]::ReadAllText($sf.FullName)
                        if ($txt -match $svRx) { Add-CpxTodo "CRITICAL: Suspicious command inside SYSVOL script: $($sf.FullName)" }
                    } catch {}
                }
            }
        } catch { Warn "CPX4 step AC (AD/SYSVOL/DNS/DHCP) error: $($_.Exception.Message)" }
        try {
            # DNS Server forwarders & conditional forwarders.
            if (Get-Command Get-DnsServerForwarder -ErrorAction SilentlyContinue) {
                $fw = Get-DnsServerForwarder -ErrorAction SilentlyContinue
                if ($fw -and @($fw.IPAddress).Count -gt 0) { Add-CpxNote "This DNS server asks these servers for outside names: $(@($fw.IPAddress) -join ', ')" }
                foreach ($cf in @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { "$($_.ZoneType)" -eq 'Forwarder' })) {
                    Add-CpxNote "Names in '$($cf.ZoneName)' are looked up at $(@($cf.MasterServers) -join ', ')"
                }
            }
        } catch { Warn "CPX4 step AC (AD/SYSVOL/DNS/DHCP) error: $($_.Exception.Message)" }
        try {
            # DHCP Server rogue options audit (3=router, 6=DNS, 44=WINS, 66/67=PXE boot!).
            if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
                foreach ($sc in @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
                    foreach ($oid in @(3, 6, 44, 66, 67)) {
                        $ov = Get-DhcpServerv4OptionValue -ScopeId $sc.ScopeId -OptionId $oid -ErrorAction SilentlyContinue
                        if ($ov) {
                            $ovText = "DHCP scope $($sc.ScopeId) option $oid = $(@($ov.Value) -join ', ')"
                            if ($oid -in @(66, 67)) { Add-CpxTodo "$ovText : computers start from this network server. Remove it if the README does not need network boot." }
                            else { Add-CpxNote $ovText }
                        }
                    }
                }
            }
        } catch { Warn "CPX4 step AC (AD/SYSVOL/DNS/DHCP) error: $($_.Exception.Message)" }
    }

    # -----------------------------------------------------------------
    # AD. Stealth Persistence (SDB Shims, Drivers32, KnownDLLs, GP Scripts
    #     Reg Cache, PSModulePath, WinRM Listeners, IIS Handlers, Tasks ACLs)
    # -----------------------------------------------------------------
    try {
        $badPath4 = $script:CpxBadPathRx
        $sigOk4 = { param($p) Test-CpxModuleOk "$p" }

        # Application compatibility databases can load any DLL into any program; Windows itself installs none.
        $sdbK = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB'
        $sk = Open-CpxRegKey $sdbK $false
        if ($sk) {
            try { $sNames = @($sk.GetSubKeyNames()) } finally { $sk.Close() }
            foreach ($sn in $sNames) {
                $dp = "$(Get-CpxRegValue "$sdbK\$sn" 'DatabasePath')"
                $dd = "$(Get-CpxRegValue "$sdbK\$sn" 'DatabaseDescription')"
                if (Test-CpxKeepSoftware "$dd $dp") { continue }
                if ($c4Agg -and $sn -match '^\{[0-9A-Fa-f-]{36}\}$') {
                    if ($dp -and (Test-Path -LiteralPath $dp)) { [void](Backup-CpxFile $dp 'sdb') }
                    try { & (Join-Path $c4Sys32 'sdbinst.exe') -q -u -g $sn 2>&1 | Out-Null } catch {}
                    $skNow = Open-CpxRegKey "$sdbK\$sn" $false
                    if ($null -eq $skNow) { Add-CpxChange 'Persistence4' "Removed compatibility database '$dd' (it can load code into programs)" $dp '(removed)'; continue }
                    $skNow.Close()
                }
                Add-CpxTodo "A compatibility database is installed: '$dd' $dp - remove it with: sdbinst -u -g $sn"
            }
        }

        # Drivers32 DLL hijacks.
        foreach ($d32 in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32')) {
            $dk = Open-CpxRegKey $d32 $false
            if (-not $dk) { continue }
            try { $dNames = @($dk.GetValueNames() | Where-Object { $_ }) } finally { $dk.Close() }
            foreach ($dn in $dNames) {
                $dv = "$(Get-CpxRegValue $d32 $dn)".Trim()
                if ($dv -match $badPath4 -or $dv -match '^[A-Za-z]:\\') { Resolve-CpxBadModule "Sound/video driver list ($dn)" $dv $d32 $dn }
            }
        }

        # KnownDLLs tamper check (must not contain path separators or unusual paths).
        $kdK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
        $kdKey = Open-CpxRegKey $kdK $false
        if ($kdKey) {
            try { $kNames = @($kdKey.GetValueNames() | Where-Object { $_ }) } finally { $kdKey.Close() }
            foreach ($kn in $kNames) {
                if ($kn -eq 'DllDirectory' -or $kn -eq 'DllDirectory32') { continue }
                $kv = "$(Get-CpxRegValue $kdK $kn)".Trim()
                if ($kv -match '[\\/]') { Add-CpxTodo "CRITICAL: KnownDLLs entry '$kn' contains path separator: $kv" }
            }
        }

        # Group Policy Scripts registry state (cached startup/logon scripts).
        foreach ($gpS in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts')) {
            if (-not (Test-Path -LiteralPath $gpS)) { continue }
            foreach ($sub in @(Get-ChildItem -LiteralPath $gpS -Recurse -ErrorAction SilentlyContinue)) {
                $sc = Get-CpxRegValue $sub.PSPath 'Script'
                if ($sc) { Add-CpxNote "Group Policy ran this script before: $sc $(Get-CpxRegValue $sub.PSPath 'Parameters')" }
            }
        }

        # PSModulePath hijack & extra custom WinStations.
        $psEnv = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $psmp = "$(Get-CpxRegValue $psEnv 'PSModulePath')"
        $psKeep = @()
        foreach ($mp in @($psmp -split ';' | Where-Object { $_.Trim() })) {
            $mx = [Environment]::ExpandEnvironmentVariables($mp.Trim()).TrimEnd('\')
            if ($mx -match $badPath4 -and $c4Agg -and -not (Test-CpxKeepSoftware $mx)) { continue }
            $psKeep += $mp.Trim()
            if ((Test-Path -LiteralPath $mx -PathType Container) -and @(Get-CpxWeakWriters $mx).Count -gt 0 -and -not ($c4Agg -and (Remove-CpxWeakWrite $mx 'the PowerShell module folder'))) {
                Add-CpxTodo "Normal users can write to the PowerShell module folder $mx"
            }
        }
        if ($psKeep.Count -gt 0 -and ($psKeep -join ';') -ne (@($psmp -split ';' | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }) -join ';')) {
            Set-CpxReg $psEnv 'PSModulePath' ($psKeep -join ';') 'ExpandString' -Area 'Persistence4' -NoVerify
        }
        $wsRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations'
        $wsk = Open-CpxRegKey $wsRoot $false
        if ($wsk) {
            try { $wsNames = @($wsk.GetSubKeyNames()) } finally { $wsk.Close() }
            foreach ($wn in $wsNames) {
                if ($wn -notin @('Console', 'RDP-Tcp', 'Services', 'EH-Tcp', 'VDSVID') -and $wn -notmatch '^[0-9A-F]{16,}') { Add-CpxNote "Remote desktop has an extra listener called '$wn'" }
            }
        }

    } catch { Warn "CPX4 step AD (Shims/Drivers32/KnownDLLs/GP/PSModulePath/WinRM/IIS/Tasks) error: $($_.Exception.Message)" }
    try {
        # WinRM listeners & custom plugins audit.
        if ((Get-Service -Name WinRM -ErrorAction SilentlyContinue).Status -eq 'Running') {
            foreach ($wl in @(Get-ChildItem 'WSMan:\localhost\Listener' -ErrorAction SilentlyContinue)) {
                $lt = Get-Item (Join-Path $wl.PSPath 'Transport') -ErrorAction SilentlyContinue
                $lp = Get-Item (Join-Path $wl.PSPath 'Port') -ErrorAction SilentlyContinue
                if ($lt -and "$($lt.Value)" -eq 'HTTP' -and -not $c4WinRM) {
                    Add-CpxTodo "WinRM HTTP listener active ($($wl.Name), port $($lp.Value)) while WinRM is not required!"
                }
            }
        }

    } catch { Warn "CPX4 step AD (Shims/Drivers32/KnownDLLs/GP/PSModulePath/WinRM/IIS/Tasks) error: $($_.Exception.Message)" }
    try {
        # IIS deep handlers/redirects/web-shell-in-.user.ini/global.asax audit.
        $appcmd = Join-Path $c4Sys32 'inetsrv\appcmd.exe'
        if ($c4IIS -and (Test-Path -LiteralPath $appcmd)) {
            $hOut = @(& $appcmd list config /section:system.webServer/handlers 2>$null)
            foreach ($hl in $hOut) {
                if ($hl -match '(?i)path="[^"]*\.(jpg|jpeg|png|gif|bmp|txt|pdf)"' -and $hl -match '(?i)(php|asp|cgi|isapi)') {
                    Add-CpxTodo "CRITICAL IIS handler maps static extension to script engine: $hl"
                }
            }
            $rOut = (@(& $appcmd list config /section:system.webServer/httpRedirect 2>$null) -join ' ')
            if ($rOut -match '(?i)enabled="true"') { Add-CpxTodo "IIS httpRedirect is enabled (verify destination): $rOut" }
        }
        if (Test-Path -LiteralPath 'C:\inetpub\wwwroot') {
            $hookHits = @(Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -Recurse -Depth 6 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(\.user\.ini|\.htaccess)$' } | ForEach-Object { $_.FullName })
            Add-CpxTodoList 'Files that change how the web server treats a folder (look inside)' $hookHits
        }

    } catch { Warn "CPX4 step AD (Shims/Drivers32/KnownDLLs/GP/PSModulePath/WinRM/IIS/Tasks) error: $($_.Exception.Message)" }
    try {
        # C:\Windows\System32\Tasks weak ACLs check.
        $tasksDir = Join-Path $c4Sys32 'Tasks'
        if (Test-Path -LiteralPath $tasksDir) {
            foreach ($tf in @(Get-ChildItem -LiteralPath $tasksDir -File -Recurse -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\Microsoft\\' })) {
                $tfWeak = @(Get-CpxWeakWriters $tf.FullName)
                if ($tfWeak.Count -eq 0) { continue }
                if ($c4Agg) {
                    & icacls.exe $tf.FullName /inheritance:d 2>&1 | Out-Null
                    & icacls.exe $tf.FullName /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-5-4' 2>&1 | Out-Null
                    & icacls.exe $tf.FullName /grant '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' 2>&1 | Out-Null
                    if (@(Get-CpxWeakWriters $tf.FullName).Count -eq 0) { Add-CpxChange 'ACL4' "Normal users can no longer change the scheduled task $($tf.Name)" ($tfWeak -join ', ') 'restricted'; continue }
                }
                Add-CpxTodo "Normal users can change this scheduled task: $($tf.FullName)"
            }
        }
    } catch { Warn "CPX4 step AD (Shims/Drivers32/KnownDLLs/GP/PSModulePath/WinRM/IIS/Tasks) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AE. Spectre/Meltdown Override Check, Defender Deep Policies & Sig Age,
    #     CIS/Widgets/Copilot/LSA/Browser Extras, Memory Dumps, Firewall Port Audit
    # -----------------------------------------------------------------
    try {
        # Values 2 and 3 switch the CPU protections against Spectre/Meltdown off; 72 and 8264 switch more of them on.
        $mmK = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
        if ("$(Get-CpxRegValue $mmK 'FeatureSettingsOverride')" -in @('2', '3')) {
            Remove-CpxRegValue $mmK 'FeatureSettingsOverride' 'Exploit4'
            Remove-CpxRegValue $mmK 'FeatureSettingsOverrideMask' 'Exploit4'
        }
    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # Crash dumps can hold plaintext credentials in RAM!
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' 'CrashDumpEnabled' 0 -Area 'CIS4' -Quiet
        $dmps = @(@("$env:windir\MEMORY.DMP") + @(Get-ChildItem "$env:windir\Minidump\*.dmp" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) | Where-Object { Test-Path -LiteralPath $_ })
        if ($dmps.Count -gt 0) { Add-CpxNote "Memory dumps from crashes (they can contain passwords; delete them after the forensics questions): $($dmps -join ', ')" }

    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # Defender deep GPO locks, threat severity actions, registry exclusions & sig freshness.
        $wdPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        foreach ($dkv in @(
            @("$wdPol\Real-Time Protection", 'LocalSettingOverrideRealtimeMonitoring', 0),
            @("$wdPol\Real-Time Protection", 'LocalSettingOverrideDisableOnAccessProtection', 0),
            @("$wdPol\Real-Time Protection", 'LocalSettingOverrideDisableBehaviorMonitoring', 0),
            @("$wdPol\Real-Time Protection", 'LocalSettingOverrideDisableIOAVProtection', 0),
            @("$wdPol\Real-Time Protection", 'LocalSettingOverrideDisableScriptScanning', 0),
            @("$wdPol\Reporting", 'DisableGenericRePorts', 1),
            @("$wdPol\Signature Updates", 'ForceUpdateFromMU', 1),
            @("$wdPol\Signature Updates", 'UpdateOnStartUp', 1),
            @("$wdPol\Signature Updates", 'DisableUpdateOnStartupWithoutEngine', 0),
            @("$wdPol\Threats", 'Threats_ThreatSeverityDefaultAction', 1)
        )) { Set-CpxReg $dkv[0] $dkv[1] $dkv[2] -Area 'Defender4' -Quiet }
        foreach ($tsv in @('1', '2', '4', '5')) { Set-CpxReg "$wdPol\Threats\ThreatSeverityDefaultAction" $tsv '2' 'String' -Area 'Defender4' -Quiet }
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
            $mpc4 = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if ($mpc4) {
                if ($mpc4.PSObject.Properties['AntivirusSignatureAge'] -and [int]$mpc4.AntivirusSignatureAge -gt 7) {
                    Add-CpxTodo "Defender signatures are $($mpc4.AntivirusSignatureAge) days old (>7) - update via Update-MpSignature!"
                }
                foreach ($bf in @('AntivirusEnabled', 'AntispywareEnabled', 'BehaviorMonitorEnabled', 'IoavProtectionEnabled', 'NISEnabled', 'OnAccessProtectionEnabled')) {
                    if ($mpc4.PSObject.Properties[$bf] -and -not $mpc4.$bf) {
                        Add-CpxTodo "Defender status flag $bf is FALSE - verify in Windows Security!"
                    }
                }
            }
        }
    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # Audit Defender raw registry exclusions (even those masked from Get-MpPreference).
        foreach ($exSub in @('Paths', 'Extensions', 'Processes', 'IpAddresses')) {
            $exK = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\$exSub"
            $ekObj = Open-CpxRegKey $exK $false
            if (-not $ekObj) { continue }
            try { $eNames = @($ekObj.GetValueNames() | Where-Object { $_ }) } finally { $ekObj.Close() }
            foreach ($en in $eNames) {
                if ($en -notmatch '(?i)CyberPatriot|\\CCS|^ccs' -and -not (Test-CpxKeepSoftware $en)) {
                    Add-CpxTodo "Defender raw registry exclusion ($exSub): $en"
                }
            }
        }

    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # CIS/Server+Desktop parity: Copilot, Widgets/Feeds, LSA extra audits, Attachments in HKLM, Speech/Search/Telemetry/Server SMB.
        $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        foreach ($kv4 in @(
            @("$pw\Windows Feeds", 'EnableFeeds', 0),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0),
            @("$pw\WindowsCopilot", 'TurnOffWindowsCopilot', 1),
            @("$pw\Copilot", 'TurnOffWindowsCopilot', 1),
            @("$pw\DataCollection", 'AllowDeviceNameInTelemetry', 0),
            @("$pw\DataCollection", 'MicrosoftEdgeDataOptIn', 0),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Speech', 'AllowSpeechModelUpdate', 0),
            @("$pw\DeviceInstall\Settings", 'DisableSendGenericDriverNotFoundToWER', 1),
            @("$pw\Windows Search", 'DisableRemovableDriveIndexing', 1),
            @("$pw\Personalization", 'NoLockScreen', 0),
            @("$pw\Explorer", 'DisableGraphRecentItems', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', 2),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'ScanWithAntiVirus', 3),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'HideZoneInfoOnProperties', 1),
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'NoDefaultAdminOwner', 1),
            @('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'EnableAuthenticateUserSharing', 0),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad', 'WpadOverride', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'DisableHHDEP', 0)
        )) { Set-CpxReg $kv4[0] $kv4[1] $kv4[2] -Area 'CIS4' -Quiet }

    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # Extra Chrome & Edge privacy/security policies.
        foreach ($bk in @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
            foreach ($bkv in @(
                @('InsecurePrivateNetworkRequestsAllowed', 0),
                @('PaymentMethodQueryEnabled', 0),
                @('SearchSuggestEnabled', 0),
                @('SpellCheckServiceEnabled', 0),
                @('AlternateErrorPagesEnabled', 0),
                @('NetworkPredictionOptions', 2),
                @('DefaultSensorsSetting', 2),
                @('DefaultSerialGuardSetting', 2),
                @('DefaultUsbGuardSetting', 2),
                @('DefaultWebBluetoothGuardSetting', 2),
                @('DefaultFileSystemWriteGuardSetting', 2)
            )) { Set-CpxReg $bk $bkv[0] $bkv[1] -Area 'Browser4' -Quiet }
            if (Test-Path -LiteralPath "$bk\LocalNetworkAccessAllowedForUrls") {
                Remove-Item -LiteralPath "$bk\LocalNetworkAccessAllowedForUrls" -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'PromotionalTabsEnabled' 0 -Area 'Browser4' -Quiet

    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }
    try {
        # Flag enabled inbound firewall rules exposing sensitive service ports to Any when not needed.
        if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
            $sensPorts = @('135', '139', '445', '1433', '3306', '3389', '5432', '5985', '5986', '6379', '27017')
            $pfMap = @{}
            foreach ($pf in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) { $pfMap[[string]$pf.InstanceID] = "$($pf.LocalPort)" }
            foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue)) {
                if ($r.DisplayName -like 'CP-*') { continue }
                $lp = $pfMap[[string]$r.InstanceID]
                if (-not $lp) { continue }
                foreach ($sp in $sensPorts) {
                    if ($lp -match "(^|\s)$sp(\s|$)") {
                        if ($sp -eq '3389' -and $c4RDP) { continue }
                        if ($sp -in @('139', '445') -and ($c4SMB -or $script:CpxIsDC)) { continue }
                        if ($sp -in @('5985', '5986') -and $c4WinRM) { continue }
                        if (Test-AllowedPortFilter -AllowedSpecs $c4AllowedPorts -LocalPort $sp -Protocol 'TCP') { continue }
                        # On a domain controller the RPC port has to stay open for the domain to work.
                        if ($script:CpxIsDC -and $sp -in @('135', '139', '445')) { continue }
                        if ($c4Agg -and "$($r.DisplayGroup)" -notmatch '(?i)^(Core Networking|Active Directory|Kerberos|DNS Service|File Replication|DFS Replication)' -and -not (Test-CpxKeepSoftware "$($r.DisplayName)")) {
                            try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop; Add-CpxChange 'Firewall4' "Disabled firewall rule '$($r.DisplayName)' (it opened port $sp)" 'enabled' 'disabled'; break } catch {}
                        }
                        Add-CpxTodo "Firewall rule '$($r.DisplayName)' opens port $sp. Disable it if the README does not need it."
                        break
                    }
                }
            }
        }
    } catch { Warn "CPX4 step AE (Spectre/Defender/CIS/Browsers/FW) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AF. ARP Spoofing, Shims (Choco/Scoop/NPM/Pip), Shadow/Recycle Bin,
    #     Alt Browsers, and Event Log Forensics Triage Report
    # -----------------------------------------------------------------
    try {
        # Duplicate MAC addresses (ARP spoofing indicator).
        if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
            $dupMac = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -notin @('00-00-00-00-00-00', 'FF-FF-FF-FF-FF-FF') -and "$($_.State)" -ne 'Unreachable' } | Group-Object LinkLayerAddress | Where-Object { $_.Count -gt 1 })
            foreach ($dm in $dupMac) {
                Add-CpxNote "Two addresses share one network card ($($dm.Name)): $(($dm.Group | ForEach-Object { $_.IPAddress }) -join ', '). Normal for a VM gateway, otherwise a sign of ARP spoofing."
            }
        }
    } catch { Warn "CPX4 step AF (ARP/shims/alt-browsers/shadow/forensics) error: $($_.Exception.Message)" }
    try {
        # Package-manager global shims for hacking tools / miners / tunnels.
        $shimRx = '(?i)^(nc|nc64|ncat|netcat|socat|mimikatz|rubeus|lazagne|xmrig|chisel|ngrok|frpc|frps|ligolo|nmap|hydra|sqlmap|winpeas)(\.exe|\.cmd|\.bat|\.ps1)?$'
        $shimDirs = @('C:\ProgramData\chocolatey\bin')
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            $shimDirs += (Join-Path $ud.FullName 'scoop\shims')
            $shimDirs += (Join-Path $ud.FullName 'AppData\Roaming\npm')
        }
        foreach ($sd in $shimDirs) {
            if (-not (Test-Path -LiteralPath $sd)) { continue }
            foreach ($sf in @(Get-ChildItem -LiteralPath $sd -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $shimRx })) {
                if (Test-CpxKeepSoftware $sf.Name) { continue }
                if (-not ($c4Agg -and (Move-CpxQuarantine $sf.FullName 'start command of a hacking tool'))) { Add-CpxTodo "Start command of a hacking tool: $($sf.FullName)" }
            }
        }
    } catch { Warn "CPX4 step AF (ARP/shims/alt-browsers/shadow/forensics) error: $($_.Exception.Message)" }
    try {
        # Extra browsers. Tor is never needed, the others only when the README says so.
        foreach ($altB in @('C:\Program Files\Opera', 'C:\Program Files\Vivaldi', 'C:\Tor Browser', 'C:\Users\*\Desktop\Tor Browser', 'C:\Users\*\Downloads\Tor Browser', 'C:\Users\*\AppData\Local\Tor Browser')) {
            foreach ($hit in @(Get-Item -Path $altB -ErrorAction SilentlyContinue)) {
                if ($hit.FullName -match 'Tor Browser$' -and $c4Agg -and -not (Test-CpxKeepSoftware 'Tor Browser') -and (Move-CpxQuarantine $hit.FullName 'Tor Browser')) { continue }
                Add-CpxNote "Extra browser on this computer: $($hit.FullName)"
            }
        }
        $vss = (@(& vssadmin.exe list shadows 2>$null) -join "`n")
        if ($vss -match 'Shadow Copy ID:') { Add-CpxNote 'There are shadow copies (old versions of files). They can answer forensics questions: right-click a folder, Properties, Previous Versions.' }
        $rbCount = @(Get-ChildItem -LiteralPath "$env:SystemDrive\`$Recycle.Bin" -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(desktop\.ini|\$I)' }).Count
        if ($rbCount -gt 0) { Add-CpxNote "The Recycle Bin holds $rbCount deleted file(s). Look at them before you empty it: they can answer forensics questions." }

    } catch { Warn "CPX4 step AF (ARP/shims/alt-browsers/shadow/forensics) error: $($_.Exception.Message)" }
    try {
        # Event Log Forensics Triage Summary (key blue-team event IDs).
        $fr = [System.Collections.Generic.List[string]]::new()
        $fr.Add("=== CPX4 Event Log Forensics Triage ($(Get-Date -Format 's')) | Host: $env:COMPUTERNAME ===")
        $evSpecs = @(
            @{ Log = 'Security'; Ids = @(1102, 4720, 4722, 4724, 4728, 4732, 4756, 4697, 4698, 4702); Label = 'Security (LogCleared/User/Group/Service/Task)' },
            @{ Log = 'System'; Ids = @(7045, 7034, 7040); Label = 'System (New Service / Service Crash / StartType Change)' },
            @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4104); Label = 'PowerShell ScriptBlock (4104)' }
        )
        foreach ($es in $evSpecs) {
            $fr.Add("--- $($es.Label) ---")
            try {
                $evts = @(Get-WinEvent -FilterHashtable @{ LogName = $es.Log; Id = $es.Ids } -MaxEvents 25 -ErrorAction Stop)
                foreach ($ev in $evts) {
                    $msg = ("$($ev.Message)" -replace '\s+', ' ').Trim()
                    if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
                    $fr.Add(("  [{0}] ID={1} {2}" -f $ev.TimeCreated.ToString('s'), $ev.Id, $msg))
                }
                if ($evts.Count -eq 0) { $fr.Add('  (no matching events)') }
            } catch { $fr.Add('  (no matching events or log unavailable)') }
        }
        Set-Content -LiteralPath $script:Cpx4Forensics -Value $fr -Encoding UTF8 -Force -ErrorAction Stop
        Info "CPX4: forensics triage written to $($script:Cpx4Forensics)"
    } catch { Warn "CPX4 step AF (ARP/shims/alt-browsers/shadow/forensics) error: $($_.Exception.Message)" }

    Info 'EXT: pack 4 finished'
}
# ================= END OF EXTENSION PACK V4 (CPX4) ===================

# ---------------------------------------------------------------------
# 11V. Pack 5
# ---------------------------------------------------------------------
Section "11V. Extension Pack v5 (User GPO conflicts, AD ScriptPath/Root CAs, Per-Adapter NetBIOS, WSH/Office Trusted Locations, LOLBin/AppLocker/Service-Script, HKCU Browser Policies, ES/Grafana/Mongo/Jenkins/phpMyAdmin, CIS L2)"

$script:Cpx5Ran = $false
$script:Cpx5Report = 'C:\CP-Notes\cpx5-recent-and-policy.txt'

& {
    $cpx5Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx5Run -and -not $script:CpxRan -and -not $script:Cpx2Ran -and -not $script:Cpx3Ran -and -not $script:Cpx4Ran) {
        $cpx5Run = Confirm-Prompt "Run Extension Pack v5 (CPX5: User GPO conflicts, Root CAs, per-adapter NetBIOS, WSH/Office Trusted Locations, HKCU browser policies, DB/App configs, CIS L2)?" $true
    }
    if (-not $cpx5Run) { return }

    $script:Cpx5Ran = $true
    try { if (-not (Test-Path -LiteralPath $script:CpxBackupDir)) { New-Item -ItemType Directory -Path $script:CpxBackupDir -Force -ErrorAction Stop | Out-Null } } catch {}
    $c5Agg = [bool]$script:CpxAggressive
    $c5AllowedPorts = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $c5RDP = [bool](Get-CpxVar 'RDPRequired' $false)
    $c5SMB = [bool](Get-CpxVar 'SMBSharingRequired' $false)

    # -----------------------------------------------------------------
    # AG. User GPO Registry.pol conflicts, AD ScriptPath, Non-Standard Root CAs
    # -----------------------------------------------------------------
    try {
        # Weak entries in the user half of the local policy and of every domain policy (step B only repairs the computer half).
        $uPol = Join-Path $env:windir 'System32\GroupPolicy\User\Registry.pol'
        if (Test-Path -LiteralPath $uPol) { Repair-CpxPolFile $uPol 'Local GPO, users' @{} }

        if ($script:CpxIsDC) {
            $svRoot = [string](Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SysVol')
            if ($svRoot) { $svRoot = [Environment]::ExpandEnvironmentVariables($svRoot) }
            if (-not $svRoot -or -not (Test-Path -LiteralPath $svRoot)) { $svRoot = Join-Path $env:windir 'SYSVOL\sysvol' }
            if (Test-Path -LiteralPath $svRoot) {
                foreach ($up in @(Get-ChildItem -LiteralPath $svRoot -Recurse -Depth 5 -File -Filter 'Registry.pol' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\User\\Registry\.pol$' })) {
                    Repair-CpxPolFile $up.FullName "GPO $($up.Directory.Parent.Name), users" @{}
                }
            }
            # AD users with suspicious ScriptPath / HomeDirectory.
            if (Get-Module -ListAvailable ActiveDirectory) {
                Import-Module ActiveDirectory -ErrorAction SilentlyContinue
                foreach ($au in @(Get-ADUser -Filter 'ScriptPath -like "*" -or HomeDirectory -like "*"' -Properties ScriptPath, HomeDirectory -ErrorAction SilentlyContinue)) {
                    $sp = "$(Get-CpxProp $au 'ScriptPath')"
                    $hd = "$(Get-CpxProp $au 'HomeDirectory')"
                    # A logon script outside NETLOGON/SYSVOL that sits in a public folder or on a web site: clear it (the log keeps the old value).
                    if ($script:CpxAggressive -and $sp -match '(?i)(\\Temp\\|\\Public\\|\\Downloads\\|https?://)' -and $sp -notmatch '(?i)^\\\\[^\\]+\\(netlogon|sysvol)\\' -and -not (Test-CpxKeepSoftware $sp)) {
                        try { Set-ADUser -Identity $au.SamAccountName -Clear scriptPath -ErrorAction Stop; Add-CpxChange 'AD' "Cleared the logon script of $($au.SamAccountName)" $sp 'none'; $sp = '' } catch {}
                    }
                    if ($sp -match '(?i)(\\Temp\\|\\Public\\|http://|https://|\.(ps1|hta|vbs|js)$)' -or $hd -match '(?i)(\\Temp\\|\\Public\\)') {
                        Add-CpxTodo "AD user '$($au.SamAccountName)' has suspicious ScriptPath='$sp' / HomeDirectory='$hd'"
                    }
                }
            }
        }

    } catch { Warn "CPX5 step AG (User GPO/AD ScriptPath/Root CAs) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AH. Per-Adapter NetBIOS/LLMNR, WSH Lock, Office Trusted Locations,
    #     Service-Shell Backdoors, Runtime Process Anomalies, HKCU Browser Policies
    # -----------------------------------------------------------------
    try {
        # Disable NetBIOS over TCP/IP (2) on every active adapter via WMI.
        if (-not $c5SMB -and -not $script:CpxIsDC) {
            foreach ($nic in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction SilentlyContinue)) {
                if ($null -ne $nic.TcpipNetbiosOptions -and [int]$nic.TcpipNetbiosOptions -ne 2) {
                    try {
                        $res = Invoke-CimMethod -InputObject $nic -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } -ErrorAction Stop
                        if ($res.ReturnValue -eq 0) { Add-CpxChange 'Network5' "Disabled NetBIOS over TCP/IP on '$($nic.Description)'" "$($nic.TcpipNetbiosOptions)" '2 (Disabled)' }
                    } catch {}
                }
            }
        }
        Set-CpxReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'EnableLMHOSTS' 0 -Area 'Network5' -Quiet
        if (-not $script:CpxIsDC) {
            Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'RegisterAdapterName' 0 -Area 'Network5' -Quiet
        }
        foreach ($ti5 in @('6to4_State', 'ISATAP_State', 'Teredo_State')) {
            Set-CpxReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition' $ti5 'Disabled' 'String' -Area 'Network5' -Quiet
        }

    } catch { Warn "CPX5 step AH (NetBIOS/WSH/Office/Services/Procs/HKCU browsers) error: $($_.Exception.Message)" }
    try {
        # Flag script-interpreter Windows services (classic backdoor service!).
        $svcShellRx = '(?i)(^|[\\"\s])(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?("|\s|$)'
        foreach ($ws in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.StartMode)" -ne 'Disabled' })) {
            $pn = "$($ws.PathName)"
            if ($pn -match $svcShellRx -and $pn -notmatch '(?i)CyberPatriot|\\CCS' -and -not (Test-CpxKeep $ws.Name) -and -not (Test-CpxKeepSoftware "$($ws.Name) $pn")) {
                if ($c5Agg) { Disable-CpxService $ws.Name "service executes script interpreter/LOLBin: $pn" }
                else { Add-CpxTodo "SUSPICIOUS service '$($ws.Name)' runs interpreter/LOLBin: $pn" }
            }
        }

    } catch { Warn "CPX5 step AH (NetBIOS/WSH/Office/Services/Procs/HKCU browsers) error: $($_.Exception.Message)" }
    try {
        # Office trusted locations, cached USB autorun commands and browser policies of each user.
        Invoke-UserHives -Action {
            param($root, $sid)
            # Clear stale USB autorun cache (MountPoints2).
            $mp2 = "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
            if (Test-Path -LiteralPath $mp2) {
                foreach ($sub in @(Get-ChildItem -LiteralPath $mp2 -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '{*}' })) {
                    if (Test-Path -LiteralPath "$($sub.PSPath)\shell\AutoRun\command") {
                        if (-not ($c5Agg -and (Remove-CpxRegKey "$($sub.PSPath)\shell" 'UserPolicy5' "autorun command remembered from a USB drive for $sid"))) { Add-CpxTodo "User $sid still has the autorun command of a USB drive: $($sub.PSChildName)" }
                    }
                }
            }
            # Audit Office Trusted Locations pointing to user-writable/public/root folders.
            foreach ($ov in @('15.0', '16.0')) {
                foreach ($oa in @('Word', 'Excel', 'PowerPoint')) {
                    $tlK = "$root\Software\Microsoft\Office\$ov\$oa\Security\Trusted Locations"
                    if (-not (Test-Path -LiteralPath $tlK)) { continue }
                    foreach ($loc in @(Get-ChildItem -LiteralPath $tlK -ErrorAction SilentlyContinue)) {
                        $lp = "$(Get-CpxRegValue $loc.PSPath 'Path')"
                        if ($lp -match '(?i)^([a-z]:\\$|.*\\(Users\\Public|Downloads|Desktop|Temp)(\\|$))') {
                            if (-not ($c5Agg -and (Remove-CpxRegKey "$($loc.PSPath)" 'Office5' "$oa runs macros from $lp without asking"))) { Add-CpxTodo "$oa runs macros from $lp without asking (trusted location of $sid)" }
                        }
                    }
                }
            }
            # HKCU Chrome/Edge policy tampering (rogue disable/proxy overrides).
            foreach ($bp in @("$root\Software\Policies\Google\Chrome", "$root\Software\Policies\Microsoft\Edge")) {
                if (-not (Test-Path -LiteralPath $bp)) { continue }
                foreach ($badN in @('SafeBrowsingProtectionLevel', 'SafeBrowsingEnabled', 'SmartScreenEnabled', 'ProxyMode', 'ProxyServer', 'ProxyPacUrl', 'ProxySettings', 'PasswordManagerEnabled')) {
                    $bv = Get-CpxRegValue $bp $badN
                    if ($null -eq $bv) { continue }
                    if ($badN -match '^(Safe|Smart)' -and "$bv" -ne '0') { continue }
                    if ($c5Agg -and -not (Test-CpxKeepSoftware "$bv")) { Remove-CpxRegValue $bp $badN 'Browser5' }
                    else { Add-CpxTodo "Browser policy set only for user $sid : $badN = $(Format-CpxValue $bv)" }
                }
                if ((Test-Path -LiteralPath "$bp\ExtensionInstallForcelist") -and -not ($c5Agg -and (Remove-CpxRegKey "$bp\ExtensionInstallForcelist" 'Browser5' "browser extensions forced on $sid"))) {
                    Add-CpxTodo "Browser extensions are forced on user $sid : $bp\ExtensionInstallForcelist"
                }
            }
        }

    } catch { Warn "CPX5 step AH (NetBIOS/WSH/Office/Services/Procs/HKCU browsers) error: $($_.Exception.Message)" }
    try {
        # Runtime process path & parent-child anomaly check (report-only; CCS-safe).
        $badProcRx = '(?i)^[a-z]:\\(Users\\|Temp\\|Windows\\Temp\\|PerfLogs\\|\$Recycle\.Bin\\)'
        $procMap = @{}
        $allProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
        foreach ($p in $allProcs) { $procMap[[int]$p.ProcessId] = $p }
        $procHits = @()
        foreach ($p in $allProcs) {
            $ep = "$($p.ExecutablePath)"
            $nm = "$($p.Name)"
            if ($ep -match '(?i)CyberPatriot|\\CCS|\\Microsoft\\|\\WindowsPowerShell\\') { continue }
            if ($ep -match $badProcRx -and "$nm" -notmatch '(?i)^(OneDrive|Code|Discord|Spotify|Slack|Teams|chrome|msedge|firefox)\.exe$') {
                $procHits += "$nm (PID $($p.ProcessId)) $ep"
            }
            if ($nm -match '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$' -and $procMap.ContainsKey([int]$p.ParentProcessId)) {
                $par = "$($procMap[[int]$p.ParentProcessId].Name)"
                if ($par -match '(?i)^(winword|excel|powerpnt|outlook|acrord32|acrobat|foxitreader)\.exe$') {
                    Add-CpxTodo "CRITICAL Office/PDF parent spawned interpreter: $par -> $nm (PID $($p.ProcessId))"
                }
            }
        }
        Add-CpxTodoList 'Programs that run from a user or temp folder right now' $procHits

    } catch { Warn "CPX5 step AH (NetBIOS/WSH/Office/Services/Procs/HKCU browsers) error: $($_.Exception.Message)" }
    try {
        # Non-standard RDP port detection.
        $rdpPort = Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'
        if ($c5RDP -and $null -ne $rdpPort -and "$rdpPort" -ne '3389') {
            Add-CpxNote "Remote Desktop listens on port $rdpPort instead of 3389. Scoring often expects the port named in the README."
        }
    } catch { Warn "CPX5 step AH (NetBIOS/WSH/Office/Services/Procs/HKCU browsers) error: $($_.Exception.Message)" }

    # -----------------------------------------------------------------
    # AI. Extra App Configs (ES, Grafana, MongoDB, Memcached, Jenkins,
    #     phpMyAdmin), CIS L2 Policies & Recent-File/Policy Snapshot
    # -----------------------------------------------------------------
    try {
        # Databases and web tools. Address changes are skipped when the README opens the port.
        foreach ($ac in @(
            @{ Glob = @('C:\ProgramData\Elastic\*\config\elasticsearch.yml', 'C:\elasticsearch*\config\elasticsearch.yml'); Port = '9200'; Name = 'Elasticsearch'; Rx = '(?im)^([ \t]*network\.host:[ \t]*)(0\.0\.0\.0|"?::"?|_global_)[ \t]*(?=\r?$)'; To = '${1}127.0.0.1'; Svc = '(?i)elasticsearch' },
            @{ Glob = @('C:\Program Files\MongoDB\Server\*\bin\mongod.cfg'); Port = '27017'; Name = 'MongoDB'; Rx = '(?im)^([ \t]*bindIp:[ \t]*)[^\r\n]*(0\.0\.0\.0|::(?!1))[^\r\n]*'; To = '${1}127.0.0.1'; Svc = '(?i)^MongoDB' },
            @{ Glob = @('C:\Program Files\GrafanaLabs\grafana\conf\*.ini'); Port = ''; Name = 'Grafana sign-up'; Rx = '(?im)^([ \t]*allow_sign_up[ \t]*=[ \t]*)true'; To = '${1}false'; Svc = '(?i)^Grafana' },
            @{ Glob = @('C:\Program Files\GrafanaLabs\grafana\conf\*.ini'); Port = ''; Name = 'Grafana anonymous'; Rx = '(?ims)^(\[auth\.anonymous\][^\[]*?^[ \t]*enabled[ \t]*=[ \t]*)true'; To = '${1}false'; Svc = '(?i)^Grafana' },
            @{ Glob = @('C:\xampp\phpMyAdmin\config.inc.php', 'C:\wamp*\apps\phpmyadmin*\config.inc.php', 'C:\inetpub\wwwroot\phpmyadmin*\config.inc.php'); Port = ''; Name = 'phpMyAdmin'; Rx = '(?im)^([^\r\n/#]*AllowNoPassword[^\r\n=]*=\s*)true'; To = '${1}false'; Svc = '' }
        )) {
            if ($ac.Port -and (Test-AllowedPortFilter -AllowedSpecs $c5AllowedPorts -LocalPort $ac.Port -Protocol 'TCP')) { continue }
            foreach ($af in @(Get-ChildItem $ac.Glob -File -ErrorAction SilentlyContinue)) {
                $ai = Read-CpxText $af.FullName
                $an = [regex]::Replace($ai.Text, $ac.Rx, $ac.To)
                if ($an -eq $ai.Text) { continue }
                [void](Backup-CpxFile $af.FullName 'app')
                Write-CpxText $af.FullName $ai $an
                Add-CpxChange 'Apps5' "$($ac.Name): safer setting in $($af.FullName)" 'open' 'closed'
                if ($ac.Svc) { foreach ($as in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $ac.Svc -and "$($_.Status)" -eq 'Running' })) { try { Restart-Service -Name $as.Name -Force -ErrorAction Stop } catch { Add-CpxTodo "$($as.Name) did not restart after its settings changed" } } }
            }
        }
        foreach ($es in @(Get-ChildItem 'C:\ProgramData\Elastic\*\config\elasticsearch.yml', 'C:\elasticsearch*\config\elasticsearch.yml' -File -ErrorAction SilentlyContinue)) {
            if ([IO.File]::ReadAllText($es.FullName) -match '(?im)^\s*xpack\.security\.enabled:\s*false') { Add-CpxTodo "Elasticsearch needs no password: set xpack.security.enabled to true in $($es.FullName) and create passwords" }
        }
        foreach ($mg in @(Get-ChildItem 'C:\Program Files\MongoDB\Server\*\bin\mongod.cfg' -File -ErrorAction SilentlyContinue)) {
            if ([IO.File]::ReadAllText($mg.FullName) -notmatch '(?im)^\s*authorization:\s*"?enabled') { Add-CpxTodo "MongoDB needs no password: create an admin user, then set authorization: enabled in $($mg.FullName)" }
        }
        $mc = Get-CimInstance Win32_Service -Filter "Name LIKE '%memcached%'" -ErrorAction SilentlyContinue
        if ($mc -and "$($mc.PathName)" -notmatch '-l\s+127\.0\.0\.1') { Add-CpxTodo "Memcached answers the whole network. Add  -l 127.0.0.1  to its command line: $($mc.PathName)" }
        foreach ($jk in @('C:\ProgramData\Jenkins\.jenkins\config.xml', 'C:\Program Files (x86)\Jenkins\config.xml', 'C:\Program Files\Jenkins\config.xml')) {
            if ((Test-Path -LiteralPath $jk) -and ([IO.File]::ReadAllText($jk) -match '<useSecurity>false</useSecurity>')) {
                Add-CpxTodo "Jenkins lets everybody in without a password ($jk). Open Jenkins > Manage Jenkins > Security and turn on a login."
            }
        }

    } catch { Warn "CPX5 step AI (app configs/CIS5/snapshot) error: $($_.Exception.Message)" }
    try {
        # CIS L2 & extra security policy keys (non-conflicting with core/11X-11W).
        $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        foreach ($kv5 in @(
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'NoLocalPasswordResetQuestions', 1),
            @("$pw\PowerShell\ScriptBlockLogging", 'EnableScriptBlockInvocationLogging', 1),
            @("$pw\WindowsUpdate", 'SetDisableUXWUAccess', 0),
            @("$pw\Explorer", 'DisableThumbsDBOnNetworkFolders', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoPublishingWizard', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoOnlinePrintsWizard', 1),
            @("$pw\Maps", 'AutoDownloadAndUpdateMapData', 0),
            @("$pw\Maps", 'AllowUntriggeredNetworkTrafficOnSettingsPage', 0),
            @("$pw\TabletPC", 'PreventHandwritingDataSharing', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection', 'MaxTelemetryAllowed', 0),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection', 'AllowTelemetry', 0),
            @("$pw\AppPrivacy", 'LetAppsGetDiagnosticInfo', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessNotifications', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessCalendar', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessTasks', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessGazeInput', 2),
            @("$pw\AppPrivacy", 'LetAppsAccessTrustedDevices', 2),
            @("$pw\LocationAndSensors", 'DisableSensors', 1),
            @("$pw\LocationAndSensors", 'DisableWindowsLocationProvider', 1),
            @("$pw\LocationAndSensors", 'DisableLocationScripting', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore', 'AutoDownload', 4),
            @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security', 'RestrictGuestAccess', 1),
            @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application', 'RestrictGuestAccess', 1),
            @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System', 'RestrictGuestAccess', 1)
        )) { Set-CpxReg $kv5[0] $kv5[1] $kv5[2] -Area 'CIS5' -Quiet }

    } catch { Warn "CPX5 step AI (app configs/CIS5/snapshot) error: $($_.Exception.Message)" }
    try {
        # SubSystems\Windows tamper check.
        $winSub = "$(Get-CpxRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems' 'Windows')"
        if ($winSub -and $winSub -notmatch '(?i)csrss\.exe') {
            Add-CpxTodo "CRITICAL: Session Manager SubSystems\Windows looks tampered: $winSub"
        }

    } catch { Warn "CPX5 step AI (app configs/CIS5/snapshot) error: $($_.Exception.Message)" }
    try {
        # Check spool\drivers for stray non-driver scripts/executables.
        $spoolDrv = Join-Path $env:windir 'System32\spool\drivers'
        if (Test-Path -LiteralPath $spoolDrv) {
            foreach ($sf in @(Get-ChildItem -LiteralPath $spoolDrv -Recurse -Depth 4 -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(ps1|bat|cmd|vbs|js|hta)$' })) {
                Add-CpxTodo "Suspicious script inside print spooler drivers folder: $($sf.FullName)"
            }
        }

    } catch { Warn "CPX5 step AI (app configs/CIS5/snapshot) error: $($_.Exception.Message)" }
    try {
        # Recent non-MS executables/scripts (last 14 days) + Firewall profile snapshot.
        $cut = (Get-Date).AddDays(-14)
        $rp = [System.Collections.Generic.List[string]]::new()
        $rp.Add("=== CPX5 Recent Binaries/Scripts (14d) & Policy Snapshot ($(Get-Date -Format 's')) ===")
        $rp.Add('--- Recently Modified EXEs/DLLs/Scripts in Root/Temp/Public/ProgramData ---')
        foreach ($rr in @("$env:SystemDrive\", "$env:SystemDrive\Temp", "$env:SystemDrive\Users\Public", "$env:ProgramData")) {
            if (-not (Test-Path -LiteralPath $rr)) { continue }
            $dep = if ($rr -eq "$env:SystemDrive\") { 0 } else { 3 }
            foreach ($rf in @(Get-ChildItem -LiteralPath $rr -Depth $dep -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cut -and $_.Extension -match '(?i)^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$' })) {
                if ($rf.FullName -match '(?i)(CyberPatriot|\\CCS|\\Package Cache\\|\\Microsoft\\)') { continue }
                $rp.Add(("  [{0}] {1} ({2} bytes)" -f $rf.LastWriteTime.ToString('s'), $rf.FullName, $rf.Length))
            }
        }
        $rp.Add('--- Windows Firewall Profile State ---')
        foreach ($line in @(& netsh.exe advfirewall show allprofiles state 2>$null)) { $rp.Add("  $line") }
        $rp.Add('--- Effective IPsec Rules ---')
        try {
            $ips = @(Get-NetIPsecRule -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { "$($_.DisplayName) ($($_.Enabled))" })
            if ($ips.Count -gt 0) { $rp.Add("  " + ($ips -join '; ')) } else { $rp.Add('  (none)') }
        } catch { $rp.Add('  (unavailable)') }
        Set-Content -LiteralPath $script:Cpx5Report -Value $rp -Encoding UTF8 -Force -ErrorAction Stop
        Info "CPX5: recent/policy report written to $($script:Cpx5Report)"
    } catch { Warn "CPX5 step AI (app configs/CIS5/snapshot) error: $($_.Exception.Message)" }

    Info 'EXT: pack 5 finished'
}
# ================= END OF EXTENSION PACK V5 (CPX5) ===================

# ---------------------------------------------------------------------
# 11U. Pack 6: SQL Server, certificate templates, Internet zones, browser
#      extensions, registry rights, planted restrictions, DNS server plug-ins
# ---------------------------------------------------------------------
Section "11U. Extension Pack 6 (SQL Server, certificate templates, Internet zones, browser extensions, registry rights, planted restrictions)"

$script:Cpx6Ran = $false
$script:Cpx6SqlLeft = @()

function Open-CpxSql([string]$Instance) {
    # Signs in with the Windows account that runs this script. $null when the server does not answer within 5 seconds.
    try {
        Add-Type -AssemblyName System.Data -ErrorAction Stop
        $srv = if ($Instance -eq 'MSSQLSERVER') { '.' } else { ".\$Instance" }
        $c = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Database=master;Integrated Security=SSPI;Connect Timeout=5;Application Name=Hardening;TrustServerCertificate=True"
        $c.Open()
        return $c
    } catch { return $null }
}

function Invoke-CpxSql($Conn, [string]$Sql) {
    # Runs one statement and returns its rows as objects.
    $cmd = $Conn.CreateCommand()
    $cmd.CommandText = $Sql
    $cmd.CommandTimeout = 15
    $da = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
    $dt = New-Object System.Data.DataTable
    try { [void]$da.Fill($dt); foreach ($r in $dt.Rows) { $r } } finally { $da.Dispose(); $cmd.Dispose() }
}

function Format-CpxSqlName([string]$Name) { '[' + $Name.Replace(']', ']]') + ']' }

function Protect-CpxSqlInstance([string]$Instance, $Conn) {
    $who = "SQL Server '$Instance'"
    if ("$(@(Invoke-CpxSql $Conn "SELECT IS_SRVROLEMEMBER('sysadmin') AS v")[0].v)" -ne '1') {
        Add-CpxTodo "$who : this Windows account is not a database administrator, so its settings were not changed. Run the script as an account that is."
        return
    }
    $hasSsis = @(Invoke-CpxSql $Conn "SELECT name FROM sys.databases WHERE name = 'SSISDB'").Count -gt 0
    # Options that run programs or reach other servers from inside a query.
    $want = [ordered]@{
        'xp_cmdshell' = 0; 'Ole Automation Procedures' = 0; 'Ad Hoc Distributed Queries' = 0; 'cross db ownership chaining' = 0
        'remote admin connections' = 0; 'remote access' = 0; 'Database Mail XPs' = 0; 'default trace enabled' = 1; 'clr enabled' = 0
    }
    if ($hasSsis) { $want.Remove('clr enabled') }
    $cur = @{}
    foreach ($r in @(Invoke-CpxSql $Conn 'SELECT name, CAST(value AS int) AS v FROM sys.configurations')) { $cur["$($r.name)"] = [int]$r.v }
    $change = @($want.Keys | Where-Object { $cur.ContainsKey($_) -and $cur[$_] -ne $want[$_] })
    if ($change.Count -gt 0) {
        $advBefore = $cur['show advanced options']
        [void](Invoke-CpxSql $Conn "EXEC sp_configure 'show advanced options', 1; RECONFIGURE WITH OVERRIDE;")
        foreach ($o in $change) {
            try { [void](Invoke-CpxSql $Conn "EXEC sp_configure '$o', $($want[$o]); RECONFIGURE WITH OVERRIDE;"); Add-CpxChange 'SQL6' "$who : $o" "$($cur[$o])" "$($want[$o])" }
            catch { Add-CpxTodo "$who : could not set '$o' to $($want[$o]): $($_.Exception.Message)" }
        }
        if ("$advBefore" -eq '0') { try { [void](Invoke-CpxSql $Conn "EXEC sp_configure 'show advanced options', 0; RECONFIGURE WITH OVERRIDE;") } catch {} }
    }
    # Logins: Windows password rules for every SQL login, and no "sa" unless a program is using it right now.
    foreach ($r in @(Invoke-CpxSql $Conn "SELECT name FROM sys.sql_logins WHERE is_policy_checked = 0 AND name NOT LIKE '##%'")) {
        try { [void](Invoke-CpxSql $Conn "ALTER LOGIN $(Format-CpxSqlName $r.name) WITH CHECK_POLICY = ON"); Add-CpxChange 'SQL6' "$who : password policy for login $($r.name)" 'off' 'on' } catch {}
    }
    $sa = @(Invoke-CpxSql $Conn 'SELECT name, CAST(is_disabled AS int) AS off, (SELECT COUNT(*) FROM sys.dm_exec_sessions s WHERE s.is_user_process = 1 AND s.original_login_name = l.name) AS used FROM sys.sql_logins l WHERE principal_id = 1')
    if ($sa.Count -gt 0 -and [int]$sa[0].off -eq 0) {
        if ([int]$sa[0].used -gt 0) { Add-CpxTodo "$who : a program is signed in as '$($sa[0].name)', the all-powerful SQL login. Give that program its own login, then disable '$($sa[0].name)'." }
        else {
            try { [void](Invoke-CpxSql $Conn "ALTER LOGIN $(Format-CpxSqlName $sa[0].name) DISABLE"); Add-CpxChange 'SQL6' "$who : login '$($sa[0].name)'" 'enabled' 'disabled' }
            catch { Add-CpxTodo "$who : could not disable '$($sa[0].name)': $($_.Exception.Message)" }
        }
    }
    # Whole Windows groups of ordinary users must not be database administrators.
    $admins = @(Invoke-CpxSql $Conn "SELECT p.name FROM sys.server_role_members m JOIN sys.server_principals p ON p.principal_id = m.member_principal_id JOIN sys.server_principals r ON r.principal_id = m.role_principal_id WHERE r.name = 'sysadmin'" | ForEach-Object { "$($_.name)" })
    foreach ($a in @($admins | Where-Object { $_ -match '(?i)^(BUILTIN\\Users|Everyone|NT AUTHORITY\\(Authenticated Users|INTERACTIVE|ANONYMOUS LOGON)|.+\\(Domain Users|Domain Guests|Guest))$' })) {
        try { [void](Invoke-CpxSql $Conn "EXEC sp_dropsrvrolemember N'$($a.Replace("'", "''"))', 'sysadmin'"); Add-CpxChange 'SQL6' "$who : $a is no longer a database administrator" 'sysadmin' 'removed' } catch { Add-CpxTodo "$who : take $a out of the sysadmin role" }
    }
    $ownAdmins = @($admins | Where-Object { $_ -notmatch '(?i)^(NT SERVICE\\|NT AUTHORITY\\|sa$|BUILTIN\\|Everyone$|.+\\(Domain Users|Domain Guests|Guest)$)' })
    if ($ownAdmins.Count -gt 0) { Add-CpxNote "$who has these database administrators: $($ownAdmins -join ', ')" }
    # Databases that may act outside themselves, and guests inside them.
    foreach ($r in @(Invoke-CpxSql $Conn "SELECT name FROM sys.databases WHERE is_trustworthy_on = 1 AND name NOT IN ('msdb', 'SSISDB') AND state = 0")) {
        try { [void](Invoke-CpxSql $Conn "ALTER DATABASE $(Format-CpxSqlName $r.name) SET TRUSTWORTHY OFF"); Add-CpxChange 'SQL6' "$who : database $($r.name) TRUSTWORTHY" 'on' 'off' } catch {}
    }
    foreach ($r in @(Invoke-CpxSql $Conn "SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 AND is_read_only = 0")) {
        $dbq = Format-CpxSqlName $r.name
        try {
            if (@(Invoke-CpxSql $Conn "SELECT 1 AS v FROM $dbq.sys.database_permissions WHERE grantee_principal_id = 2 AND permission_name = 'CONNECT' AND state IN ('G', 'W')").Count -eq 0) { continue }
            [void](Invoke-CpxSql $Conn "USE $dbq; REVOKE CONNECT FROM guest; USE master;")
            Add-CpxChange 'SQL6' "$who : guest access to database $($r.name)" 'allowed' 'removed'
        } catch {}
    }
    $script:Cpx6SqlLeft += @(Invoke-CpxSql $Conn "SELECT name FROM sys.configurations WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'Ad Hoc Distributed Queries') AND CAST(value AS int) <> 0" | ForEach-Object { "$Instance/$($_.name)" })
}

function Get-CpxWeakRegWriters([string]$Path) {
    # SIDs of Everyone, Users, Authenticated Users, Interactive, Guests or Anonymous that can change a registry key.
    # (Get-Acl -LiteralPath does not work for registry keys in Windows PowerShell 5.1.)
    $k = Open-CpxRegKey $Path $false
    if (-not $k) { return }
    try { $rules = $k.GetAccessControl('Access').GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) } finally { $k.Close() }
    foreach ($ace in $rules) {
        if ("$($ace.AccessControlType)" -ne 'Allow' -or $ace.IdentityReference.Value -notin @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546', 'S-1-5-4', 'S-1-5-7')) { continue }
        # SetValue | CreateSubKey | Delete | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
        if (([int64][int]$ace.RegistryRights -band 4294967295) -band (2 -bor 4 -bor 65536 -bor 262144 -bor 524288 -bor 1073741824 -bor 268435456)) { $ace.IdentityReference.Value }
    }
}

function Repair-CpxRegAcl([string]$Path, [string]$What) {
    # Normal users keep read access, everything else is taken away from them.
    try { $weak = @(Get-CpxWeakRegWriters $Path | Select-Object -Unique) } catch { return }
    if ($weak.Count -eq 0) { return }
    $names = (@($weak | ForEach-Object { $w = $_; try { (New-Object System.Security.Principal.SecurityIdentifier $w).Translate([System.Security.Principal.NTAccount]).Value } catch { $w } }) -join ', ')
    if (-not $script:CpxAggressive) { Add-CpxTodo "$names can change $What ($Path)"; return }
    $pk = $null; $k = $null
    try {
        $native = ConvertTo-CpxNativeKey $Path
        $cut = $native.LastIndexOf('\')
        $pk = Open-CpxRegKey $native.Substring(0, $cut) $false
        $k = $pk.OpenSubKey($native.Substring($cut + 1), [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
        $acl = $k.GetAccessControl('Access')
        $before = $acl.Sddl
        $acl.SetAccessRuleProtection($true, $true)
        $k.SetAccessControl($acl)
        $acl = $k.GetAccessControl('Access')
        foreach ($w in $weak) {
            $id = New-Object System.Security.Principal.SecurityIdentifier $w
            $acl.PurgeAccessRules($id)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($id, 'ReadKey', 'ContainerInherit', 'None', 'Allow')))
        }
        $k.SetAccessControl($acl)
        try { Add-Content -LiteralPath (Join-Path $script:CpxBackupDir 'registry-acls.txt') -Value "$Path`t$before" -Encoding UTF8 -ErrorAction Stop } catch {}
        Add-CpxChange 'ACL6' "Normal users can no longer change $What ($Path)" $names 'read only'
    } catch { Add-CpxTodo "$names can change $What ($Path); the rights could not be repaired: $($_.Exception.Message)" }
    finally { if ($k) { $k.Close() }; if ($pk) { $pk.Close() } }
}

function Remove-CpxPlantedLimit([string]$Root, [string]$Who) {
    # Policies that hide or block security tools, drives and the Security tab. Hardening never needs them.
    $ex = "$Root\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    foreach ($vn in @('DisallowRun', 'RestrictRun', 'NoSecurityTab', 'NoDrives', 'NoViewOnDrive', 'NoWindowsUpdate', 'NoFind', 'NoClose', 'NoDesktop', 'NoManageMyComputerVerb', 'NoPropertiesMyComputer', 'NoSetTaskbar', 'NoStartMenuMorePrograms', 'NoAdminTools', 'NoTrayContextMenu', 'NoViewContextMenu', 'HideSCAHealth')) {
        $v = Get-CpxRegValue $ex $vn
        if ($null -ne $v -and "$v" -ne '0') { Remove-CpxRegValue $ex $vn 'Restrictions6' }
    }
    foreach ($kn in @('DisallowRun', 'RestrictRun')) {
        $k = Open-CpxRegKey "$ex\$kn" $false
        if ($k) { $k.Close(); [void](Remove-CpxRegKey "$ex\$kn" 'Restrictions6' "list of programs $Who may not start") }
    }
    foreach ($vn in @('NoDispCPL', 'NoDispScrSavPage', 'NoVirtMemPage')) {
        $v = Get-CpxRegValue "$Root\Software\Microsoft\Windows\CurrentVersion\Policies\System" $vn
        if ($null -ne $v -and "$v" -ne '0') { Remove-CpxRegValue "$Root\Software\Microsoft\Windows\CurrentVersion\Policies\System" $vn 'Restrictions6' }
    }
    # Management consoles blocked one by one (firewall, services, users ...)
    $mmc = Open-CpxRegKey "$Root\Software\Policies\Microsoft\MMC" $false
    if ($mmc) {
        try { $snap = @($mmc.GetSubKeyNames()); $only = $mmc.GetValue('RestrictToPermittedSnapins') } finally { $mmc.Close() }
        if ("$only" -eq '1') { Remove-CpxRegValue "$Root\Software\Policies\Microsoft\MMC" 'RestrictToPermittedSnapins' 'Restrictions6' }
        foreach ($sn in $snap) { if ("$(Get-CpxRegValue "$Root\Software\Policies\Microsoft\MMC\$sn" 'Restrict_Run')" -eq '1') { Remove-CpxRegValue "$Root\Software\Policies\Microsoft\MMC\$sn" 'Restrict_Run' 'Restrictions6' } }
    }
}

function Invoke-Cpx6Health {
    if (-not $script:Cpx6Ran) { return }
    Check-Health "EXT SQL Server cannot start programs$(if ($script:Cpx6SqlLeft.Count) { ': ' + ($script:Cpx6SqlLeft -join ', ') })" ($script:Cpx6SqlLeft.Count -eq 0)
    $weakKeys = @()
    foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'HKLM:\SYSTEM\CurrentControlSet\Services')) {
        try { if (@(Get-CpxWeakRegWriters $rk).Count -gt 0) { $weakKeys += $rk } } catch {}
    }
    Check-Health "EXT normal users cannot change start-up keys$(if ($weakKeys.Count) { ': ' + ($weakKeys -join ', ') })" ($weakKeys.Count -eq 0)
}

& {
    $cpx6Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx6Run -and -not $script:CpxRan -and -not $script:Cpx5Ran) {
        $cpx6Run = Confirm-Prompt 'Run Extension Pack 6 (SQL Server, certificate templates, Internet zones, browser extensions, registry rights)?' $true
    }
    if (-not $cpx6Run) { return }
    $script:Cpx6Ran = $true
    $c6Agg = [bool]$script:CpxAggressive
    $c6IIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')

    # AJ. SQL Server: every instance that runs, except the built-in database of WSUS/AD FS.
    try {
        $sqlNames = @()
        $ik = Open-CpxRegKey 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' $false
        if ($ik) { try { $sqlNames = @($ik.GetValueNames() | Where-Object { $_ -and $_ -notmatch '##' }) } finally { $ik.Close() } }
        foreach ($sqlN in $sqlNames) {
            $sqlSvc = if ($sqlN -eq 'MSSQLSERVER') { $sqlN } else { "MSSQL`$$sqlN" }
            if ("$((Get-Service -Name $sqlSvc -ErrorAction SilentlyContinue).Status)" -ne 'Running') { continue }
            $conn = Open-CpxSql $sqlN
            if ($null -eq $conn) { Add-CpxTodo "SQL Server '$sqlN' runs but does not let this Windows account in. In SQL Server Management Studio: switch off xp_cmdshell, disable the login 'sa', and check who is in the sysadmin role."; continue }
            try { Protect-CpxSqlInstance $sqlN $conn } finally { try { $conn.Dispose() } catch {} }
        }
    } catch { Warn "EXT step AJ (SQL Server) error: $($_.Exception.Message)" }

    # AK. Domain controllers: DNS plug-ins, certificate log-on checks, certificate templates, passwords in descriptions.
    if ($script:CpxIsServer) {
        try {
            $dnsP = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
            if (Get-Service -Name DNS -ErrorAction SilentlyContinue) {
                $plug = "$(Get-CpxRegValue $dnsP 'ServerLevelPluginDll')"
                if ($plug) {
                    if ($c6Agg -and -not (Test-CpxKeepSoftware $plug)) { Remove-CpxRegValue $dnsP 'ServerLevelPluginDll' 'DNS6' }
                    else { Add-CpxTodo "The DNS server loads an extra DLL: $plug. Remove the value ServerLevelPluginDll in $dnsP." }
                }
                # Refuses oversized answers (CVE-2020-1350) also on servers that miss the update.
                Set-CpxReg $dnsP 'TcpReceivePacketSize' 65280 -Area 'DNS6'
                if (Get-Command Set-DnsServerResponseRateLimiting -ErrorAction SilentlyContinue) {
                    try {
                        if ("$((Get-DnsServerResponseRateLimiting -ErrorAction Stop).Mode)" -ne 'Enable') { Set-DnsServerResponseRateLimiting -Mode Enable -Force -ErrorAction Stop | Out-Null; Add-CpxChange 'DNS6' 'DNS response rate limiting' 'off' 'on' }
                    } catch {}
                }
            }
        } catch { Warn "EXT step AK (DNS server) error: $($_.Exception.Message)" }
    }
    if ($script:CpxIsDC) {
        try {
            $kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
            Set-CpxReg $kdc 'StrongCertificateBindingEnforcement' 2 -Area 'AD6'
            Set-CpxReg $kdc 'PacRequestorEnforcement' 2 -Area 'AD6'
            Set-CpxReg $kdc 'KrbtgtFullPacSignature' 3 -Area 'AD6'
            if (Get-Module -ListAvailable ActiveDirectory) {
                Import-Module ActiveDirectory -ErrorAction SilentlyContinue
                $pwDesc = @(Get-ADUser -Filter 'Description -like "*"' -Properties Description -ErrorAction SilentlyContinue | Where-Object { "$($_.Description)" -match '(?i)\b(pass(word|wd)?|pwd?|pw)\b\s*(is|:|=)' } | ForEach-Object { "$($_.SamAccountName): $($_.Description)" })
                Add-CpxTodoList 'Every domain user can read these account descriptions, and they look like passwords (change the password and clear the text)' $pwDesc
                # Certificate templates that let ordinary users choose whose name is on the certificate.
                $cfgNC6 = "$((Get-ADRootDSE -ErrorAction Stop).configurationNamingContext)"
                $pubT = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfgNC6" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties certificateTemplates -ErrorAction SilentlyContinue | ForEach-Object { @(Get-CpxProp $_ 'certificateTemplates') } | Where-Object { $_ })
                if ($pubT.Count -gt 0) {
                    $enrollG = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
                    foreach ($tp in @(Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfgNC6" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', pKIExtendedKeyUsage, nTSecurityDescriptor -ErrorAction SilentlyContinue)) {
                        if ($tp.Name -notin $pubT) { continue }
                        $nf = [int64](Get-CpxProp $tp 'msPKI-Certificate-Name-Flag')
                        $ef = [int64](Get-CpxProp $tp 'msPKI-Enrollment-Flag')
                        if (-not ($nf -band 1) -or ($ef -band 2)) { continue }
                        $eku = @(@(Get-CpxProp $tp 'pKIExtendedKeyUsage') | Where-Object { $_ })
                        if ($eku.Count -gt 0 -and @($eku | Where-Object { $_ -in @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0') }).Count -eq 0) { continue }
                        $low = @(@((Get-CpxProp $tp 'nTSecurityDescriptor').Access) | Where-Object {
                            "$($_.AccessControlType)" -eq 'Allow' -and "$($_.IdentityReference)" -match '(?i)(Domain Users|Authenticated Users|Everyone|Domain Computers|\\Users$)' -and
                            ("$($_.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner|WriteProperty|GenericWrite' -or ("$($_.ActiveDirectoryRights)" -match 'ExtendedRight' -and "$($_.ObjectType)" -in @($enrollG, '00000000-0000-0000-0000-000000000000')))
                        })
                        if ($low.Count -eq 0) { continue }
                        $lowT = (@($low | ForEach-Object { "$($_.IdentityReference)" } | Select-Object -Unique) -join ', ')
                        if ($c6Agg) {
                            try {
                                # Requests now wait until an administrator approves them; the template itself stays usable.
                                Set-ADObject -Identity $tp.DistinguishedName -Replace @{ 'msPKI-Enrollment-Flag' = [int]($ef -bor 2) } -ErrorAction Stop
                                Add-CpxChange 'AD6' "Certificate template '$($tp.Name)': requests need approval ($lowT could ask for an administrator certificate)" "$ef" "$($ef -bor 2)"
                                continue
                            } catch {}
                        }
                        Add-CpxTodo "Certificate template '$($tp.Name)' lets $lowT ask for a certificate in anybody's name. Require manager approval, or take their Enroll right away."
                    }
                }
            }
        } catch { Warn "EXT step AK (domain controller) error: $($_.Exception.Message)" }
    } elseif (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        $pwDesc = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { "$($_.Description)" -match '(?i)\b(pass(word|wd)?|pwd?|pw)\b\s*(is|:|=)' } | ForEach-Object { "$($_.Name): $($_.Description)" })
        Add-CpxTodoList 'These account descriptions look like passwords (change the password and clear the text)' $pwDesc
    }

    # AL. IIS: no debug builds, no error details for visitors, signed view state, complete logs.
    try {
        $appcmd = Join-Path $script:CpxSys32 'inetsrv\appcmd.exe'
        if ($c6IIS -and (Test-Path -LiteralPath $appcmd)) {
            foreach ($ca in @(
                @('/section:system.web/compilation', '/debug:false', '/commit:webroot'),
                @('/section:system.web/customErrors', '/mode:RemoteOnly', '/commit:webroot'),
                @('/section:system.web/machineKey', '/validation:HMACSHA256', '/commit:webroot'),
                @('/section:system.web/trace', '/enabled:false', '/commit:webroot'),
                @('/section:system.applicationHost/sites', '/siteDefaults.logFile.enabled:true', '/commit:apphost'),
                @('/section:system.applicationHost/sites', '/siteDefaults.logFile.logExtFileFlags:Date,Time,ClientIP,UserName,ServerIP,Method,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status,TimeTaken,ServerPort,UserAgent,Referer', '/commit:apphost'),
                @('/section:system.applicationHost/applicationPools', '/applicationPoolDefaults.processModel.identityType:ApplicationPoolIdentity', '/commit:apphost')
            )) {
                & $appcmd set config $ca[0] $ca[1] $ca[2] 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS6' "IIS $($ca[0] -replace '^/section:', '') $($ca[1])" '' 'applied' -Quiet }
            }
        }
    } catch { Warn "EXT step AL (IIS) error: $($_.Exception.Message)" }

    # AM. Machine-wide settings
    try {
        # Links that start a Windows tool with text chosen by a web page or document (CVE-2022-30190 and its relatives).
        foreach ($proto in @('ms-msdt', 'search-ms')) {
            $pk = Open-CpxRegKey "HKLM:\SOFTWARE\Classes\$proto" $false
            if (-not $pk) { continue }
            $pk.Close()
            if (-not ($c6Agg -and (Remove-CpxRegKey "HKLM:\SOFTWARE\Classes\$proto" 'Protocols6' 'a web page could start a Windows tool with it'))) { Add-CpxNote "The link type $proto still works; it was used by known attacks." }
        }
        $pw6 = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
        $inetPol = "$pw6\CurrentVersion\Internet Settings"
        $iePol = 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer'
        foreach ($s in @(
            # App packages from web pages, and the package manager
            @("$pw6\AppInstaller", 'EnableMSAppInstallerProtocol', 0), @("$pw6\AppInstaller", 'EnableHashOverride', 0), @("$pw6\AppInstaller", 'EnableExperimentalFeatures', 0),
            @("$pw6\AppInstaller", 'EnableLocalArchiveMalwareScanOverride', 0), @("$pw6\AppInstaller", 'EnableBypassCertificatePinningForMicrosoftStore', 0), @("$pw6\Appx", 'BlockNonAdminUserInstall', 1),
            # Updates for other Microsoft products as well, protection settings that users cannot loosen
            @("$pw6\WindowsUpdate\AU", 'AllowMUUpdateService', 1), @("$pw6\WindowsUpdate", 'AllowOptionalContent', 0),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection', 'DisallowExploitProtectionOverride', 1),
            # Older name and log-on protocols, printing over plain HTTP
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'BlockNTLMv1SSO', 1),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'DisableWpad', 1),
            @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP', 'RequireIpps', 1),
            @("$pw6\LanmanServer", 'AuditClientDoesNotSupportEncryption', 1), @("$pw6\LanmanServer", 'AuditClientDoesNotSupportSigning', 1), @("$pw6\LanmanServer", 'AuditInsecureGuestLogon', 1),
            @("$pw6\LanmanWorkstation", 'AuditInsecureGuestLogon', 1), @("$pw6\LanmanWorkstation", 'AuditServerDoesNotSupportSigning', 1),
            # Windows 11: no screenshots of everything that happens, no sudo without a prompt
            @("$pw6\WindowsAI", 'AllowRecallEnablement', 0), @("$pw6\Sudo", 'Enabled', 0),
            # The desktop comes back by itself after a crash
            @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'AutoRestartShell', 1),
            # Internet Explorer engine (also used by other programs): computer-wide zones, protected mode, checked downloads
            @($inetPol, 'Security_HKLM_only', 1), @($inetPol, 'Security_options_edit', 1), @($inetPol, 'Security_zones_map_edit', 1),
            @("$iePol\Main", 'Isolation64Bit', 1), @("$iePol\Main", 'DisableEPMCompat', 1), @("$iePol\PhishingFilter", 'PreventOverride', 1), @("$iePol\PhishingFilter", 'PreventOverrideAppRepUnknown', 1),
            @("$iePol\Security", 'DisableSecuritySettingsCheck', 0), @("$iePol\Security\ActiveX", 'BlockNonAdminActiveXInstall', 1), @("$iePol\Restrictions", 'NoCrashDetection', 1),
            @("$iePol\Feeds", 'DisableEnclosureDownload', 1), @("$iePol\Feeds", 'AllowBasicAuthInClear', 0), @("$iePol\Download", 'RunInvalidSignatures', 0)
        )) { Set-CpxReg $s[0] $s[1] $s[2] -Area 'CIS6' -Quiet }
        Set-CpxReg "$iePol\Main" 'Isolation' 'PMEM' 'String' -Area 'CIS6' -Quiet
        Set-CpxReg "$iePol\Download" 'CheckExeSignatures' 'yes' 'String' -Area 'CIS6' -Quiet
        # Zone 3 = Internet, zone 4 = restricted sites. 3 = never, 1 = ask, 0 = on (for the protective options).
        $zoneBoth = @{ '1001' = 3; '1004' = 3; '1201' = 3; '1406' = 3; '1407' = 3; '1409' = 0; '1607' = 3; '160A' = 3; '1802' = 3; '1809' = 0; '1C00' = 0; '2001' = 3; '2004' = 3; '2101' = 3; '2102' = 3; '2103' = 3; '2201' = 3; '2301' = 0; '2402' = 3; '2500' = 0; '2708' = 3; '2709' = 3; '270C' = 0; '120b' = 3; '120c' = 3 }
        $zoneFour = @{ '1200' = 3; '1400' = 3; '1402' = 3; '1405' = 3; '1608' = 3; '1803' = 3; '1804' = 3; '1806' = 3; '2000' = 3; '1A00' = 196608 }
        foreach ($zn in @('3', '4')) { foreach ($zk in $zoneBoth.Keys) { Set-CpxReg "$inetPol\Zones\$zn" $zk $zoneBoth[$zk] -Area 'Zones6' -Quiet } }
        foreach ($zk in $zoneFour.Keys) { Set-CpxReg "$inetPol\Zones\4" $zk $zoneFour[$zk] -Area 'Zones6' -Quiet }

    } catch { Warn "EXT step AM (machine settings) error: $($_.Exception.Message)" }
    try {
        # Windows Security pages that somebody has hidden
        $scK = Open-CpxRegKey 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center' $false
        if ($scK) {
            try { $scNames = @($scK.GetSubKeyNames()) } finally { $scK.Close() }
            foreach ($scn in $scNames) {
                foreach ($scv in @('UILockdown', 'HideSystray', 'DisableNotifications', 'DisableEnhancedNotifications', 'HideRansomwareRecovery', 'HideSecureBoot', 'HideTPMTroubleshooting')) {
                    if ("$(Get-CpxRegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\$scn" $scv)" -eq '1') { Remove-CpxRegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\$scn" $scv 'Restrictions6' }
                }
            }
        }
    } catch { Warn "EXT step AM (machine settings) error: $($_.Exception.Message)" }
    try {
        # System Restore, when a policy or somebody switched it off (it only exists on desktop editions)
        foreach ($srv in @('DisableSR', 'DisableConfig')) {
            if ("$(Get-CpxRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' $srv)" -eq '1') { Remove-CpxRegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' $srv 'Restore6' }
        }
        if (-not $script:CpxIsServer -and (Get-Command Enable-ComputerRestore -ErrorAction SilentlyContinue) -and "$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' 'RPSessionInterval')" -ne '1') {
            try { Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction Stop; Add-CpxChange 'Restore6' "System Restore for $env:SystemDrive" 'off' 'on' } catch {}
        }
    } catch { Warn "EXT step AM (machine settings) error: $($_.Exception.Message)" }
    try {
        # Planted restrictions for the whole computer
        Remove-CpxPlantedLimit 'HKLM:' 'everybody'
    } catch { Warn "EXT step AM (machine settings) error: $($_.Exception.Message)" }

    # AN. Browser extensions: only an ad blocker may stay, unless the README names an extension.
    try {
        $keepExt = $false
        foreach ($kx in @('extension', 'add-on', 'addon', 'LastPass', 'Bitwarden', '1Password', 'Grammarly', 'Honey', 'HTTPS Everywhere', 'Privacy Badger', 'Adblock')) { if (@($script:CpxKeepSw | Where-Object { "$_".IndexOf($kx, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) { $keepExt = $true } }
        if ($c6Agg -and -not $keepExt) {
            foreach ($bx in @(
                @('HKLM:\SOFTWARE\Policies\Google\Chrome', @('cjpalhdlnbpafiamejdnhcphjbkeiagm', 'ddkjiahejlhfcafbddmgiahcphecmpfh')),
                @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', @('odfafepnkmbhccpbejgmiehpchacaeak', 'cimighlppcgcoapaliogpjjdehbnofhn')),
                @('HKLM:\SOFTWARE\Policies\BraveSoftware\Brave', @('cjpalhdlnbpafiamejdnhcphjbkeiagm', 'ddkjiahejlhfcafbddmgiahcphecmpfh'))
            )) {
                Set-CpxReg "$($bx[0])\ExtensionInstallBlocklist" '1' '*' 'String' -Area 'Browser6' -Quiet
                for ($xi = 0; $xi -lt $bx[1].Count; $xi++) { Set-CpxReg "$($bx[0])\ExtensionInstallAllowlist" "$($xi + 1)" $bx[1][$xi] 'String' -Area 'Browser6' -Quiet }
            }
            Add-CpxNote 'Chrome, Edge and Brave only allow the uBlock ad blocker as an extension. To allow another one, delete ExtensionInstallBlocklist under HKLM\SOFTWARE\Policies\<browser>.'
        }
    } catch { Warn "EXT step AN (browser extensions) error: $($_.Exception.Message)" }

    # AO. Every user: planted restrictions, web sites trusted without a reason
    try {
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            Remove-CpxPlantedLimit $root "user $sid"
            foreach ($zmR in @('Domains', 'Ranges')) {
                $zm = "$root\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\$zmR"
                $zk = Open-CpxRegKey $zm $false
                if (-not $zk) { continue }
                try { $zDoms = @($zk.GetSubKeyNames()) } finally { $zk.Close() }
                foreach ($zd in $zDoms) {
                    if ($zd -match '(?i)^(microsoft|windowsupdate|windows|office|live|msn|cyberpatriot|uscyberpatriot)\.(com|org)$' -or (Test-CpxKeepSoftware $zd)) { continue }
                    $trusted = $false; $zText = $zd
                    foreach ($zp in @("$zm\$zd") + @(Get-ChildItem -LiteralPath "$zm\$zd" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.PSPath)" })) {
                        $zpk = Open-CpxRegKey $zp $false
                        if (-not $zpk) { continue }
                        try { foreach ($vn in @($zpk.GetValueNames())) { if ("$($zpk.GetValue($vn))" -in @('1', '2')) { $trusted = $true } elseif ($vn -eq ':Range') { $zText = "$($zpk.GetValue($vn))" } } } finally { $zpk.Close() }
                    }
                    if ($trusted -and -not ($c6Agg -and (Remove-CpxRegKey "$zm\$zd" 'Zones6' "$zText was a trusted site of $sid"))) { Add-CpxTodo "User $sid trusts the web site $zText (Internet Options > Security > Trusted sites)" }
                }
            }
        }
    } catch { Warn "EXT step AO (user restrictions) error: $($_.Exception.Message)" }

    # AP. Registry keys and folders that normal users must not be able to change
    try {
        foreach ($rk in @(
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'what starts at every logon'), @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'what starts at the next logon'),
            @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'the logon process'), @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'which program really starts'),
            @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'the logon and UAC rules'), @('HKLM:\SOFTWARE\Policies', 'the computer policies'),
            @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'the logon security settings'), @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg', 'who may read the registry over the network'),
            @('HKLM:\SYSTEM\CurrentControlSet\Services', 'all services')
        )) { Repair-CpxRegAcl $rk[0] $rk[1] }
        $svRootK = Open-CpxRegKey 'HKLM:\SYSTEM\CurrentControlSet\Services' $false
        if ($svRootK) {
            try { $svNames = @($svRootK.GetSubKeyNames()) } finally { $svRootK.Close() }
            foreach ($sn in $svNames) {
                if ($sn -match '(?i)CCS|CyberPatriot') { continue }
                Repair-CpxRegAcl "HKLM:\SYSTEM\CurrentControlSet\Services\$sn" "the service $sn"
            }
        }
    } catch { Warn "EXT step AP (registry and folder rights) error: $($_.Exception.Message)" }
    try {
        # Windows' own folders: ordinary users only read and start what is in there.
        foreach ($wf in @($env:SystemRoot, (Join-Path $env:SystemRoot 'System32'), (Join-Path $env:SystemRoot 'System32\drivers'), (Join-Path $env:SystemRoot 'System32\drivers\etc'), (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'), (Join-Path $env:SystemRoot 'System32\GroupPolicy'), $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
            if (-not $wf -or -not (Test-Path -LiteralPath $wf)) { continue }
            $ww = @(Get-CpxWeakWriters $wf | Select-Object -Unique)
            if ($ww.Count -eq 0) { continue }
            if ($c6Agg) {
                $inh = if (Test-Path -LiteralPath $wf -PathType Container) { '(OI)(CI)' } else { '' }
                & icacls.exe $wf /inheritance:d 2>&1 | Out-Null
                & icacls.exe $wf /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' '*S-1-5-4' '*S-1-5-7' 2>&1 | Out-Null
                & icacls.exe $wf /grant "*S-1-5-32-545:$inh(RX)" "*S-1-5-32-544:$inh(F)" "*S-1-5-18:$inh(F)" 2>&1 | Out-Null
                if (@(Get-CpxWeakWriters $wf).Count -eq 0) { Add-CpxChange 'ACL6' "Normal users can no longer change $wf" ($ww -join ', ') 'read only'; continue }
            }
            Add-CpxTodo "Normal users can change $wf ($($ww -join ', ')). Take their write rights away in Properties > Security."
        }
    } catch { Warn "EXT step AP (registry and folder rights) error: $($_.Exception.Message)" }

    # AQ. The local policy file once more, now that the values of all packs are known
    try {
        $lp6 = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
        if (Test-Path -LiteralPath $lp6) { Repair-CpxPolFile $lp6 'Local GPO' (Get-CpxExpectMap) }
    } catch { Warn "EXT step AQ (local policy) error: $($_.Exception.Message)" }

    Info 'EXT: pack 6 finished'
}

# ---------------------------------------------------------------------
# 11T. Pack 7
# ---------------------------------------------------------------------
Section "11T. Extension Pack 7 (paused updates, silenced warnings, hidden firewall lists, rarely checked start-up points, saved passwords, IIS limits)"

$script:Cpx7Ran = $false
$script:Cpx7UxKey = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$script:Cpx7Interp = '(?i)(^|[\\"\s])(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|msbuild|installutil)(\.exe)?([\s"]|$)'
$script:Cpx7Tool = '(?i)\\(nc|nc64|ncat|netcat|socat|chisel|ngrok|frpc|frps|psexec|psexec64|psexesvc|paexec|mimikatz|meterpreter|beacon|xmrig|tftpd32|tftpd64|winvnc|tvnserver)\.exe'

function Get-Cpx7SubKeys([string]$Path) {
    $k = Open-CpxRegKey $Path $false
    if (-not $k) { return @() }
    try { return @($k.GetSubKeyNames()) } finally { $k.Close() }
}

function Test-Cpx7Key([string]$Path) {
    $k = Open-CpxRegKey $Path $false
    if (-not $k) { return $false }
    $k.Close()
    return $true
}

function Get-Cpx7ValueNames([string]$Path) {
    $k = Open-CpxRegKey $Path $false
    if (-not $k) { return @() }
    try { return @($k.GetValueNames() | Where-Object { $_ }) } finally { $k.Close() }
}

function Get-Cpx7WideAdmins {
    # Groups that contain everybody and were put into the Administrators group.
    try { $g = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop } catch { return @() }
    $wide = '^(S-1-1-0|S-1-5-11|S-1-5-4|S-1-5-2|S-1-5-7|S-1-5-113|S-1-5-32-545|S-1-5-32-546|S-1-5-21-[\d-]+-(513|514))$'
    return @(Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue | Where-Object { "$($_.SID)" -match $wide })
}

function Invoke-Cpx7Health {
    if (-not $script:Cpx7Ran) { return }
    Check-Health 'EXT Windows Update is not paused' ($null -eq (Get-CpxRegValue $script:Cpx7UxKey 'PauseUpdatesExpiryTime'))
    if (-not $script:CpxIsDC) { Check-Health 'EXT no group with all users is an administrator' (@(Get-Cpx7WideAdmins).Count -eq 0) }
}

& {
    $cpx7Run = (-not [bool](Get-CpxVar 'AuditOnly' $false)) -and (-not [bool](Get-CpxVar 'SelfTest' $false))
    if ($cpx7Run -and -not $script:CpxRan -and -not $script:Cpx6Ran) {
        $cpx7Run = Confirm-Prompt 'Run Extension Pack 7 (paused updates, silenced warnings, firewall lists, start-up points, saved passwords)?' $true
    }
    if (-not $cpx7Run) { return }
    $script:Cpx7Ran = $true
    $c7Agg = [bool]$script:CpxAggressive
    $c7IIS = [bool](Get-CpxVar 'IISRequired' $false) -or (Test-CpxKeep 'W3SVC')
    $c7FTP = [bool](Get-CpxVar 'FTPRequired' $false) -or (Test-CpxKeep 'FTPSVC')
    $c7Ports = @(@(Get-CpxVar 'AllowedPorts' @()) | Where-Object { $_ })
    $c7Auth = @(@(@(Get-CpxVar 'AuthorizedUsers' @()) + @(Get-CpxVar 'AuthorizedAdmins' @())) | Where-Object { $_ } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
    $c7Svc = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $c7Ctl = 'HKLM:\SYSTEM\CurrentControlSet\Control'

    # AR. Windows Update: "Pause updates" in Settings, put off through hidden values
    try {
        foreach ($vn in @(Get-Cpx7ValueNames $script:Cpx7UxKey | Where-Object { $_ -match '^(?i)Pause\w+Time$' })) { Remove-CpxRegValue $script:Cpx7UxKey $vn 'Updates7' }
        $maxP = [int64]0
        if ([int64]::TryParse("$(Get-CpxRegValue $script:Cpx7UxKey 'FlightSettingsMaxPauseDays')", [ref]$maxP) -and $maxP -gt 35) { Remove-CpxRegValue $script:Cpx7UxKey 'FlightSettingsMaxPauseDays' 'Updates7' }
        $upS = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings'
        foreach ($vn in @('PausedFeatureStatus', 'PausedQualityStatus', 'PausedFeatureDate', 'PausedQualityDate')) { if ("$(Get-CpxRegValue $upS $vn)" -notin @('', '0')) { Remove-CpxRegValue $upS $vn 'Updates7' } }
        foreach ($wp in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update')) {
            foreach ($vn in @(Get-Cpx7ValueNames $wp | Where-Object { $_ -match '^(?i)Pause(Feature|Quality)Updates(StartTime|EndTime)?$' })) { Remove-CpxRegValue $wp $vn 'Updates7' }
        }
    } catch { Warn "EXT step AR (paused updates) error: $($_.Exception.Message)" }

    # AS. Warnings that somebody switched off: antivirus, firewall, UAC and update messages
    try {
        foreach ($sck in @('HKLM:\SOFTWARE\Microsoft\Security Center', 'HKLM:\SOFTWARE\Microsoft\Security Center\Svc', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Security Center')) {
            foreach ($vn in @(Get-Cpx7ValueNames $sck | Where-Object { $_ -match '^(?i)(AntiVirus|AntiSpyware|Firewall|Uac|Updates|AutoUpdate|InternetSettings)(Override|DisableNotify)$' })) {
                if ("$(Get-CpxRegValue $sck $vn)" -ne '0') { Set-CpxReg $sck $vn 0 -Area 'Warnings7' }
            }
        }
        $ncOff = { param($root) foreach ($nk in @("$root\Software\Policies\Microsoft\Windows\Explorer")) { if ("$(Get-CpxRegValue $nk 'DisableNotificationCenter')" -eq '1') { Remove-CpxRegValue $nk 'DisableNotificationCenter' 'Warnings7' } } }
        & $ncOff 'HKLM:'
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            & $ncOff $root
            $nsK = "$root\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings"
            if ("$(Get-CpxRegValue $nsK 'NOC_GLOBAL_SETTING_TOASTS_ENABLED')" -eq '0') { Set-CpxReg $nsK 'NOC_GLOBAL_SETTING_TOASTS_ENABLED' 1 -Area 'Warnings7' -NoVerify }
            foreach ($ap in @('Windows.SystemToast.SecurityAndMaintenance', 'Windows.Defender.SecurityCenter')) { if ("$(Get-CpxRegValue "$nsK\$ap" 'Enabled')" -eq '0') { Set-CpxReg "$nsK\$ap" 'Enabled' 1 -Area 'Warnings7' -NoVerify } }
        }
    } catch { Warn "EXT step AS (switched off warnings) error: $($_.Exception.Message)" }

    # AT. Firewall openings that the normal rule list does not show: the old XP lists and rules from a policy
    try {
        $legacy = @(foreach ($pn in @('DomainProfile', 'PublicProfile', 'StandardProfile')) { "$c7Svc\SharedAccess\Parameters\FirewallPolicy\$pn"; "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pn" })
        foreach ($lk in $legacy) {
            foreach ($vn in @(Get-Cpx7ValueNames "$lk\AuthorizedApplications\List")) {
                if ((Test-CpxKeepSoftware "$vn") -or "$(Get-CpxRegValue "$lk\AuthorizedApplications\List" $vn)" -match '(?i):disabled:') { continue }
                if ($c7Agg) { Remove-CpxRegValue "$lk\AuthorizedApplications\List" $vn 'Firewall7' } else { Add-CpxTodo "Old firewall list lets this program through: $vn" }
            }
            foreach ($vn in @(Get-Cpx7ValueNames "$lk\GloballyOpenPorts\List")) {
                $pp = "$vn" -split ':'
                if ($pp.Count -lt 2 -or (Test-AllowedPortFilter -AllowedSpecs $c7Ports -LocalPort $pp[0] -Protocol $pp[1])) { continue }
                if ($c7Agg) { Remove-CpxRegValue "$lk\GloballyOpenPorts\List" $vn 'Firewall7' } else { Add-CpxTodo "Old firewall list opens port $vn" }
            }
        }
        $prK = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'
        foreach ($vn in @(Get-Cpx7ValueNames $prK)) {
            $txt = "$(Get-CpxRegValue $prK $vn)"
            $why = Test-CpxFwRuleText $txt
            if (-not $why) { continue }
            $rn = if ($txt -match '(?i)\|Name=([^|]+)') { $Matches[1] } else { $vn }
            if ($c7Agg) { Remove-CpxRegValue $prK $vn 'Firewall7'; Info "EXT: firewall rule '$rn' came from a policy and was removed ($why)" } else { Add-CpxTodo "Firewall rule '$rn' comes from a policy and looks unsafe ($why)" }
        }
    } catch { Warn "EXT step AT (hidden firewall lists) error: $($_.Exception.Message)" }

    # AU. A few machine-wide switches
    try {
        Set-CpxReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'SafeModeBlockNonAdmins' 1 -Area 'Machine7'
        Set-CpxReg "$c7Ctl\Terminal Server" 'AllowRemoteRPC' 0 -Area 'Machine7'
        if ($script:CpxIsDC) { Set-CpxReg "$c7Svc\Netlogon\Parameters" 'AllowNT4Crypto' 0 -Area 'Machine7' }
        if ($null -ne (Get-CpxRegValue "$c7Svc\DNS" 'Start')) { Set-CpxReg "$c7Svc\DNS\Parameters" 'EventLogLevel' 4 -Area 'Machine7' }
        $alt = "$(Get-CpxRegValue "$c7Ctl\SafeBoot" 'AlternateShell')"
        if ($alt -and $alt -ine 'cmd.exe') { Set-CpxReg "$c7Ctl\SafeBoot" 'AlternateShell' 'cmd.exe' 'String' -Area 'Persistence7' }
        # Who may create services
        $scm = (@(& sc.exe sdshow scmanager 2>$null) -join '').Trim()
        $scmR = Repair-CpxServiceSddl $scm
        if (@($scmR.Removed).Count -gt 0) {
            Set-Content -LiteralPath (Join-Path $script:CpxBackupDir 'scmanager-sddl.txt') -Value $scm -Encoding ASCII -ErrorAction SilentlyContinue
            if ($c7Agg) { & sc.exe sdset scmanager "$($scmR.Sddl)" 2>&1 | Out-Null }
            if ($c7Agg -and $LASTEXITCODE -eq 0) { Add-CpxChange 'Persistence7' "Normal users can no longer create services ($(@($scmR.Removed) -join ', '))" $scm $scmR.Sddl } else { Add-CpxTodo "Normal users may create services (sc sdshow scmanager): $(@($scmR.Removed) -join ', ')" }
        }
    } catch { Warn "EXT step AU (machine switches) error: $($_.Exception.Message)" }

    # AV. Start-up points that are easy to miss
    try {
        # The Startup folder can be moved to another place
        $sfWant = @{ 'Startup' = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; 'Common Startup' = '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup' }
        $sfFix = {
            param($root, $name, $who)
            $sk = "$root\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            $cur = "$(Get-CpxRegValue $sk $name)"
            if (-not $cur -or $cur -match '(?i)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$') { return }
            if ($c7Agg) { Set-CpxReg $sk $name $sfWant[$name] 'ExpandString' -Area 'Persistence7' -NoVerify; Add-CpxTodo "The Startup folder of $who pointed to $cur. It is back in its normal place, look at what is in the old folder." }
            else { Add-CpxTodo "The Startup folder of $who is moved to $cur" }
        }
        & $sfFix 'HKLM:' 'Common Startup' 'all users'
        Invoke-UserHives -IncludeDefault -Action {
            param($root, $sid)
            & $sfFix $root 'Startup' $sid
            if (Test-Cpx7Key "$root\Software\Microsoft\Office test\Special\Perf") { [void](Remove-CpxRegKey "$root\Software\Microsoft\Office test" 'Persistence7' "Office of $sid loaded a planted file") }
        }
        if (Test-Cpx7Key 'HKLM:\SOFTWARE\Microsoft\Office test\Special\Perf') { [void](Remove-CpxRegKey 'HKLM:\SOFTWARE\Microsoft\Office test' 'Persistence7' 'Office loaded a planted file') }
    } catch { Warn "EXT step AV (start-up points) error: $($_.Exception.Message)" }
    try {
        # Files that the log-on service of a domain controller loads
        foreach ($lv in @('LsaDbExtPt', 'DirectoryServiceExtPt')) { Resolve-CpxBadModule 'The log-on service (lsass)' "$(Get-CpxRegValue "$c7Svc\NTDS" $lv)" "$c7Svc\NTDS" $lv -Area 'Persistence7' }
    } catch { Warn "EXT step AV (start-up points) error: $($_.Exception.Message)" }
    try {
        # Programs that Windows starts when another program crashes or hangs
        foreach ($dk in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug')) {
            $dv = "$(Get-CpxRegValue $dk 'Debugger')"
            if (-not $dv -or $dv -match '(?i)(vsjitdebugger|drwtsn32|WerFault|windbg|ntsd)\.exe') { continue }
            if ($dv -match $script:Cpx7Interp -or $dv -match $script:Cpx7Tool) { Remove-CpxRegValue $dk 'Debugger' 'Persistence7' } else { Resolve-CpxBadModule 'The crash handler' $dv $dk 'Debugger' -Area 'Persistence7' }
        }
        $hgK = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'
        foreach ($vn in @('Debugger', 'ReflectDebugger')) { $dv = "$(Get-CpxRegValue $hgK $vn)"; if ($dv) { if ($c7Agg) { Remove-CpxRegValue $hgK $vn 'Persistence7' } else { Add-CpxTodo "A program starts when another one hangs: $dv" } } }
        # Installer leftovers: programs that run once at the next log-on
        foreach ($rx in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx')) {
            foreach ($sub in @(Get-Cpx7SubKeys $rx)) {
                foreach ($vn in @(Get-Cpx7ValueNames "$rx\$sub")) {
                    $rv = "$(Get-CpxRegValue "$rx\$sub" $vn)"
                    if (Test-CpxKeepSoftware $rv) { continue }
                    if ($c7Agg -and ($rv -match $script:Cpx7Interp -or $rv -match $script:Cpx7Tool -or $rv -match $script:CpxBadPathRx)) { Remove-CpxRegValue "$rx\$sub" $vn 'Persistence7' } else { Add-CpxTodo "Runs at the next log-on (RunOnceEx): $rv" }
                }
            }
        }
    } catch { Warn "EXT step AV (start-up points) error: $($_.Exception.Message)" }
    try {
        # Services: a program that starts when the service crashes, and helper programs (nssm, srvany) that hide the real one
        foreach ($sn in @(Get-Cpx7SubKeys $c7Svc)) {
            if ($sn -match '(?i)CCS|CyberPatriot' -or (Test-CpxKeep $sn)) { continue }
            $fc = "$(Get-CpxRegValue "$c7Svc\$sn" 'FailureCommand')"
            if ($fc -and -not (Test-CpxKeepSoftware "$sn $fc")) {
                if ($c7Agg -and ($fc -match $script:Cpx7Interp -or $fc -match $script:Cpx7Tool -or $fc -match $script:CpxBadPathRx)) { Remove-CpxRegValue "$c7Svc\$sn" 'FailureCommand' 'Persistence7' } else { Add-CpxTodo "When the service $sn fails, this starts: $fc" }
            }
            if ("$(Get-CpxRegValue "$c7Svc\$sn" 'ImagePath')" -notmatch '(?i)(nssm|srvany|srvany-ng|winsw|shawl)[^\\]*\.exe') { continue }
            $ha = "$(Get-CpxRegValue "$c7Svc\$sn\Parameters" 'Application') $(Get-CpxRegValue "$c7Svc\$sn\Parameters" 'AppParameters')".Trim()
            if (-not $ha -or (Test-CpxKeepSoftware "$sn $ha")) { continue }
            if ($c7Agg -and ($ha -match $script:Cpx7Tool -or $ha -match $script:CpxBadPathRx -or $ha -match '(?i)(powershell|pwsh)(\.exe)?.*\s-(e|en|enc|encodedcommand|w\w*\s+hidden)\b')) {
                Disable-CpxService $sn "it runs $ha through a helper program"
                if ("$(Get-CpxRegValue "$c7Svc\$sn" 'Start')" -eq '4') { Add-CpxTodo "The service $sn ran $ha. It is switched off, delete the program if the README does not need it." } else { Add-CpxTodo "The service $sn runs $ha. Switch it off in services.msc if the README does not need it." }
            } else { Add-CpxNote "The service $sn runs this program through a helper: $ha" }
        }
    } catch { Warn "EXT step AV (services) error: $($_.Exception.Message)" }

    # AW. Passwords that programs keep on disk or in the registry
    try {
        Invoke-UserHives -Action {
            param($root, $sid)
            foreach ($pg in @(@('Software\Martin Prikryl\WinSCP 2\Sessions', 'Password', 'WinSCP'), @('Software\SimonTatham\PuTTY\Sessions', 'ProxyPassword', 'PuTTY'))) {
                foreach ($sess in @(Get-Cpx7SubKeys "$root\$($pg[0])")) {
                    if ("$(Get-CpxRegValue "$root\$($pg[0])\$sess" $pg[1])") {
                        $gone = $false
                        if ($c7Agg) {
                            # Not through Remove-CpxRegValue: that would write the password into the change log.
                            $wk = Open-CpxRegKey "$root\$($pg[0])\$sess" $true
                            if ($wk) { try { $wk.DeleteValue($pg[1], $false); $gone = $true } catch {} finally { $wk.Close() } }
                        }
                        if ($gone) { Add-CpxChange 'SavedPasswords7' "$($pg[2]) of $sid no longer keeps the password of the connection $sess" 'saved' 'removed' } else { Add-CpxTodo "$($pg[2]) of $sid keeps the password of the connection $sess" }
                    }
                }
            }
        }
        foreach ($ud in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($sub in @('Desktop', 'Documents', 'Downloads')) {
                foreach ($rf in @(Get-ChildItem -LiteralPath (Join-Path $ud.FullName $sub) -Filter '*.rdp' -File -Force -ErrorAction SilentlyContinue)) {
                    $ri = Read-CpxText $rf.FullName
                    if ($ri.Text -notmatch '(?im)^password 51:b:\w') { continue }
                    if ($c7Agg -and (Backup-CpxFile $rf.FullName 'rdpfile')) {
                        Write-CpxText $rf.FullName $ri ($ri.Text -replace '(?im)^password 51:b:.*(\r?\n|$)', '')
                        Add-CpxChange 'SavedPasswords7' "Took the saved password out of $($rf.FullName)" 'present' 'removed'
                    } else { Add-CpxTodo "Remote desktop file with a saved password: $($rf.FullName)" }
                }
            }
            foreach ($ini in @('AppData\Roaming\WinSCP.ini', 'AppData\Local\Programs\WinSCP\WinSCP.ini')) {
                $ip = Join-Path $ud.FullName $ini
                if ((Test-Path -LiteralPath $ip) -and (Select-String -LiteralPath $ip -Pattern '^Password=\S' -Quiet -ErrorAction SilentlyContinue)) { Add-CpxTodo "WinSCP keeps passwords in $ip. Delete the saved connections." }
            }
        }
    } catch { Warn "EXT step AW (saved passwords) error: $($_.Exception.Message)" }

    # AX. Accounts: everybody as administrator, README users that have run out, passwords stored on read-only domain controllers
    if (-not $script:CpxIsDC) {
        try {
            foreach ($wa in @(Get-Cpx7WideAdmins)) {
                if (-not $c7Agg) { Add-CpxTodo "The group '$($wa.Name)' is inside the Administrators group: everybody is an administrator."; continue }
                $ag = (Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop).Name
                # Somebody has to stay administrator by name, or nobody could undo anything.
                $byName = @(Get-LocalGroupMember -Group $ag -ErrorAction SilentlyContinue | Where-Object { "$($_.ObjectClass)" -eq 'User' })
                if ($byName.Count -eq 0) { Add-LocalGroupMember -Group $ag -Member "$env:USERNAME" -ErrorAction SilentlyContinue }
                Remove-LocalGroupMember -Group $ag -Member $wa -ErrorAction SilentlyContinue
                if (@(Get-Cpx7WideAdmins | Where-Object { "$($_.SID)" -eq "$($wa.SID)" }).Count -eq 0) { Add-CpxChange 'Accounts7' "Took the group '$($wa.Name)' out of the Administrators" 'member' 'removed' } else { Add-CpxTodo "Take the group '$($wa.Name)' out of the Administrators group by hand." }
            }
            foreach ($lu in @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $c7Auth })) {
                if ($lu.PSObject.Properties['AccountExpires'] -and $lu.AccountExpires -and $lu.AccountExpires -lt (Get-Date)) {
                    try { Set-LocalUser -Name $lu.Name -AccountNeverExpires -ErrorAction Stop; Add-CpxChange 'Accounts7' "The README account '$($lu.Name)' had run out and works again" "$($lu.AccountExpires)" 'never' } catch {}
                }
            }
        } catch { Warn "EXT step AX (accounts) error: $($_.Exception.Message)" }
    } else {
        try {
            $domSid = "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)"
            foreach ($m in @(Get-ADGroupMember -Identity "$domSid-571" -ErrorAction SilentlyContinue)) {
                if (-not $c7Agg) { Add-CpxTodo "Read-only domain controllers may store the password of '$($m.SamAccountName)'"; continue }
                try { Remove-ADGroupMember -Identity "$domSid-571" -Members $m.SamAccountName -Confirm:$false -ErrorAction Stop; Add-CpxChange 'Accounts7' "Took '$($m.SamAccountName)' out of 'Allowed RODC Password Replication Group'" 'member' 'removed' } catch { Add-CpxTodo "Take '$($m.SamAccountName)' out of the group 'Allowed RODC Password Replication Group'" }
            }
            $den = @(Get-ADGroupMember -Identity "$domSid-572" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SID)" })
            if ($den.Count -gt 0 -and $den -notcontains "$domSid-512") { try { Add-ADGroupMember -Identity "$domSid-572" -Members "$domSid-512" -ErrorAction Stop; Add-CpxChange 'Accounts7' "Domain Admins are back in 'Denied RODC Password Replication Group'" 'missing' 'member' } catch {} }
            foreach ($an in $c7Auth) {
                $au = $null
                try { $au = Get-ADUser -Identity $an -Properties AccountExpirationDate -ErrorAction Stop } catch { continue }
                $axd = Get-CpxProp $au 'AccountExpirationDate'
                if ($axd -and $axd -lt (Get-Date)) { try { Clear-ADAccountExpiration -Identity $an -ErrorAction Stop; Add-CpxChange 'Accounts7' "The README account '$an' had run out and works again" "$axd" 'never' } catch {} }
            }
        } catch { Warn "EXT step AX (domain accounts) error: $($_.Exception.Message)" }
    }

    # AY. IIS: slow down attackers, force HTTPS for browsers that used it once, no writing through handlers
    try {
        $appcmd = Join-Path $script:CpxSys32 'inetsrv\appcmd.exe'
        if (($c7IIS -or $c7FTP) -and (Test-Path -LiteralPath $appcmd)) {
            $sets = @()
            if ($c7IIS) {
                $https = (@(& $appcmd list site 2>$null) -join ' ') -match '(?i)https/'
                if ($https) {
                    $sets += , @('/section:system.applicationHost/sites', '/siteDefaults.hsts.enabled:true', '/commit:apphost')
                    $sets += , @('/section:system.applicationHost/sites', '/siteDefaults.hsts.max-age:31536000', '/commit:apphost')
                    $sets += , @('/section:system.web/authentication', '/forms.requireSSL:true', '/commit:webroot')
                }
                $sets += , @('/section:system.web/authentication', '/forms.protection:All', '/commit:webroot')
                if ("$(Get-CpxRegValue 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' 'IPSecurity')" -eq '1') {
                    $sets += , @('/section:system.webServer/security/dynamicIpSecurity', '/denyByConcurrentRequests.enabled:true', '/commit:apphost')
                    $sets += , @('/section:system.webServer/security/dynamicIpSecurity', '/denyByConcurrentRequests.maxConcurrentRequests:60', '/commit:apphost')
                    $sets += , @('/section:system.webServer/security/dynamicIpSecurity', '/denyByRequestRate.enabled:true', '/commit:apphost')
                    $sets += , @('/section:system.webServer/security/dynamicIpSecurity', '/denyByRequestRate.maxRequests:200', '/commit:apphost')
                    $sets += , @('/section:system.webServer/security/dynamicIpSecurity', '/denyByRequestRate.requestIntervalInMilliseconds:1000', '/commit:apphost')
                }
                $hp = @(& $appcmd list config /section:system.webServer/handlers 2>$null) -join ' '
                if ($hp -match '(?i)<handlers[^>]*accessPolicy="([^"]*)"') {
                    $ap = @($Matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    $apNew = @($ap | Where-Object { $_ -notin @('Write', 'Source') })
                    if ($apNew.Count -gt 0 -and $apNew.Count -ne $ap.Count) { $sets += , @('/section:system.webServer/handlers', "/accessPolicy:$($apNew -join ',')", '/commit:apphost') }
                }
            }
            if ($c7FTP) {
                $sets += , @('/section:system.ftpServer/security/authentication', '/denyByFailure.enabled:true', '/commit:apphost')
                $sets += , @('/section:system.ftpServer/security/authentication', '/denyByFailure.maxFailure:4', '/commit:apphost')
                $sets += , @('/section:system.applicationHost/sites', '/siteDefaults.ftpServer.logFile.enabled:true', '/commit:apphost')
            }
            foreach ($ca in $sets) {
                & $appcmd set config $ca[0] $ca[1] $ca[2] 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { Add-CpxChange 'IIS7' "IIS $($ca[0] -replace '^/section:', '') $($ca[1])" '' 'applied' -Quiet }
            }
        }
    } catch { Warn "EXT step AY (IIS) error: $($_.Exception.Message)" }

    # AZ. The network programs that every connection goes through: report only, removing one can cut the network off
    try {
        $lsp = @()
        $catK = "$c7Svc\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64"
        foreach ($ce in @(Get-Cpx7SubKeys $catK)) {
            $raw = Get-CpxRegValue "$catK\$ce" 'PackedCatalogItem'
            if ($raw -isnot [byte[]] -or $raw.Length -lt 260) { continue }
            $lp = ([Text.Encoding]::ASCII.GetString($raw, 0, 260) -split "`0")[0]
            if ($lp -and ([Environment]::ExpandEnvironmentVariables($lp) -match $script:CpxBadPathRx -or -not (Test-CpxModuleOk $lp))) { $lsp += $lp }
        }
        Add-CpxTodoList 'All network traffic goes through an unsigned file. Take a snapshot, then run: netsh winsock reset' $lsp
    } catch { Warn "EXT step AZ (network programs) error: $($_.Exception.Message)" }

    Info 'EXT: pack 7 finished'
}
if ($script:Cpx2Ran -or $script:Cpx6Ran -or $script:Cpx7Ran) { Update-CpxChecklist }

# ---------------------------------------------------------------------
# 12. FINAL DEFENDER SCAN, GPO REFRESH & RESIDUAL CLEANUP
# ---------------------------------------------------------------------
Section "12. Final Defender Quick Scan, Policy Refresh & Residual Cleanup"

if (Confirm-Prompt "Run final Defender quick scan, Group Policy refresh, and residual process check?") {
    if ($IsDomainController -or (Get-Command gpupdate.exe -ErrorAction SilentlyContinue)) {
        try {
            Start-Process gpupdate.exe -ArgumentList '/force' -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue
            Info 'Refreshed local/domain Group Policy via gpupdate /force'
        } catch {}
    }

    if (-not $SkipDefenderScan -and (Get-Command Update-MpSignature -ErrorAction SilentlyContinue) -and (Confirm-Prompt "Update Defender signatures and start a detached background quick scan?")) {
        $sigJob = Start-Job -ScriptBlock { Update-MpSignature -ErrorAction SilentlyContinue }
        if (Wait-Job $sigJob -Timeout 120) { Info 'Defender signature update finished (or was already current)' }
        else { Warn 'Defender signature update is still running after 120 seconds; continuing' }
        Remove-Job $sigJob -Force -ErrorAction SilentlyContinue
        try {
            if ($script:CpLowMemory) { throw 'left out because this VM has little memory, run it when the updates are done' }
            Start-Process -FilePath powershell.exe -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-Command','Start-MpScan -ScanType QuickScan') -WindowStyle Hidden -ErrorAction Stop | Out-Null
            Info 'Started a detached Defender quick scan'
        } catch { Warn "Could not start the Defender scan: $($_.Exception.Message)" }
    }

    # Final safety sweep for prohibited processes
    $badProcs = @('ccleaner','teamviewer','anydesk','tftpd32','tftpd64','mimikatz','hashcat','cain','abel','aisleriot','nc','ncat','netcat','wireshark','nmap')
    foreach ($proc in Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $badProcs }) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Info "Killed residual prohibited process $($proc.Name)"
    }
}

# ---------------------------------------------------------------------
# 12B. POST-POLICY SECURITY STATE REASSERTION
# ---------------------------------------------------------------------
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

    # Remove common policy switches that explicitly turn Defender protection off,
    # then reassert supported engine settings without touching CCS exclusions.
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
            EnableNetworkProtection='Enabled'; MAPSReporting='Advanced'; SubmitSamplesConsent=1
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

# 13. AUTOMATIC HEALTH CHECK
# ---------------------------------------------------------------------
Section "13. Automatic Health Check"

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

if ($TimeZone) {
    Check-Health "System Time Zone is $TimeZone" ((Get-TimeZone).Id -eq $TimeZone)
} else {
    Write-Host "  [ INFO ] Current time zone: $((Get-TimeZone).Id) (unchanged)" -ForegroundColor Cyan
    $sCount++
}

if ($RDPRequired) {
    Check-Health "RDP Listening Port 3389" ((Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue) -ne $null)
} else {
    Write-Host "  [ SKIP ] RDP Port Check Skipped (RDP Disabled)" -ForegroundColor Yellow; $sCount++
}

if ($IISRequired) {
    Check-Health "Web Server (IIS) Service Running" ((Get-Service W3SVC -ErrorAction SilentlyContinue).Status -eq 'Running')
    Check-Health "Web Server (IIS) Listening Port 80" ((Get-NetTCPConnection -LocalPort 80 -State Listen -ErrorAction SilentlyContinue) -ne $null)
}

if ($SMBSharingRequired -and $RequiredShares.Count -gt 0) {
    foreach ($requiredShare in $RequiredShares) {
        $shareCheck = Get-SmbShare -Name $requiredShare -ErrorAction SilentlyContinue
        Check-Health "Required SMB share '$requiredShare' exists" ($shareCheck -ne $null)
    }
}

if ($IsDomainController) {
    Check-Health "DNS Server Listening Port 53" ((Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue) -ne $null)
}

$remainingNetcat = @(Get-ChildItem -Path @("$env:SystemDrive\Users","$env:ProgramData","$env:SystemDrive\Temp","$env:SystemRoot\Temp") -Recurse -Force -File -Include 'nc.exe','ncat.exe','netcat.exe','nc64.exe' -ErrorAction Ignore 2>$null | Where-Object { $_.FullName -notmatch '\\Windows\\WinSxS' })
Check-Health "No Netcat backdoor binaries found" ($remainingNetcat.Count -eq 0)

# Supplemental health checks for the items added by the megascript.
if (-not $IsDomainController) {
    $guestCheck = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
    Check-Health "Built-in Guest account disabled" ($guestCheck -and -not $guestCheck.Enabled)

    $defaultAcctCheck = Get-LocalUser -Name 'DefaultAccount' -ErrorAction SilentlyContinue
    Check-Health "Built-in DefaultAccount disabled" ((-not $defaultAcctCheck) -or (-not $defaultAcctCheck.Enabled))

    if ($DisableBuiltinAdmin) {
        $adminCheck = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
        Check-Health "Built-in Administrator disabled" ((-not $adminCheck) -or (-not $adminCheck.Enabled))
    } else {
        Write-Host "  [ SKIP ] Built-in Administrator check skipped by request" -ForegroundColor Yellow
        $sCount++
    }
}

$enableLua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction SilentlyContinue).EnableLUA
$uacAdminPrompt = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'ConsentPromptBehaviorAdmin' -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
$uacSecureDesktop = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'PromptOnSecureDesktop' -ErrorAction SilentlyContinue).PromptOnSecureDesktop
Check-Health "User Account Control (UAC) enabled at maximum security" ($enableLua -eq 1 -and $uacAdminPrompt -eq 2 -and $uacSecureDesktop -eq 1)

$fwProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
Check-Health "All Firewall profiles enabled with logging" (($fwProfiles | Where-Object { $_.Enabled }).Count -eq 3 -and ($fwProfiles | Where-Object { $_.LogBlocked }).Count -eq 3)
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

$noLm = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'NoLMHash' -ErrorAction SilentlyContinue).NoLMHash
$wdigest = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -ErrorAction SilentlyContinue).UseLogonCredential
$runAsPpl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL' -ErrorAction SilentlyContinue).RunAsPPL
$alwaysElev = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name 'AlwaysInstallElevated' -ErrorAction SilentlyContinue).AlwaysInstallElevated
$psLog = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue).EnableScriptBlockLogging
$secLogMax = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -Name 'MaxSize' -ErrorAction SilentlyContinue).MaxSize
Check-Health "LSA NoLMHash, WDigest=0, RunAsPPL=1, AlwaysInstallElevated=0" ($noLm -eq 1 -and $wdigest -eq 0 -and $runAsPpl -eq 1 -and $alwaysElev -eq 0)
Check-Health "PowerShell ScriptBlockLogging & Security EventLog >= 192MB" ($psLog -eq 1 -and $secLogMax -ge 196608)
$safeDll = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'SafeDllSearchMode' -ErrorAction SilentlyContinue).SafeDllSearchMode
$msdtOff = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnostics' -Name 'EnableDiagnostics' -ErrorAction SilentlyContinue).EnableDiagnostics
$tls10Off = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled
$legalCap = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'LegalNoticeCaption' -ErrorAction SilentlyContinue).LegalNoticeCaption
Check-Health "SafeDllSearchMode, MSDT off, LegalNotice & TLS 1.0 disabled" ($safeDll -eq 1 -and $msdtOff -eq 0 -and $tls10Off -eq 0 -and -not [string]::IsNullOrWhiteSpace($legalCap))

if ('Spooler' -notin $KeepServices) {
    $spoolerSvc = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    Check-Health "Print Spooler disabled (not in KeepServices)" ((-not $spoolerSvc) -or $spoolerSvc.StartType -eq 'Disabled')
}

$smb1Setting = $null
try { $smb1Setting = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
if ($null -ne $smb1Setting) {
    Check-Health "SMB1 protocol disabled" (-not $smb1Setting)
} else {
    $smb1Reg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction SilentlyContinue).SMB1
    Check-Health "SMB1 protocol disabled (registry)" ($smb1Reg -eq 0)
}

$denyRdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue).fDenyTSConnections
if ($RDPRequired) {
    $nlaCheck = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -ErrorAction SilentlyContinue).UserAuthentication
    Check-Health "RDP enabled with Network Level Authentication" ($denyRdp -eq 0 -and $nlaCheck -eq 1)
} else {
    Check-Health "RDP disabled" ($denyRdp -eq 1)
}

$netAccounts = (net accounts 2>&1 | Out-String)
if ($netAccounts -match 'Minimum password length:\s+(\d+)') { Check-Health "Minimum password length >= $MinLen" ([int]$Matches[1] -ge $MinLen) } else { Write-Host "  [ SKIP ] Minimum password length check (could not parse net accounts)" -ForegroundColor Yellow; $sCount++ }
if ($netAccounts -match 'Maximum password age \(days\):\s+(\d+)') { Check-Health "Maximum password age <= $MaxAge" ([int]$Matches[1] -le $MaxAge) } else { Write-Host "  [ SKIP ] Maximum password age check (could not parse net accounts)" -ForegroundColor Yellow; $sCount++ }
if ($netAccounts -match 'Lockout threshold:\s+(\d+)') { Check-Health "Account lockout threshold configured (1..50)" ([int]$Matches[1] -ge 1 -and [int]$Matches[1] -le 50) } else { Write-Host "  [ SKIP ] Lockout threshold check (could not parse net accounts)" -ForegroundColor Yellow; $sCount++ }

$auditCheck = (& auditpol /get /subcategory:'Credential Validation' 2>&1 | Out-String)
Check-Health "Credential Validation auditing configured" ($auditCheck -match 'Success and Failure|Success|Failure')

$remoteReg = Get-Service -Name RemoteRegistry -ErrorAction SilentlyContinue
Check-Health "Remote Registry disabled" ((-not $remoteReg) -or $remoteReg.StartType -eq 'Disabled')

if ($ShareListProvided) {
    $allowedShares = @('IPC$') + $RequiredShares
    if (-not $RemoveAdminShares) { $allowedShares += @('ADMIN$','C$') }
    if ($IsDomainController) { $allowedShares += @('SYSVOL','NETLOGON') }
    $badShares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $allowedShares })
    Check-Health "Only authorized SMB shares remain" ($badShares.Count -eq 0)
} else {
    Write-Host "  [ SKIP ] SMB share authorization check (no required shares supplied)" -ForegroundColor Yellow
    $sCount++
}

if ($DisableIPv6 -and -not $IsDomainController) {
    $v6 = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name 'DisabledComponents' -ErrorAction SilentlyContinue).DisabledComponents
    Check-Health "IPv6 disabled" ($v6 -eq 255)
} else {
    Write-Host "  [ SKIP ] IPv6 disable check (kept enabled or Domain Controller)" -ForegroundColor Yellow
    $sCount++
}

$wuauserv = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
Check-Health "Windows Update service available" ($wuauserv -and $wuauserv.StartType -ne 'Disabled')

if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    Check-Health "Defender real-time protection enabled" ($mpStatus -and $mpStatus.RealTimeProtectionEnabled)
}

if ($ListsProvided) {
    foreach ($a in $AuthorizedAdmins) {
        if ($IsDomainController) {
            if (-not $adModuleAvailable) {
                Write-Host "  [ SKIP ] Cannot verify Domain Admin '$a' without the ActiveDirectory module" -ForegroundColor Yellow
                $sCount++
                continue
            }
            $inAdmin = Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $a }
            Check-Health "Domain Admin account $a in Domain Admins group" ($inAdmin -ne $null)
        } else {
            $inAdmin = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Name).Split('\')[-1] -eq $a }
            Check-Health "Admin account $a in Administrators group" ($inAdmin -ne $null)
        }
    }
} else {
    Write-Host "  [ SKIP ] Authorized admin membership check (no account lists supplied)" -ForegroundColor Yellow
    $sCount++
}

# Read-back verification against live OS state
Write-Host "`n  -- v2 read-back verification --" -ForegroundColor Cyan

if (-not $IsDomainController) {
    $chkInf = Join-Path $env:TEMP 'cp-verify.inf'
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
        Check-Health "Lockout counter reset >= 30 min (secedit)" ([int]$pol['ResetLockoutCount'] -ge 30)
        $legacyNotBoth = @(@('AuditSystemEvents','AuditLogonEvents','AuditObjectAccess','AuditPrivilegeUse','AuditPolicyChange','AuditAccountManage','AuditProcessTracking','AuditAccountLogon') | Where-Object { $pol[$_] -ne '3' })
        Check-Health "Legacy audit categories all Success+Failure (secedit)" ($legacyNotBoth.Count -eq 0)
        Check-Health "Debug programs right = Administrators only" ($pol['SeDebugPrivilege'] -eq '*S-1-5-32-544')
        Check-Health "Act as part of the OS right = no one" (-not $pol['SeTcbPrivilege'])
        Remove-Item $chkInf -Force -ErrorAction SilentlyContinue
    } else { Write-Host "  [ SKIP ] secedit export failed; policy read-back skipped" -ForegroundColor Yellow; $sCount++ }
} else {
    Show-Tick "gpupdate: letting the Default Domain Policy re-apply, then re-reading the domain password policy ..."
    & gpupdate.exe /target:computer /force /wait:90 2>&1 | Out-Null
    Clear-Tick
    try {
        $dp = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
        Check-Health "Domain password policy: length >= $MinLen, complexity on, history >= 24" ($dp.MinPasswordLength -ge $MinLen -and $dp.ComplexityEnabled -and $dp.PasswordHistoryCount -ge 24)
        Check-Health "Domain lockout threshold 1-$Lockout" ($dp.LockoutThreshold -ge 1 -and $dp.LockoutThreshold -le $Lockout)
        Check-Health "Domain reversible encryption off" (-not $dp.ReversibleEncryptionEnabled)
        if ($script:fCount -gt 0) { Warn "If a domain policy check failed, Default Domain Policy GPO is overriding it; edit it in gpmc.msc." }
    } catch { Write-Host "  [ SKIP ] Domain policy read-back failed: $($_.Exception.Message)" -ForegroundColor Yellow; $sCount++ }
}

$auditRows = @(& auditpol.exe /get /category:* /r 2>&1 | ConvertFrom-Csv -ErrorAction SilentlyContinue)
if ($auditRows.Count -gt 0 -and ($auditRows[0].PSObject.Properties.Name -contains 'Inclusion Setting')) {
    $notBoth = @($auditRows | Where-Object { $_.'Inclusion Setting' -ne 'Success and Failure' } | ForEach-Object { $_.Subcategory })
    Check-Health "Every advanced audit subcategory is Success and Failure" ($notBoth.Count -eq 0)
    if ($notBoth.Count -gt 0) { Warn ("Not Success+Failure: " + ($notBoth -join ', ')) }
}

$regChecks = @(
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'LimitBlankPasswordUse'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'restrictanonymous'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'restrictanonymoussam'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'everyoneincludesanonymous'; V = 0 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'NoLMHash'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'LmCompatibilityLevel'; V = 5 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; N = 'SCENoApplyLegacyAuditPolicy'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'EnableLUA'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ConsentPromptBehaviorAdmin'; V = 2 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ConsentPromptBehaviorUser'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'PromptOnSecureDesktop'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'DontDisplayLastUserName'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'DisableCAD'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'ShutdownWithoutLogon'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'NoConnectedUser'; V = 3 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'LocalAccountTokenFilterPolicy'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI'; N = 'DisablePasswordReveal'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'RequireSecuritySignature'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'RestrictNullSessAccess'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N = 'AutoDisconnect'; V = 15 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N = 'RequireSecuritySignature'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N = 'EnablePlainTextPassword'; V = 0 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; N = 'ProtectionMode'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'; N = 'ClearPageFileAtShutdown'; V = 1 },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; N = 'UseLogonCredential'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N = 'NoDriveTypeAutoRun'; V = 255 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; N = 'EnableSmartScreen'; V = 1 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; N = 'ShellSmartScreenLevel'; V = 'Warn' },
    @{ P = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; N = 'fAllowToGetHelp'; V = 0 },
    @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; N = 'fAllowToGetHelp'; V = 0 }
)
foreach ($rc in $regChecks) {
    $rv = $null
    try { $rv = (Get-ItemProperty -Path $rc.P -Name $rc.N -ErrorAction Stop).($rc.N) } catch {}
    Check-Health ("{0}\{1} = {2}" -f ($rc.P -replace '^HKLM:\\', ''), $rc.N, $rc.V) ("$rv" -eq "$($rc.V)")
}

foreach ($svcName in 'SNMP', 'SNMPTRAP', 'upnphost', 'SSDPSRV', 'TlntSvr') {
    if ($svcName -in $KeepServices -or ($svcName -eq 'SNMPTRAP' -and 'SNMP' -in $KeepServices)) { continue }
    $sv = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($sv) { Check-Health "Service $svcName is Disabled" ("$($sv.StartType)" -eq 'Disabled') }
}
if (-not $IISRequired) { $sv = Get-Service -Name W3SVC -ErrorAction SilentlyContinue; if ($sv) { Check-Health "IIS (W3SVC) is Disabled" ("$($sv.StartType)" -eq 'Disabled') } }
if (-not $FTPRequired) { $sv = Get-Service -Name FTPSVC -ErrorAction SilentlyContinue; if ($sv) { Check-Health "FTP (FTPSVC) is Disabled" ("$($sv.StartType)" -eq 'Disabled') } }
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    $mpv = Get-MpPreference -ErrorAction SilentlyContinue
    $oddEx = @(@($mpv.ExclusionPath) + @($mpv.ExclusionProcess) + @($mpv.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch '(?i)CyberPatriot|\\CCS|ccs' })
    Check-Health "No unexplained Defender exclusions" ($oddEx.Count -eq 0)
    if ($oddEx.Count -gt 0) { Warn ("Remaining Defender exclusions: " + ($oddEx -join '; ')) }
}

if ($ListsProvided -and -not $IsDomainController) {
    $extraAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_.Name).Split('\')[-1] } | Where-Object { $_ -and $_ -notin $AuthorizedAdmins -and $_ -notin $builtin -and $_ -ne $current -and $_ -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|Domain Admins|Enterprise Admins)$' })
    Check-Health "No unauthorized local administrators remain" ($extraAdmins.Count -eq 0)
    if ($extraAdmins.Count -gt 0) { Warn ("Still administrators: " + ($extraAdmins -join ', ')) }
    $extraUsers = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $_.Name -notin $AuthorizedUsers -and $_.Name -notin $AuthorizedAdmins -and $_.Name -notin $builtin -and $_.Name -ne $current })
    $keptUsers = @($extraUsers | Where-Object { $_.Name -in $protectedAccounts })
    $extraUsers = @($extraUsers | Where-Object { $_.Name -notin $protectedAccounts })
    if ($keptUsers.Count -gt 0) { Warn ("Not in the README lists, but kept because a Windows service or automatic sign-in uses them: " + (($keptUsers | ForEach-Object { $_.Name }) -join ', ') + ". Check the README; if they are not allowed, change the service first, then delete them.") }
    Check-Health "No unauthorized enabled local users remain" ($extraUsers.Count -eq 0)
    if ($extraUsers.Count -gt 0) { Warn ("Still enabled: " + (($extraUsers | ForEach-Object { $_.Name }) -join ', ')) }
}

foreach ($pn in $script:CpProcBefore) {
    $pbase = [System.IO.Path]::GetFileNameWithoutExtension($pn)
    Check-Health "CyberPatriot scoring process still running: $pn" ($null -ne (Get-Process -Name $pbase -ErrorAction SilentlyContinue))
}
foreach ($sn in $script:CpSvcBefore) {
    Check-Health "CyberPatriot scoring service still running: $sn" ((Get-Service -Name $sn -ErrorAction SilentlyContinue).Status -eq 'Running')
}

if (Get-Command Invoke-CpxHealth -ErrorAction SilentlyContinue) { Invoke-CpxHealth }
if (Get-Command Invoke-CpxPackHealth -ErrorAction SilentlyContinue) { Invoke-CpxPackHealth }
if (Get-Command Invoke-CpxSafetyCheck -ErrorAction SilentlyContinue) { Invoke-CpxSafetyCheck }
Write-Host "Health Check Summary: $pCount PASS | $fCount FAIL | $sCount SKIP" -ForegroundColor Green
if ($script:FailList.Count -gt 0) {
    Write-Host "`nFAILED CHECKS - fix these manually or inspect logs before the round ends:" -ForegroundColor Red
    foreach ($ff in $script:FailList) { Write-Host "  - $ff" -ForegroundColor Red }
}

# ---------------------------------------------------------------------
# 14. FINAL VERIFICATION REPORT
# ---------------------------------------------------------------------
Section "14. Final Verification Report"

Write-Host "Active SMB Shares    : $((Get-SmbShare -ErrorAction SilentlyContinue).Name -join ', ')"
Write-Host "Firewall Profiles    : Domain=$((Get-NetFirewallProfile -Profile Domain -ErrorAction SilentlyContinue).Enabled), Public=$((Get-NetFirewallProfile -Profile Public -ErrorAction SilentlyContinue).Enabled), Private=$((Get-NetFirewallProfile -Profile Private -ErrorAction SilentlyContinue).Enabled)"

# PendingFileRenameOperations is a registry VALUE, so Test-Path cannot detect it.
$pendingFileRename = $null
try {
    $pendingFileRename = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations
} catch {}

$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                 ($null -ne $pendingFileRename)
if ($rebootPending) {
    Warn "A reboot is pending to finish applying changes."
    Write-Host "Reboot required      : Yes (reboot before final CyberPatriot scoring)" -ForegroundColor Yellow
} else {
    Info "No pending reboot detected."
    Write-Host "Reboot required      : No"
}

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "   Windows Server MegaScript Hardening Completed!         " -ForegroundColor Green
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
Write-Host "Windows Update log     : C:\CP-Notes\wu-install.log (background install; reboot only after safe)" -ForegroundColor Cyan
if ($script:CpAppUpdatesBg) { Write-Host "App updates log        : C:\CP-Notes\app-updates.log (background; check for CP_APP_UPDATES_DONE or CP_APP_UPDATES_REVIEW)" -ForegroundColor Cyan }
if (Test-Path 'C:\CP-Notes\archives-to-review.txt') {
    Write-Host "Archives to review     : C:\CP-Notes\archives-to-review.txt" -ForegroundColor Cyan
}
if (Test-Path 'C:\CP-Notes\SuspiciousFiles.txt') {
    Write-Host "Suspicious files audit : C:\CP-Notes\SuspiciousFiles.txt" -ForegroundColor Cyan
}

if (-not $Force -and -not $SelfTest) {
    if (Confirm-Prompt "Open the change summary log file now?") {
        if (Test-Path $SummaryFile) { Get-Content $SummaryFile }
        else { Warn "Summary file not found: $SummaryFile" }
    }
}

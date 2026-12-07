<#
.SYNOPSIS
    Sets up a Windows analysis machine for HTB CDSA (Certified Defensive Security Analyst).

.DESCRIPTION
    - Installers (system-wide, via winget): Python, Git, 7-Zip, Wireshark, Npcap, .NET runtimes,
      Notepad++, VS Code, DB Browser for SQLite, jq
    - Portable tools (in C:\Tools): Eric Zimmerman tools, Volatility 3 (+ optional Volatility 2),
      Sysinternals, Chainsaw, Hayabusa, DeepBlueCLI, YARA, CyberChef, Velociraptor,
      Detect It Easy, PEStudio, NetworkMiner, RegRipper 3.0, APT-Hunter, Sigma rules
    - Adds tool folders to the system PATH
    - Writes a log to C:\Tools\install.log

.PARAMETER ToolsDir
    Root folder for portable tools. Default: C:\Tools

.PARAMETER AddDefenderExclusion
    Adds ToolsDir to Microsoft Defender exclusions. Many DFIR tools get flagged
    (Chainsaw, Hayabusa, Velociraptor, rule packs). Recommended on an analysis VM only.

.PARAMETER IncludeVolSymbols
    Downloads the Volatility 3 Windows symbol pack (~1 GB) for offline memory analysis.

.PARAMETER IncludeVol2
    Also downloads the legacy Volatility 2.6 standalone exe.

.PARAMETER Only
    Run only the steps whose name contains one of these words (PATH update always runs).

.EXAMPLE
    # Re-run only what failed:
    .\Install-CDSATools.ps1 -Only Npcap,Volatility,Velociraptor,'Detect It Easy',DeepBlueCLI,RegRipper,APT-Hunter,Sigma

.EXAMPLE
    # Run from an elevated PowerShell:
    Set-ExecutionPolicy Bypass -Scope Process -Force
    .\Install-CDSATools.ps1 -AddDefenderExclusion -IncludeVolSymbols -IncludeVol2
#>

[CmdletBinding()]
param(
    [string]$ToolsDir = 'C:\Tools',
    [switch]$AddDefenderExclusion,
    [switch]$IncludeVolSymbols,
    [switch]$IncludeVol2,
    [string[]]$Only    # e.g. -Only Npcap,Volatility,Velociraptor  (re-run just these steps)
)

#region ---------- Setup ----------
# With 'powershell -File', "-Only a,b,c" arrives as one string - split it and strip quotes
if ($Only) { $Only = $Only -split ',' | ForEach-Object { $_.Trim(" '`"") } | Where-Object { $_ } }
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this script from an elevated (Administrator) PowerShell.' -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
$TempDir = Join-Path $ToolsDir '_downloads'
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
$LogFile = Join-Path $ToolsDir 'install.log'

$Results = [System.Collections.Generic.List[object]]::new()

function Write-Log {
    param([string]$Message, [string]$Color = 'Gray')
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line -ForegroundColor $Color
    Add-Content -Path $LogFile -Value $line
}

function Add-Result {
    param([string]$Tool, [string]$Status, [string]$Where = '')
    $Results.Add([pscustomobject]@{ Tool = $Tool; Status = $Status; Location = $Where })
}

function Invoke-Step {
    # Runs one install step; a failure is logged but never stops the whole script.
    param([string]$Name, [scriptblock]$Action, [switch]$Always)
    if ($Only -and -not $Always -and -not ($Only | Where-Object { $Name -like "*$_*" })) { return }
    Write-Log "==> $Name" 'Cyan'
    try {
        $where = & $Action
        Add-Result $Name 'OK' ($where | Select-Object -Last 1)
        Write-Log "    $Name done." 'Green'
    } catch {
        Add-Result $Name 'FAILED' $_.Exception.Message
        Write-Log "    $Name FAILED: $($_.Exception.Message)" 'Red'
    }
}

function Update-SessionPath {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}

function Save-File {
    param([string]$Url, [string]$OutFile)
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
    return $OutFile
}

function Expand-Zip {
    param([string]$Zip, [string]$Dest, [switch]$Clean)
    if ($Clean -and (Test-Path $Dest)) { Remove-Item $Dest -Recurse -Force }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    $7z = 'C:\Program Files\7-Zip\7z.exe'
    if (Test-Path $7z) {
        & $7z x $Zip "-o$Dest" -y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "7-Zip failed to extract $Zip" }
    } else {
        Expand-Archive -Path $Zip -DestinationPath $Dest -Force
    }
    # If the zip had a single top-level folder, flatten it
    $items = Get-ChildItem $Dest
    if ($items.Count -eq 1 -and $items[0].PSIsContainer) {
        Get-ChildItem $items[0].FullName -Force | Move-Item -Destination $Dest -Force
        Remove-Item $items[0].FullName -Recurse -Force
    }
}

function Get-GitHubAsset {
    # Returns the download URL of the latest release asset matching a regex
    param([string]$Repo, [string]$Pattern)
    # Looks through the 15 newest releases (some projects publish only pre-releases,
    # or publish a release before its binaries are uploaded)
    $api  = "https://api.github.com/repos/$Repo/releases?per_page=15"
    $rels = Invoke-RestMethod -Uri $api -UseBasicParsing -Headers @{ 'User-Agent' = 'CDSA-setup' }
    foreach ($rel in $rels) {
        $asset = $rel.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
        if ($asset) {
            Write-Log "    using $($rel.tag_name): $($asset.name)"
            return $asset.browser_download_url
        }
    }
    throw "No asset matching '$Pattern' in recent releases of $Repo"
}

function Install-GitHubZip {
    param([string]$Repo, [string]$Pattern, [string]$Folder)
    $url  = Get-GitHubAsset -Repo $Repo -Pattern $Pattern
    $zip  = Save-File $url (Join-Path $TempDir ([IO.Path]::GetFileName($url)))
    $dest = Join-Path $ToolsDir $Folder
    Expand-Zip -Zip $zip -Dest $dest -Clean
    return $dest
}

function Install-GitRepo {
    # Downloads the repo's default branch as a zip (no git needed)
    param([string]$Url, [string]$Folder)
    $base = $Url -replace '\.git$', ''
    $name = ($base -split '/')[-1]
    $zip  = Join-Path $TempDir "$name.zip"
    $ok = $false
    foreach ($ref in 'HEAD', 'main', 'master') {
        try { Save-File "$base/archive/$ref.zip" $zip | Out-Null; $ok = $true; break } catch { }
    }
    if (-not $ok) { throw "Could not download $base" }
    $dest = Join-Path $ToolsDir $Folder
    Expand-Zip -Zip $zip -Dest $dest -Clean
    return $dest
}

function Install-Winget {
    param([string]$Id, [switch]$Interactive)
    $wgArgs = @('install', '--id', $Id, '-e', '--accept-package-agreements', '--accept-source-agreements')
    if ($Interactive) { $wgArgs += '--interactive' }
    else              { $wgArgs += @('--silent', '--disable-interactivity') }
    & winget @wgArgs | Out-Host
    # -1978335189 = already installed / no newer version
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) {
        throw "winget exit code $LASTEXITCODE"
    }
    return 'system install'
}
#endregion

Write-Log "CDSA tool setup started. Tools folder: $ToolsDir" 'Yellow'

#region ---------- Defender exclusion ----------
if ($AddDefenderExclusion) {
    Invoke-Step 'Defender exclusion' {
        Add-MpPreference -ExclusionPath $ToolsDir
        $ToolsDir
    }
}
#endregion

#region ---------- System installs (winget) ----------
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Log 'winget not found. Install "App Installer" from the Microsoft Store, then re-run.' 'Red'
    exit 1
}

$wingetPackages = [ordered]@{
    'Python 3.12'                 = 'Python.Python.3.12'
    'Git'                         = 'Git.Git'
    '7-Zip'                       = '7zip.7zip'
    '.NET 9 Desktop Runtime'      = 'Microsoft.DotNet.DesktopRuntime.9'   # EZ tools / Timeline Explorer
    '.NET 8 Desktop Runtime'      = 'Microsoft.DotNet.DesktopRuntime.8'
    'Wireshark (incl. tshark)'    = 'WiresharkFoundation.Wireshark'
    'Notepad++'                   = 'Notepad++.Notepad++'
    'Visual Studio Code'          = 'Microsoft.VisualStudioCode'
    'DB Browser for SQLite'       = 'DBBrowserForSQLite.DBBrowserForSQLite'
    'jq'                          = 'jqlang.jq'
}
foreach ($name in $wingetPackages.Keys) {
    $id = $wingetPackages[$name]
    Invoke-Step $name { Install-Winget -Id $id }
}

# Npcap's free edition has no silent install - its installer window will open, click through it.
Invoke-Step 'Npcap (interactive installer)' {
    if (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") { return 'already installed' }
    $page = Invoke-WebRequest 'https://npcap.com/' -UseBasicParsing
    $rel  = ([regex]'dist/npcap-[\d\.]+\.exe').Matches($page.Content) | Select-Object -First 1
    if (-not $rel) { throw 'Could not find the Npcap installer link on npcap.com' }
    $exe  = Save-File "https://npcap.com/$($rel.Value)" (Join-Path $TempDir 'npcap-setup.exe')
    Write-Log '    Npcap installer opened - finish it (check the taskbar if you do not see the window). Waiting...' 'Yellow'
    Start-Process -FilePath $exe -Wait
    if (-not (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll")) { throw 'Npcap installer was closed without installing' }
    'system install'
}

Update-SessionPath
#endregion

#region ---------- Eric Zimmerman tools ----------
Invoke-Step 'Eric Zimmerman tools' {
    $ezDir    = Join-Path $ToolsDir 'EZTools'
    New-Item -ItemType Directory -Path $ezDir -Force | Out-Null
    $ezScript = Join-Path $ezDir 'Get-ZimmermanTools.ps1'
    try {
        Save-File 'https://raw.githubusercontent.com/EricZimmerman/Get-ZimmermanTools/master/Get-ZimmermanTools.ps1' $ezScript | Out-Null
    } catch {
        $zip = Save-File 'https://download.ericzimmermanstools.com/Get-ZimmermanTools.zip' (Join-Path $TempDir 'Get-ZimmermanTools.zip')
        Expand-Archive $zip -DestinationPath $ezDir -Force
    }
    # Downloads all EZ tools (.NET 9 builds): MFTECmd, EvtxECmd, RECmd, PECmd, LECmd, JLECmd,
    # SBECmd, AmcacheParser, AppCompatCacheParser, Timeline Explorer, Registry Explorer, etc.
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ezScript -Dest $ezDir
    $ezDir
}
#endregion

#region ---------- Volatility ----------
Invoke-Step 'Volatility 3' {
    $volDir = Install-GitRepo 'https://gh.ali360.cloudns.ch/volatilityfoundation/volatility3.git' 'volatility3'
    $py = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $py -or $py -like '*WindowsApps*') {
        $py = Get-ChildItem "$env:ProgramFiles\Python3*\python.exe", "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue |
              Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $py) { throw 'Python not found - open a new PowerShell and re-run.' }

    $venv = Join-Path $volDir '.venv'
    & $py -m venv $venv
    $vpy = Join-Path $venv 'Scripts\python.exe'
    & $vpy -m pip install --upgrade pip --quiet
    & $vpy -m pip install -e "$volDir[full]" --quiet
    if ($LASTEXITCODE -ne 0) { & $vpy -m pip install -e $volDir --quiet }   # fallback without optional deps

    # Wrapper so 'vol' works from anywhere
    Set-Content -Path (Join-Path $ToolsDir 'vol.cmd') -Encoding ASCII -Value "@echo off`r`n`"$venv\Scripts\vol.exe`" %*"
    $volDir
}

if ($IncludeVolSymbols) {
    Invoke-Step 'Volatility 3 Windows symbols (~1 GB)' {
        $symDir = Join-Path $ToolsDir 'volatility3\volatility3\symbols'
        New-Item -ItemType Directory -Path $symDir -Force | Out-Null
        Save-File 'https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip' (Join-Path $symDir 'windows.zip')
    }
}

if ($IncludeVol2) {
    Invoke-Step 'Volatility 2.6 (standalone)' {
        $zip = Save-File 'http://downloads.volatilityfoundation.org/releases/2.6/volatility_2.6_win64_standalone.zip' (Join-Path $TempDir 'vol2.zip')
        $dest = Join-Path $ToolsDir 'volatility2'
        Expand-Zip -Zip $zip -Dest $dest -Clean
        $exe = Get-ChildItem $dest -Filter 'volatility*.exe' -Recurse | Select-Object -First 1
        if ($exe) { Copy-Item $exe.FullName (Join-Path $dest 'vol2.exe') -Force }
        $dest
    }
}
#endregion

#region ---------- Portable tools ----------
Invoke-Step 'Sysinternals Suite (incl. Sysmon)' {
    $zip  = Save-File 'https://download.sysinternals.com/files/SysinternalsSuite.zip' (Join-Path $TempDir 'SysinternalsSuite.zip')
    $dest = Join-Path $ToolsDir 'Sysinternals'
    Expand-Zip -Zip $zip -Dest $dest -Clean
    # Accept EULAs so tools don't pop up dialogs
    New-Item -Path 'HKCU:\Software\Sysinternals' -Force | Out-Null
    Set-ItemProperty -Path 'HKCU:\Software\Sysinternals' -Name 'EulaAccepted' -Value 1 -Type DWord
    $dest
}

Invoke-Step 'Chainsaw (+ Sigma rules & mappings)' {
    $dest = Install-GitHubZip 'WithSecureLabs/chainsaw' 'all_platforms\+rules.*\.zip$' 'Chainsaw'
    # The bundle ships binaries for every OS - expose the Windows one as chainsaw.exe
    $exe = Get-ChildItem $dest -Recurse -Filter '*windows-msvc*.exe' | Select-Object -First 1
    if ($exe) { Copy-Item $exe.FullName (Join-Path $dest 'chainsaw.exe') -Force }
    $dest
}

Invoke-Step 'Hayabusa' {
    $dest = Install-GitHubZip 'Yamato-Security/hayabusa' '^hayabusa-[\d\.]+-win-x64\.zip$' 'Hayabusa'
    $exe  = Get-ChildItem $dest -Filter 'hayabusa-*.exe' | Select-Object -First 1
    if ($exe) {
        Copy-Item $exe.FullName (Join-Path $dest 'hayabusa.exe') -Force
        Push-Location $dest; & .\hayabusa.exe update-rules -q 2>&1 | Out-Null; Pop-Location
    }
    $dest
}

Invoke-Step 'YARA' {
    Install-GitHubZip 'VirusTotal/yara' 'win64\.zip$' 'YARA'
}

Invoke-Step 'Velociraptor' {
    $url  = Get-GitHubAsset 'Velocidex/velociraptor' '^velociraptor-v[\d\.]+.*windows-amd64\.exe$'
    $dest = Join-Path $ToolsDir 'Velociraptor'
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Save-File $url (Join-Path $dest 'velociraptor.exe') | Out-Null
    $dest
}

Invoke-Step 'CyberChef (offline)' {
    Install-GitHubZip 'gchq/CyberChef' '^CyberChef.*\.zip$' 'CyberChef'
}

Invoke-Step 'Detect It Easy' {
    Install-GitHubZip 'horsicq/Detect-It-Easy' '^die_win.*portable.*\.zip$' 'DetectItEasy'
}

Invoke-Step 'PEStudio' {
    $zip  = Save-File 'https://www.winitor.com/tools/pestudio/current/pestudio.zip' (Join-Path $TempDir 'pestudio.zip')
    $dest = Join-Path $ToolsDir 'PEStudio'
    Expand-Zip -Zip $zip -Dest $dest -Clean
    $dest
}

Invoke-Step 'NetworkMiner' {
    $zip  = Save-File 'https://www.netresec.com/?download=NetworkMiner' (Join-Path $TempDir 'NetworkMiner.zip')
    $dest = Join-Path $ToolsDir 'NetworkMiner'
    Expand-Zip -Zip $zip -Dest $dest -Clean
    $dest
}

Invoke-Step 'DeepBlueCLI'     { Install-GitRepo 'https://gh.ali360.cloudns.ch/sans-blue-team/DeepBlueCLI.git' 'DeepBlueCLI' }
Invoke-Step 'RegRipper 3.0'   { Install-GitRepo 'https://gh.ali360.cloudns.ch/keydet89/RegRipper3.0.git' 'RegRipper3.0' }
Invoke-Step 'APT-Hunter'      { Install-GitRepo 'https://gh.ali360.cloudns.ch/ahmedkhlief/APT-Hunter.git' 'APT-Hunter' }
Invoke-Step 'Sigma rules'     { Install-GitRepo 'https://gh.ali360.cloudns.ch/SigmaHQ/sigma.git' 'Sigma' }

Invoke-Step 'oletools / python analysis libs' {
    $py = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $py) { throw 'Python not on PATH yet - open a new shell and run: pip install oletools pefile python-evtx' }
    & $py -m pip install --upgrade oletools pefile python-evtx regipy --quiet
    'pip (system Python)'
}
#endregion

#region ---------- PATH ----------
Invoke-Step 'Add tools to system PATH' -Always {
    $candidates = @(
        $ToolsDir,
        (Join-Path $ToolsDir 'Sysinternals'),
        (Join-Path $ToolsDir 'Chainsaw'),
        (Join-Path $ToolsDir 'Hayabusa'),
        (Join-Path $ToolsDir 'YARA'),
        (Join-Path $ToolsDir 'Velociraptor'),
        (Join-Path $ToolsDir 'RegRipper3.0'),
        (Join-Path $ToolsDir 'volatility2'),
        (Join-Path $ToolsDir 'EZTools')
    )
    # EZ tools that live in their own subfolders (EvtxECmd, RECmd, SQLECmd, ...)
    $candidates += Get-ChildItem (Join-Path $ToolsDir 'EZTools') -Recurse -Filter '*.exe' -ErrorAction SilentlyContinue |
                   Select-Object -ExpandProperty DirectoryName -Unique
    $candidates += 'C:\Program Files\Wireshark'

    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $parts = $machinePath.Split(';') | Where-Object { $_ }
    foreach ($p in ($candidates | Select-Object -Unique)) {
        if ((Test-Path $p) -and ($parts -notcontains $p)) { $parts += $p }
    }
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'Machine')
    Update-SessionPath
    'Machine PATH'
}
#endregion

#region ---------- Cleanup & summary ----------
Remove-Item $TempDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host '================ SUMMARY ================' -ForegroundColor Yellow
$Results | Format-Table -AutoSize | Out-String | Tee-Object -Variable summary | Write-Host
Add-Content -Path $LogFile -Value $summary

Write-Host @"
Need a manual download (registration or license required):
  - KAPE            https://www.kroll.com/kape                 -> put in $ToolsDir\KAPE
  - FTK Imager      https://www.exterro.com/ftk-product-downloads/ftk-imager
  - Splunk (trial)  https://www.splunk.com/en_us/download.html
  - Arsenal Image Mounter https://arsenalrecon.com/downloads
  - Autopsy (large MSI)     https://www.autopsy.com/download/

Run on Linux / WSL instead: Zeek, Suricata, the ELK stack (Elastic)

Quick checks (open a NEW PowerShell window first):
  vol -h
  EvtxECmd.exe --help
  chainsaw --help
  hayabusa help
  tshark -v
"@ -ForegroundColor Cyan

Write-Log "Setup finished. Log: $LogFile" 'Yellow'
#endregion

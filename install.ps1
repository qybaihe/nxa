# nxa Windows installer — verified SHA-256 binary installation + 1-shot Agent MCP/Skill setup
# Usage:
#   irm https://qybaihe.github.io/nxa/install.ps1 | iex
#   $env:NXA_SETUP_ARGS="--setup"; irm https://qybaihe.github.io/nxa/install.ps1 | iex
#   $env:NXA_VERSION="v1.4.0"; irm https://qybaihe.github.io/nxa/install.ps1 | iex

param(
    [switch]$Help,
    [switch]$Setup,
    [switch]$Skill,
    [switch]$Mcp,
    [switch]$WithHooks,
    [switch]$Project,
    [switch]$DryRun,
    [switch]$Uninstall,
    [string]$Client
)

$ErrorActionPreference = "Stop"

if ($Help) {
    Write-Host @"
nxa Windows installer — verified SHA-256 binary installation + 1-shot Agent MCP/Skill setup

Usage:
  irm https://qybaihe.github.io/nxa/install.ps1 | iex
  `$env:NXA_SETUP_ARGS="--setup"; irm https://qybaihe.github.io/nxa/install.ps1 | iex
  .\install.ps1 [-Setup] [-Skill] [-Mcp] [-Client <name>] [-WithHooks] [-Project] [-DryRun] [-Uninstall] [-Help]

Environment variables:
  NXA_VERSION            Release tag to install (default: latest, e.g. v1.4.0)
  NXA_INSTALL_DIR        Destination directory (default: %LOCALAPPDATA%\nxa\bin)
  NXA_DOWNLOAD_BASE_URL  Override release download base URL
  NXA_SETUP_ARGS         Optional setup flags (e.g. "--setup", "--skill", "--mcp --client claude")
"@
    exit 0
}

$Repo = "qybaihe/nxa"
$Version = if ($env:NXA_VERSION) { $env:NXA_VERSION } else { "latest" }
$InstallDir = if ($env:NXA_INSTALL_DIR) { $env:NXA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "nxa\bin" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
if ($Arch -ne "X64" -and $Arch -ne "Arm64") {
    throw "Unsupported Windows architecture: $Arch"
}
$Target = "x86_64-pc-windows-msvc"
$Archive = "nxa-$Target.zip"

if ($env:NXA_DOWNLOAD_BASE_URL) {
    $BaseUrl = $env:NXA_DOWNLOAD_BASE_URL.TrimEnd("/")
} elseif ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nxa-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive ($Version)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($line in Get-Content $SumsPath) {
        $parts = $line -split "\s+"
        if ($parts.Length -ge 2) {
            $name = $parts[1].TrimStart("*")
            if ($name -eq $Archive) {
                $Expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }

    if (-not $Expected) {
        throw "Failed to find SHA-256 checksum for $Archive in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 verification failed for $Archive! expected=$Expected actual=$Actual"
    }

    Write-Host "Verified SHA-256: $Actual"
    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $BinSource = if (Test-Path (Join-Path $ExtractDir "nxa.exe")) { $ExtractDir } else { Join-Path $ExtractDir "nxa-$Target" }
    $NxaExe = Join-Path $InstallDir "nxa.exe"
    Copy-Item (Join-Path $BinSource "nxa.exe") $NxaExe -Force
    if (Test-Path (Join-Path $BinSource "nxa-mcp.exe")) {
        Copy-Item (Join-Path $BinSource "nxa-mcp.exe") (Join-Path $InstallDir "nxa-mcp.exe") -Force
    }

    Write-Host "Installed nxa to $NxaExe"
    & $NxaExe --version

    $SetupArgs = @()
    $RunSetup = $false
    $SkipDoctor = $false
    if ($Setup) { $RunSetup = $true }
    if ($Skill) { $RunSetup = $true; $SetupArgs += "--skill" }
    if ($Mcp) { $RunSetup = $true; $SetupArgs += "--mcp" }
    if ($WithHooks) { $RunSetup = $true; $SetupArgs += "--with-hooks" }
    if ($Project) { $RunSetup = $true; $SetupArgs += "--project" }
    if ($DryRun) { $RunSetup = $true; $SkipDoctor = $true; $SetupArgs += "--dry-run" }
    if ($Uninstall) { $RunSetup = $true; $SkipDoctor = $true; $SetupArgs += "--uninstall" }
    if ($Client) { $RunSetup = $true; $SetupArgs += @("--client", $Client) }

    if ($env:NXA_SETUP_ARGS) {
        $RunSetup = $true
        foreach ($tok in ($env:NXA_SETUP_ARGS -split "\s+")) {
            if ($tok -and $tok -ne "--setup") {
                if ($tok -eq "--dry-run" -or $tok -eq "--uninstall") { $SkipDoctor = $true }
                $SetupArgs += $tok
            }
        }
    }

    if ($RunSetup) {
        Write-Host ""
        & $NxaExe setup @SetupArgs
        if (-not $SkipDoctor) {
            Write-Host ""
            & $NxaExe doctor --verify-handshake
        }
    }

    $PathParts = ($env:PATH -split ";") | ForEach-Object { $_.TrimEnd("\") }
    if ($PathParts -notcontains $InstallDir.TrimEnd("\")) {
        Write-Host ""
        Write-Host "Add $InstallDir to your PATH to run 'nxa' directly:"
        Write-Host "  setx PATH `"$InstallDir;%PATH%`""
    }
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

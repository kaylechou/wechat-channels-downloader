# Build WCD for Windows: Go core + Qt UI + windeployqt + pinned FFmpeg,
# then NSIS installer and/or portable zip. Per-user install, no admin.
#
# Prerequisites: Go 1.23+, Qt 6 (MSVC x64) with windeployqt, CMake,
# Python 3, NSIS 3 (makensis) for the installer.
# Usage:
#   .\build-windows.ps1 -Version 0.2.0 -QtDir C:\Qt\6.8.0\msvc2022_64
#   .\build-windows.ps1 -Version 0.2.0 -SkipQt   # core+ffmpeg staging only (CI skeleton)
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$QtDir = $env:QTDIR,
    [switch]$SkipQt,
    [switch]$WithAria2,
    [switch]$PortableOnly
)
$ErrorActionPreference = "Stop"
# Version ends up in file names / NSIS defines: strict semver only.
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$') {
    throw "invalid -Version: $Version"
}
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
$Stage = Join-Path $Root "dist\stage-windows-amd64"
$Dist = Join-Path $Root "dist"
New-Item -ItemType Directory -Force $Stage, $Dist | Out-Null

# 1) Go core -> wcd.exe (canonical name; NSIS + Qt launcher agree on it)
Push-Location (Join-Path $Root "core")
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
$BuildId = "$Version+" + (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmss")
go build -trimpath -ldflags "-s -w -X wcd/internal/api.Version=$Version -X wcd/internal/api.BuildID=$BuildId" -o (Join-Path $Stage "wcd.exe") ./cmd/wcd
Pop-Location
if ($LASTEXITCODE -ne 0) { throw "core build failed" }
# Version-injection guard (0.1.2 package reported 0.1.0 on device):
# the built core must self-report exactly $Version, not the dev fallback.
$coreVersion = (& (Join-Path $Stage "wcd.exe") version) -split '\s+' | Select-Object -First 1
if ($coreVersion -ne $Version) {
    throw "core version mismatch: built $coreVersion, expected $Version"
}

# 2) Qt UI -> WeChatChannelsDownloader.exe + DLL deployment.
#    windeployqt copies Qt6Core/Gui/Widgets/Network DLLs, platforms\
#    qwindows.dll, styles/imageformats/translations, and (with
#    --compiler-runtime) the VC++ runtime DLLs app-locally, so the
#    per-user install needs no admin and no system vcredist.
if (-not $SkipQt) {
    if (-not $QtDir) { throw "QtDir not set (pass -QtDir or set QTDIR); use -SkipQt for core-only staging" }
    $Build = Join-Path $Root "dist\qt-build"
    cmake -S (Join-Path $Root "app") -B $Build -DCMAKE_PREFIX_PATH=$QtDir -DCMAKE_BUILD_TYPE=Release "-DWCD_VERSION=$Version"
    if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
    cmake --build $Build --config Release
    if ($LASTEXITCODE -ne 0) { throw "Qt build failed" }
    $UiExe = Get-ChildItem -Recurse $Build -Filter "WeChatChannelsDownloader.exe" | Select-Object -First 1
    if (-not $UiExe) { throw "WeChatChannelsDownloader.exe not produced" }
    Copy-Item $UiExe.FullName (Join-Path $Stage "WeChatChannelsDownloader.exe") -Force
    # Same guard for the UI: its UTF-16 version literal must be $Version
    # (title bar showed the stale hardcoded 0.1.0 in the 0.1.2 package).
    $uiBytes = [IO.File]::ReadAllBytes((Join-Path $Stage "WeChatChannelsDownloader.exe"))
    $uiText = [Text.Encoding]::Unicode.GetString($uiBytes)
    if (-not $uiText.Contains($Version)) {
        throw "UI version string $Version not found in WeChatChannelsDownloader.exe"
    }
    # windeployqt boolean flags take NO value (second review 6.1):
    # "--no-translations:$false" / "--compiler-runtime=true" are not
    # valid windeployqt syntax -- a boolean switch is either present
    # (on) or omitted (off). --no-translations is omitted so Qt
    # translations are deployed; --compiler-runtime is present so
    # the VC++ runtime DLLs ship app-locally.
    & (Join-Path $QtDir "bin\windeployqt.exe") --release --compiler-runtime `
        (Join-Path $Stage "WeChatChannelsDownloader.exe")
    if ($LASTEXITCODE -ne 0) { throw "windeployqt failed" }
}

# 3) Pinned FFmpeg (+ optional aria2c) from official builds, hash-verified
#    against packaging/components.lock.json before extraction.
$fetchArgs = @("$Root\tools\fetch_components.py", "--platform", "windows",
               "--arch", "amd64", "--staging", $Stage)
if ($WithAria2) { $fetchArgs += @("--component", "ffmpeg", "--component", "aria2c") }
python @fetchArgs
if ($LASTEXITCODE -ne 0) { throw "component fetch failed" }

# 4) Rules + provenance already in staging; copy rules.
New-Item -ItemType Directory -Force (Join-Path $Stage "rules") | Out-Null
Copy-Item (Join-Path $Root "rules\channels-rules.json") (Join-Path $Stage "rules\") -Force
# Licence / third-party notices ship with the app (FFmpeg GPL text is in
# ffmpeg\LICENSE, fetched with the component).
Copy-Item (Join-Path $Root "LICENSE"), (Join-Path $Root "NOTICE"), `
    (Join-Path $Root "THIRD_PARTY_NOTICES.md") $Stage -Force
# App icon (installer/shortcut/uninstall DisplayIcon + portable folder).
Copy-Item (Join-Path $Root "app\assets\icon.ico"), `
    (Join-Path $Root "app\assets\icon-256.png") $Stage -Force

# 5) Verify staging (required files, no private keys/backups, manifest).
$verifyArgs = @("$Root\tools\verify_staging.py", "--platform", "windows", "--staging", $Stage)
if ($SkipQt) { $verifyArgs += "--allow-missing-qt" }
python @verifyArgs | Out-File (Join-Path $Dist "stage-windows-amd64.sha256") -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw "staging verification failed" }

# 6) Portable zip (same staging + portable marker; data stays in .\data).
python "$Root\tools\make_portable.py" --staging $Stage `
    --out (Join-Path $Dist "WCD-portable-$Version.zip") --version $Version
if ($LASTEXITCODE -ne 0) { throw "portable packaging failed" }

# 7) NSIS installer (per-user). Skipped for core-only staging: an
#    installer without the UI must never ship.
if (-not $SkipQt -and -not $PortableOnly) {
    $makensis = Get-Command makensis -ErrorAction SilentlyContinue
    $makensisExe = if ($makensis) { $makensis.Source } else { $null }
    if (-not $makensisExe) {
        # choco install nsis does not refresh PATH in the same session;
        # fall back to the standard NSIS install locations.
        foreach ($cand in @("$env:ProgramFiles\NSIS\makensis.exe",
                            "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
                            "C:\Program Files\NSIS\makensis.exe",
                            "C:\Program Files (x86)\NSIS\makensis.exe")) {
            if ($cand -and (Test-Path $cand)) { $makensisExe = $cand; break }
        }
    }
    if (-not $makensisExe) { throw "makensis not found (install NSIS 3)" }
    # /INPUTCHARSET UTF8 + BOM in wcd.nsi: without them makensis on a
    # non-Chinese runner parses Chinese literals as ANSI -> mojibake.
    # VIProductVersion needs numeric X.X.X.X: strip any prerelease
    # suffix (CI builds use 0.0.0-ci) for that field only; the full
    # version still reaches file names / DisplayVersion via VERSION.
    $VersionNumeric = ($Version -split '-')[0]
    & $makensisExe /INPUTCHARSET UTF8 "/DSTAGE=$Stage" "/DVERSION=$Version" `
        "/DVERSION_NUMERIC=$VersionNumeric" `
        "/DOUTFILE=$Dist\WCD-Setup-$Version.exe" "$PSScriptRoot\wcd.nsi"
    if ($LASTEXITCODE -ne 0) { throw "NSIS build failed" }
}
Write-Host "Done. Artifacts in $Dist"
Get-ChildItem $Dist -File | Format-Table Name, Length

[CmdletBinding()]
param(
    [switch]$RebuildCores,
    [switch]$AllowStaleCores,
    [switch]$RequireUpdatePubkey,
    [string]$SigningKeyPath = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ToolsRoot = Join-Path (Split-Path -Parent $RepoRoot) "tools"
$EnvScript = Join-Path $ToolsRoot "env-android.ps1"
if (-not (Test-Path $EnvScript)) {
    throw "Portable Android env script not found: $EnvScript"
}
. $EnvScript

$AndroidDir = Join-Path $RepoRoot "android"
$JniDir = Join-Path $AndroidDir "app\src\main\jniLibs\arm64-v8a"
$RequiredSos = @("libambi_core.so", "libsingbox_jni.so", "libxray_jni.so")
$MissingSo = $RequiredSos | Where-Object { -not (Test-Path (Join-Path $JniDir $_)) }

if ($RebuildCores -or $MissingSo.Count -gt 0) {
    Write-Host "[1/4] Building native JNI cores..."
    $coreArgs = @{}
    if ($RequireUpdatePubkey) { $coreArgs.RequireUpdatePubkey = $true }
    & (Join-Path $PSScriptRoot "build-android-cores.ps1") @coreArgs
    if ($LASTEXITCODE -ne 0) { throw "build-android-cores.ps1 failed with exit code $LASTEXITCODE" }
} else {
    $oldestSoTime = ($RequiredSos | ForEach-Object { (Get-Item -LiteralPath (Join-Path $JniDir $_)).LastWriteTimeUtc } | Sort-Object | Select-Object -First 1)
    $srcDirs = @(
        (Join-Path $RepoRoot "crates\rf-vpn-core\src"),
        (Join-Path $RepoRoot "crates\ambi-android-ffi\src"),
        (Join-Path $RepoRoot "android\go-singbox"),
        (Join-Path $RepoRoot "android\go-xray")
    ) | Where-Object { Test-Path -LiteralPath $_ }
    $newestSrc = $srcDirs | ForEach-Object {
        Get-ChildItem -LiteralPath $_ -Recurse -File | Where-Object { $_.Extension -in ".rs", ".go", ".toml", ".mod", ".sum" }
    } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if ($newestSrc -and $newestSrc.LastWriteTimeUtc -gt $oldestSoTime) {
        $msg = "Native JNI libraries in $JniDir are older than source file '$($newestSrc.FullName)' ($($oldestSoTime.ToString('u')) < $($newestSrc.LastWriteTimeUtc.ToString('u'))). Pass -RebuildCores (or -AllowStaleCores to override)."
        if ($AllowStaleCores) {
            Write-Warning $msg
        } else {
            throw $msg
        }
    }
    Write-Host "[1/4] Native JNI cores present in $JniDir (pass -RebuildCores to force rebuild)."
}

# Ensure android/local.properties points to portable SDK
$SdkEscaped = $env:ANDROID_HOME -replace '\\', '\\'
$LocalPropsPath = Join-Path $AndroidDir "local.properties"
[System.IO.File]::WriteAllText($LocalPropsPath, "sdk.dir=$SdkEscaped`n", [System.Text.UTF8Encoding]::new($false))

# Ensure release keystore + keystore.properties exist locally (never committed to git)
$KeystoreDir = Join-Path $AndroidDir "keystore"
$KeystorePath = Join-Path $KeystoreDir "ambi-release.jks"
$KeystorePropsPath = Join-Path $AndroidDir "keystore.properties"

function New-RandomAlnumPassword([int]$Length = 24) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".ToCharArray()
    $bytes = New-Object byte[] $Length
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $sb = New-Object System.Text.StringBuilder $Length
    foreach ($b in $bytes) {
        [void]$sb.Append($chars[$b % $chars.Length])
    }
    return $sb.ToString()
}

if (-not (Test-Path $KeystorePath) -or -not (Test-Path $KeystorePropsPath)) {
    Write-Host "[2/4] Generating local release signing keystore (PKCS12 RSA-4096)..."
    New-Item -ItemType Directory -Force -Path $KeystoreDir | Out-Null
    if (Test-Path $KeystorePath) { Remove-Item $KeystorePath -Force }

    $pass = New-RandomAlnumPassword 24
    $env:AMBI_KEYTOOL_PASS = $pass
    try {
        & keytool -genkeypair -v `
            -keystore $KeystorePath `
            -storetype PKCS12 `
            -keyalg RSA `
            -keysize 4096 `
            -validity 10000 `
            -alias ambi `
            -storepass:env AMBI_KEYTOOL_PASS `
            -keypass:env AMBI_KEYTOOL_PASS `
            -dname "CN=Ambi VPN, O=Ambi, C=RU"
        if ($LASTEXITCODE -ne 0) { throw "keytool failed with exit code $LASTEXITCODE" }
    } finally {
        Remove-Item Env:AMBI_KEYTOOL_PASS -ErrorAction SilentlyContinue
    }

    $propsContent = @(
        "storeFile=keystore/ambi-release.jks",
        "storePassword=$pass",
        "keyAlias=ambi",
        "keyPassword=$pass"
    ) -join "`n"
    [System.IO.File]::WriteAllText($KeystorePropsPath, "$propsContent`n", [System.Text.UTF8Encoding]::new($false))
    $curUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $KeystorePath /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F" /grant:r "*${curUser}:F" | Out-Null
    & icacls.exe $KeystorePropsPath /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F" /grant:r "*${curUser}:F" | Out-Null
} else {
    Write-Host "[2/4] Using existing local release keystore ($KeystorePath)."
}

Write-Host "[3/4] Running Gradle assembleRelease (R8 + resource shrinking + v2/v3 signing)..."
Push-Location $AndroidDir
try {
    & .\gradlew.bat assembleRelease --no-daemon
    if ($LASTEXITCODE -ne 0) { throw "gradlew assembleRelease failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
}

$ReleaseApkSrc = Join-Path $AndroidDir "app\build\outputs\apk\release\app-release.apk"
if (-not (Test-Path $ReleaseApkSrc)) {
    throw "Expected release APK was not produced: $ReleaseApkSrc"
}

$GradleBuildPath = Join-Path $AndroidDir "app\build.gradle.kts"
$GradleText = Get-Content -LiteralPath $GradleBuildPath -Raw
$VerMatch = [regex]::Match($GradleText, 'versionName\s*=\s*"([^"]+)"')
if (-not $VerMatch.Success) {
    throw "Failed to parse versionName from $GradleBuildPath"
}
$AndroidVersion = $VerMatch.Groups[1].Value.Trim()

$DistAndroidDir = Join-Path $RepoRoot "dist-release\android"
New-Item -ItemType Directory -Force -Path $DistAndroidDir | Out-Null
$ReleaseApkDst = Join-Path $DistAndroidDir "Ambi-$AndroidVersion-android-arm64-v8a.apk"
Copy-Item $ReleaseApkSrc $ReleaseApkDst -Force

$BuildToolsRoot = Join-Path $env:ANDROID_HOME "build-tools"
if (-not (Test-Path -LiteralPath $BuildToolsRoot)) {
    throw "Android SDK build-tools directory not found: $BuildToolsRoot"
}
$BuildToolsCandidates = Get-ChildItem -LiteralPath $BuildToolsRoot -Directory | Where-Object {
    (Test-Path -LiteralPath (Join-Path $_.FullName "zipalign.exe")) -and
    (Test-Path -LiteralPath (Join-Path $_.FullName "apksigner.bat")) -and
    (Test-Path -LiteralPath (Join-Path $_.FullName "aapt2.exe"))
} | Sort-Object -Descending -Property {
    $v = $null
    if ([version]::TryParse(($_.Name -replace '-.*$', ''), [ref]$v)) { $v } else { [version]"0.0.0" }
}
$SelectedBuildTools = $BuildToolsCandidates | Select-Object -First 1
if (-not $SelectedBuildTools) {
    throw "No valid Android build-tools (with zipalign.exe, apksigner.bat, aapt2.exe) found under $BuildToolsRoot"
}
$BuildToolsDir = $SelectedBuildTools.FullName
Write-Host "  - Using Android build-tools: $($SelectedBuildTools.Name)"
$ZipAlign = Join-Path $BuildToolsDir "zipalign.exe"
$ApkSigner = Join-Path $BuildToolsDir "apksigner.bat"
$Aapt2 = Join-Path $BuildToolsDir "aapt2.exe"

Write-Host "[4/4] Verifying 16 KB page alignment, APK signatures, and metadata..."
& $ZipAlign -c -v -P 16 4 $ReleaseApkDst | Out-Null
if ($LASTEXITCODE -ne 0) { throw "zipalign 16 KB check failed with exit code $LASTEXITCODE" }
Write-Host "  - zipalign (-P 16): OK"

& $ApkSigner verify --verbose --print-certs $ReleaseApkDst
if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed with exit code $LASTEXITCODE" }

$badging = & $Aapt2 dump badging $ReleaseApkDst 2>&1
if ($LASTEXITCODE -ne 0) { throw "aapt2 dump badging failed with exit code $LASTEXITCODE" }
$badging | Where-Object { $_ -match "^(package:|sdkVersion:|targetSdkVersion:|native-code:|application-label:)" } | ForEach-Object {
    Write-Host "  - $_"
}

$info = Get-Item $ReleaseApkDst
$hash = (Get-FileHash $ReleaseApkDst -Algorithm SHA256).Hash.ToLowerInvariant()
$sizeMb = [Math]::Round($info.Length / 1MB, 2)

# Write fail-closed SHA256SUMS-android.txt alongside APK for GitHub Releases & in-app updater verification
$ApkName = Split-Path -Leaf $ReleaseApkDst
$SumsAndroidPath = Join-Path $DistAndroidDir "SHA256SUMS-android.txt"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($SumsAndroidPath, "$hash  $ApkName`n", $utf8NoBom)

# Merge APK hash into root dist-release\SHA256SUMS.txt only if it is NOT already signed
# (or re-sign immediately when a signing key is provided), so we never break SHA256SUMS.txt.sig.
$RootSums = Join-Path $RepoRoot "dist-release\SHA256SUMS.txt"
$RootSig = Join-Path $RepoRoot "dist-release\SHA256SUMS.txt.sig"
if (Test-Path -LiteralPath $RootSums) {
    $hasRootSig = Test-Path -LiteralPath $RootSig
    $canResign = (-not [string]::IsNullOrWhiteSpace($SigningKeyPath) -and (Test-Path -LiteralPath $SigningKeyPath)) -or (-not [string]::IsNullOrWhiteSpace($env:AMBI_UPDATE_SIGNING_KEY))
    if ($hasRootSig -and -not $canResign) {
        Write-Warning "dist-release\SHA256SUMS.txt is already signed (.sig exists); skipping root merge to avoid invalidating signature. Use SHA256SUMS-android.txt or pass -SigningKeyPath to re-sign."
    } else {
        $existingLines = Get-Content -LiteralPath $RootSums | Where-Object { $_ -and ($_ -notmatch [regex]::Escape($ApkName)) }
        $merged = @($existingLines) + @("$hash  $ApkName")
        [System.IO.File]::WriteAllText($RootSums, ($merged -join "`n") + "`n", $utf8NoBom)
        if ($canResign) {
            $Runner = Join-Path $RepoRoot "target\release\rf-vpn-runner.exe"
            if (-not (Test-Path -LiteralPath $Runner)) {
                throw "Cannot re-sign merged SHA256SUMS.txt: missing $Runner"
            }
            if (-not [string]::IsNullOrWhiteSpace($SigningKeyPath)) {
                & $Runner update-sign --key-file $SigningKeyPath --input $RootSums --output $RootSig
            } else {
                & $Runner update-sign --input $RootSums --output $RootSig
            }
            if ($LASTEXITCODE -ne 0) { throw "Failed to re-sign merged SHA256SUMS.txt" }
        }
    }
}

Write-Host ""
Write-Host "Release APK ready: $ReleaseApkDst"
Write-Host "Checksums file: $SumsAndroidPath"
Write-Host "Size: $($info.Length) bytes ($sizeMb MB)"
Write-Host "SHA256: $hash"

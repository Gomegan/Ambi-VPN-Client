[CmdletBinding()]
param(
    [switch]$IncludeX86_64
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ToolsRoot = Join-Path (Split-Path -Parent $RepoRoot) "tools"
$EnvScript = Join-Path $ToolsRoot "env-android.ps1"
if (-not (Test-Path $EnvScript)) {
    throw "Portable Android env script not found: $EnvScript"
}
. $EnvScript

$NdkLlvmBin = Join-Path $env:ANDROID_NDK_HOME "toolchains\llvm\prebuilt\windows-x86_64\bin"
$LlvmStrip = Join-Path $NdkLlvmBin "llvm-strip.exe"
$JniLibsRoot = Join-Path $RepoRoot "android\app\src\main\jniLibs"

$Abis = @("arm64-v8a")
if ($IncludeX86_64) {
    $Abis += "x86_64"
}

Write-Host "[1/3] Building libambi_core.so (Rust FFI) via cargo-ndk..."
Push-Location $RepoRoot
try {
    $ndkArgs = @()
    foreach ($abi in $Abis) {
        $ndkArgs += "-t"
        $ndkArgs += $abi
    }
    $ndkArgs += @("--platform", "28", "build", "--release", "-p", "ambi-android-ffi")
    & cargo ndk @ndkArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo ndk failed with exit code $LASTEXITCODE" }

    foreach ($abi in $Abis) {
        $rustTriple = if ($abi -eq "arm64-v8a") { "aarch64-linux-android" } else { "x86_64-linux-android" }
        $srcSo = Join-Path $RepoRoot "target\$rustTriple\release\libambi_core.so"
        $dstDir = Join-Path $JniLibsRoot $abi
        New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
        $dstSo = Join-Path $dstDir "libambi_core.so"
        Copy-Item $srcSo $dstSo -Force
        & $LlvmStrip --strip-unneeded $dstSo
        if ($LASTEXITCODE -ne 0) { throw "llvm-strip failed on $dstSo" }
    }
}
finally {
    Pop-Location
}

function Build-GoJniShared {
    param(
        [string]$ModuleDir,
        [string]$OutputName,
        [string]$ExtraFlags,
        [string]$BuildTags = ""
    )

    Push-Location $ModuleDir
    try {
        if (-not (Test-Path (Join-Path $ModuleDir "go.sum"))) {
            Write-Host "Running go mod tidy in $ModuleDir..."
            & go mod tidy
            if ($LASTEXITCODE -ne 0) { throw "go mod tidy failed in $ModuleDir" }
        }

        foreach ($abi in $Abis) {
            $goArch = if ($abi -eq "arm64-v8a") { "arm64" } else { "amd64" }
            $clangPrefix = if ($abi -eq "arm64-v8a") { "aarch64-linux-android28" } else { "x86_64-linux-android28" }
            $dstDir = Join-Path $JniLibsRoot $abi
            New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
            $outSo = Join-Path $dstDir $OutputName
            $outHeader = [System.IO.Path]::ChangeExtension($outSo, ".h")

            $env:GOOS = "android"
            $env:GOARCH = $goArch
            $env:CGO_ENABLED = "1"
            $env:CC = Join-Path $NdkLlvmBin "$clangPrefix-clang.cmd"
            $env:CXX = Join-Path $NdkLlvmBin "$clangPrefix-clang++.cmd"
            $env:CGO_CFLAGS = "-O2"
            $env:CGO_LDFLAGS = "-Wl,-z,max-page-size=16384 -Wl,--build-id=sha1"

            $goArgs = @("build", "-buildmode=c-shared", "-trimpath")
            if ($BuildTags) {
                $goArgs += @("-tags", $BuildTags)
            }
            $goArgs += @("-ldflags", $ExtraFlags, "-o", $outSo, ".")

            Write-Host "Building $OutputName for $abi ($goArch)..."
            & go @goArgs
            if ($LASTEXITCODE -ne 0) { throw "go build failed for $OutputName ($abi)" }

            if (Test-Path $outHeader) {
                Remove-Item $outHeader -Force
            }
        }
    }
    finally {
        Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED, Env:CC, Env:CXX, Env:CGO_CFLAGS, Env:CGO_LDFLAGS -ErrorAction SilentlyContinue
        Pop-Location
    }
}

Write-Host "[2/3] Building libsingbox_jni.so (sing-box v1.12.12)..."
Build-GoJniShared `
    -ModuleDir (Join-Path $RepoRoot "android\go-singbox") `
    -OutputName "libsingbox_jni.so" `
    -BuildTags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api" `
    -ExtraFlags "-s -w -buildid= -checklinkname=0"

Write-Host "[3/3] Building libxray_jni.so (Xray-core v26.10.31)..."
Build-GoJniShared `
    -ModuleDir (Join-Path $RepoRoot "android\go-xray") `
    -OutputName "libxray_jni.so" `
    -ExtraFlags "-s -w -buildid= -checklinkname=0"

Write-Host "=== Built Android JNI Libraries ==="
foreach ($abi in $Abis) {
    Get-ChildItem (Join-Path $JniLibsRoot $abi) -Filter "*.so" | Select-Object FullName, Length | Format-Table -AutoSize
}

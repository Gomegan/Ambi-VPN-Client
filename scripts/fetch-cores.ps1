[CmdletBinding()]
param(
    [string]$SingBoxVersion = "1.12.12",
    [string]$XrayVersion = "26.10.31",
    [string]$WintunVersion = "0.14.1",
    [switch]$Force,
    [switch]$AllowUnpinned
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

# Pinned SHA-256 hashes of extracted amd64 core binaries for reproducible, tamper-evident CI builds
$PinnedHashes = @{
    "sing-box:1.12.12" = "f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747"
    "xray:26.10.31"    = "d5b558191cccb1e92a5772b68b8cab67717b26f634b0f15153215f65ae982a7e"
    "wintun:0.14.1"    = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
}

# Optional pinned SHA-256 hashes of downloaded ZIP archives (verified before extraction when set)
$PinnedZipHashes = @{}

Add-Type -AssemblyName System.IO.Compression.FileSystem

function Assert-ZipSha256IfAvailable {
    param(
        [string]$Key,
        [string]$ZipPath,
        [string]$GitHubDigest
    )
    $actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($PinnedZipHashes.ContainsKey($Key)) {
        $expected = $PinnedZipHashes[$Key].ToLowerInvariant()
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue
            throw "ZIP SHA-256 mismatch for $Key! Expected $expected, got $actual"
        }
        Write-Host "  [OK] ZIP SHA-256 verified ($Key): $actual" -ForegroundColor DarkGreen
    } elseif (-not [string]::IsNullOrWhiteSpace($GitHubDigest) -and $GitHubDigest -match '^sha256:([0-9a-fA-F]{64})$') {
        $expected = $Matches[1].ToLowerInvariant()
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue
            throw "GitHub API ZIP digest mismatch for $Key! Expected $expected, got $actual"
        }
        Write-Host "  [OK] ZIP SHA-256 verified via GitHub digest ($Key): $actual" -ForegroundColor DarkGreen
    }
}

function Extract-SingleZipEntrySafe {
    param(
        [string]$ZipPath,
        [string]$EntryPredicateScript,
        [string]$OutFile,
        [int64]$MaxEntryBytes = 268435456
    )
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        if ($zip.Entries.Count -gt 500) {
            throw "Refusing suspicious archive with >500 entries: $ZipPath"
        }
        $pred = [scriptblock]::Create($EntryPredicateScript)
        $match = $null
        foreach ($entry in $zip.Entries) {
            $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($unixMode -eq 0xA000 -or (($entry.ExternalAttributes -band 0x0400) -ne 0)) {
                throw "Refusing archive containing symlink/reparse entry: $($entry.FullName)"
            }
            $norm = $entry.FullName.Replace('/', '\')
            if ($norm.Contains('..') -or [System.IO.Path]::IsPathRooted($norm)) {
                throw "Refusing archive containing unsafe entry path: $($entry.FullName)"
            }
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            if (& $pred $entry.FullName) {
                $match = $entry
                break
            }
        }
        if ($null -eq $match) {
            throw "Required binary entry not found in archive: $ZipPath"
        }
        $inStream = $match.Open()
        $outStream = [System.IO.File]::Create($OutFile)
        try {
            $buf = New-Object byte[] 65536
            [int64]$total = 0
            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $total += $read
                if ($total -gt $MaxEntryBytes) {
                    throw "Extracted entry exceeded size limit: $($match.FullName)"
                }
                $outStream.Write($buf, 0, $read)
            }
        } finally {
            $outStream.Dispose()
            $inStream.Dispose()
        }
    } finally {
        $zip.Dispose()
    }
}

function Assert-HttpsAllowedUrl {
    param(
        [string]$Url,
        [string[]]$AllowedHosts
    )
    $uri = [Uri]$Url
    if ($uri.Scheme -ne 'https' -or $uri.UserInfo) {
        throw "Refusing non-HTTPS or credentialed download URL: $Url"
    }
    if ($AllowedHosts -notcontains $uri.Host.ToLowerInvariant()) {
        throw "Refusing download from unexpected host: $($uri.Host)"
    }
}

function Assert-PinnedHash {
    param(
        [string]$Key,
        [string]$FilePath
    )
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($PinnedHashes.ContainsKey($Key)) {
        $expected = $PinnedHashes[$Key]
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
            throw "SHA-256 mismatch for $Key! Expected $expected, got $actual"
        }
        Write-Host "  [OK] SHA-256 verified ($Key): $actual" -ForegroundColor DarkGreen
    } elseif (-not $AllowUnpinned) {
        Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
        throw "No pinned SHA-256 for '$Key'. Update `$PinnedHashes or pass -AllowUnpinned explicitly (got $actual)."
    } else {
        Write-Host "  [WARN] Unpinned binary ($Key) SHA-256: $actual" -ForegroundColor Yellow
    }
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ambi-fetch-cores-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

function Get-GitHubReleaseAssetUrl {
    param(
        [string]$Repo,
        [string]$Tag,
        [string]$Pattern
    )
    if ([string]::IsNullOrWhiteSpace($Tag)) {
        if (-not $AllowUnpinned) {
            throw "Refusing unpinned 'releases/latest' fetch for $Repo without -AllowUnpinned"
        }
        $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        $normTag = if ($Tag.StartsWith("v")) { $Tag } else { "v$Tag" }
        $apiUrl = "https://api.github.com/repos/$Repo/releases/tags/$normTag"
    }
    $headers = @{ "User-Agent" = "Ambi-Build-Script" }
    if ($env:GITHUB_TOKEN) {
        $headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
    $asset = $release.assets | Where-Object { $_.name -like $Pattern } | Select-Object -First 1
    if (-not $asset) {
        throw "Не найден релизный архив '$Pattern' в $Repo ($apiUrl)"
    }
    Assert-HttpsAllowedUrl -Url $asset.browser_download_url -AllowedHosts @("github.com")
    return @{
        Tag = $release.tag_name
        Url = $asset.browser_download_url
        Name = $asset.name
        Digest = [string]$asset.digest
    }
}

try {
    $singboxDst = Join-Path $BinDir "sing-box.exe"
    if ($Force -or -not (Test-Path -LiteralPath $singboxDst)) {
        $info = Get-GitHubReleaseAssetUrl -Repo "SagerNet/sing-box" -Tag $SingBoxVersion -Pattern "*windows-amd64.zip"
        Write-Host "Скачивание sing-box ($($info.Tag))..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir $info.Name
        Invoke-WebRequest -Uri $info.Url -OutFile $zipPath -UseBasicParsing
        $key = "sing-box:$($SingBoxVersion.TrimStart('v'))"
        Assert-ZipSha256IfAvailable -Key $key -ZipPath $zipPath -GitHubDigest $info.Digest
        $stagedExe = Join-Path $TempDir "sing-box.exe"
        Extract-SingleZipEntrySafe -ZipPath $zipPath -EntryPredicateScript 'param($p) ($p -replace "\\","/").EndsWith("/sing-box.exe", [StringComparison]::OrdinalIgnoreCase) -or $p.Equals("sing-box.exe", [StringComparison]::OrdinalIgnoreCase)' -OutFile $stagedExe
        Assert-PinnedHash -Key $key -FilePath $stagedExe
        Move-Item -LiteralPath $stagedExe -Destination $singboxDst -Force
    } else {
        Assert-PinnedHash -Key "sing-box:$($SingBoxVersion.TrimStart('v'))" -FilePath $singboxDst
    }

    $xrayDst = Join-Path $BinDir "xray.exe"
    if ($Force -or -not (Test-Path -LiteralPath $xrayDst)) {
        $info = Get-GitHubReleaseAssetUrl -Repo "XTLS/Xray-core" -Tag $XrayVersion -Pattern "Xray-windows-64.zip"
        Write-Host "Скачивание Xray-core ($($info.Tag))..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir $info.Name
        Invoke-WebRequest -Uri $info.Url -OutFile $zipPath -UseBasicParsing
        $key = "xray:$($XrayVersion.TrimStart('v'))"
        Assert-ZipSha256IfAvailable -Key $key -ZipPath $zipPath -GitHubDigest $info.Digest
        $stagedExe = Join-Path $TempDir "xray.exe"
        Extract-SingleZipEntrySafe -ZipPath $zipPath -EntryPredicateScript 'param($p) ($p -replace "\\","/").EndsWith("/xray.exe", [StringComparison]::OrdinalIgnoreCase) -or $p.Equals("xray.exe", [StringComparison]::OrdinalIgnoreCase)' -OutFile $stagedExe
        Assert-PinnedHash -Key $key -FilePath $stagedExe
        Move-Item -LiteralPath $stagedExe -Destination $xrayDst -Force
    } else {
        Assert-PinnedHash -Key "xray:$($XrayVersion.TrimStart('v'))" -FilePath $xrayDst
    }

    $wintunDst = Join-Path $BinDir "wintun.dll"
    if ($Force -or -not (Test-Path -LiteralPath $wintunDst)) {
        $wintunUrl = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
        Assert-HttpsAllowedUrl -Url $wintunUrl -AllowedHosts @("www.wintun.net")
        Write-Host "Скачивание Wintun ($WintunVersion)..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir "wintun.zip"
        Invoke-WebRequest -Uri $wintunUrl -OutFile $zipPath -UseBasicParsing
        $key = "wintun:$WintunVersion"
        Assert-ZipSha256IfAvailable -Key $key -ZipPath $zipPath -GitHubDigest ""
        $stagedDll = Join-Path $TempDir "wintun.dll"
        Extract-SingleZipEntrySafe -ZipPath $zipPath -EntryPredicateScript 'param($p) ($p -replace "\\","/").EndsWith("/amd64/wintun.dll", [StringComparison]::OrdinalIgnoreCase)' -OutFile $stagedDll
        Assert-PinnedHash -Key $key -FilePath $stagedDll
        Move-Item -LiteralPath $stagedDll -Destination $wintunDst -Force
    } else {
        Assert-PinnedHash -Key "wintun:$WintunVersion" -FilePath $wintunDst
    }

    Write-Host "Ядра в bin\ готовы и проверены:" -ForegroundColor Green
    Get-ChildItem -LiteralPath $BinDir -File | Where-Object { $_.Name -ne ".gitkeep" } | Select-Object Name, Length
} finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

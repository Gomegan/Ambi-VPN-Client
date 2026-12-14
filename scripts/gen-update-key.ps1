[CmdletBinding()]
param(
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $Root "keys"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$SecretPath = Join-Path $OutDir "update-ed25519.key"
$PublicPath = Join-Path $OutDir "update-ed25519.pub"

if (Test-Path -LiteralPath $SecretPath) {
    throw "Ключ уже существует: $SecretPath. Удалите его вручную, только если вы осознанно делаете ротацию ключа."
}

Push-Location $Root
try {
    & cargo build --release -p rf-vpn-runner
    if ($LASTEXITCODE -ne 0) { throw "cargo build rf-vpn-runner failed" }
    $Runner = Join-Path $Root "target\release\rf-vpn-runner.exe"
    $pubHex = & $Runner update-keygen --out-secret $SecretPath --out-public $PublicPath
    if ($LASTEXITCODE -ne 0) { throw "update-keygen failed" }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "Ed25519 keypair generated successfully:" -ForegroundColor Green
Write-Host "  Private key (KEEP OFFLINE / NEVER COMMIT): $SecretPath" -ForegroundColor Yellow
Write-Host "  Public key  (safe to embed):               $PublicPath" -ForegroundColor Cyan
Write-Host "  Public key HEX:                            $pubHex" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps for GitHub Releases:" -ForegroundColor White
Write-Host "  1. Add contents of $SecretPath as GitHub Actions Repository Secret: AMBI_UPDATE_SIGNING_KEY"
Write-Host "  2. Add $pubHex as GitHub Actions Repository Variable: AMBI_UPDATE_PUBKEY_HEX"
Write-Host "  3. Every CI tag build will now sign SHA256SUMS.txt -> SHA256SUMS.txt.sig and verify it fail-closed in Ambi."

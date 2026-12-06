<#
.SYNOPSIS
    Emergency network reset utility for Ambi / rf-vpn.
    Safely stops Ambi tunnels (including AmbiService and UAC TUN runners), resets local
    Windows system proxy settings, clears stale rfvpn-tun routes, and flushes DNS cache.
    Never touches external VPNs (Happ, system-wide xray, etc.).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$PauseOnExit,
    [switch]$NoElevate,
    [switch]$IncludeGui
)

$ErrorActionPreference = 'Continue'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CandidateRuntimeDirs = New-Object System.Collections.Generic.List[string]
$CandidateRuntimeDirs.Add((Join-Path $ScriptDir 'runtime'))
if ($env:LOCALAPPDATA -and $env:LOCALAPPDATA.Trim().Length -gt 0) {
    $installedRuntime = Join-Path $env:LOCALAPPDATA 'Ambi\runtime'
    if (-not ($CandidateRuntimeDirs -contains $installedRuntime)) {
        $CandidateRuntimeDirs.Add($installedRuntime)
    }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Reset-CurrentUserProxy {
    param([bool]$IsDryRun)
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $props = Get-ItemProperty -Path $inetKey -ErrorAction SilentlyContinue
    if (-not $props) { return $false }
    $proxyEnabled = $props.ProxyEnable
    $proxyServer = $props.ProxyServer
    $autoConfig = $props.AutoConfigURL

    if ($proxyEnabled -eq 1 -or ($proxyServer -match '127\.0\.0\.1|localhost')) {
        Write-Host "  -> Обнаружен системный прокси текущего пользователя: ProxyEnable=$proxyEnabled, ProxyServer='$proxyServer'" -ForegroundColor Yellow
        if (-not $IsDryRun) {
            Set-ItemProperty -Path $inetKey -Name 'ProxyEnable' -Value 0 -Type DWord -ErrorAction SilentlyContinue
            if ($proxyServer -match '127\.0\.0\.1|localhost') {
                Remove-ItemProperty -Path $inetKey -Name 'ProxyServer' -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $inetKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue
            }
            if ($autoConfig -match '127\.0\.0\.1|localhost') {
                Remove-ItemProperty -Path $inetKey -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
            }
            if (-not ('WinInetRefresh' -as [type])) {
                Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WinInetRefresh {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
    public static void Refresh() {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }
}
"@
            }
            [WinInetRefresh]::Refresh() | Out-Null
            Write-Host "  -> Системный прокси отключён и обновлён." -ForegroundColor Green
        }
        return $true
    }
    return $false
}

function Stop-AmbiServiceTunnelViaPipe {
    param([bool]$IsDryRun)
    if ($IsDryRun) { return $false }
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'AmbiService', [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(800)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($pipe, $utf8NoBom)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($pipe, $utf8NoBom)
        $writer.WriteLine('{"cmd":"stop","data_dir":""}')
        $null = $reader.ReadLine()
        $pipe.Dispose()
        return $true
    } catch {
        return $false
    }
}

if (-not $DryRun -and -not $NoElevate -and -not (Test-IsAdmin)) {
    # Reset HKCU proxy for the interactive user BEFORE UAC elevation (in case UAC switches to another Admin account)
    $null = Reset-CurrentUserProxy -IsDryRun:$false
    $null = Stop-AmbiServiceTunnelViaPipe -IsDryRun:$false

    Write-Host "[Ambi] Запрос прав администратора (UAC) для полной очистки сети и TUN..." -ForegroundColor Yellow
    $argList = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', "`"$PSCommandPath`""
    )
    if ($IncludeGui) {
        $argList += '-IncludeGui'
    }
    if ($PauseOnExit) {
        $argList += '-PauseOnExit'
    } else {
        $argList = @('-WindowStyle', 'Hidden') + $argList
    }
    try {
        $startParams = @{
            FilePath     = 'powershell.exe'
            ArgumentList = $argList
            Verb         = 'RunAs'
            Wait         = $true
            PassThru     = $true
        }
        if (-not $PauseOnExit) {
            $startParams['WindowStyle'] = 'Hidden'
        }
        $proc = Start-Process @startParams
        exit $proc.ExitCode
    } catch {
        Write-Host "[Ambi] Ошибка запроса UAC: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

Write-Host "=== Ambi: Аварийный сброс сети ===" -ForegroundColor Cyan
Write-Host ("Режим: " + ($(if ($DryRun) { "DryRun (без изменений)" } else { "Боевой сброс" })))
Write-Host ("Права администратора: " + (Test-IsAdmin))

# 1. Stop tunnel via AmbiService Named Pipe and/or local control.json IPC
Write-Host "[1/5] Штатная остановка активного туннеля (AmbiService / control.json)..."
if (Stop-AmbiServiceTunnelViaPipe -IsDryRun:$DryRun) {
    Write-Host "  -> Служба AmbiService штатно остановила туннель." -ForegroundColor Green
    Start-Sleep -Milliseconds 600
}

$foundCtrl = $false
foreach ($rtDir in $CandidateRuntimeDirs) {
    $ctrlFile = Join-Path $rtDir 'control.json'
    if (Test-Path $ctrlFile) {
        $foundCtrl = $true
        try {
            $ctrl = Get-Content $ctrlFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($ctrl.port -and $ctrl.token) {
                Write-Host "  -> Отправка команды /stop контроллеру (127.0.0.1:$($ctrl.port))..."
                if (-not $DryRun) {
                    $headers = @{ 'Authorization' = "Bearer $($ctrl.token)" }
                    Invoke-RestMethod -Uri "http://127.0.0.1:$($ctrl.port)/stop" -Method Post -Headers $headers -TimeoutSec 2 -ErrorAction SilentlyContinue | Out-Null
                    Start-Sleep -Milliseconds 900
                }
            }
        } catch {
            Write-Host "  -> Контроллер ($ctrlFile) не ответил по IPC." -ForegroundColor DarkYellow
        }
    }
}
if (-not $foundCtrl) {
    Write-Host "  -> Активный control.json не найден."
}

# 2. Terminate leftover processes belonging ONLY to this Ambi installation folder
#    (exclude live AmbiService SCM host process so SCM does not treat it as a crash; never touch Happ or external xray)
Write-Host "[2/5] Поиск зависших процессов Ambi в '$ScriptDir'..."
$servicePid = 0
$svcInfo = Get-CimInstance Win32_Service -Filter "Name='AmbiService'" -ErrorAction SilentlyContinue
if ($svcInfo -and $svcInfo.ProcessId) {
    $servicePid = [uint32]$svcInfo.ProcessId
}

$normalizedRoot = [System.IO.Path]::GetFullPath($ScriptDir).TrimEnd('\').ToLowerInvariant()
$procRegex = if ($IncludeGui) { '^(rf-vpn|ambi|sing-box|xray)' } else { '^(rf-vpn-runner|sing-box|xray)' }
$targets = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    if ($_.ProcessId -eq $servicePid) {
        return $false
    }
    if ($_.ExecutablePath) {
        $exe = $_.ExecutablePath.ToLowerInvariant()
        return $exe.StartsWith($normalizedRoot + "\") -and ($_.Name -match $procRegex)
    }
    return $false
}

if ($targets) {
    foreach ($t in $targets) {
        Write-Host ("  -> Найден процесс: {0} (PID {1}) [{2}]" -f $t.Name, $t.ProcessId, $t.ExecutablePath) -ForegroundColor Yellow
        if (-not $DryRun) {
            try {
                Stop-Process -Id $t.ProcessId -Force -ErrorAction Stop
                Write-Host "     Завершён." -ForegroundColor Green
            } catch {
                Write-Host "     Не удалось завершить PID $($t.ProcessId): $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
} else {
    Write-Host "  -> Зависших процессов Ambi не найдено."
}

# 3. Reset Windows WinINET System Proxy if enabled or pointing to localhost/127.0.0.1
Write-Host "[3/5] Проверка системного прокси Windows (WinINET)..."
if (-not (Reset-CurrentUserProxy -IsDryRun:$DryRun)) {
    Write-Host "  -> Системный прокси уже выключен."
}

# 4. Clean stale routes for rfvpn-tun if any remain
Write-Host "[4/5] Проверка остаточных маршрутов интерфейса 'rfvpn-tun'..."
$staleRoutes = Get-NetRoute -InterfaceAlias 'rfvpn-tun' -ErrorAction SilentlyContinue
if ($staleRoutes) {
    foreach ($r in $staleRoutes) {
        Write-Host ("  -> Удаление маршрута {0} (NextHop {1})" -f $r.DestinationPrefix, $r.NextHop) -ForegroundColor Yellow
        if (-not $DryRun) {
            Remove-NetRoute -InterfaceAlias 'rfvpn-tun' -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "  -> Остаточных маршрутов 'rfvpn-tun' нет."
}

# 5. Flush DNS cache and clean runtime lock files in both Portable and Installed locations
Write-Host "[5/5] Очистка кэша DNS и runtime-файлов..."
if (-not $DryRun) {
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    foreach ($rtDir in $CandidateRuntimeDirs) {
        @((Join-Path $rtDir 'control.json'), (Join-Path $rtDir 'sing-box.json'), (Join-Path $rtDir 'xray.json')) | ForEach-Object {
            if (Test-Path $_) {
                Remove-Item $_ -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Write-Host "  -> Кэш DNS и временные runtime-файлы очищены." -ForegroundColor Green
}

Write-Host "=== Готово ===" -ForegroundColor Cyan

if ($PauseOnExit) {
    Write-Host "Нажмите Enter для закрытия окна..."
    [void](Read-Host)
}

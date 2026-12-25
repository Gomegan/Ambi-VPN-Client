<#
.SYNOPSIS
    Emergency network reset utility for Ambi / rf-vpn.
    Safely stops Ambi tunnels (including AmbiService and UAC TUN runners), restores or resets
    only Ambi's Windows system proxy settings, clears stale rfvpn-tun routes, and flushes DNS cache.
    Never touches external VPNs (Happ, corporate proxies, system-wide xray, etc.).
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$PauseOnExit,
    [switch]$NoElevate,
    [switch]$IncludeGui,
    [string]$UserRuntimeDir = ''
)

$ErrorActionPreference = 'Continue'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CandidateRuntimeDirs = New-Object System.Collections.Generic.List[string]
if ($UserRuntimeDir -and $UserRuntimeDir.Trim().Length -gt 0) {
    $CandidateRuntimeDirs.Add($UserRuntimeDir.Trim())
}
$portableRuntime = Join-Path $ScriptDir 'runtime'
if (-not ($CandidateRuntimeDirs -contains $portableRuntime)) {
    $CandidateRuntimeDirs.Add($portableRuntime)
}
if ($env:LOCALAPPDATA -and $env:LOCALAPPDATA.Trim().Length -gt 0) {
    $installedRuntime = Join-Path $env:LOCALAPPDATA 'Ambi\runtime'
    if (-not ($CandidateRuntimeDirs -contains $installedRuntime)) {
        $CandidateRuntimeDirs.Add($installedRuntime)
    }
}
try {
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($curSid -and $env:ProgramData -and $env:ProgramData.Trim().Length -gt 0) {
        $svcStateDir = Join-Path $env:ProgramData "Ambi\service-runtime\state\$curSid"
        if (-not ($CandidateRuntimeDirs -contains $svcStateDir)) {
            $CandidateRuntimeDirs.Add($svcStateDir)
        }
    }
} catch {}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-KnownAmbiProxyServers {
    $servers = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    [void]$servers.Add('127.0.0.1:17808')
    [void]$servers.Add('localhost:17808')
    [void]$servers.Add('127.0.0.1:10808')
    [void]$servers.Add('localhost:10808')

    foreach ($rtDir in $CandidateRuntimeDirs) {
        $ctrlFile = Join-Path $rtDir 'control.json'
        if (Test-Path $ctrlFile) {
            try {
                $ctrl = Get-Content $ctrlFile -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($ctrl.mixed_port) {
                    [void]$servers.Add("127.0.0.1:$($ctrl.mixed_port)")
                    [void]$servers.Add("localhost:$($ctrl.mixed_port)")
                }
                if ($ctrl.sysproxy_port) {
                    [void]$servers.Add("127.0.0.1:$($ctrl.sysproxy_port)")
                    [void]$servers.Add("localhost:$($ctrl.sysproxy_port)")
                }
            } catch {}
        }
        $bakFile = Join-Path $rtDir 'proxy-backup.json'
        if (Test-Path $bakFile) {
            try {
                $bak = Get-Content $bakFile -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($bak.applied_server) {
                    [void]$servers.Add($bak.applied_server.Trim())
                }
            } catch {}
        }
    }
    return $servers
}

function Find-ProxyBackup {
    foreach ($rtDir in $CandidateRuntimeDirs) {
        $bakFile = Join-Path $rtDir 'proxy-backup.json'
        if (Test-Path $bakFile) {
            try {
                $bak = Get-Content $bakFile -Raw -Encoding UTF8 | ConvertFrom-Json
                return @{ Path = $bakFile; Data = $bak }
            } catch {}
        }
    }
    return $null
}

function Invoke-WinInetRefresh {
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
}

function Reset-CurrentUserProxy {
    param([bool]$IsDryRun)
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $props = Get-ItemProperty -Path $inetKey -ErrorAction SilentlyContinue
    if (-not $props) { return $false }
    $proxyEnabled = $props.ProxyEnable
    $proxyServer = if ($props.ProxyServer) { $props.ProxyServer.Trim() } else { '' }

    $knownServers = Get-KnownAmbiProxyServers
    $matchesAmbi = ($proxyServer.Length -gt 0) -and $knownServers.Contains($proxyServer)

    if (-not $matchesAmbi) {
        if ($proxyEnabled -eq 1 -and $proxyServer.Length -gt 0) {
            Write-Host "  -> Обнаружен сторонний системный прокси ('$proxyServer') — оставлен без изменений." -ForegroundColor DarkYellow
        }
        return $false
    }

    Write-Host "  -> Обнаружен системный прокси Ambi: ProxyEnable=$proxyEnabled, ProxyServer='$proxyServer'" -ForegroundColor Yellow
    if (-not $IsDryRun) {
        $backupInfo = Find-ProxyBackup
        $backupMatchesCurrent = $backupInfo -and $backupInfo.Data -and $backupInfo.Data.applied_server -and ($backupInfo.Data.applied_server.Trim() -ieq $proxyServer)
        if ($backupMatchesCurrent) {
            $b = $backupInfo.Data
            $prevEnable = if ($b.prev_enabled) { 1 } else { 0 }
            Set-ItemProperty -Path $inetKey -Name 'ProxyEnable' -Value $prevEnable -Type DWord -ErrorAction SilentlyContinue
            if ($b.prev_server) {
                Set-ItemProperty -Path $inetKey -Name 'ProxyServer' -Value $b.prev_server -Type String -ErrorAction SilentlyContinue
            } else {
                Remove-ItemProperty -Path $inetKey -Name 'ProxyServer' -ErrorAction SilentlyContinue
            }
            if ($b.prev_override) {
                Set-ItemProperty -Path $inetKey -Name 'ProxyOverride' -Value $b.prev_override -Type String -ErrorAction SilentlyContinue
            } else {
                Remove-ItemProperty -Path $inetKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue
            }
            Remove-Item $backupInfo.Path -Force -ErrorAction SilentlyContinue
            Write-Host "  -> Прежние настройки системного прокси восстановлены из proxy-backup.json." -ForegroundColor Green
        } else {
            Set-ItemProperty -Path $inetKey -Name 'ProxyEnable' -Value 0 -Type DWord -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $inetKey -Name 'ProxyServer' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $inetKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue
            Write-Host "  -> Системный прокси Ambi отключён и обновлён." -ForegroundColor Green
        }
        Invoke-WinInetRefresh
    }
    return $true
}

function Stop-AmbiServiceTunnelViaPipe {
    param([bool]$IsDryRun)
    if ($IsDryRun) { return $false }
    $pipe = $null
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'AmbiService', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
        $pipe.Connect(800)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($pipe, $utf8NoBom)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($pipe, $utf8NoBom)
        $writer.WriteLine('{"cmd":"stop","data_dir":""}')
        $readTask = $reader.ReadLineAsync()
        if (-not $readTask.Wait(1500)) {
            return $false
        }
        $respLine = $readTask.Result
        if ([string]::IsNullOrWhiteSpace($respLine)) {
            return $false
        }
        try {
            $respObj = $respLine | ConvertFrom-Json
            return ($null -ne $respObj -and $respObj.ok -eq $true)
        } catch {
            return ($respLine -match '"ok"\s*:\s*true')
        }
    } catch {
        return $false
    } finally {
        if ($pipe) {
            $pipe.Dispose()
        }
    }
}

if (-not $DryRun -and -not $NoElevate -and -not (Test-IsAdmin)) {
    # Reset HKCU proxy for the interactive user BEFORE UAC elevation (in case UAC switches to another Admin account)
    $null = Reset-CurrentUserProxy -IsDryRun:$false
    $null = Stop-AmbiServiceTunnelViaPipe -IsDryRun:$false

    $effectiveUserRt = if ($UserRuntimeDir -and $UserRuntimeDir.Trim().Length -gt 0) {
        $UserRuntimeDir.Trim()
    } elseif ($env:LOCALAPPDATA -and $env:LOCALAPPDATA.Trim().Length -gt 0) {
        Join-Path $env:LOCALAPPDATA 'Ambi\runtime'
    } else {
        $portableRuntime
    }

    Write-Host "[Ambi] Запрос прав администратора (UAC) для полной очистки сети и TUN..." -ForegroundColor Yellow
    $argList = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', "`"$PSCommandPath`"",
        '-UserRuntimeDir', "`"$effectiveUserRt`""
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
        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $psExe)) {
            Write-Host "[Ambi] Не найден системный powershell.exe: $psExe" -ForegroundColor Red
            exit 1
        }
        $startParams = @{
            FilePath     = $psExe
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

# 1. Reset Windows WinINET System Proxy FIRST (only if pointing to Ambi) so local IPC calls never route through a dead proxy
Write-Host "[1/5] Проверка системного прокси Windows (WinINET)..."
if (-not (Reset-CurrentUserProxy -IsDryRun:$DryRun)) {
    Write-Host "  -> Системный прокси Ambi не активен."
}

# 2. Stop tunnel via AmbiService Named Pipe and/or local control.json IPC
Write-Host "[2/5] Штатная остановка активного туннеля (AmbiService / control.json)..."
if (Stop-AmbiServiceTunnelViaPipe -IsDryRun:$DryRun) {
    Write-Host "  -> Служба AmbiService штатно остановила туннель." -ForegroundColor Green
    Start-Sleep -Milliseconds 600
}

[System.Net.WebRequest]::DefaultWebProxy = $null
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

# 3. Terminate leftover processes belonging ONLY to this Ambi installation folder
#    (exclude live AmbiService SCM host process so SCM does not treat it as a crash; never touch Happ or external xray)
Write-Host "[3/5] Поиск зависших процессов Ambi в '$ScriptDir'..."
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

# 4. Clean stale routes for rfvpn-tun if any remain
Write-Host "[4/5] Проверка остаточных маршрутов интерфейса 'rfvpn-tun'..."
$staleRoutes = Get-NetRoute -InterfaceAlias 'rfvpn-tun' -ErrorAction SilentlyContinue
if ($staleRoutes) {
    foreach ($r in $staleRoutes) {
        Write-Host ("  -> Удаление маршрута {0} (NextHop {1}, {2})" -f $r.DestinationPrefix, $r.NextHop, $r.AddressFamily) -ForegroundColor Yellow
        if (-not $DryRun) {
            Remove-NetRoute -InterfaceAlias 'rfvpn-tun' -DestinationPrefix $r.DestinationPrefix -AddressFamily $r.AddressFamily -NextHop $r.NextHop -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "  -> Остаточных маршрутов 'rfvpn-tun' нет."
}

# 5. Flush DNS cache and clean runtime lock files in all candidate locations
Write-Host "[5/5] Очистка кэша DNS и runtime-файлов..."
if (-not $DryRun) {
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    foreach ($rtDir in $CandidateRuntimeDirs) {
        @((Join-Path $rtDir 'control.json'), (Join-Path $rtDir 'sing-box.json'), (Join-Path $rtDir 'xray.json'), (Join-Path $rtDir 'pending-meta.json')) | ForEach-Object {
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

# Ambi

[Русский](#русский) · [English](#english) · [Releases](https://github.com/Gomegan/Ambi-VPN-Client/releases)

---

## Русский

Нативный клиент маршрутизации трафика для Windows на базе [`sing-box`](https://github.com/SagerNet/sing-box) и [`Xray-core`](https://github.com/XTLS/Xray-core).

Интерфейс написан на Rust ([`iced`](https://github.com/iced-rs/iced) поверх DirectX 12, без WebView2 и браузерных движков). Приложение занимает 30–50 МБ оперативной памяти и работает в двух вариантах: с установкой системной службы `AmbiService` (запуск TUN без повторных запросов UAC) и полностью портативно.

### Возможности

- **Гибридное ядро маршрутизации:** `sing-box` отвечает за TUN (`rfvpn-tun`), системный прокси, DNS и правила маршрутизации; `Xray-core` подключается локальным SOCKS-мостом для конфигов с транспортом `xhttp`/`splithttp` или `finalmask`.
- **Раздельное туннелирование по программам и сайтам:**
  - выбор отдельных `.exe`, запущенных процессов Windows или целых папок (в том числе игр с лаунчером и античитом);
  - два режима охвата: **«Только выбранные»** и **«Все, кроме исключений»**;
  - списки доменов по категориям: **Напрямую (РФ)**, **Основной маршрут**, **ИИ (Gemini / ChatGPT / Claude)** и **Блокировка**;
  - встроенные гео-базы РФ (`geoip-ru.srs`, `geosite-category-ru.srs`) с обновлением из настроек.
- **Два сценария работы:**
  - **Обычный** — стандартная маршрутизация с прямым доступом к российским ресурсам;
  - **Обход блокировок** — переключение основного маршрута на узлы обхода белых списков с отдельным выбором сервера для ИИ.
- **Работа с подписками:**
  - поддержка обычных ссылок `https://`, ручных списков узлов (`vless://`, `vmess://`, `trojan://`, `hy2://`, `ss://`, JSON), а также диплинков `incy://` и `ambi://`;
  - настройка профиля `User-Agent`, `Device HWID`, квот трафика, приоритета (основная / лимитная резервная) и фонового автообновления по `Profile-Update-Interval`.
- **Двухфазный сканер серверов:** проверка устойчивости потока к обрыву ТСПУ (128 КБ), выходного IP/страны, доступности Gemini и OpenAI, а также замера скорости на лучших узлах.
- **Безопасность и восстановление сети:** служба Windows `AmbiService` для TUN без постоянного UAC, экспорт/импорт настроек в `ambi-backup-v1.json`, встроенный интерфейс Zashboard и скрипт `reset-network.ps1` для очистки системного прокси, маршрутов `rfvpn-tun` и кэша DNS.

### Установка (для пользователей)

Скачайте нужный архив или установщик со страницы [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.3-win64-setup.exe`** — стандартная установка в `Program Files\Ambi`:
   - устанавливает и запускает службу `AmbiService` (режим TUN работает без UAC);
   - хранит ваши настройки, подписки и правила в `%LOCALAPPDATA%\Ambi`;
   - регистрирует (опционально) ссылки `incy://` и `ambi://` и корректно удаляется через «Программы и компоненты» или из настроек Ambi.
2. **`Ambi-1.0.3-win64-portable.zip`** — портативная версия:
   - содержит файл `portable.flag` и хранит `data/`, `rules/` и `runtime/` рядом с `Ambi.exe`;
   - не требует установки; при включении TUN запрашивает UAC.

> **Предупреждение Windows SmartScreen:** бинарные файлы в релизе не подписаны платным коммерческим сертификатом EV Code Signing, поэтому при первом запуске установщика Windows может показать окно «Защита компьютера». Нажмите **«Подробнее» → «Выполнить в любом случае»** и при желании сверьте SHA-256 файла с файлом `SHA256SUMS.txt` из релиза.

### Сборка из исходников

Требования: Windows 10 / 11 (x64), [Rust](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`), [NSIS 3.x](https://nsis.sourceforge.io/) (`makensis.exe` для упаковки `setup.exe`), PowerShell.

```powershell
# 1. Скачать официальные бинарники sing-box.exe, xray.exe и wintun.dll в bin\
.\scripts\fetch-cores.ps1

# 2. Прогнать тесты и статический анализатор
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 3. Собрать release-бинарники и упаковать Portable ZIP + NSIS-установщик в dist-release\
.\scripts\build-release.ps1
```

---

## English

Native Windows split-tunneling and traffic routing client powered by [`sing-box`](https://github.com/SagerNet/sing-box) and [`Xray-core`](https://github.com/XTLS/Xray-core).

The desktop UI is built in Rust with [`iced`](https://github.com/iced-rs/iced) over DirectX 12—zero WebView2, Chromium, or Electron overhead (around 30–50 MB RAM at idle). Available both as an installed edition with a background Windows service (`AmbiService` for UAC-free TUN) and as a standalone Portable archive.

### Features

- **Hybrid routing core:** `sing-box` handles the `rfvpn-tun` virtual interface, WinINET system proxy, DNS, and routing rules, while `Xray-core` acts as a local SOCKS bridge for `xhttp` / `splithttp` transports and `finalmask` configs.
- **Per-app and per-domain split tunneling:**
  - match individual `.exe` binaries, live Windows processes, or entire folders (including multi-executable game launchers and anti-cheat folders);
  - two routing policies: **Selected apps only** and **All except excluded**;
  - custom domain rule lists by category: **Direct**, **Main route**, **AI (Gemini / ChatGPT / Claude)**, and **Block**;
  - bundled regional `.srs` rule-sets (`geoip-ru.srs`, `geosite-category-ru.srs`) with atomic in-app updates.
- **Two routing scenarios:**
  - **Normal** — standard split tunneling with direct local access;
  - **Bypass** — switches the main route to whitelist-bypass servers while keeping a dedicated server selector for AI services.
- **Subscription management:**
  - supports standard `https://` URLs, manual URI/JSON node lists (`vless://`, `vmess://`, `trojan://`, `hy2://`, `ss://`), and `incy://` / `ambi://` deeplinks;
  - configurable `User-Agent` presets, `Device HWID`, quota tracking (`Subscription-Userinfo`), Primary vs. metered Reserve priority, and silent background refresh honoring `Profile-Update-Interval`.
- **Two-phase node scanner:** 128 KB stream probe for DPI mid-stream drops, exit IP and country lookup, Gemini and OpenAI reachability checks, and throughput measurement on top nodes.
- **System integration & recovery:** local `AmbiService` Windows service over a DACL-hardened Named Pipe for TUN without repeated UAC prompts, `ambi-backup-v1.json` settings export/import, embedded Zashboard web UI, and `reset-network.ps1` for emergency proxy/route/DNS cleanup.

### Installation

Download either package from [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.3-win64-setup.exe`** — standard installer into `Program Files\Ambi`:
   - installs and starts the `AmbiService` Windows service (TUN without UAC);
   - stores user settings, subscriptions, and rules in `%LOCALAPPDATA%\Ambi`;
   - optionally registers `incy://` and `ambi://` protocol handlers and provides clean uninstallation via Windows Settings or Ambi Settings.
2. **`Ambi-1.0.3-win64-portable.zip`** — portable edition:
   - includes `portable.flag` so `data/`, `rules/`, and `runtime/` live next to `Ambi.exe`;
   - requires no installation; prompts for UAC elevation when starting TUN mode.

> **Windows SmartScreen notice:** release binaries are not signed with a commercial EV Code Signing certificate, so Windows SmartScreen may show a warning on first run. Click **More info → Run anyway** and verify the file SHA-256 checksum against `SHA256SUMS.txt` attached to the release.

### Building from Source

Prerequisites: Windows 10 / 11 (x64), [Rust](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`), [NSIS 3.x](https://nsis.sourceforge.io/) (`makensis.exe` for building `setup.exe`), PowerShell.

```powershell
# 1. Fetch official sing-box.exe, xray.exe, and wintun.dll binaries into bin\
.\scripts\fetch-cores.ps1

# 2. Run unit tests and clippy lints
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 3. Build release binaries and package Portable ZIP + NSIS installer into dist-release\
.\scripts\build-release.ps1
```

---

## Repository Structure / Структура репозитория

```text
assets/            Application icon (icon.ico)
bin/               Directory for sing-box.exe, xray.exe, wintun.dll (excluded from Git)
crates/
  rf-vpn-core/     Subscription parsers, sing-box/Xray config generators, scanner, app rules, IPC
  rf-vpn-runner/   Tunnel process supervisor, CLI, and AmbiService Windows service
  ambi-ui/         Native GUI (iced + DX12), Win32 tray, and single-instance handler
installer/         NSIS installer script (ambi.nsi)
rules/             Bundled .srs rule-sets and initial user-*.json domain templates
scripts/           fetch-cores.ps1 and build-release.ps1
ui/                Local static assets for Zashboard web panel
reset-network.ps1  Emergency reset script for WinINET proxy, routes, and DNS cache
```

## License / Лицензия

Licensed under the **GNU General Public License v3.0 or later** ([`LICENSE`](LICENSE)).  
`Copyright (C) 2026 Ambi Contributors`.

Third-party component licenses (`sing-box`, `Xray-core`, `Wintun`, `Zashboard`, `Open Sans`, `iced`, and Rust crates) are listed in [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt).

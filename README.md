<div align="center">
  <img src="assets/mascot.svg" width="110" alt="Ambi mascot" />
  <h1>Ambi</h1>
  <p><strong>Нативный VPN-клиент с раздельным туннелированием для Windows и Android</strong><br />на базе <code>sing-box</code> и <code>Xray-core</code></p>
  <p>
    <a href="https://github.com/Gomegan/Ambi-VPN-Client/releases"><img src="https://img.shields.io/github/v/release/Gomegan/Ambi-VPN-Client?style=flat-square&color=238056&label=Release" alt="Release" /></a>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Android%208%2B-3b6fa8?style=flat-square" alt="Platform" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-2d2d38?style=flat-square" alt="License" /></a>
  </p>
  <p>
    <a href="#русский">Русский</a> ·
    <a href="#english">English</a> ·
    <a href="https://github.com/Gomegan/Ambi-VPN-Client/releases">Скачать релиз</a>
  </p>
</div>

### Интерфейс (базовый вид)

<table>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/connect.png" alt="Подключение" /><br /><sub>Главный экран и выбор маршрутов</sub></td>
    <td width="50%" align="center"><img src="assets/screenshots/servers.png" alt="Серверы и подписки" /><br /><sub>Серверы, подписки и фильтры</sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/apps.png" alt="Программы и сайты" /><br /><sub>Раздельное туннелирование по программам и доменам</sub></td>
    <td width="50%" align="center"><img src="assets/screenshots/settings.png" alt="Настройки" /><br /><sub>TUN, стек, DNS, HWID и локальные прокси-порты</sub></td>
  </tr>
</table>

---

## Русский

Нативный клиент маршрутизации трафика для **Windows** и **Android** на базе [`sing-box`](https://github.com/SagerNet/sing-box) (v1.12.12) и [`Xray-core`](https://github.com/XTLS/Xray-core) (v26.10.31) с общим ядром на Rust (`rf-vpn-core`).

- **Windows:** интерфейс на нативном окне [`tao`](https://github.com/tauri-apps/tao) + **WebView2** ([`wry`](https://github.com/tauri-apps/wry)), системный трей Win32, два режима поставки — установщик со службой `AmbiService` (запуск TUN без UAC) и Portable.
- **Android:** интерфейс на **Jetpack Compose** (`arm64-v8a`, `minSdk 26`, `targetSdk 35`), `VpnService` (`libsingbox_jni.so`), изолированный сервис `:xray` (`libxray_jni.so`), Rust JNI-мост (`libambi_core.so`) и плитка Quick Settings.

---

### Техническая архитектура и тайминги

#### 1. Автовыбор узла (баланс задержки и скорости + `urltest` в `sing-box`)

- **Автовыбор из Топ-5 (с v1.0.9 / v1.0.10):** после замера скорости (*«Пинг и скорость»*) и основной маршрут (`proxy-eu`), и маршрут **«ИИ и сервисы»** (`proxy-ai` среди узлов с рабочим Gemini / OpenAI / `AiUs`), и голосовые `Voice`-узлы берут до **5** самых быстрых по пингу рабочих кандидатов и выбирают лидера по сбалансированной метрике задержки и скорости: `(min_ttfb / ttfb)^0.45 × (mbps / max_mbps)^0.55` (с `v1.0.10` узлы через `Xray-мост` получают штраф `×0.85`, чтобы при равных показателях выбирался прямой `sing-box`-узел со стабильным UDP). Запасная `urltest`-группа ограничивается этим же Топ-5 пулом, чтобы `sing-box` не уходил на медленные или непроверенные серверы.
- Если замеров скорости ещё нет (первый запуск) или сработал fallback, `sing-box` автоматически тестирует активную группу узлов запросом `https://cp.cloudflare.com/generate_204`:

| Параметр `urltest` | Windows | Android | Назначение |
| --- | --- | --- | --- |
| `interval` | **`3m`** | **`25m`** | Период фоновой проверки задержек (на Android увеличен для экономии батареи) |
| `idle_timeout` | **`10m`** | **`35m`** | Через сколько простоя приостанавливаются фоновые пробы (`interval <= idle_timeout`) |
| `tolerance` | **`80` мс** | **`80` мс** | Гистерезис: переключение происходит, только если другой узел быстрее текущего более чем на 80 мс |
| `interrupt_exist_connections` | **`true`** | **`true`** | Сброс зависших сокетов при смене активного узла |

- В группу **`auto-eu`** попадают только безлимитные основные узлы (`!is_reserve`, исключены `Direct`, `Bypass`, а также TikTok-узлы, если есть обычные).
- В группу **`auto-ai`** попадают до 5 лучших безлимитных основных узлов, прошедших проверку ИИ (приоритет `Gemini ОК` → `OpenAI ОК` → роль `AiUs`). Если подходящих узлов нет, `proxy-ai` маршрутизируется через `proxy-eu`.
- В группу **`auto-bypass`** попадают только безлимитные узлы с ролью **Обход** (белые списки / БС).
- Лимитные/резервные подписки (`is_reserve = true`) **никогда** не включаются в автоматические `urltest`-группы.

#### 2. Трёхуровневое авторезервирование (`best` → `auto-eu`/`auto-ai` → `auto-bypass`) и возврат обратно

Когда в клиенте выбран **Автовыбор** (для основного маршрута и/или ИИ) и в подписке есть рабочие узлы **Обход** (`auto-bypass`), ручное переключение не требуется — работает фоновый watchdog:

- **Первый старт проверки:** через **`2.5 с`** после подключения туннеля.
- **Периодичность цикла watchdog:** каждые **`90 с`** на Windows и каждые **`150 с`** на Android (на Android проверки выполняются только при **разблокированном** экране `ACTION_USER_PRESENT` / `!isKeyguardLocked`, плюс внеочередной чек через **`1.5 с`** после разблокировки с троттлингом 30 с и через **`2.0 с`** при реальной смене физической сети в `NetworkCallback`).
- **Как происходит переключение:**
  1. Клиент запрашивает задержку активного узла (`GET /proxies/{target}/delay?url=https://cp.cloudflare.com/generate_204`, таймаут **`5000 мс`** на Windows / **`4000 мс`** на Android).
  2. Если узел недоступен — ждёт **`2 с`** и повторяет пробу **второй раз** (защита от ложного переключения при единичной потере пакета).
  3. При подтверждённом отказе сначала срабатывает fallback внутри Топ-5 (**узел → `auto-eu`** / для ИИ **`узел → auto-ai → proxy-eu`**). Если недоступна и вся обычная группа (например, БС / белые списки), селекторы `proxy-eu`, `proxy-ai` и `proxy-voice` переключаются на **`auto-bypass`** (на Windows со сбросом старых зависших сессий `DELETE /connections`).
- **Возврат на обычные серверы (failback):** на очередном тике watchdog проверяет лидера Топ-5 и группу `auto-eu`; как только обычные серверы снова отвечают — селекторы автоматически возвращаются к ним.

#### 3. Двухфазный сканер серверов (`scanner.rs`)

- **Фаза 1 — Доступность, анти-ТСПУ и ИИ:**
  - До **`4`** параллельных потоков (`PHASE1_CONCURRENCY = 4`), жёсткий таймаут **`25 с`** на узел.
  - Потоковая проба **`128 КБ`** (`131 072` байт) для выявления обрывов ТСПУ на 16–64 КБ и замера `ttfb_ms`.
  - Для прошедших пробу узлов параллельно проверяются внешний IP/страна, доступность **Gemini** и **OpenAI**.
  - Общий скан пропускает резервные подписки (для них есть отдельная кнопка *«Тест резерва»*).
- **Фаза 2 — Замер скорости (*«Пинг и скорость»*):**
  - Последовательный замер до **`5`** самых быстрых не-TikTok `EU`-узлов плюс до **`5`** самых быстрых ИИ-подходящих узлов (с дедупликацией; для каждого узла скачивается до **`8 МБ`** с отсечением TCP slow-start **`800 мс`**, активным окном **`3.5 с`** и таймаутом **`18 с`**).
  - При завершении скана при активном туннеле в режиме «Авто» кэш сразу сохраняется и `proxy-eu` / `proxy-ai` автоматически переключаются на нового лидера по задержке и скорости без перезапуска VPN.
  - **Умный фильтр обходов БС (с v1.0.5):** если хотя бы **1 обычный** узел прошёл Фазу 1, все узлы с ролью **Обход** (`NodeRole::Bypass`) **исключаются** из замера скорости, даже если их пинг ниже обычных. На обходы БС замер скорости переключается только тогда, когда ни один обычный узел не доступен (либо при ручном замере конкретного узла кнопкой спидометра).

#### 4. Сетевые компоненты, порты и изоляция

| Порт / интерфейс по умолчанию | Платформа | Назначение |
| --- | --- | --- |
| `rfvpn-tun` (`gVisor` / `Mixed`) | Windows / Android | Виртуальный TUN-интерфейс |
| `127.0.0.1:17808` | Windows / Android | Локальный `mixed`-прокси (HTTP + SOCKS5) |
| `127.0.0.1:17899` | Windows / Android | Тестовый SOCKS5-инбаунд с per-node авторизацией для сканера |
| `127.0.0.1:19097` | Windows / Android | Внутренний Clash API `sing-box` (с секретом в `clash-secret.txt`) |
| `127.0.0.1:20170` | Windows / Android | Локальный SOCKS5-мост `Xray-core` (для `xhttp`/`splithttp` и `finalmask`) |

- **Выход через физический адаптер без петли:** на Windows outbound `direct` привязывается к активному физическому интерфейсу (`bind_interface`); на Android сокеты защищаются от VPN-петли через `protect` / `android_setsocknetwork`.
- **Проверка конфликтов перед стартом TUN (Windows):** до подъёма туннеля сканируются адаптеры и процессы (`Happ`, `HappService`, `Hiddify`, `AmneziaVPN`, `WARP`, `OpenVPN`, `WireGuard`, `Zapret`/`winws`, `GoodbyeDPI`, `WinDivert`, сторонний системный прокси WinINET) с предложением безопасно остановить конфликты.
- **Защита от «сиротских» ядер (Windows):** `rf-vpn-runner` отслеживает родительский PID UI-процесса (`--parent-pid` + `WaitForSingleObject`) — при принудительном завершении окна или задачи служба/раннер автоматически гасят `sing-box`/`xray` и сбрасывают системный прокси.
- **Раздельное туннелирование и базы РФ:** режимы *«Только выбранные»* / *«Все, кроме исключений»*, пользовательские списки доменов (`user-direct.json`, `user-eu.json`, `user-us.json`, `user-block.json`) и **7** бинарных гео-баз РФ (`geoip-ru.srs`, `geosite-category-ru.srs`, `gov`, `bank`, `ecommerce`, `education`, `media`).

#### 5. Подписки и встроенное обновление

- **Подписки:** `https://`, ручные URI/JSON (`vless://`, `vmess://`, `trojan://`, `hy2://`, `ss://`), диплинки `incy://`, `ambi://`, `happ://` и добавление из буфера обмена. Фоновое автообновление безлимитных подписок проверяется каждые **15 минут** на Windows (при интервале `6 / 12 / 24 / 72` ч или `#profile-update-interval` от `1` до `168` ч).
- **Оптимизация энергопотребления на Android (с v1.0.9):** дедупликация событий `ConnectivityManager` / JNI-обновлений интерфейса в `PhysicalNetworkTracker`, отказ от лишних `FindConnectionOwner` Binder IPC на каждый UDP-поток при отсутствии выделенных `Voice`-узлов, отключение ежесекундных UI-рассылок трафика при свёрнутом или заблокированном экране, опрос `refreshSnapshot` только на активной вкладке «Подключение» (`25 с`) и увеличенные интервалы `urltest` (`25m` / `35m`).
- **Обновление клиента внутри приложения (Windows & Android):** проверка GitHub `releases/latest` (с веб-фолбэком на `github.com/.../releases/latest` + `expanded_assets` при `HTTP 403/429`), сверка SHA-256 по `SHA256SUMS.txt` и домена скачивания; при активном VPN проверка и загрузка идут сначала через туннель (`127.0.0.1:17808`) с фолбэком на прямое соединение (на Android при выключенном VPN — с автоподнятием временного прокси ядра).

---

### Установка (для пользователей)

Скачайте пакеты со страницы [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.10-win64-setup.exe`** — установщик для Windows (`Program Files\Ambi`):
   - устанавливает службу `AmbiService` (запуск TUN без повторного UAC);
   - хранит данные и подписки в `%LOCALAPPDATA%\Ambi`, регистрирует `incy://` и `ambi://`.
2. **`Ambi-1.0.10-win64-portable.zip`** — портативная версия для Windows:
   - содержит `portable.flag`, хранит `data/`, `rules/` и `runtime/` рядом с `Ambi.exe`.
3. **`Ambi-1.0.10-android-arm64-v8a.apk`** — клиент для Android 8.0+ (`arm64-v8a`).

> **Предупреждение Windows SmartScreen:** бинарные файлы Windows не подписаны коммерческим сертификатом EV Code Signing. При первом запуске выберите **«Подробнее» → «Выполнить в любом случае»** и при желании сверьте SHA-256 с файлом `SHA256SUMS.txt` из релиза.

---

### Сборка из исходников

#### Windows
Требования: Windows 10 / 11 (x64), [Rust](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`), [NSIS 3.x](https://nsis.sourceforge.io/), PowerShell.

```powershell
# 1. Скачать официальные sing-box.exe, xray.exe и wintun.dll в bin\
.\scripts\fetch-cores.ps1

# 2. Прогнать все тесты и Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 3. Собрать release-бинарники и упаковать setup.exe + portable.zip в dist-release\
.\scripts\build-release.ps1
```

#### Android
Требования: Android SDK (API 35) + NDK, `cargo-ndk`, JDK 17, Go (для пересборки JNI `.so` ядер), настроенный `..\tools\env-android.ps1` и локальный `android\keystore.properties` (или создаётся скриптом автоматически).

```powershell
# 1. Собрать нативные JNI-библиотеки (libambi_core.so, libsingbox_jni.so, libxray_jni.so)
.\scripts\build-android-cores.ps1

# 2. Собрать и подписать релизный APK (с проверкой zipalign -P 16 и apksigner v2/v3)
.\scripts\build-android-apk.ps1
```

---

## English

Native split-tunneling and traffic routing client for **Windows** and **Android**, powered by [`sing-box`](https://github.com/SagerNet/sing-box) (v1.12.12), [`Xray-core`](https://github.com/XTLS/Xray-core) (v26.10.31), and a shared Rust core (`rf-vpn-core`).

- **Windows:** native window ([`tao`](https://github.com/tauri-apps/tao)) + **WebView2** ([`wry`](https://github.com/tauri-apps/wry)), Win32 tray, available as an installer with the `AmbiService` LocalSystem service (UAC-free TUN) or a standalone Portable archive.
- **Android:** **Jetpack Compose** UI (`arm64-v8a`, `minSdk 26`, `targetSdk 35`), foreground `VpnService` (`libsingbox_jni.so`), isolated `:xray` process (`libxray_jni.so`), Rust JNI bridge (`libambi_core.so`), and a Quick Settings tile.

---

### Technical Architecture & Timings

#### 1. Top-5 Latency + Speed Selection & `urltest` inside `sing-box`

- **Top-5 Auto-selection (v1.0.9+ / v1.0.10+):** after speed benchmarking (*Ping & Speed*), Main (`proxy-eu`), AI & Services (`proxy-ai` across Gemini / OpenAI / `AiUs` nodes), and dedicated `Voice` groups rank up to **`5`** lowest-latency working candidates using the composite score `(min_ttfb / ttfb)^0.45 × (mbps / max_mbps)^0.55` (since `v1.0.10`, Xray-bridge nodes receive a `×0.85` score factor so direct `sing-box` nodes win at comparable metrics for steadier UDP) and select the balanced winner directly. The backup `urltest` outbound is scoped to that same Top-5 pool so traffic never drifts onto slow or untested servers.
- Before speed measurements exist (or during fallback), `sing-box` probes active groups against `https://cp.cloudflare.com/generate_204`:

| Parameter | Windows | Android | Purpose |
| --- | --- | --- | --- |
| `interval` | **`3m`** | **`25m`** | Background latency probe interval (relaxed on Android for battery life) |
| `idle_timeout` | **`10m`** | **`35m`** | Inactivity timeout before pausing background probes (`interval <= idle_timeout`) |
| `tolerance` | **`80` ms** | **`80` ms** | Hysteresis: switches only if another node is >80 ms faster than the active one |
| `interrupt_exist_connections` | **`true`** | **`true`** | Closes active sockets when switching outbounds |

- **`auto-eu`** includes only non-reserve regular nodes (`!is_reserve`, excluding `Direct`, `Bypass`, and TikTok-only nodes unless no other regular nodes exist).
- **`auto-ai`** includes up to 5 top non-reserve AI-verified nodes (`Gemini OK` → `OpenAI OK` → `AiUs`), falling back to `proxy-eu` otherwise.
- **`auto-bypass`** includes only non-reserve whitelist-bypass relays (`NodeRole::Bypass`).
- Metered/reserve nodes (`is_reserve = true`) are **never** placed into automatic `urltest` groups.

#### 2. 3-Tier Failover (`best` → `auto-eu`/`auto-ai` → `auto-bypass`) & Failback

When **Auto** is active for Main and/or AI in Normal mode, multi-tier failover runs automatically:

- **Initial check after connect:** **`2.5 s`**.
- **Watchdog polling cadence:** every **`90 s`** on Windows and **`150 s`** on Android (runs on Android only when the device is **unlocked** via `ACTION_USER_PRESENT` / `!isKeyguardLocked`, plus **`1.5 s`** after unlock with a 30 s cooldown and **`2.0 s`** after actual physical network changes).
- **Failover trigger:**
  1. Probes the active node via local Clash API (`GET /proxies/{target}/delay?url=https://cp.cloudflare.com/generate_204`, timeout **`5000 ms`** on Windows / **`4000 ms`** on Android).
  2. On failure, waits **`2 s`** and probes **a second time** to prevent switching on transient single-packet drops.
  3. On confirmed failure, tries failing over within Top-5 first (**node → `auto-eu`**, and for AI **`node → auto-ai → proxy-eu`**); if the regular pool also fails (e.g. whitelist throttling), switches `proxy-eu`, `proxy-ai`, and `proxy-voice` to **`auto-bypass`** (selectively closing non-direct sockets on Windows).
- **Automatic failback:** subsequent watchdog ticks probe the Top-5 leader / `auto-eu` and cleanly restore regular selectors as soon as connectivity returns.

#### 3. Two-Phase Server Scanner (`scanner.rs`)

- **Phase 1 (Availability, Anti-DPI & AI check):**
  - Up to **`4`** concurrent probes (`PHASE1_CONCURRENCY = 4`), **`25 s`** hard timeout per node.
  - **`128 KB`** (`131,072` bytes) stream probe detects TSPU/DPI mid-stream stalls at 16–64 KB and records `ttfb_ms`.
  - Passing nodes concurrently check exit IP/country, **Gemini**, and **OpenAI** reachability.
  - Primary scans skip reserve nodes (tested separately via *Test Reserve*).
- **Phase 2 (Throughput Speed Test):**
  - Sequentially measures top **`5`** lowest-latency non-TikTok `EU` nodes plus up to **`5`** lowest-latency AI-eligible nodes (deduplicated; **`8 MB`** transfer per node, discarding an **`800 ms`** TCP slow-start warmup, **`3.5 s`** measurement window, **`18 s`** hard timeout).
  - On scan completion while connected in Auto mode, metrics are persisted and live `proxy-eu` / `proxy-ai` selectors immediately switch to the Top-5 latency+speed winners without reconnecting.
  - **Smart Bypass exclusion (v1.0.5+):** whenever **at least 1** regular (`role != Bypass`) node passes Phase 1, all `NodeRole::Bypass` relays are excluded from Phase 2 speed measurements even if their ping is lower; Phase 2 only falls back to testing `Bypass` speeds when 0 regular nodes are reachable (or when explicitly invoked per node via the speedometer button).

#### 4. Local Ports, Split Tunneling & Conflict Preflight

| Default port / interface | Platform | Role |
| --- | --- | --- |
| `rfvpn-tun` (`gVisor` / `Mixed`) | Windows / Android | Virtual TUN interface |
| `127.0.0.1:17808` | Windows / Android | Local mixed HTTP + SOCKS5 inbound |
| `127.0.0.1:17899` | Windows / Android | Per-node authenticated SOCKS5 test inbound for scanner |
| `127.0.0.1:19097` | Windows / Android | Local Clash API endpoint (`clash-secret.txt`) |
| `127.0.0.1:20170` | Windows / Android | Local `Xray-core` SOCKS5 bridge (`xhttp` / `splithttp` / `finalmask`) |

- **Routing & safety:** physical `bind_interface` binding on Windows (`protect` / `android_setsocknetwork` on Android), parent-PID watchdog in `rf-vpn-runner` so `sing-box`/`xray` never linger if the UI crashes or is killed, pre-flight TUN conflict detector (`Happ`, `Hiddify`, `AmneziaVPN`, `WARP`, `OpenVPN`, `WireGuard`, `Zapret`, `GoodbyeDPI`, `WinDivert`, foreign WinINET proxy), 7 regional RU `.srs` rule sets, and in-app updater with GitHub web/redirect fallback on HTTP 403/429 + `SHA256SUMS.txt` verification.
- **Android battery optimizations (v1.0.9+):** deduplicated `PhysicalNetworkTracker` snapshots and capability-bit filtering across `:vpn`/`:xray`, omitting `package_name` `FindConnectionOwner` Binder IPC on UDP flows when `proxy-voice` shares `proxy-eu`, gating live telemetry and watchdog probes on device unlock (`USER_PRESENT`), suppressing background UI rate broadcasts, `25 s` Connect-tab snapshot polling, and `25m`/`35m` Android `urltest` intervals.

---

### Installation

Download packages from [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.10-win64-setup.exe`** — Windows installer (`Program Files\Ambi`, `AmbiService` for UAC-free TUN, state in `%LOCALAPPDATA%\Ambi`).
2. **`Ambi-1.0.10-win64-portable.zip`** — Windows portable archive (`portable.flag`, state in local `data/`, `rules/`, `runtime/`).
3. **`Ambi-1.0.10-android-arm64-v8a.apk`** — Android 8.0+ APK (`arm64-v8a`).

> **Windows SmartScreen notice:** Windows binaries are not signed with a commercial EV Code Signing certificate. Click **More info → Run anyway** and verify checksums against `SHA256SUMS.txt`.

---

## Repository Structure / Структура репозитория

```text
.github/workflows/   GitHub Actions release workflow (Windows CI)
android/
  app/               Jetpack Compose Android client (Kotlin)
  go-singbox/        Go c-shared JNI wrapper over sing-box (libsingbox_jni.so)
  go-xray/           Go c-shared JNI wrapper over Xray-core (libxray_jni.so)
assets/              Application mascot SVG (mascot.svg), icon (icon.ico), and README screenshots
bin/                 Directory for sing-box.exe, xray.exe, wintun.dll (excluded from Git)
crates/
  rf-vpn-core/       Shared core: parsers, sing-box/Xray config generators, scanner, conflicts, updater, backup
  rf-vpn-runner/     Elevated tunnel process supervisor, parent-PID watchdog, AmbiService Windows service
  ambi-ui/           Windows WebView2 (wry+tao) host, Win32 tray, and frontend assets (crates/ambi-ui/web/)
  ambi-android-ffi/  Rust JNI bridge exposing rf-vpn-core to Android (libambi_core.so)
installer/           NSIS installer script (ambi.nsi)
rules/               Bundled .srs rule-sets and initial user-*.json domain templates
scripts/             fetch-cores.ps1, build-release.ps1, build-android-cores.ps1, build-android-apk.ps1
ui/                  Local static assets for Zashboard web UI
reset-network.ps1    Emergency reset script for WinINET proxy, routes, and DNS cache
```

## License / Лицензия

Licensed under the **GNU General Public License v3.0 or later** ([`LICENSE`](LICENSE)).  
`Copyright (C) 2026 Ambi Contributors`.

Third-party component licenses (`sing-box`, `Xray-core`, `Wintun`, `Zashboard`, `wry`, `tao`, and Rust/Android dependencies) are listed in [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt).

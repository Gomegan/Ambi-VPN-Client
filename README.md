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

#### 1. Автовыбор узла (баланс задержки и скорости + нативный `auto-udp` + `urltest`)

- **Автовыбор из Топ-5:** после замера скорости (*«Пинг и скорость»*) основной маршрут (`proxy-eu`), маршрут **«ИИ и сервисы»** (`proxy-ai` среди узлов с рабочим Gemini / OpenAI / `AiUs`) и голосовые `Voice`-узлы берут до **5** самых быстрых по пингу рабочих кандидатов и ранжируют их по сбалансированной метрике задержки и скорости: `(min_ttfb / ttfb)^0.45 × (mbps / max_mbps)^0.55` (узлы через `Xray-мост` получают штраф `×0.85`, чтобы при равных показателях выбирался прямой `sing-box`-узел). Группы `urltest` ограничиваются этим Топ-5 пулом в порядке убывания рейтинга, поэтому `sing-box` стартует с лидера и не уходит на медленные серверы.
- **Выделенный UDP-маршрут (`proxy-udp` / `auto-udp`):** не-QUIC UDP-трафик (игры, звонки) направляется через `proxy-udp`, где приоритет получают нативные UDP-протоколы (`Hysteria2`, `TUIC`, `Shadowsocks`) и прямые `sing-box`-узлы без TCP-моста Xray. Браузерный QUIC (`udp/443`) отклоняется для проксируемых доменов, чтобы браузеры переходили на TCP без двойного контроля перегрузки.
- Параметры фоновых `urltest`-групп (`https://cp.cloudflare.com/generate_204`):

| Параметр `urltest` | Windows | Android | Назначение |
| --- | --- | --- | --- |
| `interval` | **`3m`** | **`5m`** | Период фоновой проверки задержек активной группы |
| `idle_timeout` | **`10m`** | **`15m`** | Через сколько простоя приостанавливаются фоновые пробы (`interval <= idle_timeout`) |
| `tolerance` | **`150` мс** (`80` мс для `auto-bypass`) | **`150` мс** (`80` мс для `auto-bypass`) | Гистерезис: удержание лидера Топ-5, переключение только при выигрыше >150 мс |
| `interrupt_exist_connections` | **`false`** (`proxy-eu` / `proxy-udp` / `auto-*`), **`true`** (`auto-bypass`, `proxy-ai`, `proxy-voice`) | **`false`** (`proxy-eu` / `proxy-udp` / `auto-*`), **`true`** (`auto-bypass`, `proxy-ai`, `proxy-voice`) | Смена узла не рвёт живые игровые и потоковые сессии; зависшие соединения закрываются точечно через `DELETE /connections/{id}` |

- В группу **`auto-eu`** попадают только безлимитные основные узлы (`!is_reserve`, исключены `Direct`, `Bypass`, а также специализированные узлы `TikTok` и `YouTube / без рекламы`, если есть обычные).
- В группу **`auto-ai`** попадают до 5 лучших безлимитных основных узлов, прошедших проверку ИИ (приоритет `Gemini ОК` → `OpenAI ОК` → роль `AiUs`). Если подходящих узлов нет, `proxy-ai` маршрутизируется через `proxy-eu`.
- В группу **`auto-bypass`** попадают только безлимитные узлы с ролью **Обход** (белые списки / БС).
- Лимитные/резервные подписки (`is_reserve = true`) **никогда** не включаются в автоматические `urltest`-группы.

#### 2. Watchdog, анти-ТСПУ проба 128 КБ и авторезервирование

Когда выбран **Автовыбор**, фоновый watchdog следит не только за доступностью узла, но и за тихими обрывами ТСПУ на 16–64 КБ:

- **Первый старт проверки:** через **`2.5 с`** после подключения туннеля.
- **Периодичность цикла watchdog:** каждые **`90 с`** на Windows и каждые **`150 с`** на Android (на Android проверки выполняются только при **разблокированном** экране `ACTION_USER_PRESENT` / `!isKeyguardLocked`, плюс внеочередной чек через **`1.5 с`** после разблокировки с троттлингом 30 с и через **`2.0 с`** при смене физической сети в `NetworkCallback`).
- **Анти-ТСПУ проба 128 КБ и понижение узла на 30 минут:**
  1. Раз в **15 минут** (а также реактивно при ≥ 2 «застрявших» соединениях 16–64 КБ) watchdog прогоняет через активный узел `proxy-eu` / `proxy-udp` потоковую пробу **128 КБ** с повтором через **2 с**.
  2. Если проба дважды обрывается, проблемный узел понижается на **30 минут**, селектор переключается на следующий здоровый узел Топ-5, а соединения именно проблемного узла точечно закрываются (`DELETE /connections/{id}`).
  3. При недоступности всего обычного пула (например, режим белых списков) селекторы `proxy-eu`, `proxy-ai`, `proxy-voice` и `proxy-udp` переводятся на **`auto-bypass`** и автоматически возвращаются обратно после восстановления обычных узлов.
- **Независимая UDP-телеметрия (`socks-telemetry`):** отдельный per-launch SOCKS5-вход с авторизацией измеряет RTT через `proxy-udp` (keep-alive `generate_204`, шаг **5 с** при активных UDP-сессиях / **12 с** при разблокированном экране, буфер 300 записей с локальным временем `ЧЧ:ММ:СС`) без обращения к Clash `/delay`, поэтому телеметрия не искажает историю `urltest`.

#### 3. Двухфазный сканер серверов (`scanner.rs`)

- **Фаза 1 — Доступность, анти-ТСПУ и ИИ:**
  - До **`4`** параллельных потоков (`PHASE1_CONCURRENCY = 4`), жёсткий таймаут **`25 с`** на узел.
  - Потоковая проба **`128 КБ`** (`131 072` байт) для выявления обрывов ТСПУ на 16–64 КБ и замера `ttfb_ms`.
  - Для прошедших пробу узлов параллельно проверяются внешний IP/страна, доступность **Gemini** и **OpenAI**.
  - Общий скан пропускает резервные подписки (для них есть отдельная кнопка *«Тест резерва»*).
- **Фаза 2 — Замер скорости (*«Пинг и скорость»*):**
  - Последовательный замер до **`5`** самых быстрых обычных `EU`-узлов (без специализированных `TikTok` и `YouTube / без рекламы`) плюс до **`5`** самых быстрых ИИ-подходящих узлов (с дедупликацией; для каждого узла скачивается до **`8 МБ`** с отсечением TCP slow-start **`800 мс`**, активным окном **`3.5 с`** и таймаутом **`18 с`**).
  - При завершении скана при активном туннеле в режиме «Авто» кэш сразу сохраняется и `proxy-eu` / `proxy-ai` автоматически переключаются на нового лидера по задержке и скорости без перезапуска VPN.
  - **Умный фильтр обходов БС:** если хотя бы **1 обычный** узел прошёл Фазу 1, все узлы с ролью **Обход** (`NodeRole::Bypass`) **исключаются** из замера скорости, даже если их пинг ниже обычных. На обходы БС замер скорости переключается только тогда, когда ни один обычный узел не доступен (либо при ручном замере конкретного узла кнопкой спидометра).

#### 4. Сетевые компоненты, порты и безопасность

| Порт / интерфейс по умолчанию | Платформа | Назначение |
| --- | --- | --- |
| `rfvpn-tun` (`gVisor`/`Mixed`, IPv4+IPv6 на Windows; `gVisor`, IPv4 на Android) | Windows / Android | Виртуальный TUN-интерфейс (исключает утечки IPv6 мимо туннеля) |
| `127.0.0.1:17808` | Windows / Android | Локальный `mixed`-прокси (HTTP + SOCKS5 с сохраняемыми случайными логином и паролем; блокирует loopback/TUN-подсети от SSRF) |
| `127.0.0.1:17899` | Windows / Android | Тестовый SOCKS5-инбаунд с per-node авторизацией для сканера |
| `127.0.0.1:<ephemeral>` (`socks-telemetry`) | Windows / Android | Изолированный SOCKS5-вход телеметрии с per-run логином/паролем |
| `127.0.0.1:19097` | Windows / Android | Внутренний Clash API `sing-box` (с секретом в `clash-secret.txt`) |
| `127.0.0.1:20170` | Windows / Android | Локальный SOCKS5-мост `Xray-core` (для `xhttp`/`splithttp`, `finalmask` и `brutal`) |

- **Выход через физический адаптер и устойчивый DNS:** на Windows outbound `direct` привязывается к активному физическому интерфейсу (`bind_interface`); на Android сокеты защищаются через `protect` / `android_setsocknetwork`, а `dns-direct` использует `ambiLocalDNS` с операторскими DNS и резервом `direct_dns`. В `Xray-core` при старте и смене сети выполняется проба DoH-резолверов (приоритет зарубежных DoH, фильтр заглушек `unexpectedIPs` на Яндексе + прямой резерв UDP:53 `dns-internal → direct`). Локальные DoT-пробы к TUN/loopback (`port 853`) отклоняются без блокировки системного Private DNS, а заблокированные пользователем домены (`user-block`) получают DNS `NXDOMAIN`.
- **Граница привилегий Windows (`AmbiService`):** именованный канал службы защищён SDDL ACL, проверяет PID/сессию/integrity (>= Medium) и путь образа `Ambi.exe`, хранит рабочие файлы службы (`control.json`, `clash-secret.txt`, логи) в изолированном каталоге `%ProgramData%\Ambi\service-runtime\<user-sid>\` (`SY:F, BA:F, <sid>:R`), разрешает запуск только канонизированных бинарников внутри каталога установки и отслеживает родительский PID (`--parent-pid`), чтобы `sing-box`/`xray` никогда не оставались «сиротами».
- **Защита подписок, `XrayJson` и TLS по умолчанию:** строгий allowlist полей `streamSettings`/`tlsSettings`/`realitySettings`/`downloadSettings`, защита от DNS rebinding (`PublicIpOnlyResolver` на запросах и редиректах); незашифрованные подписки `http://` и небезопасные TLS-узлы (`allowInsecure=1` / `tls.insecure`) по умолчанию заблокированы и разрешаются **только** после явного предупреждения и подтверждения пользователя.
- **Проверка конфликтов перед стартом TUN (Windows):** до подъёма туннеля сканируются адаптеры и процессы (`Happ`, `HappService`, `Hiddify`, `AmneziaVPN`, `WARP`, `OpenVPN`, `WireGuard`, `Zapret`/`winws`, `GoodbyeDPI`, `WinDivert`, сторонний системный прокси WinINET) с предложением безопасно остановить конфликты.
- **Интерфейс для массового пользователя:** все инженерные параметры (*Режим работы*, *Стек TUN*, *Прямой РФ DNS*, *Device HWID*, *allowInsecure*, *Локальные прокси-порты*, *Zashboard*, логи ядер) убраны в свёрнутую секцию **«Расширенные настройки»** на Windows и Android.
- **Раздельное туннелирование и базы РФ:** режимы *«Только выбранные»* / *«Все, кроме исключений»*, пользовательские списки доменов (`user-direct.json`, `user-eu.json`, `user-us.json`, `user-block.json`) и **7** бинарных гео-баз РФ (`geoip-ru.srs`, `geosite-category-ru.srs`, `gov`, `bank`, `ecommerce`, `education`, `media`).

#### 5. Подписки и встроенное обновление

- **Подписки:** `https://` (и `http://` после явного подтверждения), ручные URI/JSON (`vless://`, `vmess://`, `trojan://`, `hy2://`, `ss://`), диплинки `incy://`, `ambi://`, `happ://` (на Android — с явным диалогом подтверждения для внешних ссылок) и предзаполнение из буфера обмена. Фоновое автообновление безлимитных подписок проверяется каждые **15 минут** на Windows (при интервале `6 / 12 / 24 / 72` ч или `#profile-update-interval` от `1` до `168` ч).
- **Оптимизация энергопотребления на Android:** дедупликация событий `ConnectivityManager` / JNI-обновлений интерфейса в `PhysicalNetworkTracker`, отказ от лишних `FindConnectionOwner` Binder IPC на каждый UDP-поток при отсутствии выделенных `Voice`-узлов, отключение ежесекундных UI-рассылок трафика при свёрнутом или заблокированном экране, опрос `refreshSnapshot` только на активной вкладке «Подключение» (`25 с`).
- **Обновление клиента внутри приложения (Windows & Android):** проверка GitHub `releases/latest` (с веб-фолбэком при `HTTP 403/429`), **обязательная (fail-closed)** сверка SHA-256 по `SHA256SUMS.txt` (+ проверка криптографической подписи Ed25519 `SHA256SUMS.txt.sig` по сырым байтам, обязательная на CI-релизах через `AMBI_UPDATE_PUBKEY_HEX`, и проверка сертификата подписи `apkContentsSigners` скачанного APK на Android; без v1 JAR-подписи). Стартовый URL ограничен на `github.com/Gomegan/Ambi-VPN-Client/releases/download/...` (GitHub CDN — только на редиректах), через `PublicIpOnlyResolver`; при активном VPN проверка и загрузка идут сначала через туннель (`127.0.0.1:17808`) с фолбэком на прямое соединение (на Android при выключенном VPN — с автоподнятием временного прокси ядра).

---

### Установка (для пользователей)

Скачайте пакеты со страницы [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.17-win64-setup.exe`** — установщик для Windows (`Program Files\Ambi`):
   - устанавливает службу `AmbiService` (запуск TUN без повторного UAC);
   - хранит данные и подписки в `%LOCALAPPDATA%\Ambi`, регистрирует `incy://` и `ambi://`.
2. **`Ambi-1.0.17-win64-portable.zip`** — портативная версия для Windows:
   - содержит `portable.flag`, хранит `data/`, `rules/` и `runtime/` рядом с `Ambi.exe`.
3. **`Ambi-1.0.17-android-arm64-v8a.apk`** — клиент для Android 8.0+ (`arm64-v8a`).

> **Предупреждение Windows SmartScreen:** бинарные файлы Windows не подписаны коммерческим сертификатом EV Code Signing. При первом запуске выберите **«Подробнее» → «Выполнить в любом случае»** и при желании сверьте SHA-256 с файлом `SHA256SUMS.txt` из релиза.

---

### Сборка из исходников

#### Windows
Требования: Windows 10 / 11 (x64), [Rust](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`), [NSIS 3.x](https://nsis.sourceforge.io/), PowerShell.

```powershell
# 1. Скачать официальные sing-box.exe, xray.exe и wintun.dll в bin\ (с проверкой SHA-256)
.\scripts\fetch-cores.ps1

# 2. Прогнать все тесты и Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 3. Собрать release-бинарники и упаковать setup.exe + portable.zip в dist-release\
.\scripts\build-release.ps1
```

#### Android
Требования: Android SDK (API 35) + NDK, `cargo-ndk`, JDK 21 (или 17+), Go (для пересборки JNI `.so` ядер), настроенный `..\tools\env-android.ps1` и локальный `android\keystore.properties` (или создаётся скриптом автоматически).

```powershell
# 1. Собрать нативные JNI-библиотеки (libambi_core.so, libsingbox_jni.so, libxray_jni.so)
.\scripts\build-android-cores.ps1

# 2. Собрать и подписать релизный APK (с проверкой zipalign -P 16 и apksigner v2/v3)
.\scripts\build-android-apk.ps1
```

---

## English

Native split-tunneling and traffic routing client for **Windows** and **Android**, powered by [`sing-box`](https://github.com/SagerNet/sing-box) (v1.12.12), [`Xray-core`](https://github.com/XTLS/Xray-core) (v26.10.31), and a shared Rust core (`rf-vpn-core`).

- **Windows:** native window ([`tao`](https://github.com/tauri-apps/tao)) + **WebView2** ([`wry`](https://github.com/tauri-apps/wry)), Win32 tray, available as an installer with the hardened `AmbiService` LocalSystem service (UAC-free TUN) or a standalone Portable archive.
- **Android:** **Jetpack Compose** UI (`arm64-v8a`, `minSdk 26`, `targetSdk 35`), foreground `VpnService` (`libsingbox_jni.so`), isolated `:xray` process (`libxray_jni.so`), Rust JNI bridge (`libambi_core.so`), and a Quick Settings tile.

---

### Technical Architecture & Timings

#### 1. Top-5 Latency + Speed Selection, Native `auto-udp` & `urltest`

- **Top-5 Auto-selection:** after speed benchmarking (*Ping & Speed*), Main (`proxy-eu`), AI & Services (`proxy-ai` across Gemini / OpenAI / `AiUs` nodes), and dedicated `Voice` groups rank up to **`5`** lowest-latency working candidates using the composite score `(min_ttfb / ttfb)^0.45 × (mbps / max_mbps)^0.55` (Xray-bridge nodes receive a `×0.85` factor so native `sing-box` nodes win at comparable metrics). Each `urltest` group is ordered by score and scoped to that Top-5 pool so traffic starts on the leader and never drifts onto untested relays.
- **Dedicated UDP / Gaming Route (`proxy-udp` / `auto-udp`):** non-QUIC UDP traffic routes through `proxy-udp`, preferring native UDP transports (`Hysteria2`, `TUIC`, `Shadowsocks`) and direct `sing-box` relays without the Xray TCP-to-SOCKS5 hop. Browser QUIC (`udp/443`) is rejected for proxied domains so browsers stay on TCP without nested congestion control.
- Background `urltest` parameters (`https://cp.cloudflare.com/generate_204`):

| Parameter | Windows | Android | Purpose |
| --- | --- | --- | --- |
| `interval` | **`3m`** | **`5m`** | Background latency probe interval |
| `idle_timeout` | **`10m`** | **`15m`** | Inactivity timeout before pausing background probes (`interval <= idle_timeout`) |
| `tolerance` | **`150` ms** (`80` ms for `auto-bypass`) | **`150` ms** (`80` ms for `auto-bypass`) | Hysteresis: holds the Top-5 leader until another candidate is >150 ms faster |
| `interrupt_exist_connections` | **`false`** (`proxy-eu` / `proxy-udp` / `auto-*`), **`true`** (`auto-bypass`, `proxy-ai`, `proxy-voice`) | **`false`** (`proxy-eu` / `proxy-udp` / `auto-*`), **`true`** (`auto-bypass`, `proxy-ai`, `proxy-voice`) | Prevents dropping live games/streams on routine ticks; failed relays are evicted selectively via `DELETE /connections/{id}` |

- **`auto-eu`** includes only non-reserve regular nodes (`!is_reserve`, excluding `Direct`, `Bypass`, and specialty `TikTok` / `YouTube no-ads` nodes unless no other regular nodes exist).
- **`auto-ai`** includes up to 5 top non-reserve AI-verified nodes (`Gemini OK` → `OpenAI OK` → `AiUs`), falling back to `proxy-eu` otherwise.
- **`auto-bypass`** includes only non-reserve whitelist-bypass relays (`NodeRole::Bypass`).
- Metered/reserve nodes (`is_reserve = true`) are **never** placed into automatic `urltest` groups.

#### 2. Watchdog, 128 KB Anti-DPI Probe & Failover

When **Auto** is active in Normal mode, the background watchdog monitors both reachability and silent mid-stream DPI/TSPU drops (16–64 KB):

- **Initial check after connect:** **`2.5 s`**.
- **Watchdog polling cadence:** every **`90 s`** on Windows and **`150 s`** on Android (runs on Android only when the device is **unlocked** via `ACTION_USER_PRESENT` / `!isKeyguardLocked`, plus **`1.5 s`** after unlock with a 30 s cooldown and **`2.0 s`** after physical network changes).
- **128 KB anti-DPI probe & 30-minute demotion:**
  1. Every **15 minutes** (and reactively when ≥ 2 connections stall between 16–64 KB), the watchdog streams a **128 KB** probe through the active `proxy-eu` / `proxy-udp` leaf (with a **2 s** retry).
  2. On confirmed failure, the broken leaf is demoted for **30 minutes**, the selector switches directly to the next healthy Top-5 candidate, and only sockets belonging to the broken leaf are closed (`DELETE /connections/{id}`).
  3. If the entire regular pool fails (e.g. whitelist throttling), `proxy-eu`, `proxy-ai`, `proxy-voice`, and `proxy-udp` fail over to **`auto-bypass`** and automatically fail back once regular relays recover.
- **Out-of-band UDP telemetry (`socks-telemetry`):** a per-launch authenticated SOCKS5 inbound (`socks-telemetry → proxy-udp`) measures keep-alive `generate_204` RTT (**5 s** during active proxied UDP, **12 s** while unlocked/idle, 300-entry ring buffer with local `HH:MM:SS` timestamps) without calling Clash `/delay`, so telemetry never pollutes `urltest` history.

#### 3. Two-Phase Server Scanner (`scanner.rs`)

- **Phase 1 (Availability, Anti-DPI & AI check):**
  - Up to **`4`** concurrent probes (`PHASE1_CONCURRENCY = 4`), **`25 s`** hard timeout per node.
  - **`128 KB`** (`131,072` bytes) stream probe detects TSPU/DPI mid-stream stalls at 16–64 KB and records `ttfb_ms`.
  - Passing nodes concurrently check exit IP/country, **Gemini**, and **OpenAI** reachability.
  - Primary scans skip reserve nodes (tested separately via *Test Reserve*).
- **Phase 2 (Throughput Speed Test):**
  - Sequentially measures top **`5`** lowest-latency regular `EU` nodes (excluding specialty `TikTok` / `YouTube no-ads` relays) plus up to **`5`** lowest-latency AI-eligible nodes (deduplicated; **`8 MB`** transfer per node, discarding an **`800 ms`** TCP slow-start warmup, **`3.5 s`** measurement window, **`18 s`** hard timeout).
  - On scan completion while connected in Auto mode, metrics are persisted and live `proxy-eu` / `proxy-ai` selectors immediately switch to the Top-5 latency+speed winners without reconnecting.
  - **Smart Bypass exclusion:** whenever **at least 1** regular (`role != Bypass`) node passes Phase 1, all `NodeRole::Bypass` relays are excluded from Phase 2 speed measurements even if their ping is lower; Phase 2 only falls back to testing `Bypass` speeds when 0 regular nodes are reachable (or when explicitly invoked per node via the speedometer button).

#### 4. Local Ports, Security & Split Tunneling

| Default port / interface | Platform | Role |
| --- | --- | --- |
| `rfvpn-tun` (`gVisor`/`Mixed`, IPv4+IPv6 on Windows; `gVisor`, IPv4 on Android) | Windows / Android | Virtual TUN interface (prevents IPv6 bypass leaks) |
| `127.0.0.1:17808` | Windows / Android | Local `mixed` HTTP + SOCKS5 inbound (persisted random username/password auth; blocks loopback/TUN SSRF targets) |
| `127.0.0.1:17899` | Windows / Android | Per-node authenticated SOCKS5 test inbound for scanner |
| `127.0.0.1:<ephemeral>` (`socks-telemetry`) | Windows / Android | Per-launch authenticated SOCKS5 telemetry inbound |
| `127.0.0.1:19097` | Windows / Android | Local Clash API endpoint (`clash-secret.txt`) |
| `127.0.0.1:20170` | Windows / Android | Local `Xray-core` SOCKS5 bridge (`xhttp` / `splithttp` / `finalmask` / `brutal`) |

- **Routing, DNS & security:** physical `bind_interface` binding on Windows (`protect` / `android_setsocknetwork` + `ambiLocalDNS` on Android); DoH pre-flight probing in Xray with overseas priority, `unexpectedIPs` filtering on Yandex DoH, and direct UDP:53 fallback (`dns-internal → direct`); local TUN/loopback DoT (`port 853`) rejection preserving Android Private DNS and `NXDOMAIN` DNS blocking for `user-block`; strict `XrayJson` allowlist and `PublicIpOnlyResolver` DNS-rebinding defense; hardened `AmbiService` named-pipe ACL + integrity/session/path validation + isolated `%ProgramData%\Ambi\service-runtime\<user-sid>\` runtime directory + parent-PID watchdog; fail-closed `SHA256SUMS.txt` + Ed25519 `SHA256SUMS.txt.sig` raw-byte verification (required on tagged CI releases via `AMBI_UPDATE_PUBKEY_HEX`, strict `releases/download` origin + redirect-only CDN, Android `apkContentsSigners` pinning, v2/v3 APK signing only); explicit opt-in warnings before allowing `http://` subscriptions or `allowInsecure` TLS; and collapsed **Advanced Settings** keeping day-to-day UI clean on both Windows and Android.
- **Android battery optimizations:** deduplicated `PhysicalNetworkTracker` snapshots across `:vpn`/`:xray`, omitting `FindConnectionOwner` Binder IPC on UDP flows when `proxy-voice` shares `proxy-eu`, gating live telemetry and watchdog probes on device unlock (`USER_PRESENT`), suppressing background UI rate broadcasts, and `25 s` Connect-tab snapshot polling.

---

### Installation

Download packages from [**Releases**](https://github.com/Gomegan/Ambi-VPN-Client/releases):

1. **`Ambi-1.0.17-win64-setup.exe`** — Windows installer (`Program Files\Ambi`, `AmbiService` for UAC-free TUN, state in `%LOCALAPPDATA%\Ambi`).
2. **`Ambi-1.0.17-win64-portable.zip`** — Windows portable archive (`portable.flag`, state in local `data/`, `rules/`, `runtime/`).
3. **`Ambi-1.0.17-android-arm64-v8a.apk`** — Android 8.0+ APK (`arm64-v8a`).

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
scripts/             fetch-cores.ps1, build-release.ps1, gen-update-key.ps1, build-android-cores.ps1, build-android-apk.ps1
ui/                  Local static assets for Zashboard web UI
reset-network.ps1    Emergency reset script for WinINET proxy, routes, and DNS cache
```

## License / Лицензия

Licensed under the **GNU General Public License v3.0 or later** ([`LICENSE`](LICENSE)).  
`Copyright (C) 2026 Ambi Contributors`.

Third-party component licenses (`sing-box`, `Xray-core`, `Wintun`, `Zashboard`, `wry`, `tao`, and Rust/Android dependencies) are listed in [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt).

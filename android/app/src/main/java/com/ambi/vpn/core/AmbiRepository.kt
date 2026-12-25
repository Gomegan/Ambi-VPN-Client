package com.ambi.vpn.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.ambi.vpn.service.AmbiTileService
import com.ambi.vpn.service.AmbiVpnService
import com.ambi.vpn.service.ServiceIpcContract
import com.ambi.vpn.service.XrayBridgeService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class AmbiRepository private constructor(private val appContext: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val prefs = appContext.getSharedPreferences("ambi_android_prefs", Context.MODE_PRIVATE)

    private val _snapshot = MutableStateFlow<AppSnapshot?>(null)
    val snapshot: StateFlow<AppSnapshot?> = _snapshot.asStateFlow()

    private val _tunnelState = MutableStateFlow(TunnelRuntimeState())
    val tunnelState: StateFlow<TunnelRuntimeState> = _tunnelState.asStateFlow()

    private val _initError = MutableStateFlow<String?>(null)
    val initError: StateFlow<String?> = _initError.asStateFlow()

    private val _appRulesDirty = MutableStateFlow(false)
    val appRulesDirty: StateFlow<Boolean> = _appRulesDirty.asStateFlow()

    private val _tunnelSettingsDirty = MutableStateFlow(false)
    val tunnelSettingsDirty: StateFlow<Boolean> = _tunnelSettingsDirty.asStateFlow()

    private val _autoConnectOnLaunch = MutableStateFlow(prefs.getBoolean(PREF_AUTO_CONNECT, false))
    val autoConnectOnLaunch: StateFlow<Boolean> = _autoConnectOnLaunch.asStateFlow()

    private val initMutex = Mutex()
    private val vpnOpMutex = Mutex()
    private val ephemeralProxyMutex = Mutex()

    @Volatile
    private var initialized = false
    @Volatile
    private var uiVisible = false
    @Volatile
    private var appliedTunnelRulesKey: String? = null
    @Volatile
    private var appliedTunnelSettingsKey: String? = null
    private val autoUpdateCheckedInProcess = AtomicBoolean(false)
    @Volatile
    var pendingBackupExportJson: String? = null
    private var startupAutoRefreshStarted = false
    private var activeScanJob: Job? = null
    private var connectWatchdogJob: Job? = null
    private val scanSessionToken = AtomicLong(0L)

    private fun saveAppliedKeys(rulesKey: String?, settingsKey: String?) {
        appliedTunnelRulesKey = rulesKey
        appliedTunnelSettingsKey = settingsKey
        prefs.edit().apply {
            if (rulesKey != null) putString(PREF_APPLIED_RULES_KEY, rulesKey) else remove(PREF_APPLIED_RULES_KEY)
            if (settingsKey != null) putString(PREF_APPLIED_SETTINGS_KEY, settingsKey) else remove(PREF_APPLIED_SETTINGS_KEY)
        }.apply()
    }

    private fun clearAppliedKeys() {
        saveAppliedKeys(null, null)
    }

    private fun restoreAppliedKeysFromPrefsIfNeeded() {
        if (appliedTunnelRulesKey == null) {
            appliedTunnelRulesKey = prefs.getString(PREF_APPLIED_RULES_KEY, null)
        }
        if (appliedTunnelSettingsKey == null) {
            appliedTunnelSettingsKey = prefs.getString(PREF_APPLIED_SETTINGS_KEY, null)
        }
    }

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ServiceIpcContract.ACTION_TUNNEL_STATUS) return
            val phaseName = intent.getStringExtra(ServiceIpcContract.EXTRA_PHASE) ?: return
            val phase = runCatching { TunnelPhase.valueOf(phaseName) }
                .getOrDefault(TunnelPhase.DISCONNECTED)
            val downBps = intent.getLongExtra(ServiceIpcContract.EXTRA_DOWN_BPS, 0L)
            val upBps = intent.getLongExtra(ServiceIpcContract.EXTRA_UP_BPS, 0L)
            val scenario = intent.getStringExtra(ServiceIpcContract.EXTRA_SCENARIO)
                ?: _tunnelState.value.activeScenario
            val hasXray = intent.getBooleanExtra(ServiceIpcContract.EXTRA_HAS_XRAY_BRIDGE, false)
            val bypassReason = intent.getStringExtra(ServiceIpcContract.EXTRA_BYPASS_REASON)
            val error = intent.getStringExtra(ServiceIpcContract.EXTRA_ERROR)

            val prevPhase = _tunnelState.value.phase
            _tunnelState.value = TunnelRuntimeState(
                phase = phase,
                downBps = downBps,
                upBps = upBps,
                activeScenario = scenario,
                hasXrayBridge = hasXray,
                bypassReason = bypassReason,
                lastError = error,
            )

            if (prevPhase != phase) {
                if (phase == TunnelPhase.CONNECTED || phase == TunnelPhase.DISCONNECTED || phase == TunnelPhase.ERROR) {
                    connectWatchdogJob?.cancel()
                    connectWatchdogJob = null
                }
                if (phase == TunnelPhase.DISCONNECTED || phase == TunnelPhase.ERROR) {
                    clearAppliedKeys()
                }
                recomputeDirtyFlags()
                AmbiTileService.requestTileSync(appContext)
            }

            if (prevPhase != phase &&
                (phase == TunnelPhase.CONNECTED || phase == TunnelPhase.DISCONNECTED || phase == TunnelPhase.ERROR)
            ) {
                if (phase == TunnelPhase.CONNECTED && uiVisible) {
                    notifyVpnUiVisibility(true)
                }
                scope.launch {
                    runCatching { refreshSnapshot(refreshLive = (phase == TunnelPhase.CONNECTED)) }
                }
            }
        }
    }

    fun setUiVisible(visible: Boolean) {
        uiVisible = visible
        notifyVpnUiVisibility(visible)
    }

    private fun notifyVpnUiVisibility(visible: Boolean) {
        val intent = Intent(ServiceIpcContract.ACTION_UI_VISIBILITY).apply {
            setPackage(appContext.packageName)
            putExtra(ServiceIpcContract.EXTRA_UI_VISIBLE, visible)
        }
        appContext.sendBroadcast(intent, ServiceIpcContract.PERMISSION_INTERNAL_IPC)
    }

    init {
        val filter = IntentFilter(ServiceIpcContract.ACTION_TUNNEL_STATUS)
        ContextCompat.registerReceiver(
            appContext,
            statusReceiver,
            filter,
            ServiceIpcContract.PERMISSION_INTERNAL_IPC,
            null,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    suspend fun ensureInitialized(): AppSnapshot {
        if (initialized) {
            _snapshot.value?.let { return it }
        }
        return initMutex.withLock {
            if (initialized) {
                _snapshot.value?.let { return@withLock it }
            }
            try {
                val root = withContext(Dispatchers.IO) {
                    RuleAssetsSeeder.ensureBundledRulesSeeded(appContext)
                }
                var snap = AmbiCoreBridge.init(root.absolutePath)
                if (snap.deviceHwid.isBlank()) {
                    val hwid = withContext(Dispatchers.IO) {
                        RuleAssetsSeeder.computeDefaultDeviceHwid(appContext)
                    }
                    snap = AmbiCoreBridge.updateSettings(directDns = snap.directDns, deviceHwid = hwid)
                }
                _snapshot.value = snap
                _initError.value = null
                initialized = true
                _autoConnectOnLaunch.value = snap.autoConnectOnLaunch
                prefs.edit().putBoolean(PREF_AUTO_CONNECT, snap.autoConnectOnLaunch).apply()
                syncTunnelStateFromSnapshot(snap)
                recomputeDirtyFlags()
                maybeRunStartupSubAutoRefresh(snap)
                snap
            } catch (t: Throwable) {
                _initError.value = t.message ?: t.toString()
                throw t
            }
        }
    }

    private fun buildRulesKey(
        routePolicy: String,
        selected: List<String>,
        excluded: List<String>,
    ): String {
        return "$routePolicy|${selected.sorted().joinToString(",")}|${excluded.sorted().joinToString(",")}"
    }

    private fun buildTunnelSettingsKey(
        directDns: String,
        tunMtu: Int?,
        forceTlsFragment: Boolean,
        allowInsecureTls: Boolean,
    ): String {
        return "${directDns.trim()}|${tunMtu ?: 0}|$forceTlsFragment|$allowInsecureTls"
    }

    fun claimAutoUpdateCheck(): Boolean {
        return autoUpdateCheckedInProcess.compareAndSet(false, true)
    }

    private fun recomputeDirtyFlags() {
        val phase = _tunnelState.value.phase
        val snap = _snapshot.value
        val applied = appliedTunnelRulesKey
        _appRulesDirty.value = (phase == TunnelPhase.CONNECTED && snap != null && applied != null &&
            buildRulesKey(
                snap.routePolicy,
                snap.androidSelectedPackages,
                snap.androidExcludedPackages,
            ) != applied)
        val appliedSettings = appliedTunnelSettingsKey
        _tunnelSettingsDirty.value = (phase == TunnelPhase.CONNECTED && snap != null && appliedSettings != null &&
            buildTunnelSettingsKey(
                snap.directDns,
                snap.tunMtu,
                snap.forceTlsFragment,
                snap.allowInsecureTls,
            ) != appliedSettings)
    }

    private fun maybeRunStartupSubAutoRefresh(snap: AppSnapshot) {
        if (startupAutoRefreshStarted || !snap.autoUpdateSubscriptions) return
        startupAutoRefreshStarted = true
        val intervalSec = snap.subUpdateIntervalHours.coerceIn(1, 168) * 3600L
        val nowSec = System.currentTimeMillis() / 1000L
        val staleIds = snap.subscriptions
            .filter { it.hasUrl && it.priority == SubscriptionPriorities.PRIMARY }
            .filter { s -> s.updatedAt == null || (nowSec - s.updatedAt) >= intervalSec }
            .map { it.id }
        if (staleIds.isEmpty()) return

        scope.launch {
            for (subId in staleIds) {
                runCatching { refreshSubscription(subId) }
            }
        }
    }

    fun setAutoConnectOnLaunch(enabled: Boolean) {
        prefs.edit().putBoolean(PREF_AUTO_CONNECT, enabled).apply()
        _autoConnectOnLaunch.value = enabled
        val dns = _snapshot.value?.directDns?.ifBlank { "77.88.8.8" } ?: "77.88.8.8"
        scope.launch {
            runCatching {
                val snap = AmbiCoreBridge.updateSettings(
                    directDns = dns,
                    autoConnectOnLaunch = enabled,
                )
                _snapshot.value = snap
            }
        }
    }

    private fun syncTunnelStateFromSnapshot(snap: AppSnapshot) {
        val cur = _tunnelState.value
        val inferred = when {
            snap.tunnelRunning && snap.scanOnly -> TunnelPhase.SCAN_ONLY
            snap.tunnelRunning -> TunnelPhase.CONNECTED
            cur.phase == TunnelPhase.CONNECTING || cur.phase == TunnelPhase.STOPPING -> cur.phase
            cur.phase == TunnelPhase.ERROR && !cur.lastError.isNullOrBlank() -> TunnelPhase.ERROR
            else -> TunnelPhase.DISCONNECTED
        }
        if (inferred == TunnelPhase.CONNECTED) {
            restoreAppliedKeysFromPrefsIfNeeded()
        } else if (inferred == TunnelPhase.DISCONNECTED || inferred == TunnelPhase.ERROR) {
            clearAppliedKeys()
        }
        _tunnelState.value = cur.copy(
            phase = inferred,
            activeScenario = snap.activeScenario,
        )
        recomputeDirtyFlags()
    }

    suspend fun refreshSnapshot(refreshLive: Boolean = false): AppSnapshot {
        val snap = AmbiCoreBridge.getSnapshot(refreshLive)
        _snapshot.value = snap
        syncTunnelStateFromSnapshot(snap)
        return snap
    }

    suspend fun connectVpn(): PreparedTunnelPlan = vpnOpMutex.withLock {
        connectVpnLocked()
    }

    private suspend fun connectVpnLocked(): PreparedTunnelPlan {
        ensureInitialized()
        // Always bump token so any concurrent ephemeral fallback `finally` never stops this VPN start.
        scanSessionToken.incrementAndGet()
        if (_tunnelState.value.phase == TunnelPhase.SCAN_ONLY || activeScanJob?.isActive == true) {
            runCatching { AmbiCoreBridge.stopScan() }
            activeScanJob?.cancel()
            activeScanJob = null
            stopScanCoreOnly(_snapshot.value?.clashPort)
        }
        _tunnelState.value = _tunnelState.value.copy(phase = TunnelPhase.CONNECTING, lastError = null)
        AmbiTileService.requestTileSync(appContext)
        var preparedTunnel = false
        return try {
            val plan = AmbiCoreBridge.prepareTunnel(mode = AppModes.TUN, scanOnly = false)
            preparedTunnel = true
            if (plan.routePolicy == RoutePolicies.VARIANT_A) {
                val hasInstalledSelected = plan.androidSelectedPackages.any { pkg ->
                    val trimmed = pkg.trim()
                    trimmed.isNotEmpty() && trimmed != appContext.packageName && isPackageInstalled(trimmed)
                }
                if (!hasInstalledSelected) {
                    throw AmbiCoreException("В режиме «Только выбранные» ни одно выбранное приложение не установлено на устройстве")
                }
            }
            val rulesKey = buildRulesKey(
                plan.routePolicy,
                plan.androidSelectedPackages,
                plan.androidExcludedPackages,
            )
            val directDns = _snapshot.value?.directDns?.ifBlank { "77.88.8.8" } ?: "77.88.8.8"
            val settingsKey = _snapshot.value?.let { snap ->
                buildTunnelSettingsKey(
                    directDns = directDns,
                    tunMtu = snap.tunMtu,
                    forceTlsFragment = snap.forceTlsFragment,
                    allowInsecureTls = snap.allowInsecureTls,
                )
            }
            saveAppliedKeys(rulesKey, settingsKey)
            recomputeDirtyFlags()
            val intent = Intent(appContext, AmbiVpnService::class.java).apply {
                action = ServiceIpcContract.ACTION_START_VPN
                putExtra(ServiceIpcContract.EXTRA_PLAN_JSON, AmbiJson.encodeToString(plan))
                putExtra(ServiceIpcContract.EXTRA_DIRECT_DNS, directDns)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    appContext.startForegroundService(intent)
                } catch (e: Throwable) {
                    throw AmbiCoreException("Android не разрешил запуск VPN в фоне: ${e.message ?: "откройте приложение"}")
                }
            } else {
                appContext.startService(intent)
            }
            connectWatchdogJob?.cancel()
            connectWatchdogJob = scope.launch {
                delay(18_000L)
                vpnOpMutex.withLock {
                    if (_tunnelState.value.phase != TunnelPhase.CONNECTING) {
                        return@withLock
                    }
                    val alive = isLocalPortOpenNow(plan.clashPort)
                    if (alive) {
                        val liveSnap = runCatching { AmbiCoreBridge.getSnapshot(refreshLive = true) }.getOrNull()
                        if (liveSnap != null && liveSnap.tunnelRunning && !liveSnap.scanOnly) {
                            _snapshot.value = liveSnap
                            _tunnelState.value = _tunnelState.value.copy(
                                phase = TunnelPhase.CONNECTED,
                                activeScenario = liveSnap.activeScenario,
                                hasXrayBridge = plan.hasXrayBridge,
                                lastError = null,
                            )
                            recomputeDirtyFlags()
                            AmbiTileService.requestTileSync(appContext)
                            return@withLock
                        }
                    }
                    stopVpnAndWait(clashPort = plan.clashPort, timeoutMs = 1_500L)
                    clearAppliedKeys()
                    _tunnelState.value = _tunnelState.value.copy(
                        phase = TunnelPhase.ERROR,
                        lastError = "Служба VPN не ответила вовремя. Откройте «Настройки → Расширенные → Диагностика и логи».",
                    )
                    recomputeDirtyFlags()
                    AmbiTileService.requestTileSync(appContext)
                    runCatching { refreshSnapshot(refreshLive = false) }
                }
            }
            plan
        } catch (t: Throwable) {
            if (preparedTunnel) {
                runCatching { AmbiCoreBridge.notifyTunnelStopped() }
            }
            clearAppliedKeys()
            recomputeDirtyFlags()
            _tunnelState.value = _tunnelState.value.copy(
                phase = TunnelPhase.ERROR,
                lastError = t.message ?: "Ошибка запуска VPN",
            )
            AmbiTileService.requestTileSync(appContext)
            throw t
        }
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appContext.packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                appContext.packageManager.getPackageInfo(pkg, 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    suspend fun disconnectVpn() = vpnOpMutex.withLock {
        disconnectVpnLocked()
    }

    private suspend fun disconnectVpnLocked() {
        scanSessionToken.incrementAndGet()
        connectWatchdogJob?.cancel()
        connectWatchdogJob = null
        if (activeScanJob?.isActive == true ||
            _snapshot.value?.scan?.running == true ||
            _tunnelState.value.phase == TunnelPhase.SCAN_ONLY
        ) {
            runCatching { AmbiCoreBridge.stopScan() }
        }
        activeScanJob?.cancel()
        activeScanJob = null
        _tunnelState.value = _tunnelState.value.copy(phase = TunnelPhase.STOPPING, lastError = null)
        clearAppliedKeys()
        recomputeDirtyFlags()
        AmbiTileService.requestTileSync(appContext)
        val clashPort = _snapshot.value?.clashPort
        stopVpnAndWait(clashPort = clashPort, timeoutMs = 3_000L)
        _tunnelState.value = _tunnelState.value.copy(
            phase = TunnelPhase.DISCONNECTED,
            downBps = 0L,
            upBps = 0L,
            hasXrayBridge = false,
            bypassReason = null,
            lastError = null,
        )
        recomputeDirtyFlags()
        AmbiTileService.requestTileSync(appContext)
        runCatching { refreshSnapshot(refreshLive = false) }
    }

    suspend fun reconnectVpn(): PreparedTunnelPlan = vpnOpMutex.withLock {
        disconnectVpnLocked()
        delay(450L)
        connectVpnLocked()
    }

    private fun notifySelectorPlanUpdated(snap: AppSnapshot) {
        if (_tunnelState.value.phase != TunnelPhase.CONNECTED) return
        val plan = snap.appliedPlan ?: return
        val intent = Intent(ServiceIpcContract.ACTION_SELECTOR_PLAN_UPDATED).apply {
            setPackage(appContext.packageName)
            putExtra(ServiceIpcContract.EXTRA_ACTIVE_SCENARIO, plan.activeScenario)
            putExtra(ServiceIpcContract.EXTRA_EU_TARGET, plan.resolvedEuTarget)
            putExtra(ServiceIpcContract.EXTRA_AI_TARGET, plan.resolvedAiTarget)
            putExtra(ServiceIpcContract.EXTRA_VOICE_TARGET, plan.resolvedVoiceTarget)
            putExtra(ServiceIpcContract.EXTRA_UDP_TARGET, plan.resolvedUdpTarget)
            putExtra(ServiceIpcContract.EXTRA_AUTO_MODE_ACTIVE, plan.autoModeActive)
            putExtra(ServiceIpcContract.EXTRA_AUTO_AI_MODE_ACTIVE, plan.autoAiModeActive)
        }
        appContext.sendBroadcast(intent, ServiceIpcContract.PERMISSION_INTERNAL_IPC)
    }

    suspend fun setScenario(scenario: String): AppSnapshot {
        val snap = AmbiCoreBridge.setScenario(scenario)
        _snapshot.value = snap
        syncTunnelStateFromSnapshot(snap)
        notifySelectorPlanUpdated(snap)
        return snap
    }

    suspend fun selectMainNode(tag: String?, scenarioOverride: String? = null): AppSnapshot {
        val snap = AmbiCoreBridge.selectMainNode(tag, scenarioOverride)
        _snapshot.value = snap
        syncTunnelStateFromSnapshot(snap)
        notifySelectorPlanUpdated(snap)
        return snap
    }

    suspend fun selectAiNode(tag: String?): AppSnapshot {
        val snap = AmbiCoreBridge.selectAiNode(tag)
        _snapshot.value = snap
        syncTunnelStateFromSnapshot(snap)
        notifySelectorPlanUpdated(snap)
        return snap
    }

    suspend fun setNodeRole(key: String, role: String): AppSnapshot {
        val snap = AmbiCoreBridge.setNodeRole(key, role)
        _snapshot.value = snap
        return snap
    }

    suspend fun addSubscription(
        name: String,
        sourceType: String,
        urlOrRaw: String,
        uaProfile: String = "happ",
        customUa: String = "",
        forceReserve: Boolean? = null,
        allowHttp: Boolean = false,
    ): AppSnapshot {
        val snap = if (sourceType.equals("url", ignoreCase = true)) {
            withEphemeralProxyFallback {
                AmbiCoreBridge.addSubscription(
                    name,
                    sourceType,
                    urlOrRaw,
                    uaProfile,
                    customUa,
                    forceReserve,
                    allowHttp,
                )
            }
        } else {
            AmbiCoreBridge.addSubscription(
                name,
                sourceType,
                urlOrRaw,
                uaProfile,
                customUa,
                forceReserve,
                allowHttp,
            )
        }
        _snapshot.value = snap
        return snap
    }

    suspend fun updateSubscriptionMeta(
        id: String,
        name: String,
        uaProfile: String,
        customUa: String,
        priorityMode: String,
    ): AppSnapshot {
        val snap = AmbiCoreBridge.updateSubscriptionMeta(id, name, uaProfile, customUa, priorityMode)
        _snapshot.value = snap
        return snap
    }

    suspend fun refreshSubscription(id: String): AppSnapshot {
        val snap = withEphemeralProxyFallback {
            AmbiCoreBridge.refreshSubscription(id)
        }
        _snapshot.value = snap
        return snap
    }

    suspend fun refreshAllSubscriptions(): AppSnapshot {
        val snap = withEphemeralProxyFallback {
            AmbiCoreBridge.refreshAllSubscriptions()
        }
        _snapshot.value = snap
        return snap
    }

    suspend fun deleteSubscription(id: String): AppSnapshot {
        val snap = AmbiCoreBridge.deleteSubscription(id)
        _snapshot.value = snap
        return snap
    }

    suspend fun importDeeplink(input: String, allowHttp: Boolean = false): AppSnapshot {
        ensureInitialized()
        val snap = withEphemeralProxyFallback {
            AmbiCoreBridge.importDeeplink(input, allowHttp)
        }
        _snapshot.value = snap
        return snap
    }

    private suspend fun <T> withEphemeralProxyFallback(block: suspend () -> T): T =
        withEphemeralProxyPortFallback { _ -> block() }

    private fun isNonRetryableWithoutProxy(t: Throwable): Boolean {
        if (t is CancellationException) return true
        val msg = t.message?.trim().orEmpty()
        if (msg.isEmpty()) return false
        if (msg.startsWith("HTTP_CONFIRM_REQUIRED:")) return true
        val low = msg.lowercase()
        val nonNetworkMarkers = listOf(
            "некорректный url",
            "недопустимый url",
            "разрешены только",
            "учётные данные",
            "локальн",
            "приватн",
            "clash yaml",
            "happ://crypt",
            "пустой список",
            "не найдено ни одного",
            "не удалось распознать",
            "слишком большой",
            "заглушк",
            "неизвестная команда",
            "invalid url",
            "unsupported scheme",
        )
        return nonNetworkMarkers.any { low.contains(it) }
    }

    private suspend fun <T> withEphemeralProxyPortFallback(block: suspend (Int?) -> T): T {
        val firstErr = try {
            return block(null)
        } catch (t: Throwable) {
            // Do not spin up ephemeral proxy for cancellation, user http:// confirmation,
            // or deterministic local validation/parsing/SSRF errors.
            if (isNonRetryableWithoutProxy(t)) {
                throw t
            }
            t
        }
        return ephemeralProxyMutex.withLock {
            val canUseEphemeral = _tunnelState.value.phase == TunnelPhase.DISCONNECTED &&
                (_snapshot.value?.nodes?.isNotEmpty() == true)
            if (!canUseEphemeral) {
                throw firstErr
            }

            var startedEphemeral = false
            var ephemeralClashPort: Int? = null
            val myToken = scanSessionToken.incrementAndGet()
            try {
                val mixedPort = vpnOpMutex.withLock {
                    if (_tunnelState.value.phase != TunnelPhase.DISCONNECTED) {
                        throw firstErr
                    }
                    var prepared = false
                    try {
                        val plan = AmbiCoreBridge.prepareTunnel(mode = AppModes.PROXY, scanOnly = true)
                        prepared = true
                        ephemeralClashPort = plan.clashPort
                        val directDns = _snapshot.value?.directDns?.ifBlank { "77.88.8.8" } ?: "77.88.8.8"
                        val intent = Intent(appContext, AmbiVpnService::class.java).apply {
                            action = ServiceIpcContract.ACTION_START_SCAN_CORE
                            putExtra(ServiceIpcContract.EXTRA_PLAN_JSON, AmbiJson.encodeToString(plan))
                            putExtra(ServiceIpcContract.EXTRA_DIRECT_DNS, directDns)
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            appContext.startForegroundService(intent)
                        } else {
                            appContext.startService(intent)
                        }
                        startedEphemeral = true
                        val ready = waitForLocalPort(plan.mixedPort, timeoutMs = 10_000L, abortOnTunnelError = true)
                        if (!ready) {
                            throw firstErr
                        }
                        delay(400L)
                        plan.mixedPort
                    } catch (_: Throwable) {
                        if (startedEphemeral) {
                            stopScanCoreOnly(ephemeralClashPort)
                            startedEphemeral = false
                        } else if (prepared) {
                            runCatching { AmbiCoreBridge.notifyTunnelStopped() }
                        }
                        throw firstErr
                    }
                }
                block(mixedPort)
            } finally {
                if (startedEphemeral) {
                    withContext(NonCancellable) {
                        vpnOpMutex.withLock {
                            val phase = _tunnelState.value.phase
                            if (scanSessionToken.get() == myToken &&
                                phase != TunnelPhase.CONNECTED &&
                                phase != TunnelPhase.CONNECTING
                            ) {
                                stopScanCoreOnly(ephemeralClashPort)
                            }
                        }
                    }
                }
            }
        }
    }

    suspend fun setRoutePolicy(policy: String): AppSnapshot {
        val snap = AmbiCoreBridge.setRoutePolicy(policy)
        _snapshot.value = snap
        recomputeDirtyFlags()
        return snap
    }

    suspend fun setAndroidPackages(selected: List<String>, excluded: List<String>): AppSnapshot {
        val snap = AmbiCoreBridge.setAndroidPackages(selected, excluded)
        _snapshot.value = snap
        recomputeDirtyFlags()
        return snap
    }

    suspend fun resetSettingsToDefaults(): AppSnapshot {
        return try {
            AmbiCoreBridge.setRoutePolicy(RoutePolicies.VARIANT_B)
            AmbiCoreBridge.setAndroidPackages(emptyList(), emptyList())
            AmbiCoreBridge.resetDomainRules()
            AmbiCoreBridge.selectMainNode(null)
            AmbiCoreBridge.selectAiNode(null)
            AmbiCoreBridge.setScenario(TrafficScenarios.NORMAL)
            val hwid = withContext(Dispatchers.IO) {
                RuleAssetsSeeder.computeDefaultDeviceHwid(appContext)
            }
            val snap = AmbiCoreBridge.updateSettings(
                directDns = "77.88.8.8",
                stack = TunStacks.GVISOR,
                deviceHwid = hwid,
                autoConnectOnLaunch = false,
                autoUpdateSubscriptions = true,
                subUpdateIntervalHours = 24,
                allowInsecureTls = false,
                forceTlsFragment = false,
                tunMtu = 0,
            )
            prefs.edit().putBoolean(PREF_AUTO_CONNECT, false).apply()
            _autoConnectOnLaunch.value = false
            _snapshot.value = snap
            recomputeDirtyFlags()
            notifySelectorPlanUpdated(snap)
            snap
        } catch (t: Throwable) {
            runCatching { refreshSnapshot(refreshLive = (_tunnelState.value.phase == TunnelPhase.CONNECTED)) }
            throw t
        }
    }

    suspend fun addDomainRule(listName: String, domain: String): AppSnapshot {
        val snap = AmbiCoreBridge.addDomainRule(listName, domain)
        _snapshot.value = snap
        return snap
    }

    suspend fun removeDomainRule(listName: String, domain: String): AppSnapshot {
        val snap = AmbiCoreBridge.removeDomainRule(listName, domain)
        _snapshot.value = snap
        return snap
    }

    suspend fun resetDomainRules(): AppSnapshot {
        val snap = AmbiCoreBridge.resetDomainRules()
        _snapshot.value = snap
        return snap
    }

    suspend fun updateSettings(
        directDns: String,
        stack: String? = null,
        deviceHwid: String? = null,
        autoUpdateSubscriptions: Boolean? = null,
        subUpdateIntervalHours: Int? = null,
        allowInsecureTls: Boolean? = null,
        forceTlsFragment: Boolean? = null,
        tunMtu: Int? = null,
    ): AppSnapshot {
        val snap = AmbiCoreBridge.updateSettings(
            directDns = directDns,
            stack = stack,
            deviceHwid = deviceHwid,
            autoUpdateSubscriptions = autoUpdateSubscriptions,
            subUpdateIntervalHours = subUpdateIntervalHours,
            allowInsecureTls = allowInsecureTls,
            forceTlsFragment = forceTlsFragment,
            tunMtu = tunMtu,
        )
        _snapshot.value = snap
        recomputeDirtyFlags()
        return snap
    }

    suspend fun updateGeoRules(): GeoUpdateSummary {
        val res = withEphemeralProxyFallback {
            AmbiCoreBridge.updateGeoRules()
        }
        runCatching { refreshSnapshot(refreshLive = false) }
        return res
    }

    suspend fun regenLocalProxy(): AppSnapshot {
        val snap = AmbiCoreBridge.regenLocalProxy()
        _snapshot.value = snap
        return snap
    }

    private suspend fun resolveActiveVpnMixedPort(): Int? {
        val liveSnap = runCatching { AmbiCoreBridge.getSnapshot(false) }.getOrNull()
        if (liveSnap != null) {
            _snapshot.value = liveSnap
            syncTunnelStateFromSnapshot(liveSnap)
        }
        val snap = liveSnap ?: _snapshot.value
        return snap?.takeIf { it.tunnelRunning && !it.scanOnly && (it.mixedPort ?: 0) > 0 }?.mixedPort
    }

    suspend fun checkForUpdate(allowEphemeralFallback: Boolean): AndroidUpdateInfo? {
        val activePort = resolveActiveVpnMixedPort()
        return if (activePort != null) {
            AppUpdater.checkForUpdate(activePort)
        } else if (allowEphemeralFallback) {
            withEphemeralProxyPortFallback { ephemeralPort ->
                AppUpdater.checkForUpdate(ephemeralPort)
            }
        } else {
            AppUpdater.checkForUpdate(null)
        }
    }

    suspend fun downloadUpdateApk(info: AndroidUpdateInfo): File {
        val activePort = resolveActiveVpnMixedPort()
        return if (activePort != null) {
            AppUpdater.downloadApk(appContext, info, activePort)
        } else {
            withEphemeralProxyPortFallback { ephemeralPort ->
                AppUpdater.downloadApk(appContext, info, ephemeralPort)
            }
        }
    }

    suspend fun startScan(kind: String? = null, nodeTag: String? = null) {
        ensureInitialized()
        val myToken = scanSessionToken.incrementAndGet()
        activeScanJob?.cancel()
        activeScanJob = null
        if (_snapshot.value?.scan?.running == true) {
            runCatching { AmbiCoreBridge.stopScan() }
        }

        val (startedEphemeralCore, ephemeralClashPort, currentlyConnected) = vpnOpMutex.withLock {
            val preSnap = runCatching { AmbiCoreBridge.getSnapshot(false) }.getOrNull()
            if (preSnap != null) {
                _snapshot.value = preSnap
                syncTunnelStateFromSnapshot(preSnap)
            }

            val isConnected = (_tunnelState.value.phase == TunnelPhase.CONNECTED) ||
                (preSnap?.tunnelRunning == true && !preSnap.scanOnly)
            if (isConnected) {
                Triple(false, null, true)
            } else {
                // Stop any lingering previous SCAN_ONLY core cleanly before preparing a fresh plan.
                if (_tunnelState.value.phase == TunnelPhase.SCAN_ONLY ||
                    (preSnap?.tunnelRunning == true && preSnap.scanOnly)
                ) {
                    stopScanCoreOnly(preSnap?.clashPort ?: _snapshot.value?.clashPort)
                }
                val plan = AmbiCoreBridge.prepareTunnel(mode = AppModes.PROXY, scanOnly = true)
                val clashPort = plan.clashPort
                val directDns = _snapshot.value?.directDns?.ifBlank { "77.88.8.8" } ?: "77.88.8.8"
                val intent = Intent(appContext, AmbiVpnService::class.java).apply {
                    action = ServiceIpcContract.ACTION_START_SCAN_CORE
                    putExtra(ServiceIpcContract.EXTRA_PLAN_JSON, AmbiJson.encodeToString(plan))
                    putExtra(ServiceIpcContract.EXTRA_DIRECT_DNS, directDns)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    try {
                        appContext.startForegroundService(intent)
                    } catch (e: Throwable) {
                        runCatching { AmbiCoreBridge.notifyTunnelStopped() }
                        throw AmbiCoreException("Android не разрешил запуск тестового прокси: ${e.message ?: "откройте приложение"}")
                    }
                } else {
                    appContext.startService(intent)
                }
                val clashReady = waitForLocalPort(plan.clashPort, timeoutMs = 12_000L, abortOnTunnelError = true)
                val socksReady = clashReady && waitForLocalPort(plan.testSocksPort, timeoutMs = 4_000L, abortOnTunnelError = true)
                if (!socksReady) {
                    val errDetail = _tunnelState.value.lastError
                    stopScanCoreOnly(clashPort)
                    throw AmbiCoreException(errDetail ?: "Не удалось запустить тестовый прокси для сканирования")
                }
                delay(250L)
                Triple(true, clashPort, false)
            }
        }

        val initial = try {
            AmbiCoreBridge.startScan(kind, nodeTag)
        } catch (t: Throwable) {
            if (startedEphemeralCore) {
                withContext(NonCancellable) {
                    vpnOpMutex.withLock {
                        val phase = _tunnelState.value.phase
                        if (scanSessionToken.get() == myToken &&
                            phase != TunnelPhase.CONNECTED &&
                            phase != TunnelPhase.CONNECTING
                        ) {
                            stopScanCoreOnly(ephemeralClashPort)
                        }
                    }
                }
            }
            throw t
        }
        _snapshot.value = _snapshot.value?.copy(scan = initial)

        activeScanJob = scope.launch {
            try {
                while (true) {
                    delay(400L)
                    val scanSnap = runCatching { AmbiCoreBridge.getScanSnapshot() }.getOrNull() ?: break
                    if (scanSessionToken.get() != myToken) break
                    _snapshot.value = _snapshot.value?.copy(scan = scanSnap)
                    if (!scanSnap.running) {
                        break
                    }
                }
            } finally {
                withContext(NonCancellable) {
                    if (startedEphemeralCore) {
                        vpnOpMutex.withLock {
                            val phase = _tunnelState.value.phase
                            if (scanSessionToken.get() == myToken &&
                                phase != TunnelPhase.CONNECTED &&
                                phase != TunnelPhase.CONNECTING
                            ) {
                                stopScanCoreOnly(ephemeralClashPort)
                            }
                        }
                    }
                    if (scanSessionToken.get() == myToken) {
                        runCatching { refreshSnapshot(refreshLive = currentlyConnected) }
                    }
                }
            }
        }
    }

    suspend fun stopScan() = vpnOpMutex.withLock {
        scanSessionToken.incrementAndGet()
        activeScanJob?.cancel()
        activeScanJob = null
        runCatching { AmbiCoreBridge.stopScan() }
        if (_tunnelState.value.phase == TunnelPhase.SCAN_ONLY) {
            stopScanCoreOnly(_snapshot.value?.clashPort)
        }
        runCatching { refreshSnapshot(refreshLive = (_tunnelState.value.phase == TunnelPhase.CONNECTED)) }
    }

    private suspend fun stopScanCoreOnly(clashPort: Int? = null) {
        stopVpnAndWait(clashPort = clashPort, timeoutMs = 3_000L)
    }

    private fun requestGracefulStop() {
        val stopBroadcast = Intent(ServiceIpcContract.ACTION_REQUEST_STOP).apply {
            setPackage(appContext.packageName)
        }
        appContext.sendBroadcast(stopBroadcast, ServiceIpcContract.PERMISSION_INTERNAL_IPC)
    }

    private suspend fun stopVpnAndWait(clashPort: Int?, timeoutMs: Long = 3_000L) {
        requestGracefulStop()
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val phaseStopped = _tunnelState.value.phase == TunnelPhase.DISCONNECTED
            val portClosed = clashPort == null || !isLocalPortOpenNow(clashPort)
            if (phaseStopped && portClosed) {
                break
            }
            delay(100L)
        }
        val stillOpen = clashPort != null && isLocalPortOpenNow(clashPort)
        if (stillOpen || _tunnelState.value.phase != TunnelPhase.DISCONNECTED) {
            runCatching { appContext.stopService(Intent(appContext, AmbiVpnService::class.java)) }
        }
        runCatching { AmbiCoreBridge.notifyTunnelStopped() }
    }

    suspend fun exportBackup(includeSubscriptions: Boolean): BackupExportResult =
        AmbiCoreBridge.exportBackup(includeSubscriptions)

    suspend fun importBackup(rawJson: String): BackupImportResult {
        val res = AmbiCoreBridge.importBackup(rawJson)
        runCatching {
            val snap = refreshSnapshot(refreshLive = false)
            _autoConnectOnLaunch.value = snap.autoConnectOnLaunch
            prefs.edit().putBoolean(PREF_AUTO_CONNECT, snap.autoConnectOnLaunch).apply()
        }
        return res
    }

    suspend fun readDiagnostics(maxLines: Int = 120): DiagnosticsReport =
        AmbiCoreBridge.readDiagnostics(maxLines)

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val pm = appContext.packageManager
        val selfPkg = appContext.packageName

        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolveInfos = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                addAll(
                    pm.queryIntentActivities(
                        launcherIntent,
                        PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
                    ),
                )
                addAll(
                    pm.queryIntentActivities(
                        launcherIntent,
                        PackageManager.ResolveInfoFlags.of(0L),
                    ),
                )
            } else {
                @Suppress("DEPRECATION")
                addAll(pm.queryIntentActivities(launcherIntent, PackageManager.MATCH_ALL))
                @Suppress("DEPRECATION")
                addAll(pm.queryIntentActivities(launcherIntent, 0))
            }
        }
        val launcherLabels = LinkedHashMap<String, String>()
        for (ri in resolveInfos) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == selfPkg || pkg in launcherLabels) continue
            val actLabel = runCatching { ri.loadLabel(pm).toString().trim() }.getOrDefault("")
            launcherLabels[pkg] = actLabel
        }

        val pkgs: List<PackageInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        pkgs.asSequence()
            .filter { info ->
                val appInfo = info.applicationInfo ?: return@filter false
                if (info.packageName == selfPkg) return@filter false
                val isLauncherApp = info.packageName in launcherLabels
                val perms = info.requestedPermissions
                val hasInternet = perms?.contains(android.Manifest.permission.INTERNET) == true
                isLauncherApp || hasInternet || (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0
            }
            .mapNotNull { info ->
                val appInfo = info.applicationInfo ?: return@mapNotNull null
                val isLauncherApp = info.packageName in launcherLabels
                val label = launcherLabels[info.packageName]?.takeIf { it.isNotBlank() }
                    ?: runCatching { pm.getApplicationLabel(appInfo).toString().trim() }
                        .getOrDefault(info.packageName)
                val isSystem = ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0) && !isLauncherApp
                InstalledAppInfo(
                    packageName = info.packageName,
                    label = label.ifBlank { info.packageName },
                    isSystemApp = isSystem,
                )
            }
            .sortedWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy(String.CASE_INSENSITIVE_ORDER) { it.label })
            .toList()
    }

    private suspend fun isLocalPortOpenNow(port: Int): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 150)
                true
            }
        }.getOrDefault(false)
    }

    private suspend fun waitForLocalPort(
        port: Int,
        timeoutMs: Long,
        abortOnTunnelError: Boolean = false,
    ): Boolean = withContext(Dispatchers.IO) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (abortOnTunnelError && _tunnelState.value.phase == TunnelPhase.ERROR) {
                return@withContext false
            }
            val open = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 150)
                    true
                }
            }.getOrDefault(false)
            if (open) return@withContext true
            delay(150L)
        }
        false
    }

    companion object {
        private const val PREF_AUTO_CONNECT = "auto_connect_on_launch"
        private const val PREF_APPLIED_RULES_KEY = "applied_tunnel_rules_key"
        private const val PREF_APPLIED_SETTINGS_KEY = "applied_tunnel_settings_key"
        const val GOOGLE_GEMINI_STUB_PKG = "com.google.android.apps.bard"
        const val GOOGLE_SEARCH_HOST_PKG = "com.google.android.googlequicksearchbox"

        @Volatile
        private var instance: AmbiRepository? = null

        fun getInstance(context: Context): AmbiRepository {
            return instance ?: synchronized(this) {
                instance ?: AmbiRepository(context.applicationContext).also { instance = it }
            }
        }
    }
}

package com.ambi.vpn.service

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import androidx.core.app.NotificationCompat
import com.ambi.vpn.MainActivity
import com.ambi.vpn.R
import com.ambi.vpn.core.AmbiJson
import com.ambi.vpn.core.AmbiRepository
import com.ambi.vpn.core.AppModes
import com.ambi.vpn.core.PreparedTunnelPlan
import com.ambi.vpn.core.RoutePolicies
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.core.TunnelPhase
import com.ambi.vpn.engine.NativeSingbox
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap

/**
 * Dedicated `:vpn` process hosting Android `VpnService` + `libsingbox_jni.so`.
 * Supports full system TUN tunneling as well as headless `proxy` (`tunFd = -1`)
 * mode for disconnected server scanning.
 */
class AmbiVpnService : VpnService(), NativeSingbox.PlatformBridgeCallbacks {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val uidPackageCache = ConcurrentHashMap<Int, String>()

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var activePlan: PreparedTunnelPlan? = null

    @Volatile
    private var currentPhase: TunnelPhase = TunnelPhase.DISCONNECTED

    private var networkTracker: PhysicalNetworkTracker? = null

    private var trafficJob: Job? = null
    private var failoverJob: Job? = null
    @Volatile
    private var activeFailoverBypass: Boolean = false
    @Volatile
    private var lastNonBypassEuTarget: String? = null
    @Volatile
    private var lastNonBypassAiTarget: String? = null
    @Volatile
    private var isScreenInteractive: Boolean = true
    @Volatile
    private var uiForegroundVisible: Boolean = false
    @Volatile
    private var lastFailoverTriggerMs: Long = 0L
    @Volatile
    private var lastNotifText: String? = null
    @Volatile
    private var lastBroadcastPhase: TunnelPhase? = null
    @Volatile
    private var lastBroadcastScenario: String? = null
    @Volatile
    private var lastBroadcastDownBps: Long = -1L
    @Volatile
    private var lastBroadcastUpBps: Long = -1L
    @Volatile
    private var lastNetworkKey: String? = null
    private var xrayConnection: ServiceConnection? = null
    private var xrayMessenger: Messenger? = null
    private var pendingXrayReply: CompletableDeferred<Result<Unit>>? = null

    private val replyHandler = object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            if (msg.what == ServiceIpcContract.MSG_XRAY_RESULT) {
                val ok = msg.data.getBoolean(ServiceIpcContract.BUNDLE_OK, false)
                val err = msg.data.getString(ServiceIpcContract.BUNDLE_ERROR)
                val deferred = pendingXrayReply
                pendingXrayReply = null
                if (ok) {
                    deferred?.complete(Result.success(Unit))
                } else {
                    deferred?.complete(Result.failure(IllegalStateException(err ?: "Ошибка Xray-моста")))
                }
            } else {
                super.handleMessage(msg)
            }
        }
    }

    private val replyMessenger = Messenger(replyHandler)

    private val stopRequestReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ServiceIpcContract.ACTION_REQUEST_STOP) return
            serviceScope.launch {
                lifecycleMutex.withLock {
                    stopTunnelLocked(broadcastStop = true)
                }
                demoteAndStop()
            }
        }
    }

    private val uiVisibilityReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ServiceIpcContract.ACTION_UI_VISIBILITY) return
            val visible = intent.getBooleanExtra(ServiceIpcContract.EXTRA_UI_VISIBLE, false)
            uiForegroundVisible = visible
            if (visible && activePlan != null && currentPhase == TunnelPhase.CONNECTED) {
                broadcastStatus(
                    phase = currentPhase,
                    downBps = lastBroadcastDownBps.coerceAtLeast(0L),
                    upBps = lastBroadcastUpBps.coerceAtLeast(0L),
                    scenario = activePlan?.let { currentEffectiveScenario(it) } ?: TrafficScenarios.NORMAL,
                    hasXrayBridge = activePlan?.hasXrayBridge ?: false,
                )
            }
        }
    }

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    isScreenInteractive = false
                    trafficJob?.cancel()
                    trafficJob = null
                    val plan = activePlan
                    if (plan != null && currentPhase == TunnelPhase.CONNECTED) {
                        updateForegroundNotificationIfChanged(
                            buildIdleConnectedSummary(),
                            showStopAction = true,
                        )
                    }
                }
                Intent.ACTION_SCREEN_ON,
                Intent.ACTION_USER_PRESENT -> {
                    val unlockedNow = isScreenUnlockedInteractive()
                    val wasInteractive = isScreenInteractive
                    isScreenInteractive = unlockedNow
                    if (unlockedNow && !wasInteractive) {
                        val plan = activePlan
                        if (plan != null && currentPhase == TunnelPhase.CONNECTED) {
                            startTrafficTelemetryLoop(plan, scanOnly = false)
                            if (System.currentTimeMillis() - lastFailoverTriggerMs >= 30_000L) {
                                triggerFailoverCheckSoon(plan, delayMs = 1_500L)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun isScreenUnlockedInteractive(): Boolean {
        val pm = getSystemService(PowerManager::class.java)
        val interactive = runCatching { pm?.isInteractive ?: true }.getOrDefault(true)
        if (!interactive) return false
        val km = getSystemService(KeyguardManager::class.java)
        val locked = runCatching { km?.isKeyguardLocked ?: false }.getOrDefault(false)
        return !locked
    }

    override fun onCreate() {
        super.onCreate()
        NativeSingbox.hostCallbacks = this
        ensureNotificationChannel()
        isScreenInteractive = isScreenUnlockedInteractive()
        val stopFilter = IntentFilter(ServiceIpcContract.ACTION_REQUEST_STOP)
        val uiFilter = IntentFilter(ServiceIpcContract.ACTION_UI_VISIBILITY)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(stopRequestReceiver, stopFilter, Context.RECEIVER_NOT_EXPORTED)
            registerReceiver(uiVisibilityReceiver, uiFilter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(stopRequestReceiver, stopFilter)
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(uiVisibilityReceiver, uiFilter)
        }
        val screenFilter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        registerReceiver(screenStateReceiver, screenFilter)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: return START_NOT_STICKY
        when (action) {
            ServiceIpcContract.ACTION_START_VPN,
            ServiceIpcContract.ACTION_START_SCAN_CORE -> {
                val scanOnly = (action == ServiceIpcContract.ACTION_START_SCAN_CORE)
                val planJson = intent.getStringExtra(ServiceIpcContract.EXTRA_PLAN_JSON).orEmpty()
                val directDns = intent.getStringExtra(ServiceIpcContract.EXTRA_DIRECT_DNS)
                    .orEmpty()
                    .ifBlank { "77.88.8.8" }

                promoteForeground(
                    statusText = if (scanOnly) {
                        getString(R.string.notif_status_scanning)
                    } else {
                        getString(R.string.notif_status_connecting)
                    },
                    showStopAction = !scanOnly,
                )

                val plan = runCatching { AmbiJson.decodeFromString<PreparedTunnelPlan>(planJson) }
                    .getOrNull()
                if (plan == null) {
                    broadcastStatus(TunnelPhase.ERROR, error = "Некорректный план запуска туннеля")
                    demoteAndStop()
                    return START_NOT_STICKY
                }

                serviceScope.launch {
                    lifecycleMutex.withLock {
                        startTunnelLocked(plan, directDns, scanOnly)
                    }
                }
            }

            ServiceIpcContract.ACTION_STOP -> {
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        stopTunnelLocked(broadcastStop = true)
                    }
                    demoteAndStop()
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        serviceScope.launch {
            lifecycleMutex.withLock {
                stopTunnelLocked(broadcastStop = true)
            }
            demoteAndStop()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(stopRequestReceiver) }
        runCatching { unregisterReceiver(uiVisibilityReceiver) }
        runCatching { unregisterReceiver(screenStateReceiver) }
        NativeSingbox.hostCallbacks = null
        runCatching { NativeSingbox.nativeStop() }
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        unregisterNetworkMonitor()
        unbindXrayService()
        serviceScope.cancel()
        super.onDestroy()
    }

    private suspend fun startTunnelLocked(
        plan: PreparedTunnelPlan,
        directDns: String,
        scanOnly: Boolean,
    ) {
        stopTunnelLocked(broadcastStop = false, deleteControlFile = false)
        uidPackageCache.clear()
        activePlan = plan
        currentPhase = TunnelPhase.CONNECTING
        broadcastStatus(
            phase = TunnelPhase.CONNECTING,
            scenario = plan.activeScenario,
            hasXrayBridge = plan.hasXrayBridge,
        )

        val initRes = runCatching {
            NativeSingbox.nativeInit(filesDir.absolutePath, cacheDir.absolutePath)
        }.getOrElse { "ERR:${it.message}" }
        if (initRes.startsWith("ERR:")) {
            failStart("Ошибка инициализации libbox: ${initRes.removePrefix("ERR:")}")
            return
        }

        val physicalSnap = registerNetworkMonitor(isVpnMode = !scanOnly, directDns = directDns)

        val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
        if (plan.hasXrayBridge && !plan.xrayConfigPath.isNullOrBlank()) {
            val xrayLogPath = File(runtimeDir, "xray.log").absolutePath
            val xrayStart = startXrayBridgeProcess(
                configPath = plan.xrayConfigPath,
                logPath = xrayLogPath,
                fallbackDns = physicalSnap.mergedDnsCsv,
                bridgePort = plan.xrayBridgePort,
            )
            if (xrayStart.isFailure) {
                failStart(xrayStart.exceptionOrNull()?.message ?: "Не удалось запустить Xray-мост")
                return
            }
            if (plan.xrayBridgePort > 0 && !waitForLocalPort(plan.xrayBridgePort, timeoutMs = 3_000L)) {
                failStart("Локальный мост Xray недоступен из процесса VPN (127.0.0.1:${plan.xrayBridgePort})")
                return
            }
        }

        val singboxFile = File(plan.singboxConfigPath)
        if (!singboxFile.isFile) {
            failStart("Конфигурация sing-box не найдена")
            return
        }
        val singboxJson = runCatching { singboxFile.readText(Charsets.UTF_8) }
            .getOrElse {
                failStart("Не удалось прочитать sing-box.json: ${it.message}")
                return
            }

        val tunFd = if (scanOnly || plan.mode == AppModes.PROXY) {
            -1
        } else {
            val pfd = runCatching { establishVpnInterface(plan) }
                .getOrElse {
                    failStart(it.message ?: "Не удалось создать TUN-интерфейс")
                    return
                }
            vpnInterface = pfd
            networkTracker?.currentSnapshot()?.let { applyPhysicalSnapshot(it, isVpnMode = true) }
            pfd.fd
        }

        val singboxLogPath = File(runtimeDir, "sing-box.log").absolutePath
        val sbErr = runCatching { NativeSingbox.nativeStart(singboxJson, tunFd, singboxLogPath) }
            .getOrElse { "Исключение sing-box: ${it.message}" }
        if (sbErr.isNotEmpty()) {
            failStart("Ошибка запуска sing-box: $sbErr")
            return
        }

        if (!waitForLocalPort(plan.clashPort, timeoutMs = 5_000L)) {
            failStart("sing-box не поднял локальный порт управления ${plan.clashPort}")
            return
        }
        if (plan.testSocksPort > 0 && !waitForLocalPort(plan.testSocksPort, timeoutMs = 3_000L)) {
            failStart("sing-box не поднял тестовый SOCKS5-порт ${plan.testSocksPort}")
            return
        }
        if ((scanOnly || plan.mode == AppModes.PROXY) &&
            plan.mixedPort > 0 &&
            !waitForLocalPort(plan.mixedPort, timeoutMs = 3_000L)
        ) {
            failStart("sing-box не поднял локальный прокси-порт ${plan.mixedPort}")
            return
        }

        val livePhase = if (scanOnly) TunnelPhase.SCAN_ONLY else TunnelPhase.CONNECTED
        currentPhase = livePhase
        activeFailoverBypass = false
        lastNonBypassEuTarget = null
        lastNonBypassAiTarget = null
        lastNotifText = null
        val initSummary = if (isScreenInteractive) {
            buildConnectedSummary(plan, downBps = 0L, upBps = 0L, scanOnly = scanOnly)
        } else {
            buildIdleConnectedSummary()
        }
        promoteForeground(
            statusText = initSummary,
            showStopAction = !scanOnly,
        )
        broadcastStatus(
            phase = livePhase,
            scenario = plan.activeScenario,
            hasXrayBridge = plan.hasXrayBridge,
        )
        if (scanOnly || isScreenInteractive) {
            startTrafficTelemetryLoop(plan, scanOnly)
        }
        if (!scanOnly) {
            triggerFailoverCheckSoon(plan, delayMs = 2_500L)
        }
    }

    private suspend fun failStart(reason: String) {
        runCatching {
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            File(runtimeDir, "runner.log").appendText("[ERROR] $reason\n", Charsets.UTF_8)
        }
        stopTunnelLocked(broadcastStop = false, deleteControlFile = false)
        currentPhase = TunnelPhase.ERROR
        broadcastStatus(TunnelPhase.ERROR, error = reason)
        demoteAndStop()
    }

    private suspend fun stopTunnelLocked(
        broadcastStop: Boolean,
        deleteControlFile: Boolean = true,
    ) {
        trafficJob?.cancel()
        trafficJob = null
        failoverJob?.cancel()
        failoverJob = null
        activeFailoverBypass = false
        lastNonBypassEuTarget = null
        lastNonBypassAiTarget = null
        lastNotifText = null
        lastBroadcastPhase = null
        lastBroadcastScenario = null
        lastBroadcastDownBps = -1L
        lastBroadcastUpBps = -1L
        lastNetworkKey = null

        val oldPlan = activePlan
        activePlan = null

        unregisterNetworkMonitor()
        runCatching { NativeSingbox.nativeStop() }
        runCatching { vpnInterface?.close() }
        vpnInterface = null

        if (oldPlan?.hasXrayBridge == true || xrayMessenger != null) {
            stopXrayBridgeProcess()
        }

        if (deleteControlFile) {
            if (oldPlan != null) {
                runCatching { File(oldPlan.controlFilePath).delete() }
            } else {
                runCatching { File(filesDir, "runtime/control.json").delete() }
            }
        }

        currentPhase = TunnelPhase.DISCONNECTED
        if (broadcastStop) {
            broadcastStatus(TunnelPhase.DISCONNECTED)
        }
    }

    private fun establishVpnInterface(plan: PreparedTunnelPlan): ParcelFileDescriptor {
        val builder = Builder()
            .setSession("Ambi VPN")
            .setMtu(1480)
            .addAddress("172.19.10.1", 30)
            .addDnsServer("172.19.10.2")
            .addRoute("0.0.0.0", 0)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        applyPerAppRules(builder, plan)
        return builder.establish()
            ?: throw IllegalStateException("Android отклонил создание VPN-интерфейса (нужно разрешение пользователя)")
    }

    private fun applyPerAppRules(builder: Builder, plan: PreparedTunnelPlan) {
        val selfPkg = packageName
        if (plan.routePolicy == RoutePolicies.VARIANT_A) {
            val expandedSelected = LinkedHashSet<String>()
            for (rawPkg in plan.androidSelectedPackages) {
                val pkg = rawPkg.trim()
                if (pkg.isEmpty() || pkg == selfPkg) continue
                if (isPackageInstalled(pkg)) {
                    expandedSelected.add(pkg)
                }
            }
            // Google Gemini Android app (`com.google.android.apps.bard`) is a launcher trampoline
            // whose network sockets actually run inside Google App (`com.google.android.googlequicksearchbox`).
            if (AmbiRepository.GOOGLE_GEMINI_STUB_PKG in expandedSelected &&
                isPackageInstalled(AmbiRepository.GOOGLE_SEARCH_HOST_PKG)
            ) {
                expandedSelected.add(AmbiRepository.GOOGLE_SEARCH_HOST_PKG)
            }

            if (expandedSelected.isNotEmpty()) {
                for (pkg in expandedSelected) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            } else {
                throw IllegalStateException("Ни одно из выбранных для VPN приложений не установлено на устройстве")
            }
        } else {
            // Variant B ("All except excluded"): always exclude self so `:vpn` and `:xray` sockets never loop.
            runCatching { builder.addDisallowedApplication(selfPkg) }
            for (pkg in plan.androidExcludedPackages) {
                val trimmed = pkg.trim()
                if (trimmed.isEmpty() || trimmed == selfPkg) continue
                runCatching { builder.addDisallowedApplication(trimmed) }
            }
        }
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(pkg, 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun registerNetworkMonitor(isVpnMode: Boolean, directDns: String): PhysicalNetworkSnapshot {
        unregisterNetworkMonitor()
        val tracker = PhysicalNetworkTracker(this, directDns) { snap ->
            applyPhysicalSnapshot(snap, isVpnMode)
        }
        networkTracker = tracker
        return tracker.start()
    }

    private fun applyPhysicalSnapshot(snap: PhysicalNetworkSnapshot, isVpnMode: Boolean) {
        if (isVpnMode && vpnInterface != null) {
            runCatching { setUnderlyingNetworks(snap.network?.let { arrayOf(it) }) }
        }
        val netHandle = snap.network?.networkHandle ?: 0L
        runCatching {
            NativeSingbox.nativeUpdateDefaultInterface(
                snap.ifName,
                snap.ifIndex,
                snap.cidrsCsv,
                snap.mergedDnsCsv,
                snap.metered,
                netHandle,
            )
        }
        val netKey = "${snap.ifName}:$netHandle"
        if (isVpnMode && currentPhase == TunnelPhase.CONNECTED && netKey != lastNetworkKey) {
            lastNetworkKey = netKey
            activePlan?.let { triggerFailoverCheckSoon(it, delayMs = 2_000L) }
        } else {
            lastNetworkKey = netKey
        }
    }

    private fun unregisterNetworkMonitor() {
        networkTracker?.stop()
        networkTracker = null
    }

    private suspend fun startXrayBridgeProcess(
        configPath: String,
        logPath: String,
        fallbackDns: String,
        bridgePort: Int,
    ): Result<Unit> {
        for (attempt in 0..1) {
            if (attempt > 0) {
                unbindXrayService()
                delay(300L)
            }
            val boundMessenger = bindXrayService() ?: continue

            val replyDeferred = CompletableDeferred<Result<Unit>>()
            pendingXrayReply = replyDeferred

            val msg = Message.obtain(null, ServiceIpcContract.MSG_START_XRAY).apply {
                this.replyTo = replyMessenger
                data = Bundle().apply {
                    putString(ServiceIpcContract.BUNDLE_CONFIG_PATH, configPath)
                    putString(ServiceIpcContract.BUNDLE_LOG_PATH, logPath)
                    putString(ServiceIpcContract.BUNDLE_FALLBACK_DNS, fallbackDns)
                    putInt(ServiceIpcContract.BUNDLE_BRIDGE_PORT, bridgePort)
                }
            }

            val sendRes = runCatching { boundMessenger.send(msg) }
            if (sendRes.isFailure) {
                pendingXrayReply = null
                if (attempt == 0) continue
                return Result.failure(sendRes.exceptionOrNull() ?: IllegalStateException("Ошибка отправки IPC в XrayBridgeService"))
            }

            return try {
                withTimeout(10_000L) { replyDeferred.await() }
            } catch (t: Throwable) {
                pendingXrayReply = null
                Result.failure(IllegalStateException("Таймаут запуска Xray-моста: ${t.message}"))
            }
        }
        return Result.failure(IllegalStateException("Не удалось привязаться к сервису XrayBridgeService"))
    }

    private suspend fun stopXrayBridgeProcess() {
        val m = xrayMessenger
        if (m != null) {
            val deferred = CompletableDeferred<Result<Unit>>()
            pendingXrayReply = deferred
            val msg = Message.obtain(null, ServiceIpcContract.MSG_STOP_XRAY).apply {
                this.replyTo = replyMessenger
            }
            if (runCatching { m.send(msg) }.isSuccess) {
                runCatching { withTimeout(3_000L) { deferred.await() } }
            }
            pendingXrayReply = null
        }
        unbindXrayService()
    }

    private suspend fun bindXrayService(): Messenger? {
        xrayMessenger?.let { return it }
        if (xrayConnection != null) {
            unbindXrayService()
        }
        val connected = CompletableDeferred<Messenger?>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val m = Messenger(service)
                xrayMessenger = m
                if (!connected.isCompleted) {
                    connected.complete(m)
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                xrayMessenger = null
                if (!connected.isCompleted) {
                    connected.complete(null)
                }
            }
        }
        xrayConnection = conn
        val intent = Intent(this, XrayBridgeService::class.java)
        val ok = bindService(intent, conn, Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT)
        if (!ok) {
            xrayConnection = null
            return null
        }
        val bound = runCatching { withTimeout(8_000L) { connected.await() } }.getOrNull()
        if (bound == null) {
            unbindXrayService()
        }
        return bound
    }

    private fun unbindXrayService() {
        val conn = xrayConnection ?: return
        xrayConnection = null
        xrayMessenger = null
        runCatching { unbindService(conn) }
    }

    private fun startTrafficTelemetryLoop(plan: PreparedTunnelPlan, scanOnly: Boolean) {
        trafficJob?.cancel()
        trafficJob = serviceScope.launch {
            var lastNotifMs = 0L
            while (isActive && activePlan != null && (scanOnly || isScreenInteractive)) {
                var conn: HttpURLConnection? = null
                try {
                    val url = URL("http://127.0.0.1:${plan.clashPort}/traffic")
                    conn = (url.openConnection() as HttpURLConnection).apply {
                        connectTimeout = 2_000
                        readTimeout = 4_000
                        setRequestProperty("Authorization", "Bearer ${plan.clashSecret}")
                    }
                    if (conn.responseCode in 200..299) {
                        BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                            while (isActive && activePlan != null && (scanOnly || isScreenInteractive)) {
                                val line = reader.readLine() ?: break
                                if (line.isBlank()) continue
                                val obj = runCatching { JSONObject(line) }.getOrNull() ?: continue
                                val down = obj.optLong("down", 0L)
                                val up = obj.optLong("up", 0L)
                                val phase = if (scanOnly) TunnelPhase.SCAN_ONLY else TunnelPhase.CONNECTED
                                broadcastStatus(
                                    phase = phase,
                                    downBps = down,
                                    upBps = up,
                                    scenario = currentEffectiveScenario(plan),
                                    hasXrayBridge = plan.hasXrayBridge,
                                )
                                val now = System.currentTimeMillis()
                                if (now - lastNotifMs >= 4_000L) {
                                    lastNotifMs = now
                                    updateForegroundNotificationIfChanged(
                                        buildConnectedSummary(plan, down, up, scanOnly),
                                        showStopAction = !scanOnly,
                                    )
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {
                    // Clash API stream reconnects cleanly on transient EOF/reset.
                } finally {
                    runCatching { conn?.disconnect() }
                }
                delay(1_500L)
            }
        }
    }

    private fun currentEffectiveScenario(plan: PreparedTunnelPlan): String {
        return if (activeFailoverBypass) TrafficScenarios.BYPASS else plan.activeScenario
    }

    private fun triggerFailoverCheckSoon(plan: PreparedTunnelPlan, delayMs: Long) {
        if (!plan.autoModeActive && !plan.autoAiModeActive && plan.resolvedEuTarget != "auto-eu") return
        failoverJob?.cancel()
        failoverJob = serviceScope.launch {
            delay(delayMs)
            while (isActive && activePlan != null && currentPhase == TunnelPhase.CONNECTED) {
                if (isScreenInteractive) {
                    lastFailoverTriggerMs = System.currentTimeMillis()
                    evaluateAutoBypassFailover(plan)
                }
                delay(150_000L)
            }
        }
    }

    private fun jsonArrayContains(arr: JSONArray?, target: String): Boolean {
        if (arr == null || arr.length() == 0) return false
        for (i in 0 until arr.length()) {
            if (arr.optString(i) == target) return true
        }
        return false
    }

    private fun evaluateAutoBypassFailover(plan: PreparedTunnelPlan) {
        val proxies = fetchClashProxies(plan.clashPort, plan.clashSecret) ?: return
        val hasAutoBypass = proxies.has("auto-bypass")
        val hasAutoEu = proxies.has("auto-eu")
        val hasAutoAi = proxies.has("auto-ai")
        val proxyEuObj = proxies.optJSONObject("proxy-eu")
        val proxyEuAll = proxyEuObj?.optJSONArray("all")
        val currentEuNow = proxyEuObj
            ?.optString("now", "")
            ?.takeIf { it.isNotBlank() && it != "auto-bypass" }
        val proxyAiObj = proxies.optJSONObject("proxy-ai")
        val proxyAiAll = proxyAiObj?.optJSONArray("all")
        val currentAiNow = proxyAiObj
            ?.optString("now", "")
            ?.takeIf { it.isNotBlank() && it != "auto-bypass" && it != "proxy-eu" }

        if ((plan.autoModeActive || plan.resolvedEuTarget == "auto-eu") && hasAutoBypass) {
            if (!activeFailoverBypass) {
                val primaryProbe = currentEuNow ?: plan.resolvedEuTarget.ifBlank { "auto-eu" }
                if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, primaryProbe)) {
                    // Confirm once more after 2 seconds to avoid switching on a single transient packet loss
                    Thread.sleep(2_000L)
                    if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                    if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, primaryProbe)) {
                        // Tier 1 -> Tier 2: fall back from dead primary EU node to Top-5 urltest (`auto-eu`)
                        if (primaryProbe != "auto-eu" && hasAutoEu &&
                            probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-eu")
                        ) {
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", "auto-eu")
                        } else {
                            // Tier 2 -> Tier 3: regular EU nodes unreachable (BS white-lists) -> auto-bypass
                            if (primaryProbe != "auto-bypass") {
                                lastNonBypassEuTarget = primaryProbe
                            }
                            if (currentAiNow != null) {
                                lastNonBypassAiTarget = currentAiNow
                            }
                            val switchedEu = putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", "auto-bypass")
                            if (switchedEu) {
                                if (proxies.has("proxy-ai")) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", "auto-bypass")
                                }
                                if (proxies.has("proxy-voice")) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", "auto-bypass")
                                }
                                activeFailoverBypass = true
                                broadcastStatus(
                                    phase = TunnelPhase.CONNECTED,
                                    scenario = TrafficScenarios.BYPASS,
                                    hasXrayBridge = plan.hasXrayBridge,
                                )
                                updateForegroundNotificationIfChanged(
                                    if (isScreenInteractive) {
                                        buildConnectedSummary(plan, 0L, 0L, scanOnly = false)
                                    } else {
                                        buildIdleConnectedSummary()
                                    },
                                    showStopAction = true,
                                )
                            }
                        }
                    }
                }
            } else {
                val preferredPrimary = listOfNotNull(
                    lastNonBypassEuTarget?.takeIf { it.isNotBlank() && it != "auto-eu" && it != "auto-bypass" },
                    plan.resolvedEuTarget.takeIf { it.isNotBlank() && it != "auto-eu" && it != "auto-bypass" },
                ).firstOrNull { candidate ->
                    (proxyEuAll == null || proxyEuAll.length() == 0 || jsonArrayContains(proxyEuAll, candidate)) &&
                        probeClashGroupDelay(plan.clashPort, plan.clashSecret, candidate)
                }
                val restoreTarget = preferredPrimary ?: if (hasAutoEu &&
                    probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-eu")
                ) {
                    "auto-eu"
                } else {
                    null
                }

                if (restoreTarget != null) {
                    val restoredEu = putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", restoreTarget)
                    if (restoredEu) {
                        if (proxies.has("proxy-ai")) {
                            val aiRestore = listOfNotNull(
                                lastNonBypassAiTarget?.takeIf { it.isNotBlank() },
                                plan.resolvedAiTarget.takeIf { it.isNotBlank() },
                                if (hasAutoAi) "auto-ai" else null,
                                "proxy-eu",
                            ).firstOrNull { cand ->
                                proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, cand)
                            } ?: "proxy-eu"
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", aiRestore)
                        }
                        if (proxies.has("proxy-voice")) {
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", plan.resolvedVoiceTarget)
                        }
                        activeFailoverBypass = false
                        lastNonBypassEuTarget = null
                        lastNonBypassAiTarget = null
                        broadcastStatus(
                            phase = TunnelPhase.CONNECTED,
                            scenario = plan.activeScenario,
                            hasXrayBridge = plan.hasXrayBridge,
                        )
                        updateForegroundNotificationIfChanged(
                            if (isScreenInteractive) {
                                buildConnectedSummary(plan, 0L, 0L, scanOnly = false)
                            } else {
                                buildIdleConnectedSummary()
                            },
                            showStopAction = true,
                        )
                    }
                }
            }
        }

        // Independent health check for Auto AI (`proxy-ai`) when not in BS failover
        if (plan.autoAiModeActive && !activeFailoverBypass && proxyAiObj != null && currentAiNow != null) {
            if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, currentAiNow)) {
                Thread.sleep(2_000L)
                if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, currentAiNow)) {
                    val fallbackAi = when {
                        currentAiNow != "auto-ai" && hasAutoAi &&
                            (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, "auto-ai")) &&
                            probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-ai") -> "auto-ai"
                        (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, "proxy-eu")) &&
                            probeClashGroupDelay(plan.clashPort, plan.clashSecret, "proxy-eu") -> "proxy-eu"
                        hasAutoBypass &&
                            (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, "auto-bypass")) -> "auto-bypass"
                        else -> null
                    }
                    if (fallbackAi != null) {
                        putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", fallbackAi)
                    }
                }
            }
        }
    }

    private fun fetchClashProxies(clashPort: Int, secret: String): JSONObject? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("http://127.0.0.1:$clashPort/proxies").openConnection() as HttpURLConnection).apply {
                connectTimeout = 1_500
                readTimeout = 2_000
                setRequestProperty("Authorization", "Bearer $secret")
            }
            if (conn.responseCode !in 200..299) return null
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            JSONObject(raw).optJSONObject("proxies")
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun probeClashGroupDelay(clashPort: Int, secret: String, groupName: String): Boolean {
        var conn: HttpURLConnection? = null
        return try {
            val encodedGroup = URLEncoder.encode(groupName, "UTF-8")
            val probeUrl = URLEncoder.encode("https://cp.cloudflare.com/generate_204", "UTF-8")
            val fullUrl = "http://127.0.0.1:$clashPort/proxies/$encodedGroup/delay?url=$probeUrl&timeout=4000"
            conn = (URL(fullUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 2_000
                readTimeout = 5_000
                setRequestProperty("Authorization", "Bearer $secret")
            }
            if (conn.responseCode !in 200..299) return false
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            JSONObject(raw).optInt("delay", 0) > 0
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun putClashSelector(clashPort: Int, secret: String, selector: String, target: String): Boolean {
        var conn: HttpURLConnection? = null
        return try {
            val encodedSel = URLEncoder.encode(selector, "UTF-8")
            conn = (URL("http://127.0.0.1:$clashPort/proxies/$encodedSel").openConnection() as HttpURLConnection).apply {
                requestMethod = "PUT"
                doOutput = true
                connectTimeout = 1_500
                readTimeout = 2_000
                setRequestProperty("Authorization", "Bearer $secret")
                setRequestProperty("Content-Type", "application/json")
            }
            val payload = JSONObject().put("name", target).toString().toByteArray(Charsets.UTF_8)
            conn.outputStream.use { it.write(payload) }
            conn.responseCode in 200..299
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private suspend fun waitForLocalPort(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val open = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 150)
                    true
                }
            }.getOrDefault(false)
            if (open) return true
            delay(100L)
        }
        return false
    }

    override fun protectSocket(fd: Int): Boolean = protect(fd)

    override fun findConnectionOwner(
        ipProto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return Process.INVALID_UID
        }
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return Process.INVALID_UID
            val src = InetSocketAddress(InetAddress.getByName(srcIp), srcPort)
            val dst = InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
            cm.getConnectionOwnerUid(ipProto, src, dst)
        } catch (_: Throwable) {
            Process.INVALID_UID
        }
    }

    override fun packageNameByUid(uid: Int): String {
        if (uid < 0) return ""
        return uidPackageCache.computeIfAbsent(uid) {
            runCatching { packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty() }
                .getOrDefault("")
        }
    }

    private fun broadcastStatus(
        phase: TunnelPhase,
        downBps: Long = 0L,
        upBps: Long = 0L,
        scenario: String = activePlan?.let { currentEffectiveScenario(it) } ?: TrafficScenarios.NORMAL,
        hasXrayBridge: Boolean = activePlan?.hasXrayBridge ?: false,
        error: String? = null,
    ) {
        val phaseChanged = (phase != lastBroadcastPhase)
        val scenarioChanged = (scenario != lastBroadcastScenario)
        if (!phaseChanged && !scenarioChanged && error.isNullOrBlank()) {
            if (!uiForegroundVisible) return
            if (downBps == 0L && upBps == 0L && lastBroadcastDownBps == 0L && lastBroadcastUpBps == 0L) {
                return
            }
        }
        lastBroadcastPhase = phase
        lastBroadcastScenario = scenario
        lastBroadcastDownBps = downBps
        lastBroadcastUpBps = upBps

        val intent = Intent(ServiceIpcContract.ACTION_TUNNEL_STATUS).apply {
            setPackage(packageName)
            putExtra(ServiceIpcContract.EXTRA_PHASE, phase.name)
            putExtra(ServiceIpcContract.EXTRA_DOWN_BPS, downBps)
            putExtra(ServiceIpcContract.EXTRA_UP_BPS, upBps)
            putExtra(ServiceIpcContract.EXTRA_SCENARIO, scenario)
            putExtra(ServiceIpcContract.EXTRA_HAS_XRAY_BRIDGE, hasXrayBridge)
            if (!error.isNullOrBlank()) {
                putExtra(ServiceIpcContract.EXTRA_ERROR, error)
            }
        }
        sendBroadcast(intent)
        if (phaseChanged) {
            AmbiTileService.requestTileSync(this)
        }
    }

    private fun buildIdleConnectedSummary(): String {
        return if (activeFailoverBypass) "Подключено · Автообход" else "Подключено"
    }

    private fun buildConnectedSummary(
        plan: PreparedTunnelPlan,
        downBps: Long,
        upBps: Long,
        scanOnly: Boolean,
    ): String {
        if (scanOnly) {
            return getString(R.string.notif_status_scanning)
        }
        val modeLabel = if (currentEffectiveScenario(plan) == TrafficScenarios.BYPASS) {
            "Автообход"
        } else {
            "Обычный"
        }
        val hybridSuffix = if (plan.hasXrayBridge) " · Hybrid" else ""
        return "$modeLabel$hybridSuffix · ↓ ${formatRate(downBps)} · ↑ ${formatRate(upBps)}"
    }

    private fun formatRate(bps: Long): String {
        return when {
            bps < 1024L -> "${bps} Б/с"
            bps < 1024L * 1024L -> "${bps / 1024L} КБ/с"
            else -> String.format("%.1f МБ/с", bps / (1024.0 * 1024.0))
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                ServiceIpcContract.NOTIF_CHANNEL_TUNNEL,
                getString(R.string.notif_channel_tunnel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            nm?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(statusText: String, showStopAction: Boolean): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = NotificationCompat.Builder(this, ServiceIpcContract.NOTIF_CHANNEL_TUNNEL)
            .setSmallIcon(R.drawable.ic_vpn_notif)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(statusText)
            .setContentIntent(contentPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)

        if (showStopAction) {
            val stopIntent = Intent(this, AmbiVpnService::class.java).apply {
                action = ServiceIpcContract.ACTION_STOP
            }
            val stopPi = PendingIntent.getService(
                this,
                1,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(0, getString(R.string.notif_action_disconnect), stopPi)
        }
        return builder.build()
    }

    private fun promoteForeground(statusText: String, showStopAction: Boolean) {
        lastNotifText = statusText
        val notification = buildNotification(statusText, showStopAction)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                ServiceIpcContract.NOTIF_ID_VPN,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(ServiceIpcContract.NOTIF_ID_VPN, notification)
        }
    }

    private fun updateForegroundNotificationIfChanged(statusText: String, showStopAction: Boolean) {
        if (statusText == lastNotifText) return
        lastNotifText = statusText
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(ServiceIpcContract.NOTIF_ID_VPN, buildNotification(statusText, showStopAction))
    }

    private fun demoteAndStop() {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
        stopSelf()
    }
}

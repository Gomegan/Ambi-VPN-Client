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
import android.net.Uri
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
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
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
import kotlinx.coroutines.CancellationException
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
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.abs
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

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
    private var udpTelemetryJob: Job? = null
    private val diagWriteLock = Any()
    private val diagWriteScheduled = AtomicBoolean(false)
    private val xrayRestartMutex = Mutex()
    @Volatile
    private var lastXrayRestartMs: Long = 0L
    @Volatile
    private var consecutiveXrayPingFails: Int = 0
    @Volatile
    private var activeDirectDns: String = "77.88.8.8"
    private val udpTimelineLock = Any()
    private val udpTimeline = ArrayDeque<String>()
    @Volatile
    private var activeFailoverBypass: Boolean = false
    @Volatile
    private var activeFailoverBypassReason: String? = null
    @Volatile
    private var lastNonBypassEuTarget: String? = null
    @Volatile
    private var lastNonBypassAiTarget: String? = null
    @Volatile
    private var lastNonBypassUdpTarget: String? = null
    @Volatile
    private var isScreenInteractive: Boolean = true
    @Volatile
    private var uiForegroundVisible: Boolean = false
    @Volatile
    private var lastFailoverTriggerMs: Long = 0L
    @Volatile
    private var last128KbProbeMs: Long = 0L
    @Volatile
    private var lastXrayPingMs: Long = -1L
    @Volatile
    private var lastXrayPingOk: Boolean? = null
    @Volatile
    private var lastXrayDohSummary: String? = null
    @Volatile
    private var last128KbSummary: String? = null
    @Volatile
    private var lastNetworkSnapshotSummary: String? = null
    @Volatile
    private var lastUdpRouteLeaf: String? = null
    private val lastUdpConnBytes = HashMap<String, Pair<Long, Long>>()
    @Volatile
    private var udpSessionActive: Boolean = false
    private val demotedUntilMs = ConcurrentHashMap<String, Long>()
    private val connProgress = ConcurrentHashMap<String, Pair<Long, Long>>()
    private val pingSeqGen = AtomicInteger(1)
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
    private var pendingXrayPong: CompletableDeferred<Pair<Boolean, String?>>? = null

    private val replyHandler = object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            when (msg.what) {
                ServiceIpcContract.MSG_XRAY_RESULT -> {
                    val ok = msg.data.getBoolean(ServiceIpcContract.BUNDLE_OK, false)
                    val err = msg.data.getString(ServiceIpcContract.BUNDLE_ERROR)
                    val doh = msg.data.getString(ServiceIpcContract.BUNDLE_DOH_SUMMARY)
                    if (!doh.isNullOrBlank()) {
                        lastXrayDohSummary = doh
                        writeWatchdogDiagSnapshot()
                    }
                    val deferred = pendingXrayReply
                    pendingXrayReply = null
                    if (ok) {
                        deferred?.complete(Result.success(Unit))
                    } else {
                        deferred?.complete(Result.failure(IllegalStateException(err ?: "Ошибка Xray-моста")))
                    }
                }
                ServiceIpcContract.MSG_PONG_XRAY -> {
                    val alive = msg.data.getBoolean(ServiceIpcContract.BUNDLE_OK, false)
                    val doh = msg.data.getString(ServiceIpcContract.BUNDLE_DOH_SUMMARY)
                    if (!doh.isNullOrBlank()) {
                        lastXrayDohSummary = doh
                    }
                    val deferred = pendingXrayPong
                    pendingXrayPong = null
                    deferred?.complete(alive to doh)
                }
                else -> super.handleMessage(msg)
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

    private val selectorPlanReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ServiceIpcContract.ACTION_SELECTOR_PLAN_UPDATED) return
            val cur = activePlan ?: return
            val newScenario = intent.getStringExtra(ServiceIpcContract.EXTRA_ACTIVE_SCENARIO) ?: cur.activeScenario
            val newEu = intent.getStringExtra(ServiceIpcContract.EXTRA_EU_TARGET) ?: cur.resolvedEuTarget
            val newAi = intent.getStringExtra(ServiceIpcContract.EXTRA_AI_TARGET) ?: cur.resolvedAiTarget
            val newVoice = intent.getStringExtra(ServiceIpcContract.EXTRA_VOICE_TARGET) ?: cur.resolvedVoiceTarget
            val newUdp = intent.getStringExtra(ServiceIpcContract.EXTRA_UDP_TARGET) ?: cur.resolvedUdpTarget
            val newAuto = intent.getBooleanExtra(ServiceIpcContract.EXTRA_AUTO_MODE_ACTIVE, cur.autoModeActive)
            val newAutoAi = intent.getBooleanExtra(ServiceIpcContract.EXTRA_AUTO_AI_MODE_ACTIVE, cur.autoAiModeActive)
            val updated = cur.copy(
                activeScenario = newScenario,
                resolvedEuTarget = newEu,
                resolvedAiTarget = newAi,
                resolvedVoiceTarget = newVoice,
                resolvedUdpTarget = newUdp,
                autoModeActive = newAuto,
                autoAiModeActive = newAutoAi,
            )
            activePlan = updated
            activeFailoverBypass = false
            activeFailoverBypassReason = null
            lastNonBypassEuTarget = null
            lastNonBypassAiTarget = null
            lastNonBypassUdpTarget = null
            writeWatchdogDiagSnapshot(immediate = false)
            if (currentPhase == TunnelPhase.CONNECTED) {
                broadcastStatus(
                    phase = currentPhase,
                    downBps = lastBroadcastDownBps.coerceAtLeast(0L),
                    upBps = lastBroadcastUpBps.coerceAtLeast(0L),
                    scenario = newScenario,
                    hasXrayBridge = updated.hasXrayBridge,
                    bypassReason = null,
                )
                updateForegroundNotificationIfChanged(
                    if (isScreenInteractive) {
                        buildConnectedSummary(updated, lastBroadcastDownBps.coerceAtLeast(0L), lastBroadcastUpBps.coerceAtLeast(0L), scanOnly = false)
                    } else {
                        buildIdleConnectedSummary()
                    },
                    showStopAction = true,
                )
                if (isScreenInteractive) {
                    triggerFailoverCheckSoon(updated, delayMs = 2_000L)
                }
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
                    udpTelemetryJob?.cancel()
                    udpTelemetryJob = null
                    failoverJob?.cancel()
                    failoverJob = null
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
                            startUdpTelemetrySampler(plan)
                            triggerFailoverCheckSoon(plan, delayMs = 1_500L)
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
        val planFilter = IntentFilter(ServiceIpcContract.ACTION_SELECTOR_PLAN_UPDATED)
        val screenFilter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        ContextCompat.registerReceiver(
            this,
            stopRequestReceiver,
            stopFilter,
            ServiceIpcContract.PERMISSION_INTERNAL_IPC,
            null,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ContextCompat.registerReceiver(
            this,
            uiVisibilityReceiver,
            uiFilter,
            ServiceIpcContract.PERMISSION_INTERNAL_IPC,
            null,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ContextCompat.registerReceiver(
            this,
            selectorPlanReceiver,
            planFilter,
            ServiceIpcContract.PERMISSION_INTERNAL_IPC,
            null,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        ContextCompat.registerReceiver(
            this,
            screenStateReceiver,
            screenFilter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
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
                if (!scanOnly) {
                    saveLastVpnPlan(planJson, directDns)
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

            // System Always-on VPN start (`android.net.VpnService` or null intent restart)
            null, SERVICE_INTERFACE -> {
                promoteForeground(
                    statusText = getString(R.string.notif_status_connecting),
                    showStopAction = true,
                )
                val restored = loadLastVpnPlan()
                if (restored == null) {
                    broadcastStatus(
                        TunnelPhase.ERROR,
                        error = "Откройте Ambi для запуска VPN (Always-on)",
                    )
                    demoteAndStop()
                    return START_NOT_STICKY
                }
                val (plan, directDns) = restored
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        startTunnelLocked(plan, directDns, scanOnly = false)
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun saveLastVpnPlan(planJson: String, directDns: String) {
        runCatching {
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            val dst = File(runtimeDir, "last-vpn-plan.json")
            val tmp = File(runtimeDir, "last-vpn-plan.json.tmp")
            val wrapper = JSONObject().apply {
                put("planJson", planJson)
                put("directDns", directDns)
            }
            tmp.writeText(wrapper.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(dst)) {
                dst.writeText(wrapper.toString(), Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    private fun loadLastVpnPlan(): Pair<PreparedTunnelPlan, String>? {
        return runCatching {
            val file = File(filesDir, "runtime/last-vpn-plan.json")
            if (!file.isFile) return@runCatching null
            val obj = JSONObject(file.readText(Charsets.UTF_8))
            val planJson = obj.optString("planJson", "")
            val directDns = obj.optString("directDns", "77.88.8.8").ifBlank { "77.88.8.8" }
            if (planJson.isBlank()) return@runCatching null
            val plan = AmbiJson.decodeFromString<PreparedTunnelPlan>(planJson)
            if (!File(plan.singboxConfigPath).isFile) return@runCatching null
            plan to directDns
        }.getOrNull()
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
        runCatching { unregisterReceiver(selectorPlanReceiver) }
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

        activeDirectDns = directDns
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
        if (plan.telemetrySocksPort > 0 && !waitForLocalPort(plan.telemetrySocksPort, timeoutMs = 3_000L)) {
            failStart("sing-box не поднял SOCKS5-порт телеметрии ${plan.telemetrySocksPort}")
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
        activeFailoverBypassReason = null
        lastNonBypassEuTarget = null
        lastNonBypassAiTarget = null
        lastNonBypassUdpTarget = null
        last128KbProbeMs = 0L
        if (!plan.hasXrayBridge) {
            lastXrayPingOk = null
            lastXrayPingMs = -1L
            lastXrayDohSummary = null
        }
        last128KbSummary = null
        if (!scanOnly) {
            synchronized(udpTimelineLock) { udpTimeline.clear() }
            lastUdpRouteLeaf = null
            synchronized(lastUdpConnBytes) { lastUdpConnBytes.clear() }
            udpSessionActive = false
            networkTracker?.currentSnapshot()?.let { snap ->
                val netHandle = snap.network?.networkHandle ?: 0L
                val meteredTag = if (snap.metered) "mobile/metered" else "wifi/unmetered"
                val dnsCnt = snap.mergedDnsCsv.split(',').count { it.isNotBlank() }
                val ifLabel = snap.ifName.ifBlank { "none" }
                val desc = "$ifLabel:$netHandle ($meteredTag, dns=$dnsCnt)"
                lastNetworkKey = "${snap.ifName}:$netHandle"
                lastNetworkSnapshotSummary = desc
                recordUdpTimelineEvent("SESSION_START: net=$desc", persistAsync = false)
            }
        }
        demotedUntilMs.clear()
        connProgress.clear()
        lastNotifText = null
        writeWatchdogDiagSnapshot(immediate = true)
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
            if (isScreenInteractive) {
                startUdpTelemetrySampler(plan)
            }
        }
    }

    private suspend fun failStart(reason: String) {
        runCatching {
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            val runnerLog = File(runtimeDir, "runner.log")
            if (runnerLog.isFile && runnerLog.length() >= 2L * 1024L * 1024L) {
                val oldLog = File(runtimeDir, "runner.log.old")
                if (oldLog.exists()) oldLog.delete()
                runnerLog.renameTo(oldLog)
            }
            runnerLog.appendText("[ERROR] $reason\n", Charsets.UTF_8)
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
        udpTelemetryJob?.cancel()
        udpTelemetryJob = null
        activeFailoverBypass = false
        activeFailoverBypassReason = null
        lastNonBypassEuTarget = null
        lastNonBypassAiTarget = null
        lastNonBypassUdpTarget = null
        last128KbProbeMs = 0L
        lastXrayPingOk = null
        lastXrayPingMs = -1L
        if (udpSessionActive) {
            recordUdpTimelineEvent("UDP завершён (VPN остановлен)", persistAsync = false)
            udpSessionActive = false
        }
        lastUdpRouteLeaf = null
        synchronized(lastUdpConnBytes) { lastUdpConnBytes.clear() }
        demotedUntilMs.clear()
        connProgress.clear()
        lastNotifText = null
        if (broadcastStop) {
            writeWatchdogDiagSnapshot()
        } else if (deleteControlFile) {
            runCatching { File(filesDir, "runtime/watchdog-diag.json").delete() }
        }
        lastBroadcastPhase = null
        lastBroadcastScenario = null
        lastBroadcastDownBps = -1L
        lastBroadcastUpBps = -1L
        lastNetworkKey = null
        lastNetworkSnapshotSummary = null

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
        // Keep Android VpnService IPv4-only: without allowFamily(AF_INET6) / allowBypass(),
        // Android netd already blocks IPv6 bypass for VPN apps natively, whereas advertising a
        // ULA IPv6 address + `::/0` breaks Mixed stack IPv6 NAT and Telegram IPv6 on IPv4-only relays.
        val builder = Builder()
            .setSession("Ambi VPN")
            .setMtu(plan.tunMtu.coerceIn(1280, 1500))
            .addAddress("172.19.10.1", 30)
            .addDnsServer("172.19.10.2")
            .addRoute("0.0.0.0", 0)

        // Do NOT freeze builder.setMetered(...) on API 29+: setUnderlyingNetworks lets Android
        // dynamically reflect Wi-Fi <-> cellular transitions without breaking unmetered updates.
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
            // Fail-closed: if Android refuses to exclude self, abort TUN creation instead of risking an infinite loop.
            builder.addDisallowedApplication(selfPkg)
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
        val meteredTag = if (snap.metered) "mobile/metered" else "wifi/unmetered"
        val dnsCnt = snap.mergedDnsCsv.split(',').count { it.isNotBlank() }
        val ifLabel = snap.ifName.ifBlank { "none" }
        val netDesc = "$ifLabel:$netHandle ($meteredTag, dns=$dnsCnt)"
        if (isVpnMode && currentPhase == TunnelPhase.CONNECTED && netKey != lastNetworkKey) {
            val prevDesc = lastNetworkSnapshotSummary ?: lastNetworkKey ?: "none"
            lastNetworkKey = netKey
            lastNetworkSnapshotSummary = netDesc
            recordUdpTimelineEvent("NET_CHANGE: $prevDesc -> $netDesc", persistAsync = true)
            activePlan?.let { plan ->
                serviceScope.launch(Dispatchers.IO) {
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-eu")
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-udp")
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-ai")
                }
                triggerFailoverCheckSoon(plan, delayMs = 2_000L)
            }
        } else {
            lastNetworkKey = netKey
            lastNetworkSnapshotSummary = netDesc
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
                val curPlan = activePlan
                if (curPlan != null && curPlan.hasXrayBridge && currentPhase == TunnelPhase.CONNECTED) {
                    serviceScope.launch {
                        restartXrayBridgeIfNeeded(curPlan, reason = "process_disconnected")
                    }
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

    private suspend fun restartXrayBridgeIfNeeded(plan: PreparedTunnelPlan, reason: String) {
        if (!plan.hasXrayBridge || plan.xrayConfigPath.isNullOrBlank()) return
        xrayRestartMutex.withLock {
            if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
            val now = System.currentTimeMillis()
            if ((now - lastXrayRestartMs) < 15_000L) return
            lastXrayRestartMs = now
            recordUdpTimelineEvent("XRAY_RESTART: $reason", persistAsync = true)
            unbindXrayService()
            delay(350L)
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            val xrayLogPath = File(runtimeDir, "xray.log").absolutePath
            val dnsCsv = networkTracker?.currentSnapshot()?.mergedDnsCsv?.ifBlank { activeDirectDns } ?: activeDirectDns
            val res = startXrayBridgeProcess(
                configPath = plan.xrayConfigPath,
                logPath = xrayLogPath,
                fallbackDns = dnsCsv,
                bridgePort = plan.xrayBridgePort,
            )
            if (res.isSuccess) {
                consecutiveXrayPingFails = 0
                lastXrayPingOk = true
                recordUdpTimelineEvent("XRAY_RESTART: OK", persistAsync = true)
            } else {
                lastXrayPingOk = false
                recordUdpTimelineEvent("XRAY_RESTART: FAIL (${res.exceptionOrNull()?.message ?: "unknown"})", persistAsync = true)
            }
        }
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
                } catch (e: CancellationException) {
                    throw e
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
        if (!plan.autoModeActive && !plan.autoAiModeActive && plan.resolvedEuTarget != "auto-eu" && !plan.hasXrayBridge) return
        failoverJob?.cancel()
        failoverJob = serviceScope.launch {
            delay(delayMs)
            var lastHealthCheckMs = 0L
            var lastXrayPingCheckMs = 0L
            while (isActive && activePlan != null && currentPhase == TunnelPhase.CONNECTED) {
                if (isScreenInteractive) {
                    val now = System.currentTimeMillis()
                    if (plan.hasXrayBridge && (lastXrayPingCheckMs == 0L || (now - lastXrayPingCheckMs) >= 30_000L)) {
                        lastXrayPingCheckMs = now
                        pingXrayBridge()
                    }
                    if (lastHealthCheckMs == 0L || (now - lastHealthCheckMs) >= 60_000L) {
                        lastHealthCheckMs = now
                        lastFailoverTriggerMs = now
                        evaluateAutoBypassFailover(plan)
                    } else if (plan.autoModeActive && !activeFailoverBypass) {
                        // Fast 5s reactive check catches 16-64 KB TSPU stalls before apps time out.
                        evaluateReactive128KbWatchdog(plan)
                    }
                    delay(5_000L)
                } else {
                    // Screen off: zero polling/radio wakeups.
                    delay(60_000L)
                }
            }
        }
    }

    private sealed class TelemetryProbeOutcome {
        data object WarmupDone : TelemetryProbeOutcome()
        data class Measured(val rttMs: Long) : TelemetryProbeOutcome()
        data object Timeout : TelemetryProbeOutcome()
    }

    private inner class SocksKeepAliveProber(
        private val socksPort: Int,
        private val username: String,
        private val password: String,
    ) {
        private var rawSock: Socket? = null
        private var sslSock: SSLSocket? = null
        private var needsWarmup: Boolean = true

        fun reset() {
            runCatching { sslSock?.close() }
            runCatching { rawSock?.close() }
            sslSock = null
            rawSock = null
            needsWarmup = true
        }

        private fun readHttpHeaders(inp: java.io.InputStream): Pair<ByteArray, Int>? {
            val buf = ByteArray(16_384)
            var sz = 0
            while (sz < buf.size) {
                val b = inp.read()
                if (b < 0) return null
                buf[sz++] = b.toByte()
                if (sz >= 4 &&
                    buf[sz - 4] == '\r'.code.toByte() &&
                    buf[sz - 3] == '\n'.code.toByte() &&
                    buf[sz - 2] == '\r'.code.toByte() &&
                    buf[sz - 1] == '\n'.code.toByte()
                ) {
                    return buf to sz
                }
            }
            return null
        }

        private fun readCrlfLine(inp: java.io.InputStream, buf: ByteArray, maxLen: Int): Int {
            var sz = 0
            val limit = maxLen.coerceAtMost(buf.size)
            while (sz < limit) {
                val b = inp.read()
                if (b < 0) return -1
                buf[sz++] = b.toByte()
                if (sz >= 2 &&
                    buf[sz - 2] == '\r'.code.toByte() &&
                    buf[sz - 1] == '\n'.code.toByte()
                ) {
                    return sz
                }
            }
            return -1
        }

        private fun drainChunkedBody(inp: java.io.InputStream): Boolean {
            val lineBuf = ByteArray(1024)
            var totalDrained = 0
            var chunkCount = 0
            while (chunkCount < 256) {
                chunkCount++
                val n = readCrlfLine(inp, lineBuf, 256)
                if (n < 2) return false
                val sizeStr = String(lineBuf, 0, n, Charsets.US_ASCII)
                    .trim()
                    .substringBefore(';')
                val chunkLen = sizeStr.toIntOrNull(16) ?: return false
                if (chunkLen < 0 || chunkLen > 262_144) return false
                if (chunkLen == 0) {
                    // Consume trailing CRLF after last-chunk (and bounded optional trailers up to empty CRLF)
                    var trailers = 0
                    while (trailers < 64) {
                        trailers++
                        val tn = readCrlfLine(inp, lineBuf, 1024)
                        if (tn < 2) return false
                        if (tn == 2) return true
                    }
                    return false
                }
                totalDrained += chunkLen
                if (totalDrained > 262_144) return false
                val data = ByteArray(chunkLen + 2)
                if (!readExactBytes(inp, data, data.size)) return false
            }
            return false
        }

        fun probe(
            host: String = "cp.cloudflare.com",
            path: String = "/generate_204",
            timeoutMs: Int = 3_500,
        ): TelemetryProbeOutcome {
            if (socksPort <= 0 || username.isBlank() || password.isBlank()) {
                return TelemetryProbeOutcome.Timeout
            }
            for (attempt in 0..1) {
                var openedFresh = false
                try {
                    val deadlineMs = SystemClock.elapsedRealtime() + timeoutMs
                    if (sslSock == null || sslSock?.isClosed == true || sslSock?.isConnected != true) {
                        reset()
                        openedFresh = true
                        val rSock = openAuthenticatedSocks5TcpSocket(
                            socksPort = socksPort,
                            username = username,
                            password = password,
                            host = host,
                            port = 443,
                            connectTimeoutMs = timeoutMs,
                            soTimeoutMs = timeoutMs,
                        )
                        rawSock = rSock
                        val remHandshake = (deadlineMs - SystemClock.elapsedRealtime()).toInt()
                        if (remHandshake <= 50) throw SocketTimeoutException("handshake deadline")
                        rSock.soTimeout = remHandshake
                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        val sSock = (factory.createSocket(rSock, host, 443, true) as SSLSocket).apply {
                            soTimeout = remHandshake
                            startHandshake()
                        }
                        sslSock = sSock
                        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sSock.session)) {
                            throw IOException("tls_verify_fail")
                        }
                    }

                    val sSock = sslSock ?: throw IOException("ssl socket null")
                    val remReq = (deadlineMs - SystemClock.elapsedRealtime()).toInt()
                    if (remReq <= 50) throw SocketTimeoutException("request deadline")
                    sSock.soTimeout = remReq

                    val wasWarmup = needsWarmup
                    val req = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: Ambi-Telemetry/1.0\r\nConnection: keep-alive\r\n\r\n"
                    val t0 = SystemClock.elapsedRealtime()
                    sSock.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                    sSock.outputStream.flush()

                    val bufIn = BufferedInputStream(sSock.inputStream, 16_384)
                    val hdrPair = readHttpHeaders(bufIn) ?: throw EOFException("http eof")
                    val rttMs = (SystemClock.elapsedRealtime() - t0).coerceAtLeast(1L)
                    val hdrStr = String(hdrPair.first, 0, hdrPair.second, Charsets.ISO_8859_1)
                    val lines = hdrStr.split("\r\n")
                    val statusCode = lines.firstOrNull()?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
                    if (statusCode !in 200..399) {
                        throw IOException("http_status_$statusCode")
                    }

                    var contentLength = -1L
                    var isChunked = false
                    var serverClose = false
                    for (line in lines.drop(1)) {
                        val lower = line.lowercase(Locale.US)
                        when {
                            lower.startsWith("content-length:") -> {
                                contentLength = lower.substringAfter(':').trim().toLongOrNull() ?: -1L
                            }
                            lower.startsWith("transfer-encoding:") && lower.contains("chunked") -> {
                                isChunked = true
                            }
                            lower.startsWith("connection:") && lower.contains("close") -> {
                                serverClose = true
                            }
                        }
                    }
                    if (statusCode != 204 && statusCode != 304) {
                        if (isChunked) {
                            if (!drainChunkedBody(bufIn)) serverClose = true
                        } else if (contentLength > 0L && contentLength <= 262_144L) {
                            if (!readExactBytes(bufIn, ByteArray(contentLength.toInt()), contentLength.toInt())) {
                                serverClose = true
                            }
                        } else if (contentLength != 0L) {
                            serverClose = true
                        }
                    }

                    if (serverClose) {
                        reset()
                    } else {
                        needsWarmup = false
                    }
                    return if (wasWarmup) {
                        TelemetryProbeOutcome.WarmupDone
                    } else {
                        TelemetryProbeOutcome.Measured(rttMs)
                    }
                } catch (e: CancellationException) {
                    reset()
                    throw e
                } catch (e: Throwable) {
                    val retryIdleClose = !openedFresh && attempt == 0 && e !is SocketTimeoutException
                    reset()
                    if (!retryIdleClose) {
                        return TelemetryProbeOutcome.Timeout
                    }
                }
            }
            return TelemetryProbeOutcome.Timeout
        }
    }

    private fun recordUdpTimelineEvent(event: String, persistAsync: Boolean) {
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.US).apply {
            timeZone = TimeZone.getDefault()
        }
        val ts = fmt.format(Date())
        synchronized(udpTimelineLock) {
            udpTimeline.addLast("[$ts] $event")
            while (udpTimeline.size > 300) {
                udpTimeline.removeFirst()
            }
        }
        if (persistAsync) {
            serviceScope.launch(Dispatchers.IO) {
                writeWatchdogDiagSnapshot()
            }
        } else {
            writeWatchdogDiagSnapshot()
        }
    }

    private suspend fun probeUdpStunBurst(
        socksPort: Int,
        username: String,
        password: String,
        count: Int = 5,
    ): Triple<Long?, Long?, Int> {
        if (socksPort <= 0 || username.isBlank() || password.isBlank()) {
            return Triple(null, null, 100)
        }
        var ctrlSock: Socket? = null
        var udpSock: DatagramSocket? = null
        return try {
            ctrlSock = Socket()
            ctrlSock.connect(InetSocketAddress("127.0.0.1", socksPort), 2_000)
            ctrlSock.soTimeout = 2_000
            val out = ctrlSock.getOutputStream()
            val inp = ctrlSock.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x02))
            out.flush()
            val greet = ByteArray(2)
            if (!readExactBytes(inp, greet, 2) || greet[0] != 0x05.toByte() || greet[1] != 0x02.toByte()) {
                return Triple(null, null, 100)
            }
            val uBytes = username.toByteArray(Charsets.UTF_8)
            val pBytes = password.toByteArray(Charsets.UTF_8)
            val auth = ByteArray(3 + uBytes.size + pBytes.size)
            auth[0] = 0x01
            auth[1] = uBytes.size.toByte()
            System.arraycopy(uBytes, 0, auth, 2, uBytes.size)
            auth[2 + uBytes.size] = pBytes.size.toByte()
            System.arraycopy(pBytes, 0, auth, 3 + uBytes.size, pBytes.size)
            out.write(auth)
            out.flush()
            val authResp = ByteArray(2)
            if (!readExactBytes(inp, authResp, 2) || authResp[1] != 0x00.toByte()) {
                return Triple(null, null, 100)
            }
            out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            val hdr4 = ByteArray(4)
            if (!readExactBytes(inp, hdr4, 4) || hdr4[1] != 0x00.toByte()) {
                return Triple(null, null, 100)
            }
            val relayHost = when (hdr4[3].toInt() and 0xff) {
                1 -> {
                    val b = ByteArray(4)
                    if (!readExactBytes(inp, b, 4)) return Triple(null, null, 100)
                    val addr = InetAddress.getByAddress(b)
                    if (addr.isAnyLocalAddress) "127.0.0.1" else addr.hostAddress ?: "127.0.0.1"
                }
                4 -> {
                    val b = ByteArray(16)
                    if (!readExactBytes(inp, b, 16)) return Triple(null, null, 100)
                    val addr = InetAddress.getByAddress(b)
                    if (addr.isAnyLocalAddress) "127.0.0.1" else addr.hostAddress ?: "127.0.0.1"
                }
                3 -> {
                    val dl = ByteArray(1)
                    if (!readExactBytes(inp, dl, 1)) return Triple(null, null, 100)
                    val b = ByteArray(dl[0].toInt() and 0xff)
                    if (!readExactBytes(inp, b, b.size)) return Triple(null, null, 100)
                    String(b, Charsets.US_ASCII)
                }
                else -> return Triple(null, null, 100)
            }
            val portBuf = ByteArray(2)
            if (!readExactBytes(inp, portBuf, 2)) return Triple(null, null, 100)
            val relayPort = ((portBuf[0].toInt() and 0xff) shl 8) or (portBuf[1].toInt() and 0xff)
            if (relayPort <= 0) return Triple(null, null, 100)

            udpSock = DatagramSocket()
            udpSock.soTimeout = 1_200
            val relayAddr = InetAddress.getByName(relayHost)
            val stunHost = "stun.cloudflare.com".toByteArray(Charsets.US_ASCII)
            val rng = SecureRandom()
            val sentNs = HashMap<String, Long>()
            val rttsMs = mutableListOf<Long>()
            for (i in 0 until count) {
                val txId = ByteArray(12).also { rng.nextBytes(it) }
                val pkt = ByteArray(7 + stunHost.size + 20)
                pkt[0] = 0; pkt[1] = 0; pkt[2] = 0
                pkt[3] = 0x03 // DOMAINNAME
                pkt[4] = stunHost.size.toByte()
                System.arraycopy(stunHost, 0, pkt, 5, stunHost.size)
                val pOff = 5 + stunHost.size
                pkt[pOff] = ((3478 ushr 8) and 0xff).toByte()
                pkt[pOff + 1] = (3478 and 0xff).toByte()
                val sOff = pOff + 2
                pkt[sOff] = 0x00; pkt[sOff + 1] = 0x01 // Binding Request
                pkt[sOff + 2] = 0x00; pkt[sOff + 3] = 0x00
                pkt[sOff + 4] = 0x21; pkt[sOff + 5] = 0x12; pkt[sOff + 6] = 0xA4.toByte(); pkt[sOff + 7] = 0x42
                System.arraycopy(txId, 0, pkt, sOff + 8, 12)
                val txKey = txId.joinToString("") { "%02x".format(it) }
                sentNs[txKey] = SystemClock.elapsedRealtimeNanos()
                udpSock.send(DatagramPacket(pkt, pkt.size, relayAddr, relayPort))
                if (i < count - 1) delay(30L)
            }
            val recvBuf = ByteArray(2048)
            val deadlineNs = SystemClock.elapsedRealtimeNanos() + 1_500_000_000L
            while (rttsMs.size < count && SystemClock.elapsedRealtimeNanos() < deadlineNs) {
                val remMs = ((deadlineNs - SystemClock.elapsedRealtimeNanos()) / 1_000_000L).toInt().coerceIn(50, 1_200)
                udpSock.soTimeout = remMs
                val dp = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    udpSock.receive(dp)
                } catch (_: SocketTimeoutException) {
                    break
                }
                val n = dp.length
                if (n < 10) continue
                val sOff = when (recvBuf[3].toInt() and 0xff) {
                    1 -> 10
                    4 -> 22
                    3 -> 7 + (recvBuf[4].toInt() and 0xff)
                    else -> continue
                }
                if (n < sOff + 20) continue
                if (recvBuf[sOff] != 0x01.toByte() || recvBuf[sOff + 1] != 0x01.toByte()) continue
                if (recvBuf[sOff + 4] != 0x21.toByte() || recvBuf[sOff + 5] != 0x12.toByte() ||
                    recvBuf[sOff + 6] != 0xA4.toByte() || recvBuf[sOff + 7] != 0x42.toByte()
                ) continue
                val rxTx = recvBuf.copyOfRange(sOff + 8, sOff + 20).joinToString("") { "%02x".format(it) }
                val t0 = sentNs.remove(rxTx) ?: continue
                rttsMs.add(((SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000L).coerceAtLeast(1L))
            }
            val lossPct = (((count - rttsMs.size).coerceAtLeast(0)) * 100) / count
            if (rttsMs.isEmpty()) {
                Triple(null, null, 100)
            } else {
                val avgRtt = rttsMs.sum() / rttsMs.size
                val jitter = if (rttsMs.size >= 2) {
                    var diffs = 0L
                    for (i in 1 until rttsMs.size) {
                        diffs += abs(rttsMs[i] - rttsMs[i - 1])
                    }
                    diffs / (rttsMs.size - 1)
                } else 0L
                Triple(avgRtt, jitter, lossPct)
            }
        } catch (_: Throwable) {
            Triple(null, null, 100)
        } finally {
            runCatching { udpSock?.close() }
            runCatching { ctrlSock?.close() }
        }
    }

    private fun startUdpTelemetrySampler(plan: PreparedTunnelPlan) {
        udpTelemetryJob?.cancel()
        udpTelemetryJob = serviceScope.launch {
            val prober = SocksKeepAliveProber(
                socksPort = plan.telemetrySocksPort,
                username = plan.telemetrySocksUser,
                password = plan.telemetrySocksPassword,
            )
            var activeUdpTicks = 0
            try {
                delay(3_000L)
                while (isActive && activePlan != null && currentPhase == TunnelPhase.CONNECTED && isScreenInteractive) {
                    val conns = fetchClashConnections(plan.clashPort, plan.clashSecret)
                    var proxiedUdpCount = 0
                    val currentConnBytes = HashMap<String, Pair<Long, Long>>()
                    if (conns != null) {
                        for (i in 0 until conns.length()) {
                            val c = conns.optJSONObject(i) ?: continue
                            if (isTelemetryConnection(c)) continue
                            val net = c.optJSONObject("metadata")?.optString("network", "").orEmpty()
                            if (!net.equals("udp", ignoreCase = true)) continue
                            val chains = c.optJSONArray("chains") ?: continue
                            if (!hasProxyChain(chains)) continue
                            proxiedUdpCount++
                            val id = c.optString("id", "").ifBlank { "udp-$i" }
                            currentConnBytes[id] = c.optLong("download", 0L) to c.optLong("upload", 0L)
                        }
                    }
                    if (proxiedUdpCount > 0) {
                        val proxies = fetchClashProxies(plan.clashPort, plan.clashSecret)
                        val udpNow = proxies?.optJSONObject("proxy-udp")?.optString("now", "").orEmpty()
                        val leaf = proxies?.let {
                            resolveLeafProxy(it, "proxy-udp") ?: resolveLeafProxy(it, "proxy-eu")
                        } ?: "proxy-udp"
                        var deltaRxBytes = 0L
                        var deltaTxBytes = 0L
                        synchronized(lastUdpConnBytes) {
                            val hadPrev = lastUdpConnBytes.isNotEmpty()
                            if (hadPrev) {
                                for ((id, pair) in currentConnBytes) {
                                    val prev = lastUdpConnBytes[id]
                                    if (prev != null) {
                                        if (pair.first > prev.first) deltaRxBytes += (pair.first - prev.first)
                                        if (pair.second > prev.second) deltaTxBytes += (pair.second - prev.second)
                                    } else {
                                        deltaRxBytes += pair.first
                                        deltaTxBytes += pair.second
                                    }
                                }
                            }
                            lastUdpConnBytes.clear()
                            lastUdpConnBytes.putAll(currentConnBytes)
                        }
                        val deltaRxKb = deltaRxBytes / 1024L
                        val deltaTxKb = deltaTxBytes / 1024L
                        val prevLeaf = lastUdpRouteLeaf
                        if (prevLeaf != null && prevLeaf != leaf) {
                            prober.reset()
                            activeUdpTicks = 0
                            recordUdpTimelineEvent(
                                "ROUTE_CHANGE: $prevLeaf -> $leaf (proxy-udp=${udpNow.ifBlank { leaf }})",
                                persistAsync = false,
                            )
                        }
                        lastUdpRouteLeaf = leaf
                        when (val outcome = prober.probe(timeoutMs = 3_500)) {
                            is TelemetryProbeOutcome.WarmupDone -> {
                                // First request after connect or node change only warms up the keep-alive tunnel.
                            }
                            is TelemetryProbeOutcome.Measured -> {
                                activeUdpTicks++
                                val via = if (udpNow.isNotBlank() && udpNow != leaf) " [$udpNow]" else ""
                                recordUdpTimelineEvent(
                                    "UDP(${proxiedUdpCount}x) -> $leaf$via: ${outcome.rttMs}ms (+rx=${deltaRxKb}KB, +tx=${deltaTxKb}KB)",
                                    persistAsync = false,
                                )
                            }
                            is TelemetryProbeOutcome.Timeout -> {
                                activeUdpTicks++
                                val via = if (udpNow.isNotBlank() && udpNow != leaf) " [$udpNow]" else ""
                                recordUdpTimelineEvent(
                                    "UDP(${proxiedUdpCount}x) -> $leaf$via: timeout (+rx=${deltaRxKb}KB, +tx=${deltaTxKb}KB)",
                                    persistAsync = false,
                                )
                            }
                        }
                        // Periodic 5-packet UDP STUN probe (first tick or every ~30s) during active UDP sessions.
                        if (activeUdpTicks == 1 || (activeUdpTicks > 0 && activeUdpTicks % 6 == 0)) {
                            val (rtt, jitter, lossPct) = probeUdpStunBurst(
                                plan.telemetrySocksPort,
                                plan.telemetrySocksUser,
                                plan.telemetrySocksPassword,
                                count = 5,
                            )
                            val stunSummary = if (rtt != null) {
                                "STUN(5x) -> $leaf: rtt=${rtt}ms, jitter=${jitter ?: 0}ms, loss=${lossPct}%"
                            } else {
                                "STUN(5x) -> $leaf: timeout (loss=${lossPct}%)"
                            }
                            recordUdpTimelineEvent(stunSummary, persistAsync = false)
                        }
                        udpSessionActive = true
                    } else if (udpSessionActive) {
                        prober.reset()
                        activeUdpTicks = 0
                        recordUdpTimelineEvent("UDP завершён", persistAsync = false)
                        udpSessionActive = false
                        synchronized(lastUdpConnBytes) { lastUdpConnBytes.clear() }
                        lastUdpRouteLeaf = null
                    }
                    delay(if (proxiedUdpCount > 0) 5_000L else 12_000L)
                }
            } finally {
                prober.reset()
            }
        }
    }

    private fun writeWatchdogDiagSnapshot(immediate: Boolean = false) {
        if (!immediate) {
            if (!diagWriteScheduled.compareAndSet(false, true)) return
            serviceScope.launch(Dispatchers.IO) {
                delay(1_500L)
                diagWriteScheduled.set(false)
                flushWatchdogDiagSnapshotNow()
            }
            return
        }
        flushWatchdogDiagSnapshotNow()
    }

    private fun flushWatchdogDiagSnapshotNow() {
        synchronized(diagWriteLock) {
            runCatching {
                val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
                val dst = File(runtimeDir, "watchdog-diag.json")
                val tmp = File(runtimeDir, "watchdog-diag.json.tmp")
                val now = System.currentTimeMillis()
                val demStr = demotedUntilMs.entries
                    .filter { it.value > now }
                    .joinToString(", ") { (tag, until) ->
                        val mins = ((until - now) / 60_000L).coerceAtLeast(1L)
                        "$tag (${mins}m)"
                    }
                val timelineCopy = synchronized(udpTimelineLock) { udpTimeline.toList() }
                val obj = JSONObject().apply {
                    lastXrayPingOk?.let { put("xrayPingOk", it) }
                    if (lastXrayPingMs >= 0L) put("xrayPingMs", lastXrayPingMs)
                    lastXrayDohSummary?.takeIf { it.isNotBlank() }?.let { put("dohSummary", it) }
                    last128KbSummary?.takeIf { it.isNotBlank() }?.let { put("last128kb", it) }
                    if (demStr.isNotBlank()) put("demoted", demStr)
                    activeFailoverBypassReason?.takeIf { it.isNotBlank() }?.let { put("bypassReason", it) }
                    if (timelineCopy.isNotEmpty()) put("udpTimeline", JSONArray(timelineCopy))
                }
                tmp.writeText(obj.toString(), Charsets.UTF_8)
                if (!tmp.renameTo(dst)) {
                    dst.writeText(obj.toString(), Charsets.UTF_8)
                    tmp.delete()
                }
            }
        }
    }

    private suspend fun pingXrayBridge() {
        val plan = activePlan
        val m = xrayMessenger
        if (m == null) {
            if (plan != null && plan.hasXrayBridge && currentPhase == TunnelPhase.CONNECTED) {
                restartXrayBridgeIfNeeded(plan, reason = "messenger_missing")
            }
            return
        }
        val deferred = CompletableDeferred<Pair<Boolean, String?>>()
        pendingXrayPong = deferred
        val seq = pingSeqGen.getAndIncrement()
        val msg = Message.obtain(null, ServiceIpcContract.MSG_PING_XRAY, seq, 0).apply {
            this.replyTo = replyMessenger
        }
        val t0 = System.currentTimeMillis()
        if (runCatching { m.send(msg) }.isFailure) {
            pendingXrayPong = null
            lastXrayPingOk = false
            lastXrayPingMs = -1L
            consecutiveXrayPingFails++
            writeWatchdogDiagSnapshot()
            if (plan != null && consecutiveXrayPingFails >= 2) {
                restartXrayBridgeIfNeeded(plan, reason = "ipc_send_failed")
            }
            return
        }
        val res = runCatching { withTimeout(2_000L) { deferred.await() } }.getOrNull()
        if (res != null && res.first) {
            consecutiveXrayPingFails = 0
            lastXrayPingOk = true
            lastXrayPingMs = (System.currentTimeMillis() - t0).coerceAtLeast(0L)
            res.second?.takeIf { it.isNotBlank() }?.let { lastXrayDohSummary = it }
        } else {
            pendingXrayPong = null
            lastXrayPingOk = false
            lastXrayPingMs = -1L
            consecutiveXrayPingFails++
            if (plan != null && consecutiveXrayPingFails >= 2) {
                restartXrayBridgeIfNeeded(plan, reason = if (res == null) "ping_timeout" else "core_not_running")
            }
        }
        writeWatchdogDiagSnapshot()
    }

    private fun jsonArrayContains(arr: JSONArray?, target: String): Boolean {
        if (arr == null || arr.length() == 0) return false
        for (i in 0 until arr.length()) {
            if (arr.optString(i) == target) return true
        }
        return false
    }

    private fun hasProxyChain(arr: JSONArray?): Boolean {
        if (arr == null || arr.length() == 0) return false
        for (i in 0 until arr.length()) {
            val item = arr.optString(i, "")
            if (item.isNotBlank() && item != "direct" && item != "direct-local" && item != "reject" && item != "dns-out") {
                return true
            }
        }
        return false
    }

    private fun isDualBackendSelector(proxies: JSONObject, tag: String): Boolean {
        val all = proxies.optJSONObject(tag)?.optJSONArray("all") ?: return false
        return jsonArrayContains(all, "$tag-native") && jsonArrayContains(all, "$tag-bridge")
    }

    private fun resolveLeafProxy(proxies: JSONObject, group: String): String? {
        var cur = proxies.optJSONObject(group)?.optString("now", "")?.takeIf { it.isNotBlank() } ?: return null
        for (i in 0 until 4) {
            if (isDualBackendSelector(proxies, cur)) {
                break
            }
            val sub = proxies.optJSONObject(cur)?.optString("now", "")?.takeIf { it.isNotBlank() }
            if (sub != null) {
                cur = sub
            } else {
                break
            }
        }
        return cur
    }

    private fun isTelemetryConnection(c: JSONObject): Boolean {
        val typeTag = c.optJSONObject("metadata")?.optString("type", "").orEmpty()
        if (typeTag.equals("socks-telemetry", ignoreCase = true) ||
            typeTag.endsWith("/socks-telemetry", ignoreCase = true)
        ) {
            return true
        }
        return c.optString("rule", "").contains("inbound=socks-telemetry")
    }

    private fun hasActiveUdpConnections(clashPort: Int, secret: String, chainTag: String): Boolean {
        val conns = fetchClashConnections(clashPort, secret) ?: return false
        for (i in 0 until conns.length()) {
            val c = conns.optJSONObject(i) ?: continue
            if (isTelemetryConnection(c)) continue
            val net = c.optJSONObject("metadata")?.optString("network", "").orEmpty()
            if (!net.equals("udp", ignoreCase = true)) continue
            val chains = c.optJSONArray("chains") ?: continue
            if (jsonArrayContains(chains, chainTag)) return true
        }
        return false
    }

    private suspend fun evaluateReactive128KbWatchdog(plan: PreparedTunnelPlan) {
        if (plan.testSocksPort <= 0 || plan.testSocksPassword.isBlank()) return
        val now = System.currentTimeMillis()
        val conns = fetchClashConnections(plan.clashPort, plan.clashSecret) ?: return
        val liveIds = HashSet<String>(conns.length())
        var earlyStalls = 0
        for (i in 0 until conns.length()) {
            val c = conns.optJSONObject(i) ?: continue
            if (isTelemetryConnection(c)) continue
            val id = c.optString("id", "").takeIf { it.isNotBlank() } ?: continue
            liveIds.add(id)
            val dl = c.optLong("download", 0L)
            if (dl in 16_384L until 65_536L) {
                val startMs = c.optString("start", "")
                    .takeIf { it.isNotBlank() }
                    ?.let { runCatching { java.time.Instant.parse(it).toEpochMilli() }.getOrNull() }
                val prev = connProgress[id]
                if (prev == null || dl > prev.first) {
                    connProgress[id] = dl to now
                } else {
                    val sampleAge = now - prev.second
                    val openAge = if (startMs != null) now - startMs else sampleAge
                    if (sampleAge >= 6_000L && openAge >= 6_000L) {
                        earlyStalls++
                    }
                }
            }
        }
        val staleIds = connProgress.keys.filter { it !in liveIds }
        staleIds.forEach { connProgress.remove(it) }

        if ((now - last128KbProbeMs) < 120_000L) return
        if (earlyStalls >= 2) {
            val proxies = fetchClashProxies(plan.clashPort, plan.clashSecret) ?: return
            run128KbWatchdogCheck(plan, proxies)
        }
    }

    private suspend fun run128KbWatchdogCheck(plan: PreparedTunnelPlan, initialProxies: JSONObject) {
        if (plan.testSocksPort <= 0 || plan.testSocksPassword.isBlank()) return
        val now = System.currentTimeMillis()
        last128KbProbeMs = now
        val expiredKeys = demotedUntilMs.entries.filter { it.value <= now }.map { it.key }
        expiredKeys.forEach { demotedUntilMs.remove(it) }

        val targets = listOf("proxy-eu" to "auto-eu", "proxy-udp" to "auto-udp")
        val statusParts = mutableListOf<String>()
        val checkedLeaves = HashMap<String, Pair<Boolean, String>>()
        var proxies = initialProxies

        for ((selectorName, autoGroupName) in targets) {
            val selObj = proxies.optJSONObject(selectorName) ?: continue
            val selNow = selObj.optString("now", "")
            if (selNow == "auto-bypass") continue
            val activeLeaf = resolveLeafProxy(proxies, selectorName)
                ?.takeIf { it != "direct" && it != "auto-bypass" }
                ?: continue

            val cached = checkedLeaves[activeLeaf]
            if (cached != null) {
                statusParts.add("$selectorName($activeLeaf):${if (cached.first) "OK" else cached.second}")
                continue
            }

            val (firstOk, _) = probeSocks128Kb(plan.testSocksPort, plan.testSocksPassword, activeLeaf)
            if (firstOk) {
                checkedLeaves[activeLeaf] = true to "OK"
                statusParts.add("$selectorName($activeLeaf):OK")
                if (selNow != autoGroupName && proxies.has(autoGroupName)) {
                    val activeUdpBusy = selectorName == "proxy-udp" &&
                        hasActiveUdpConnections(plan.clashPort, plan.clashSecret, "proxy-udp")
                    val autoLeaf = resolveLeafProxy(proxies, autoGroupName)
                    val stillDemoted = autoLeaf != null && demotedUntilMs[autoLeaf]?.let { it > now } == true
                    if (!activeUdpBusy && !stillDemoted) {
                        putClashSelector(plan.clashPort, plan.clashSecret, selectorName, autoGroupName)
                    }
                }
                continue
            }

            delay(2_000L)
            if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
            val (secondOk, secondMsg) = probeSocks128Kb(plan.testSocksPort, plan.testSocksPassword, activeLeaf)
            if (secondOk) {
                checkedLeaves[activeLeaf] = true to "OK"
                statusParts.add("$selectorName($activeLeaf):OK")
                continue
            }

            statusParts.add("$selectorName($activeLeaf):$secondMsg")
            // v1.0.16: If this server is a dual-backend selector currently on `-native`,
            // try switching it to `-bridge` (Xray) first; revert back to `-native` if bridge also fails.
            if (isDualBackendSelector(proxies, activeLeaf)) {
                val innerNow = proxies.optJSONObject(activeLeaf)?.optString("now", "").orEmpty()
                val nativeTag = "$activeLeaf-native"
                val bridgeTag = "$activeLeaf-bridge"
                if (innerNow == nativeTag && putClashSelector(plan.clashPort, plan.clashSecret, activeLeaf, bridgeTag)) {
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, nativeTag)
                    val (bridgeOk, _) = probeSocks128Kb(plan.testSocksPort, plan.testSocksPassword, activeLeaf)
                    if (bridgeOk) {
                        checkedLeaves[activeLeaf] = true to "OK"
                        statusParts.add("bridge_fallback:$activeLeaf->$bridgeTag")
                        recordUdpTimelineEvent(
                            "FALLBACK_BRIDGE: $activeLeaf -> $bridgeTag (native 128KB stall)",
                            persistAsync = true,
                        )
                        fetchClashProxies(plan.clashPort, plan.clashSecret)?.let { proxies = it }
                        continue
                    } else {
                        // Revert back to `-native` so we don't strand the node on a failing Xray bridge.
                        putClashSelector(plan.clashPort, plan.clashSecret, activeLeaf, nativeTag)
                        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, bridgeTag)
                    }
                }
            }
            checkedLeaves[activeLeaf] = false to secondMsg
            demotedUntilMs[activeLeaf] = System.currentTimeMillis() + 1_800_000L
            val autoMembers = proxies.optJSONObject(autoGroupName)?.optJSONArray("all")
            val selMembers = selObj.optJSONArray("all")
            var replacement: String? = null
            if (autoMembers != null) {
                for (i in 0 until autoMembers.length()) {
                    val cand = autoMembers.optString(i, "")
                    if (cand.isBlank() || cand == activeLeaf || demotedUntilMs[cand]?.let { it > System.currentTimeMillis() } == true) {
                        continue
                    }
                    if ((selMembers == null || jsonArrayContains(selMembers, cand)) &&
                        probeClashGroupDelay(plan.clashPort, plan.clashSecret, cand)
                    ) {
                        replacement = cand
                        break
                    }
                }
            }
            if (replacement != null) {
                if (putClashSelector(plan.clashPort, plan.clashSecret, selectorName, replacement)) {
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, activeLeaf)
                    statusParts.add("demoted:$activeLeaf->$replacement")
                    fetchClashProxies(plan.clashPort, plan.clashSecret)?.let { proxies = it }
                }
            }
        }
        if (statusParts.isNotEmpty()) {
            last128KbSummary = statusParts.joinToString("; ")
            writeWatchdogDiagSnapshot()
        }
    }

    private suspend fun evaluateAutoBypassFailover(plan: PreparedTunnelPlan) {
        val proxies = fetchClashProxies(plan.clashPort, plan.clashSecret) ?: return
        val hasAutoBypass = proxies.has("auto-bypass")
        val hasAutoEu = proxies.has("auto-eu")
        val hasAutoAi = proxies.has("auto-ai")
        val hasAutoUdp = proxies.has("auto-udp")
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
        val proxyUdpObj = proxies.optJSONObject("proxy-udp")
        val currentUdpNow = proxyUdpObj
            ?.optString("now", "")
            ?.takeIf { it.isNotBlank() && it != "auto-bypass" }

        if ((plan.autoModeActive || plan.resolvedEuTarget == "auto-eu") && hasAutoBypass) {
            if (!activeFailoverBypass) {
                val primaryProbe = currentEuNow ?: plan.resolvedEuTarget.ifBlank { "auto-eu" }
                if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, primaryProbe)) {
                    // Confirm once more after 2 seconds to avoid switching on a single transient packet loss
                    delay(2_000L)
                    if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                    if (!probeClashGroupDelay(plan.clashPort, plan.clashSecret, primaryProbe)) {
                        // Tier 1 -> Tier 2: fall back from dead primary EU node to Top-5 urltest (`auto-eu`)
                        if (primaryProbe != "auto-eu" && hasAutoEu &&
                            probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-eu")
                        ) {
                            if (putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", "auto-eu")) {
                                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, primaryProbe)
                            }
                        } else if (probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-bypass")) {
                            // Tier 2 -> Tier 3: regular EU nodes unreachable while `auto-bypass` IS reachable (BS white-lists)
                            val reason = detectBypassFailoverReason()
                            val reasonLabel = if (reason == "whitelist") {
                                "похоже на белые списки (БС)"
                            } else {
                                "обычные серверы недоступны"
                            }
                            recordUdpTimelineEvent(
                                "FAILOVER_BYPASS: $reasonLabel, включён auto-bypass",
                                persistAsync = true,
                            )
                            if (primaryProbe != "auto-bypass") {
                                lastNonBypassEuTarget = primaryProbe
                            }
                            if (currentAiNow != null) {
                                lastNonBypassAiTarget = currentAiNow
                            }
                            if (currentUdpNow != null) {
                                lastNonBypassUdpTarget = currentUdpNow
                            }
                            val switchedEu = putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", "auto-bypass")
                            if (switchedEu) {
                                if (proxies.has("proxy-ai")) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", "auto-bypass")
                                }
                                if (proxies.has("proxy-voice")) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", "auto-bypass")
                                }
                                if (proxies.has("proxy-udp")) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-udp", "auto-bypass")
                                }
                                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-eu")
                                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-udp")
                                activeFailoverBypass = true
                                activeFailoverBypassReason = reason
                                writeWatchdogDiagSnapshot()
                                broadcastStatus(
                                    phase = TunnelPhase.CONNECTED,
                                    scenario = TrafficScenarios.BYPASS,
                                    hasXrayBridge = plan.hasXrayBridge,
                                    bypassReason = reason,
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
                val restoreTarget = if (hasAutoEu && probeClashGroupDelay(plan.clashPort, plan.clashSecret, "auto-eu")) {
                    "auto-eu"
                } else {
                    preferredPrimary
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
                        if (proxies.has("proxy-udp")) {
                            val udpRestore = listOfNotNull(
                                lastNonBypassUdpTarget?.takeIf { it.isNotBlank() },
                                plan.resolvedUdpTarget.takeIf { it.isNotBlank() },
                                if (hasAutoUdp) "auto-udp" else null,
                                "proxy-eu",
                            ).firstOrNull() ?: "proxy-eu"
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-udp", udpRestore)
                        }
                        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "auto-bypass")
                        activeFailoverBypass = false
                        activeFailoverBypassReason = null
                        lastNonBypassEuTarget = null
                        lastNonBypassAiTarget = null
                        lastNonBypassUdpTarget = null
                        writeWatchdogDiagSnapshot()
                        broadcastStatus(
                            phase = TunnelPhase.CONNECTED,
                            scenario = plan.activeScenario,
                            hasXrayBridge = plan.hasXrayBridge,
                            bypassReason = null,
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

        // Scheduled 15m 128 KB anti-TSPU check on active auto-eu / auto-udp nodes
        val now = System.currentTimeMillis()
        if (plan.autoModeActive && !activeFailoverBypass && (last128KbProbeMs == 0L || (now - last128KbProbeMs) >= 900_000L)) {
            run128KbWatchdogCheck(plan, proxies)
        }

        // Independent health check for Auto AI (`proxy-ai`) when not in BS failover
        if (plan.autoAiModeActive && !activeFailoverBypass && proxyAiObj != null && currentAiNow != null) {
            val aiDelay1 = probeClashGroupDelayMs(plan.clashPort, plan.clashSecret, currentAiNow)
            if (aiDelay1 == null || aiDelay1 > 2_500L) {
                delay(2_000L)
                if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                val aiDelay2 = probeClashGroupDelayMs(plan.clashPort, plan.clashSecret, currentAiNow)
                if (aiDelay2 == null || aiDelay2 > 2_500L) {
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

    private fun probeDirectTcpReachable(ip: String, port: Int, timeoutMs: Int = 1_500): Boolean {
        val sock = Socket()
        return try {
            sock.bind(null)
            if (vpnInterface != null && !protect(sock)) {
                return false
            }
            sock.connect(InetSocketAddress(ip, port), timeoutMs)
            true
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { sock.close() }
        }
    }

    private fun detectBypassFailoverReason(): String {
        val yandexLive = probeDirectTcpReachable("77.88.8.8", 443, 1_500)
        val cfLive = probeDirectTcpReachable("1.1.1.1", 443, 1_500)
        if (yandexLive && !cfLive) {
            return "whitelist"
        }
        val doh = lastXrayDohSummary.orEmpty().lowercase(Locale.US)
        val hasYandexOk = doh.contains("yandex:") && !doh.contains("yandex:fail") && !doh.contains("yandex:timeout")
        val cfBlocked = doh.contains("cf:fail") || doh.contains("cf:timeout")
        return if (hasYandexOk && cfBlocked) "whitelist" else "upstream_down"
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

    private fun probeClashGroupDelayUrlMs(
        clashPort: Int,
        secret: String,
        groupName: String,
        targetUrl: String,
    ): Long? {
        var conn: HttpURLConnection? = null
        return try {
            val encodedGroup = Uri.encode(groupName)
            val probeUrl = URLEncoder.encode(targetUrl, "UTF-8")
            val fullUrl = "http://127.0.0.1:$clashPort/proxies/$encodedGroup/delay?url=$probeUrl&timeout=4000"
            conn = (URL(fullUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 2_000
                readTimeout = 5_000
                setRequestProperty("Authorization", "Bearer $secret")
            }
            if (conn.responseCode !in 200..299) return null
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val delayVal = JSONObject(raw).optLong("delay", 0L)
            if (delayVal > 0L) delayVal else null
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun probeClashGroupDelayMs(clashPort: Int, secret: String, groupName: String): Long? {
        return probeClashGroupDelayUrlMs(clashPort, secret, groupName, "https://cp.cloudflare.com/generate_204")
            ?: probeClashGroupDelayUrlMs(clashPort, secret, groupName, "https://www.gstatic.com/generate_204")
    }

    private fun probeClashGroupDelay(clashPort: Int, secret: String, groupName: String): Boolean {
        return probeClashGroupDelayMs(clashPort, secret, groupName) != null
    }

    private fun fetchClashConnections(clashPort: Int, secret: String): JSONArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("http://127.0.0.1:$clashPort/connections").openConnection() as HttpURLConnection).apply {
                connectTimeout = 1_500
                readTimeout = 2_000
                setRequestProperty("Authorization", "Bearer $secret")
            }
            if (conn.responseCode !in 200..299) return null
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            JSONObject(raw).optJSONArray("connections")
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun closeConnectionsByChainTag(clashPort: Int, secret: String, chainTag: String): Int {
        val conns = fetchClashConnections(clashPort, secret) ?: return 0
        var closed = 0
        for (i in 0 until conns.length()) {
            val c = conns.optJSONObject(i) ?: continue
            val chains = c.optJSONArray("chains") ?: continue
            if (!jsonArrayContains(chains, chainTag)) continue
            val id = c.optString("id", "").takeIf { it.isNotBlank() } ?: continue
            var delConn: HttpURLConnection? = null
            try {
                val encodedId = Uri.encode(id)
                delConn = (URL("http://127.0.0.1:$clashPort/connections/$encodedId").openConnection() as HttpURLConnection).apply {
                    requestMethod = "DELETE"
                    connectTimeout = 1_200
                    readTimeout = 1_500
                    setRequestProperty("Authorization", "Bearer $secret")
                }
                if (delConn.responseCode in 200..299) closed++
            } catch (_: Throwable) {
            } finally {
                runCatching { delConn?.disconnect() }
            }
        }
        return closed
    }

    private fun readExactBytes(inp: java.io.InputStream, buf: ByteArray, len: Int): Boolean {
        var off = 0
        while (off < len) {
            val n = inp.read(buf, off, len - off)
            if (n <= 0) return false
            off += n
        }
        return true
    }

    private fun openAuthenticatedSocks5TcpSocket(
        socksPort: Int,
        username: String,
        password: String,
        host: String,
        port: Int,
        connectTimeoutMs: Int,
        soTimeoutMs: Int,
    ): Socket {
        val rawSock = Socket()
        try {
            rawSock.connect(InetSocketAddress("127.0.0.1", socksPort), connectTimeoutMs)
            rawSock.soTimeout = soTimeoutMs
            rawSock.tcpNoDelay = true
            val out = rawSock.getOutputStream()
            val inp = rawSock.getInputStream()
            // SOCKS5 auth greeting: version=5, 1 method = username/password (0x02)
            out.write(byteArrayOf(0x05, 0x01, 0x02))
            out.flush()
            val greet = ByteArray(2)
            if (!readExactBytes(inp, greet, 2) || greet[0] != 0x05.toByte() || greet[1] != 0x02.toByte()) {
                throw IOException("socks_auth_reject")
            }
            val uBytes = username.toByteArray(Charsets.UTF_8)
            val pBytes = password.toByteArray(Charsets.UTF_8)
            val auth = ByteArray(3 + uBytes.size + pBytes.size)
            auth[0] = 0x01
            auth[1] = uBytes.size.toByte()
            System.arraycopy(uBytes, 0, auth, 2, uBytes.size)
            auth[2 + uBytes.size] = pBytes.size.toByte()
            System.arraycopy(pBytes, 0, auth, 3 + uBytes.size, pBytes.size)
            out.write(auth)
            out.flush()
            val authResp = ByteArray(2)
            if (!readExactBytes(inp, authResp, 2) || authResp[1] != 0x00.toByte()) {
                throw IOException("socks_bad_creds")
            }
            val hBytes = host.toByteArray(Charsets.US_ASCII)
            val connReq = ByteArray(7 + hBytes.size)
            connReq[0] = 0x05
            connReq[1] = 0x01 // CONNECT
            connReq[2] = 0x00
            connReq[3] = 0x03 // DOMAINNAME
            connReq[4] = hBytes.size.toByte()
            System.arraycopy(hBytes, 0, connReq, 5, hBytes.size)
            connReq[5 + hBytes.size] = ((port ushr 8) and 0xff).toByte()
            connReq[6 + hBytes.size] = (port and 0xff).toByte()
            out.write(connReq)
            out.flush()
            val hdr4 = ByteArray(4)
            if (!readExactBytes(inp, hdr4, 4) || hdr4[1] != 0x00.toByte()) {
                throw IOException("socks_connect_fail")
            }
            val skipLen = when (hdr4[3].toInt() and 0xff) {
                1 -> 6
                4 -> 18
                3 -> {
                    val dl = ByteArray(1)
                    if (!readExactBytes(inp, dl, 1)) -1 else (dl[0].toInt() and 0xff) + 2
                }
                else -> -1
            }
            if (skipLen < 0 || !readExactBytes(inp, ByteArray(skipLen), skipLen)) {
                throw IOException("socks_bnd_eof")
            }
            return rawSock
        } catch (t: Throwable) {
            runCatching { rawSock.close() }
            throw t
        }
    }

    private fun probeSocks128Kb(socksPort: Int, password: String, tag: String): Pair<Boolean, String> {
        val targets = listOf(
            Triple("speed.cloudflare.com", "/__down?bytes=131072", false),
            Triple("proof.ovh.net", "/files/1Mb.dat", true),
        )
        var lastErr = "таймаут"
        for ((host, path, useRange) in targets) {
            var rawSock: Socket? = null
            var sslSock: SSLSocket? = null
            try {
                rawSock = openAuthenticatedSocks5TcpSocket(
                    socksPort = socksPort,
                    username = tag,
                    password = password,
                    host = host,
                    port = 443,
                    connectTimeoutMs = 4_000,
                    soTimeoutMs = 8_000,
                )

                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                sslSock = (factory.createSocket(rawSock, host, 443, true) as SSLSocket).apply {
                    soTimeout = 8_000
                    startHandshake()
                }
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sslSock.session)) {
                    lastErr = "tls_verify_fail"
                    continue
                }
                val reqBuilder = StringBuilder()
                    .append("GET ").append(path).append(" HTTP/1.1\r\n")
                    .append("Host: ").append(host).append("\r\n")
                    .append("User-Agent: Mozilla/5.0\r\n")
                if (useRange) {
                    reqBuilder.append("Range: bytes=0-131071\r\n")
                }
                reqBuilder.append("Connection: close\r\n\r\n")
                sslSock.outputStream.write(reqBuilder.toString().toByteArray(Charsets.US_ASCII))
                sslSock.outputStream.flush()

                val sIn = BufferedInputStream(sslSock.inputStream, 16_384)
                val buf = ByteArray(8192)
                var headerDone = false
                val hdrAcc = java.io.ByteArrayOutputStream()
                var bodyBytes = 0
                while (bodyBytes < 131_072) {
                    val n = sIn.read(buf)
                    if (n <= 0) break
                    if (!headerDone) {
                        hdrAcc.write(buf, 0, n)
                        val arr = hdrAcc.toByteArray()
                        val str = String(arr, Charsets.ISO_8859_1)
                        val sepIdx = str.indexOf("\r\n\r\n")
                        if (sepIdx >= 0) {
                            val statusLine = str.substringBefore("\r\n")
                            if (!statusLine.contains(" 200") && !statusLine.contains(" 206")) {
                                lastErr = "http_${statusLine.take(24)}"
                                break
                            }
                            headerDone = true
                            bodyBytes += (arr.size - (sepIdx + 4))
                        } else if (arr.size > 16384) {
                            lastErr = "bad_http_headers"
                            break
                        }
                    } else {
                        bodyBytes += n
                    }
                }
                if (bodyBytes >= 131_072) {
                    return true to "OK"
                }
                lastErr = "обрыв_${bodyBytes / 1024}KB"
            } catch (t: Throwable) {
                lastErr = t.javaClass.simpleName
            } finally {
                runCatching { sslSock?.close() }
                runCatching { rawSock?.close() }
            }
        }
        return false to lastErr
    }

    private fun putClashSelector(clashPort: Int, secret: String, selector: String, target: String): Boolean {
        var conn: HttpURLConnection? = null
        return try {
            val encodedSel = Uri.encode(selector)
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
            return -1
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
        bypassReason: String? = activeFailoverBypassReason,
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
            if (!bypassReason.isNullOrBlank()) {
                putExtra(ServiceIpcContract.EXTRA_BYPASS_REASON, bypassReason)
            }
            if (!error.isNullOrBlank()) {
                putExtra(ServiceIpcContract.EXTRA_ERROR, error)
            }
        }
        sendBroadcast(intent, ServiceIpcContract.PERMISSION_INTERNAL_IPC)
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
            else -> String.format(Locale.US, "%.1f МБ/с", bps / (1024.0 * 1024.0))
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

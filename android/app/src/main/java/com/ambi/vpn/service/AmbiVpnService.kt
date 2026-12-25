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
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.coroutineContext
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
    private val ipcSeqGen = AtomicInteger(1)
    private val probe128KbRunning = AtomicBoolean(false)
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
    @Volatile
    private var xrayConnection: ServiceConnection? = null
    @Volatile
    private var xrayMessenger: Messenger? = null
    private val pendingXrayReplies = ConcurrentHashMap<Int, CompletableDeferred<Result<Unit>>>()
    private val pendingXrayPongs = ConcurrentHashMap<Int, CompletableDeferred<Pair<Boolean, String?>>>()

    private fun failAllPendingXrayIpc(reason: String) {
        val err = Result.failure<Unit>(IllegalStateException(reason))
        val replyKeys = pendingXrayReplies.keys.toList()
        for (k in replyKeys) {
            pendingXrayReplies.remove(k)?.complete(err)
        }
        val pongKeys = pendingXrayPongs.keys.toList()
        for (k in pongKeys) {
            pendingXrayPongs.remove(k)?.complete(false to null)
        }
    }

    private val replyHandler = object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            when (msg.what) {
                ServiceIpcContract.MSG_XRAY_RESULT -> {
                    val seq = msg.arg1
                    val ok = msg.data.getBoolean(ServiceIpcContract.BUNDLE_OK, false)
                    val err = msg.data.getString(ServiceIpcContract.BUNDLE_ERROR)
                    val doh = msg.data.getString(ServiceIpcContract.BUNDLE_DOH_SUMMARY)
                    if (!doh.isNullOrBlank()) {
                        lastXrayDohSummary = doh
                        writeWatchdogDiagSnapshot()
                    }
                    val deferred = if (seq != 0) {
                        pendingXrayReplies.remove(seq)
                    } else {
                        pendingXrayReplies.keys.firstOrNull()?.let { pendingXrayReplies.remove(it) }
                    }
                    if (ok) {
                        deferred?.complete(Result.success(Unit))
                    } else {
                        deferred?.complete(Result.failure(IllegalStateException(err ?: "Ошибка Xray-моста")))
                    }
                }
                ServiceIpcContract.MSG_PONG_XRAY -> {
                    val seq = msg.arg1
                    val alive = msg.data.getBoolean(ServiceIpcContract.BUNDLE_OK, false)
                    val doh = msg.data.getString(ServiceIpcContract.BUNDLE_DOH_SUMMARY)
                    if (!doh.isNullOrBlank()) {
                        lastXrayDohSummary = doh
                    }
                    val deferred = if (seq != 0) {
                        pendingXrayPongs.remove(seq)
                    } else {
                        pendingXrayPongs.keys.firstOrNull()?.let { pendingXrayPongs.remove(it) }
                    }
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
            demotedUntilMs.clear()
            connProgress.clear()
            last128KbProbeMs = System.currentTimeMillis()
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
                if (isScreenInteractive || udpSessionActive) {
                    triggerFailoverCheckSoon(updated, delayMs = 3_000L)
                }
            }
        }
    }

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    isScreenInteractive = false
                    // Stop UI-only traffic rate stream while screen is off, but keep failover
                    // watcher alive (slow idle tick when quiet, active when voice/UDP session runs)
                    // and keep UDP telemetry running until active UDP sessions finish.
                    trafficJob?.cancel()
                    trafficJob = null
                    if (!udpSessionActive) {
                        udpTelemetryJob?.cancel()
                        udpTelemetryJob = null
                    }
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
                            if (udpTelemetryJob?.isActive != true) {
                                startUdpTelemetrySampler(plan)
                            }
                            if (failoverJob?.isActive != true) {
                                triggerFailoverCheckSoon(plan, delayMs = 2_000L)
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
                    saveLastVpnPlan(plan, planJson, directDns)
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

    private fun saveLastVpnPlan(plan: PreparedTunnelPlan, planJson: String, directDns: String) {
        runCatching {
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            val dst = File(runtimeDir, "last-vpn-plan.json")
            val tmp = File(runtimeDir, "last-vpn-plan.json.tmp")
            val controlFile = File(plan.controlFilePath)
            val controlJson = if (controlFile.isFile) {
                runCatching { controlFile.readText(Charsets.UTF_8) }.getOrNull()
            } else {
                null
            }
            val wrapper = JSONObject().apply {
                put("planJson", planJson)
                put("directDns", directDns)
                if (!controlJson.isNullOrBlank()) {
                    put("controlJson", controlJson)
                }
            }
            tmp.writeText(wrapper.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(dst)) {
                dst.writeText(wrapper.toString(), Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    private fun isLocalPortOpenSync(port: Int): Boolean {
        if (port <= 0) return false
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 150)
                true
            }
        }.getOrDefault(false)
    }

    private fun loadLastVpnPlan(): Pair<PreparedTunnelPlan, String>? {
        return runCatching {
            val file = File(filesDir, "runtime/last-vpn-plan.json")
            if (!file.isFile) return@runCatching null
            val obj = JSONObject(file.readText(Charsets.UTF_8))
            val planJson = obj.optString("planJson", "")
            val directDns = obj.optString("directDns", "77.88.8.8").ifBlank { "77.88.8.8" }
            val controlJson = obj.optString("controlJson", "")
            if (planJson.isBlank()) return@runCatching null
            val plan = AmbiJson.decodeFromString<PreparedTunnelPlan>(planJson)
            if (!File(plan.singboxConfigPath).isFile) return@runCatching null
            if (plan.hasXrayBridge) {
                val xrayPath = plan.xrayConfigPath
                if (xrayPath.isNullOrBlank() || !File(xrayPath).isFile) return@runCatching null
            }
            // Reject stale Always-on plans if any required local port is already occupied by
            // another process (avoids half-starting on colliding ports).
            val requiredPorts = buildList {
                if (plan.clashPort > 0) add(plan.clashPort)
                if (plan.mixedPort > 0) add(plan.mixedPort)
                if (plan.testSocksPort > 0) add(plan.testSocksPort)
                if (plan.telemetrySocksPort > 0) add(plan.telemetrySocksPort)
                if (plan.hasXrayBridge && plan.xrayBridgePort > 0) add(plan.xrayBridgePort)
            }
            if (requiredPorts.any { isLocalPortOpenSync(it) }) {
                return@runCatching null
            }
            // Restore control.json so the main UI process accurately sees the Always-on session.
            val ctrlFile = File(plan.controlFilePath)
            if (!ctrlFile.isFile && controlJson.isNotBlank()) {
                ctrlFile.parentFile?.mkdirs()
                val tmp = File(ctrlFile.parentFile, "${ctrlFile.name}.tmp")
                tmp.writeText(controlJson, Charsets.UTF_8)
                if (!tmp.renameTo(ctrlFile)) {
                    ctrlFile.writeText(controlJson, Charsets.UTF_8)
                    tmp.delete()
                }
            }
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
        // Seed 128 KB probe timer at start so scheduled cold-start checks don't fire before urltest settles.
        last128KbProbeMs = System.currentTimeMillis()
        probe128KbRunning.set(false)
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
            // Wait 12s for sing-box `urltest` initial probes to finish before watchdog checks.
            triggerFailoverCheckSoon(plan, delayMs = 12_000L)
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
        // Always delete stale control.json when tunnel startup fails so Rust HTTP clients never dial dead ports.
        stopTunnelLocked(broadcastStop = false, deleteControlFile = true)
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
        probe128KbRunning.set(false)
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
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-voice")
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

            val seq = ipcSeqGen.getAndIncrement()
            val replyDeferred = CompletableDeferred<Result<Unit>>()
            pendingXrayReplies[seq] = replyDeferred

            val msg = Message.obtain(null, ServiceIpcContract.MSG_START_XRAY, seq, 0).apply {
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
                pendingXrayReplies.remove(seq)
                if (attempt == 0) continue
                return Result.failure(sendRes.exceptionOrNull() ?: IllegalStateException("Ошибка отправки IPC в XrayBridgeService"))
            }

            return try {
                // Worst-case stop(5s) + probeDoH(2.5s) + waitForBridgePort(4.5s) = 12s; allow 15s margin.
                withTimeout(15_000L) { replyDeferred.await() }
            } catch (t: Throwable) {
                Result.failure(IllegalStateException("Таймаут запуска Xray-моста: ${t.message}"))
            } finally {
                pendingXrayReplies.remove(seq)
            }
        }
        return Result.failure(IllegalStateException("Не удалось привязаться к сервису XrayBridgeService"))
    }

    private suspend fun stopXrayBridgeProcess() {
        val m = xrayMessenger
        if (m != null) {
            val seq = ipcSeqGen.getAndIncrement()
            val deferred = CompletableDeferred<Result<Unit>>()
            pendingXrayReplies[seq] = deferred
            val msg = Message.obtain(null, ServiceIpcContract.MSG_STOP_XRAY, seq, 0).apply {
                this.replyTo = replyMessenger
            }
            try {
                if (runCatching { m.send(msg) }.isSuccess) {
                    runCatching { withTimeout(4_000L) { deferred.await() } }
                }
            } finally {
                pendingXrayReplies.remove(seq)
            }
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
                failAllPendingXrayIpc("xray_service_disconnected")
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
            val portReachable = res.isSuccess && (
                plan.xrayBridgePort <= 0 || waitForLocalPort(plan.xrayBridgePort, timeoutMs = 3_000L)
            )
            if (portReachable) {
                consecutiveXrayPingFails = 0
                lastXrayPingOk = true
                recordUdpTimelineEvent("XRAY_RESTART: OK", persistAsync = true)
            } else {
                lastXrayPingOk = false
                val detail = res.exceptionOrNull()?.message
                    ?: "bridge port ${plan.xrayBridgePort} unreachable"
                recordUdpTimelineEvent("XRAY_RESTART: FAIL ($detail)", persistAsync = true)
            }
        }
    }

    private fun unbindXrayService() {
        val conn = xrayConnection
        xrayConnection = null
        xrayMessenger = null
        failAllPendingXrayIpc("xray_service_unbound")
        if (conn != null) {
            runCatching { unbindService(conn) }
        }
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
                val activeWork = isScreenInteractive || udpSessionActive
                if (activeWork) {
                    val now = System.currentTimeMillis()
                    if (plan.hasXrayBridge && (lastXrayPingCheckMs == 0L || (now - lastXrayPingCheckMs) >= 30_000L)) {
                        lastXrayPingCheckMs = now
                        pingXrayBridge()
                    }
                    val healthIntervalMs = if (isScreenInteractive) 30_000L else 60_000L
                    if (lastHealthCheckMs == 0L || (now - lastHealthCheckMs) >= healthIntervalMs) {
                        lastHealthCheckMs = now
                        lastFailoverTriggerMs = now
                        evaluateAutoBypassFailover(plan)
                    } else if (plan.autoModeActive && !activeFailoverBypass) {
                        // Fast 5s reactive check catches 0-byte blackholes and 16-64 KB TSPU stalls.
                        evaluateReactive128KbWatchdog(plan)
                    }
                    delay(if (isScreenInteractive) 5_000L else 15_000L)
                } else {
                    // Screen off and no active UDP/voice session: minimal battery wakeups.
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

    private suspend fun probeUdpStunBurstSingleHost(
        socksPort: Int,
        username: String,
        password: String,
        stunHostName: String,
        stunPort: Int,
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
            val stunHost = stunHostName.toByteArray(Charsets.US_ASCII)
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
                pkt[pOff] = ((stunPort ushr 8) and 0xff).toByte()
                pkt[pOff + 1] = (stunPort and 0xff).toByte()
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

    private suspend fun probeUdpStunBurst(
        socksPort: Int,
        username: String,
        password: String,
        count: Int = 5,
    ): Triple<Long?, Long?, Int> {
        val primary = probeUdpStunBurstSingleHost(
            socksPort = socksPort,
            username = username,
            password = password,
            stunHostName = "stun.cloudflare.com",
            stunPort = 3478,
            count = count,
        )
        if (primary.first != null) return primary
        return probeUdpStunBurstSingleHost(
            socksPort = socksPort,
            username = username,
            password = password,
            stunHostName = "stun.l.google.com",
            stunPort = 19302,
            count = count,
        )
    }

    private data class UdpStunSample(
        val rttMs: Long,
        val jitterMs: Long,
        val lossPct: Int,
    )

    private enum class UdpFailoverOutcome {
        SWITCHED,
        KEPT_COOLDOWN,
        SKIPPED,
    }

    private fun udpQualityScoreMs(sample: UdpStunSample): Long =
        sample.rttMs.coerceAtLeast(0L) +
            sample.jitterMs.coerceAtLeast(0L) * 3L +
            sample.lossPct.coerceIn(0, 100).toLong() * 50L

    private fun isUdpStunDegraded(sample: UdpStunSample): Boolean =
        sample.lossPct >= 20 || sample.rttMs >= 450L || sample.jitterMs >= 70L

    private fun isUdpImprovementSufficient(cur: UdpStunSample, cand: UdpStunSample): Boolean {
        if (isUdpStunDegraded(cand)) return false
        val curScore = udpQualityScoreMs(cur)
        val candScore = udpQualityScoreMs(cand)
        val scoreMargin = candScore + 120L <= curScore && candScore * 100L <= curScore * 75L
        val lossRecovery = cur.lossPct >= 20 && cand.lossPct == 0 && cand.rttMs <= cur.rttMs + 50L
        return scoreMargin || lossRecovery
    }

    private fun lookupProxyHistoryDelayMs(proxies: JSONObject, tag: String): Long? {
        val entry = proxies.optJSONObject(tag) ?: return null
        val hist = entry.optJSONArray("history")
        if (hist != null && hist.length() > 0) {
            val d = hist.optJSONObject(hist.length() - 1)?.optLong("delay", 0L) ?: 0L
            if (d > 0L) return d
        }
        val subNow = entry.optString("now", "").trim()
        if (subNow.isNotEmpty() && subNow != tag) {
            val subHist = proxies.optJSONObject(subNow)?.optJSONArray("history")
            if (subHist != null && subHist.length() > 0) {
                val d = subHist.optJSONObject(subHist.length() - 1)?.optLong("delay", 0L) ?: 0L
                if (d > 0L) return d
            }
        }
        return null
    }

    private fun isAutoUdpLeaderHistoryStale(proxies: JSONObject, udpNow: String, leaf: String): Boolean {
        if (udpNow != "auto-udp" || isClashGroupTag(leaf)) return false
        if (lookupProxyHistoryDelayMs(proxies, leaf) != null) return false
        val members = collectJsonArrayStrings(proxies.optJSONObject("auto-udp")?.optJSONArray("all"))
        return members.any { m ->
            m != leaf && !isClashGroupTag(m) && lookupProxyHistoryDelayMs(proxies, m) != null
        }
    }

    private fun orderUdpFailoverCandidates(
        plan: PreparedTunnelPlan,
        proxies: JSONObject,
        leaf: String,
        nowMs: Long,
    ): List<String> {
        val bypassSet = collectJsonArrayStrings(proxies.optJSONObject("auto-bypass")?.optJSONArray("all")).toSet()
        val udpAllSet = collectJsonArrayStrings(proxies.optJSONObject("proxy-udp")?.optJSONArray("all")).toSet()
        val autoUdpMembers = collectJsonArrayStrings(proxies.optJSONObject("auto-udp")?.optJSONArray("all"))

        fun eligible(t: String, allowBypass: Boolean): Boolean =
            t != leaf &&
                !isClashGroupTag(t) &&
                t in udpAllSet &&
                (allowBypass || t !in bypassSet) &&
                demotedUntilMs[t]?.let { it > nowMs } != true

        val autoUdpLive = mutableListOf<Pair<String, Long>>()
        val autoUdpUnknown = mutableListOf<String>()
        for (t in autoUdpMembers) {
            if (!eligible(t, allowBypass = true)) continue
            val d = lookupProxyHistoryDelayMs(proxies, t)
            if (d != null) autoUdpLive.add(t to d) else autoUdpUnknown.add(t)
        }
        autoUdpLive.sortBy { it.second }

        val euLive = mutableListOf<Pair<String, Long>>()
        val euUnknown = mutableListOf<String>()
        for (t in plan.normalEuTags) {
            if (!eligible(t, allowBypass = false)) continue
            val d = lookupProxyHistoryDelayMs(proxies, t)
            if (d != null) euLive.add(t to d) else euUnknown.add(t)
        }
        euLive.sortBy { it.second }

        val ordered = LinkedHashSet<String>()
        autoUdpLive.forEach { ordered.add(it.first) }
        euLive.forEach { ordered.add(it.first) }
        autoUdpUnknown.forEach { ordered.add(it) }
        euUnknown.forEach { ordered.add(it) }
        return ordered.toList()
    }

    private suspend fun performUdpStunFailover(
        plan: PreparedTunnelPlan,
        proxies: JSONObject,
        leaf: String,
        udpNow: String,
        isHardFail: Boolean,
        triggerLabel: String,
        currentSample: UdpStunSample?,
    ): UdpFailoverOutcome {
        val udpAutoActive = plan.autoModeActive || udpNow == "auto-udp"
        if (!udpAutoActive || isClashGroupTag(leaf) || activeFailoverBypass) {
            return UdpFailoverOutcome.SKIPPED
        }
        if (plan.testSocksPort <= 0 || plan.testSocksPassword.isBlank()) {
            return UdpFailoverOutcome.SKIPPED
        }

        // 1. If this server is a dual-backend selector currently on `-native`, test `-bridge` first.
        // Because the per-node selector uses `interrupt_exist_connections: false`, switching it
        // temporarily to `-bridge` lets our `socks-test` probe verify `-bridge` without dropping
        // the live game socket on `-native` unless `-bridge` actually wins.
        if (isDualBackendSelector(proxies, leaf)) {
            val innerNow = proxies.optJSONObject(leaf)?.optString("now", "").orEmpty()
            val nativeTag = "$leaf-native"
            val bridgeTag = "$leaf-bridge"
            if (innerNow == nativeTag && putClashSelector(plan.clashPort, plan.clashSecret, leaf, bridgeTag)) {
                val (brRtt, brJitter, brLoss) = probeUdpStunBurst(
                    plan.testSocksPort,
                    leaf,
                    plan.testSocksPassword,
                    count = 5,
                )
                val brSample = brRtt?.let { UdpStunSample(it, brJitter ?: 0L, brLoss) }
                val bridgeAccepted = if (isHardFail) {
                    brSample != null && brSample.lossPct < 40
                } else {
                    brSample != null && currentSample != null && isUdpImprovementSufficient(currentSample, brSample)
                }
                if (bridgeAccepted && brSample != null) {
                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, nativeTag)
                    val prefix = if (isHardFail) "UDP_FAILOVER_BRIDGE" else "UDP_FAILOVER_DEGRADED_BRIDGE"
                    recordUdpTimelineEvent(
                        "$prefix: $leaf ($nativeTag -> $bridgeTag, STUN ${brSample.rttMs}ms/${brSample.lossPct}%/jit${brSample.jitterMs}ms)",
                        persistAsync = true,
                    )
                    return UdpFailoverOutcome.SWITCHED
                }
                putClashSelector(plan.clashPort, plan.clashSecret, leaf, nativeTag)
                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, bridgeTag)
            }
        }

        // 2. Probe top 5 ordered candidates in parallel via `socks-test` and pick the lowest quality score.
        val now = System.currentTimeMillis()
        demotedUntilMs.entries.removeIf { it.value <= now }
        val candidates = orderUdpFailoverCandidates(plan, proxies, leaf, now).take(5)
        if (candidates.isEmpty()) {
            if (!isHardFail && currentSample != null) {
                val curScore = udpQualityScoreMs(currentSample)
                recordUdpTimelineEvent(
                    "UDP_DEGRADED_KEEP: $leaf (STUN ${currentSample.rttMs}ms/${currentSample.lossPct}%/jit${currentSample.jitterMs}ms, score=$curScore; no peers)",
                    persistAsync = false,
                )
                return UdpFailoverOutcome.KEPT_COOLDOWN
            }
            return UdpFailoverOutcome.SKIPPED
        }

        val probeResults = coroutineScope {
            candidates.map { cand ->
                async(Dispatchers.IO) {
                    val (candRtt, candJitter, candLoss) = probeUdpStunBurst(
                        plan.testSocksPort,
                        cand,
                        plan.testSocksPassword,
                        count = 5,
                    )
                    cand to candRtt?.let { UdpStunSample(it, candJitter ?: 0L, candLoss) }
                }
            }.awaitAll()
        }
        if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) {
            return UdpFailoverOutcome.SKIPPED
        }

        var bestCandidate: Pair<String, UdpStunSample>? = null
        var bestObserved: Pair<String, UdpStunSample>? = null
        for ((cand, sample) in probeResults) {
            if (sample == null) continue
            if (sample.lossPct < 60) {
                val obsBetter = bestObserved == null ||
                    compareValuesBy(sample, bestObserved.second, ::udpQualityScoreMs, { it.lossPct }, { it.rttMs }) < 0
                if (obsBetter) bestObserved = cand to sample
            }
            val passes = if (isHardFail) {
                sample.lossPct < 40
            } else {
                currentSample != null && isUdpImprovementSufficient(currentSample, sample)
            }
            if (!passes) continue
            val isBetter = bestCandidate == null ||
                compareValuesBy(sample, bestCandidate.second, ::udpQualityScoreMs, { it.lossPct }, { it.rttMs }) < 0
            if (isBetter) bestCandidate = cand to sample
        }

        val winner = bestCandidate
        if (winner == null) {
            if (!isHardFail && currentSample != null) {
                val curScore = udpQualityScoreMs(currentSample)
                val bestDesc = bestObserved?.let { (bTag, bSample) ->
                    "$bTag ${bSample.rttMs}ms/${bSample.lossPct}%/jit${bSample.jitterMs}ms (score=${udpQualityScoreMs(bSample)})"
                } ?: "none"
                recordUdpTimelineEvent(
                    "UDP_DEGRADED_KEEP: $leaf (STUN ${currentSample.rttMs}ms/${currentSample.lossPct}%/jit${currentSample.jitterMs}ms, score=$curScore; best=$bestDesc)",
                    persistAsync = false,
                )
                return UdpFailoverOutcome.KEPT_COOLDOWN
            }
            return UdpFailoverOutcome.SKIPPED
        }

        val (cand, winSample) = winner
        // Transactional demotion: only demote `leaf` after a verified replacement switches cleanly.
        if (!putClashSelector(plan.clashPort, plan.clashSecret, "proxy-udp", cand)) {
            return UdpFailoverOutcome.SKIPPED
        }
        val demoteMs = if (isHardFail) 1_800_000L else 600_000L
        demotedUntilMs[leaf] = System.currentTimeMillis() + demoteMs
        syncVoiceWithUdpSelector(plan, proxies, expectedPrevLeaf = leaf, newTarget = cand)
        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, leaf)
        if (isHardFail) {
            recordUdpTimelineEvent(
                "UDP_FAILOVER: $leaf -> $cand ($triggerLabel, STUN ${winSample.rttMs}ms/${winSample.lossPct}%/jit${winSample.jitterMs}ms)",
                persistAsync = true,
            )
        } else {
            val curDesc = currentSample?.let { "${it.rttMs}ms/${it.lossPct}%/jit${it.jitterMs}ms" } ?: "degraded"
            recordUdpTimelineEvent(
                "UDP_FAILOVER_DEGRADED: $leaf -> $cand ($triggerLabel, $curDesc -> ${winSample.rttMs}ms/${winSample.lossPct}%/jit${winSample.jitterMs}ms)",
                persistAsync = true,
            )
        }
        return UdpFailoverOutcome.SWITCHED
    }

    private fun syncVoiceWithUdpSelector(
        plan: PreparedTunnelPlan,
        proxies: JSONObject,
        expectedPrevLeaf: String?,
        newTarget: String,
    ) {
        val voiceObj = proxies.optJSONObject("proxy-voice") ?: return
        val voiceAll = voiceObj.optJSONArray("all")
        if (voiceAll != null && voiceAll.length() > 0 && !jsonArrayContains(voiceAll, newTarget)) {
            return
        }
        val voiceNow = voiceObj.optString("now", "")
        if (voiceNow == "auto-udp" ||
            voiceNow == "proxy-udp" ||
            (expectedPrevLeaf != null && voiceNow == expectedPrevLeaf) ||
            newTarget == "auto-udp"
        ) {
            if (voiceNow != newTarget) {
                putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", newTarget)
            }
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
            var consecutiveStunFails = 0
            var consecutiveStunDegraded = 0
            var softFailoverCooldownUntilMs = 0L
            var lastHttpSpikeStunMs = 0L
            var staleLeaderNextCheckMs = 0L
            try {
                delay(3_000L)
                while (isActive && activePlan != null && currentPhase == TunnelPhase.CONNECTED &&
                    (isScreenInteractive || udpSessionActive)
                ) {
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
                            consecutiveStunFails = 0
                            consecutiveStunDegraded = 0
                            staleLeaderNextCheckMs = 0L
                            recordUdpTimelineEvent(
                                "ROUTE_CHANGE: $prevLeaf -> $leaf (proxy-udp=${udpNow.ifBlank { leaf }})",
                                persistAsync = false,
                            )
                        }
                        lastUdpRouteLeaf = leaf
                        val outcome = prober.probe(timeoutMs = 3_500)
                        val nowElapsedMs = SystemClock.elapsedRealtime()
                        val udpAutoActive = (plan.autoModeActive || udpNow == "auto-udp") && !activeFailoverBypass
                        val inSoftCooldown = nowElapsedMs < softFailoverCooldownUntilMs
                        val staleLeader = proxies != null && isAutoUdpLeaderHistoryStale(proxies, udpNow, leaf)
                        val httpSpike = outcome is TelemetryProbeOutcome.Timeout ||
                            (outcome is TelemetryProbeOutcome.Measured && outcome.rttMs >= 900L)
                        var runStunNow = false
                        if (outcome is TelemetryProbeOutcome.Measured || outcome is TelemetryProbeOutcome.Timeout) {
                            activeUdpTicks++
                            val scheduled = activeUdpTicks == 1 || activeUdpTicks % 6 == 0
                            val confirmHard = consecutiveStunFails == 1
                            val confirmSoft = udpAutoActive && !inSoftCooldown && consecutiveStunDegraded == 1
                            val probeStale = udpAutoActive && !inSoftCooldown && staleLeader && nowElapsedMs >= staleLeaderNextCheckMs
                            val probeHttpSpike = udpAutoActive && !inSoftCooldown && httpSpike &&
                                (nowElapsedMs - lastHttpSpikeStunMs >= 15_000L)
                            runStunNow = scheduled || confirmHard || confirmSoft || probeStale || probeHttpSpike
                            if (probeStale && runStunNow) {
                                staleLeaderNextCheckMs = nowElapsedMs + 30_000L
                            }
                            if (probeHttpSpike && runStunNow) {
                                lastHttpSpikeStunMs = nowElapsedMs
                            }
                        }
                        // Probe STUN directly via `socks-test` (`auth_user = leaf`) to bypass the
                        // upstream sing-box 1.12.12 bug where `urltest` drops SOCKS5 UDP domain packets.
                        var stunSuffix = ""
                        var stunFailedReal = false
                        var stunDegradedReal = false
                        var currentStunSample: UdpStunSample? = null
                        if (runStunNow &&
                            !isClashGroupTag(leaf) &&
                            plan.testSocksPort > 0 &&
                            plan.testSocksPassword.isNotBlank()
                        ) {
                            val (rtt, jitter, lossPct) = probeUdpStunBurst(
                                socksPort = plan.testSocksPort,
                                username = leaf,
                                password = plan.testSocksPassword,
                                count = 5,
                            )
                            if (rtt != null && lossPct < 60) {
                                consecutiveStunFails = 0
                                val sample = UdpStunSample(rtt, jitter ?: 0L, lossPct)
                                currentStunSample = sample
                                stunSuffix = " · STUN ${sample.rttMs}ms/${sample.lossPct}%/jit${sample.jitterMs}ms"
                                if (isUdpStunDegraded(sample)) {
                                    consecutiveStunDegraded++
                                    stunDegradedReal = true
                                } else {
                                    consecutiveStunDegraded = 0
                                }
                            } else {
                                consecutiveStunFails++
                                consecutiveStunDegraded = 0
                                stunFailedReal = true
                                stunSuffix = " · STUN FAIL (loss=${lossPct}%)"
                            }
                        }
                        when (outcome) {
                            is TelemetryProbeOutcome.WarmupDone -> {
                                // First request after connect or node change only warms up the keep-alive tunnel.
                            }
                            is TelemetryProbeOutcome.Measured -> {
                                val via = if (udpNow.isNotBlank() && udpNow != leaf) " [$udpNow]" else ""
                                recordUdpTimelineEvent(
                                    "UDP(${proxiedUdpCount}x) -> $leaf$via: ${outcome.rttMs}ms$stunSuffix (+rx=${deltaRxKb}KB, +tx=${deltaTxKb}KB)",
                                    persistAsync = false,
                                )
                            }
                            is TelemetryProbeOutcome.Timeout -> {
                                val via = if (udpNow.isNotBlank() && udpNow != leaf) " [$udpNow]" else ""
                                recordUdpTimelineEvent(
                                    "UDP(${proxiedUdpCount}x) -> $leaf$via: timeout$stunSuffix (+rx=${deltaRxKb}KB, +tx=${deltaTxKb}KB)",
                                    persistAsync = false,
                                )
                            }
                        }
                        if (stunFailedReal && consecutiveStunFails >= 2 && proxies != null) {
                            val res = performUdpStunFailover(
                                plan = plan,
                                proxies = proxies,
                                leaf = leaf,
                                udpNow = udpNow,
                                isHardFail = true,
                                triggerLabel = "STUN FAIL x$consecutiveStunFails",
                                currentSample = null,
                            )
                            if (res == UdpFailoverOutcome.SWITCHED) {
                                consecutiveStunFails = 0
                                consecutiveStunDegraded = 0
                                prober.reset()
                            }
                        } else if (stunDegradedReal &&
                            udpAutoActive &&
                            !inSoftCooldown &&
                            proxies != null &&
                            currentStunSample != null &&
                            (consecutiveStunDegraded >= 2 || (staleLeader && consecutiveStunDegraded >= 1))
                        ) {
                            val trigger = if (staleLeader && consecutiveStunDegraded == 1) {
                                "auto-udp stale+degraded"
                            } else {
                                "STUN degraded x$consecutiveStunDegraded"
                            }
                            when (
                                performUdpStunFailover(
                                    plan = plan,
                                    proxies = proxies,
                                    leaf = leaf,
                                    udpNow = udpNow,
                                    isHardFail = false,
                                    triggerLabel = trigger,
                                    currentSample = currentStunSample,
                                )
                            ) {
                                UdpFailoverOutcome.SWITCHED -> {
                                    consecutiveStunFails = 0
                                    consecutiveStunDegraded = 0
                                    softFailoverCooldownUntilMs = SystemClock.elapsedRealtime() + 60_000L
                                    prober.reset()
                                }
                                UdpFailoverOutcome.KEPT_COOLDOWN -> {
                                    consecutiveStunDegraded = 0
                                    softFailoverCooldownUntilMs = SystemClock.elapsedRealtime() + 90_000L
                                }
                                UdpFailoverOutcome.SKIPPED -> {
                                    consecutiveStunDegraded = 0
                                }
                            }
                        }
                        udpSessionActive = true
                    } else if (udpSessionActive) {
                        prober.reset()
                        activeUdpTicks = 0
                        consecutiveStunFails = 0
                        consecutiveStunDegraded = 0
                        staleLeaderNextCheckMs = 0L
                        lastHttpSpikeStunMs = 0L
                        recordUdpTimelineEvent("UDP завершён", persistAsync = false)
                        udpSessionActive = false
                        synchronized(lastUdpConnBytes) { lastUdpConnBytes.clear() }
                        lastUdpRouteLeaf = null
                        if (!isScreenInteractive) {
                            break
                        }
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
        val seq = ipcSeqGen.getAndIncrement()
        val deferred = CompletableDeferred<Pair<Boolean, String?>>()
        pendingXrayPongs[seq] = deferred
        val bridgePort = plan?.xrayBridgePort ?: 0
        val msg = Message.obtain(null, ServiceIpcContract.MSG_PING_XRAY, seq, bridgePort).apply {
            this.replyTo = replyMessenger
        }
        val t0 = System.currentTimeMillis()
        if (runCatching { m.send(msg) }.isFailure) {
            pendingXrayPongs.remove(seq)
            lastXrayPingOk = false
            lastXrayPingMs = -1L
            consecutiveXrayPingFails++
            writeWatchdogDiagSnapshot()
            if (plan != null && consecutiveXrayPingFails >= 2) {
                restartXrayBridgeIfNeeded(plan, reason = "ipc_send_failed")
            }
            return
        }
        val res = try {
            runCatching { withTimeout(2_500L) { deferred.await() } }.getOrNull()
        } finally {
            pendingXrayPongs.remove(seq)
        }
        if (res != null && res.first) {
            consecutiveXrayPingFails = 0
            lastXrayPingOk = true
            lastXrayPingMs = (System.currentTimeMillis() - t0).coerceAtLeast(0L)
            res.second?.takeIf { it.isNotBlank() }?.let { lastXrayDohSummary = it }
        } else {
            lastXrayPingOk = false
            lastXrayPingMs = -1L
            consecutiveXrayPingFails++
            if (plan != null && consecutiveXrayPingFails >= 2) {
                restartXrayBridgeIfNeeded(plan, reason = if (res == null) "ping_timeout" else "core_not_running")
            }
        }
        writeWatchdogDiagSnapshot()
    }

    private fun isClashGroupTag(tag: String): Boolean {
        return tag == "auto-eu" ||
            tag == "auto-ai" ||
            tag == "auto-udp" ||
            tag == "auto-bypass" ||
            tag == "proxy-eu" ||
            tag == "proxy-ai" ||
            tag == "proxy-udp" ||
            tag == "proxy-voice" ||
            tag == "direct" ||
            tag == "direct-local" ||
            tag == "reject" ||
            tag == "dns-out"
    }

    private fun collectJsonArrayStrings(arr: JSONArray?): List<String> {
        if (arr == null || arr.length() == 0) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optString(i, "")
            if (s.isNotBlank()) out.add(s)
        }
        return out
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

    private fun launch128KbWatchdogAsync(plan: PreparedTunnelPlan, initialProxies: JSONObject) {
        if (!probe128KbRunning.compareAndSet(false, true)) return
        serviceScope.launch(Dispatchers.IO) {
            try {
                run128KbWatchdogCheck(plan, initialProxies)
            } finally {
                probe128KbRunning.set(false)
            }
        }
    }

    private suspend fun evaluateReactive128KbWatchdog(plan: PreparedTunnelPlan) {
        if (plan.testSocksPort <= 0 || plan.testSocksPassword.isBlank()) return
        if (probe128KbRunning.get()) return
        val now = System.currentTimeMillis()
        val conns = fetchClashConnections(plan.clashPort, plan.clashSecret) ?: return
        val liveIds = HashSet<String>(conns.length())
        var earlyStalls = 0
        for (i in 0 until conns.length()) {
            val c = conns.optJSONObject(i) ?: continue
            if (isTelemetryConnection(c)) continue
            // Only count proxied connections; direct/local stalls must never trigger proxy failover.
            val chains = c.optJSONArray("chains") ?: continue
            if (!hasProxyChain(chains)) continue
            val id = c.optString("id", "").takeIf { it.isNotBlank() } ?: continue
            liveIds.add(id)
            val dl = c.optLong("download", 0L)
            val ul = c.optLong("upload", 0L)
            val net = c.optJSONObject("metadata")?.optString("network", "").orEmpty()
            val isTspuWindow = dl in 16_384L until 65_536L
            val isZeroByteBlackhole = net.equals("tcp", ignoreCase = true) && dl == 0L && ul >= 512L
            if (isTspuWindow || isZeroByteBlackhole) {
                val startMs = c.optString("start", "")
                    .takeIf { it.isNotBlank() }
                    ?.let { runCatching { java.time.Instant.parse(it).toEpochMilli() }.getOrNull() }
                val prev = connProgress[id]
                if (prev == null || dl > prev.first) {
                    connProgress[id] = dl to now
                } else {
                    val sampleAge = now - prev.second
                    val openAge = if (startMs != null) now - startMs else sampleAge
                    val thresholdMs = if (isZeroByteBlackhole) 8_000L else 6_000L
                    if (sampleAge >= thresholdMs && openAge >= thresholdMs) {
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
            launch128KbWatchdogAsync(plan, proxies)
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
            if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
            val selObj = proxies.optJSONObject(selectorName) ?: continue
            val selNow = selObj.optString("now", "")
            if (selNow == "auto-bypass") continue
            val activeLeaf = resolveLeafProxy(proxies, selectorName)
                ?.takeIf { !isClashGroupTag(it) }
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
                    val selMembers = selObj.optJSONArray("all")
                    val canSelectAuto = selMembers == null || selMembers.length() == 0 || jsonArrayContains(selMembers, autoGroupName)
                    val activeUdpBusy = selectorName == "proxy-udp" &&
                        hasActiveUdpConnections(plan.clashPort, plan.clashSecret, "proxy-udp")
                    val autoLeaf = resolveLeafProxy(proxies, autoGroupName)
                    val autoLeafValid = autoLeaf != null && !isClashGroupTag(autoLeaf)
                    val stillDemoted = autoLeaf != null && demotedUntilMs[autoLeaf]?.let { it > now } == true
                    if (canSelectAuto && !activeUdpBusy && autoLeafValid && !stillDemoted &&
                        probeSingleProxyDelayMs(plan.clashPort, plan.clashSecret, autoLeaf!!, timeoutMs = 2_800) != null
                    ) {
                        if (putClashSelector(plan.clashPort, plan.clashSecret, selectorName, autoGroupName)) {
                            if (selectorName == "proxy-udp") {
                                syncVoiceWithUdpSelector(plan, proxies, expectedPrevLeaf = activeLeaf, newTarget = autoGroupName)
                            }
                        }
                    }
                }
                continue
            }

            delay(1_500L)
            if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
            val (secondOk, secondMsg) = probeSocks128Kb(plan.testSocksPort, plan.testSocksPassword, activeLeaf)
            if (secondOk) {
                checkedLeaves[activeLeaf] = true to "OK"
                statusParts.add("$selectorName($activeLeaf):OK")
                continue
            }

            statusParts.add("$selectorName($activeLeaf):$secondMsg")
            // If this server is a dual-backend selector currently on `-native`, try `-bridge` first.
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
                        putClashSelector(plan.clashPort, plan.clashSecret, activeLeaf, nativeTag)
                        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, bridgeTag)
                    }
                }
            }
            checkedLeaves[activeLeaf] = false to secondMsg

            // Transactional demotion: find and verify a working replacement BEFORE demoting `activeLeaf`.
            val selMembers = selObj.optJSONArray("all")
            val candidates = buildList {
                for (cand in collectJsonArrayStrings(proxies.optJSONObject(autoGroupName)?.optJSONArray("all"))) {
                    if (cand != activeLeaf && !isClashGroupTag(cand) &&
                        demotedUntilMs[cand]?.let { it > System.currentTimeMillis() } != true &&
                        (selMembers == null || selMembers.length() == 0 || jsonArrayContains(selMembers, cand))
                    ) {
                        add(cand)
                    }
                }
                if (selectorName == "proxy-eu") {
                    for (cand in plan.normalEuTags) {
                        if (cand != activeLeaf && !isClashGroupTag(cand) &&
                            demotedUntilMs[cand]?.let { it > System.currentTimeMillis() } != true &&
                            (selMembers == null || selMembers.length() == 0 || jsonArrayContains(selMembers, cand))
                        ) {
                            add(cand)
                        }
                    }
                }
            }.distinct()

            var replacement: String? = null
            if (selectorName == "proxy-udp") {
                for (cand in candidates.take(5)) {
                    val (rtt, _, loss) = probeUdpStunBurst(plan.testSocksPort, cand, plan.testSocksPassword, count = 5)
                    if (rtt != null && loss < 40) {
                        replacement = cand
                        break
                    }
                }
            }
            if (replacement == null) {
                replacement = probeFirstAliveMember(
                    clashPort = plan.clashPort,
                    secret = plan.clashSecret,
                    candidates = candidates.take(8),
                    timeoutMs = 2_800,
                )?.first
            }

            if (replacement != null && putClashSelector(plan.clashPort, plan.clashSecret, selectorName, replacement)) {
                demotedUntilMs[activeLeaf] = System.currentTimeMillis() + 1_800_000L
                if (selectorName == "proxy-udp") {
                    syncVoiceWithUdpSelector(plan, proxies, expectedPrevLeaf = activeLeaf, newTarget = replacement)
                }
                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, activeLeaf)
                statusParts.add("demoted:$activeLeaf->$replacement")
                fetchClashProxies(plan.clashPort, plan.clashSecret)?.let { proxies = it }
            }
        }
        if (statusParts.isNotEmpty()) {
            last128KbSummary = statusParts.joinToString("; ")
            writeWatchdogDiagSnapshot()
        }
    }

    private suspend fun evaluateAutoBypassFailover(plan: PreparedTunnelPlan) {
        val proxies = fetchClashProxies(plan.clashPort, plan.clashSecret) ?: return
        val now = System.currentTimeMillis()
        demotedUntilMs.entries.removeIf { it.value <= now }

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
        val proxyUdpAll = proxyUdpObj?.optJSONArray("all")
        val currentUdpNow = proxyUdpObj
            ?.optString("now", "")
            ?.takeIf { it.isNotBlank() && it != "auto-bypass" }

        val bypassMembers = collectJsonArrayStrings(proxies.optJSONObject("auto-bypass")?.optJSONArray("all"))
        val bypassSet = bypassMembers.toSet()

        if ((plan.autoModeActive || plan.resolvedEuTarget == "auto-eu") && (hasAutoEu || hasAutoBypass)) {
            if (!activeFailoverBypass) {
                val primaryLeaf = resolveLeafProxy(proxies, "proxy-eu")
                    ?.takeIf { !isClashGroupTag(it) }
                val primaryProbe = primaryLeaf ?: currentEuNow ?: plan.resolvedEuTarget.ifBlank { "auto-eu" }
                val primaryAlive1 = if (!isClashGroupTag(primaryProbe)) {
                    probeSingleProxyDelayMs(plan.clashPort, plan.clashSecret, primaryProbe, timeoutMs = 2_800) != null
                } else {
                    false
                }
                if (!primaryAlive1) {
                    delay(1_500L)
                    if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                    val primaryAlive2 = if (!isClashGroupTag(primaryProbe)) {
                        probeSingleProxyDelayUrlMs(
                            plan.clashPort,
                            plan.clashSecret,
                            primaryProbe,
                            "https://www.gstatic.com/generate_204",
                            timeoutMs = 2_800,
                        ) != null
                    } else {
                        false
                    }
                    if (!primaryAlive2) {
                        // Tier 1 -> Tier 2: probe concrete normal members (`auto-eu.all` + `#6..N` in `normalEuTags`)
                        // directly in parallel, bypassing sing-box 1.12.12's stale `/proxies/auto-eu/delay`.
                        val normalCandidates = buildList {
                            for (t in collectJsonArrayStrings(proxies.optJSONObject("auto-eu")?.optJSONArray("all"))) {
                                if (t != primaryProbe && !isClashGroupTag(t) &&
                                    demotedUntilMs[t]?.let { it > now } != true &&
                                    (proxyEuAll == null || proxyEuAll.length() == 0 || jsonArrayContains(proxyEuAll, t))
                                ) {
                                    add(t)
                                }
                            }
                            for (t in plan.normalEuTags) {
                                if (t != primaryProbe && !isClashGroupTag(t) && t !in bypassSet &&
                                    demotedUntilMs[t]?.let { it > now } != true &&
                                    (proxyEuAll == null || proxyEuAll.length() == 0 || jsonArrayContains(proxyEuAll, t))
                                ) {
                                    add(t)
                                }
                            }
                        }.distinct()

                        val normalWinner = probeFirstAliveMember(
                            clashPort = plan.clashPort,
                            secret = plan.clashSecret,
                            candidates = normalCandidates.take(10),
                            timeoutMs = 2_800,
                        )
                        if (normalWinner != null) {
                            val cand = normalWinner.first
                            val autoEuNow = proxies.optJSONObject("auto-eu")?.optString("now", "").orEmpty()
                            val switchTarget = if (hasAutoEu && autoEuNow == cand) "auto-eu" else cand
                            if (putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", switchTarget)) {
                                if (!isClashGroupTag(primaryProbe)) {
                                    demotedUntilMs[primaryProbe] = System.currentTimeMillis() + 1_800_000L
                                }
                                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, primaryProbe)
                                recordUdpTimelineEvent(
                                    "EU_FAILOVER: $primaryProbe -> $cand (${normalWinner.second}ms)",
                                    persistAsync = true,
                                )
                            }
                        } else if (hasAutoBypass) {
                            // Tier 2 -> Tier 3: probe concrete `auto-bypass` members in parallel before switching.
                            val bypassWinner = probeFirstAliveMember(
                                clashPort = plan.clashPort,
                                secret = plan.clashSecret,
                                candidates = bypassMembers.take(8),
                                timeoutMs = 2_800,
                            )
                            if (bypassWinner != null) {
                                val reason = detectBypassFailoverReason()
                                val reasonLabel = if (reason == "whitelist") {
                                    "похоже на белые списки (БС)"
                                } else {
                                    "обычные серверы недоступны"
                                }
                                val autoBpNow = proxies.optJSONObject("auto-bypass")?.optString("now", "").orEmpty()
                                val bpTarget = if (autoBpNow == bypassWinner.first) {
                                    "auto-bypass"
                                } else if (proxyEuAll == null || proxyEuAll.length() == 0 || jsonArrayContains(proxyEuAll, bypassWinner.first)) {
                                    bypassWinner.first
                                } else {
                                    "auto-bypass"
                                }
                                recordUdpTimelineEvent(
                                    "FAILOVER_BYPASS: $reasonLabel, включён $bpTarget (${bypassWinner.second}ms)",
                                    persistAsync = true,
                                )
                                if (currentEuNow != null && currentEuNow != "auto-bypass") {
                                    lastNonBypassEuTarget = currentEuNow
                                }
                                if (currentAiNow != null) {
                                    lastNonBypassAiTarget = currentAiNow
                                }
                                if (currentUdpNow != null) {
                                    lastNonBypassUdpTarget = currentUdpNow
                                }
                                val switchedEu = putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", bpTarget)
                                if (switchedEu) {
                                    if (proxies.has("proxy-ai") && plan.autoAiModeActive) {
                                        val aiTarget = if (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, bpTarget)) bpTarget else "auto-bypass"
                                        putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", aiTarget)
                                    }
                                    if (proxies.has("proxy-voice")) {
                                        val vAll = proxies.optJSONObject("proxy-voice")?.optJSONArray("all")
                                        val vTarget = if (vAll == null || vAll.length() == 0 || jsonArrayContains(vAll, bpTarget)) bpTarget else "auto-bypass"
                                        putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", vTarget)
                                    }
                                    if (proxies.has("proxy-udp")) {
                                        val uTarget = if (proxyUdpAll == null || proxyUdpAll.length() == 0 || jsonArrayContains(proxyUdpAll, bpTarget)) bpTarget else "auto-bypass"
                                        putClashSelector(plan.clashPort, plan.clashSecret, "proxy-udp", uTarget)
                                    }
                                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-eu")
                                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-ai")
                                    closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-voice")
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
                }
            } else {
                // In bypass failover: probe preferred primary + `auto-eu` concrete members in parallel (no inversion).
                val restoreCandidates = buildList {
                    lastNonBypassEuTarget
                        ?.takeIf { !isClashGroupTag(it) && it !in bypassSet }
                        ?.let { add(it) }
                    plan.resolvedEuTarget
                        .takeIf { !isClashGroupTag(it) && it !in bypassSet }
                        ?.let { add(it) }
                    for (t in collectJsonArrayStrings(proxies.optJSONObject("auto-eu")?.optJSONArray("all"))) {
                        if (!isClashGroupTag(t) && t !in bypassSet) add(t)
                    }
                    for (t in plan.normalEuTags) {
                        if (!isClashGroupTag(t) && t !in bypassSet) add(t)
                    }
                }.distinct().filter { cand ->
                    (proxyEuAll == null || proxyEuAll.length() == 0 || jsonArrayContains(proxyEuAll, cand)) &&
                        demotedUntilMs[cand]?.let { it > now } != true
                }

                val restoreWinner = probeFirstAliveMember(
                    clashPort = plan.clashPort,
                    secret = plan.clashSecret,
                    candidates = restoreCandidates.take(8),
                    timeoutMs = 2_800,
                )

                if (restoreWinner != null) {
                    val autoEuNow = proxies.optJSONObject("auto-eu")?.optString("now", "").orEmpty()
                    val restoreTarget = if (hasAutoEu && autoEuNow == restoreWinner.first) "auto-eu" else restoreWinner.first
                    val restoredEu = putClashSelector(plan.clashPort, plan.clashSecret, "proxy-eu", restoreTarget)
                    if (restoredEu) {
                        if (proxies.has("proxy-ai") && plan.autoAiModeActive) {
                            val aiRestore = listOfNotNull(
                                lastNonBypassAiTarget?.takeIf { it.isNotBlank() && demotedUntilMs[it]?.let { u -> u > now } != true },
                                plan.resolvedAiTarget.takeIf { it.isNotBlank() && demotedUntilMs[it]?.let { u -> u > now } != true },
                                if (hasAutoAi) "auto-ai" else null,
                                "proxy-eu",
                            ).firstOrNull { cand ->
                                proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, cand)
                            } ?: "proxy-eu"
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", aiRestore)
                        }
                        if (proxies.has("proxy-udp")) {
                            val udpRestore = listOfNotNull(
                                lastNonBypassUdpTarget?.takeIf { it.isNotBlank() && demotedUntilMs[it]?.let { u -> u > now } != true },
                                plan.resolvedUdpTarget.takeIf { it.isNotBlank() && demotedUntilMs[it]?.let { u -> u > now } != true },
                                if (hasAutoUdp) "auto-udp" else null,
                                restoreTarget,
                            ).firstOrNull { cand ->
                                proxyUdpAll == null || proxyUdpAll.length() == 0 || jsonArrayContains(proxyUdpAll, cand)
                            } ?: restoreTarget
                            putClashSelector(plan.clashPort, plan.clashSecret, "proxy-udp", udpRestore)
                            if (proxies.has("proxy-voice")) {
                                val vAll = proxies.optJSONObject("proxy-voice")?.optJSONArray("all")
                                val voiceRestore = listOfNotNull(
                                    plan.resolvedVoiceTarget.takeIf { it.isNotBlank() && demotedUntilMs[it]?.let { u -> u > now } != true },
                                    udpRestore,
                                ).firstOrNull { cand ->
                                    vAll == null || vAll.length() == 0 || jsonArrayContains(vAll, cand)
                                }
                                if (voiceRestore != null) {
                                    putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", voiceRestore)
                                }
                            }
                        } else if (proxies.has("proxy-voice")) {
                            val vAll = proxies.optJSONObject("proxy-voice")?.optJSONArray("all")
                            if (vAll == null || vAll.length() == 0 || jsonArrayContains(vAll, plan.resolvedVoiceTarget)) {
                                putClashSelector(plan.clashPort, plan.clashSecret, "proxy-voice", plan.resolvedVoiceTarget)
                            }
                        }
                        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "auto-bypass")
                        for (bp in bypassMembers) {
                            closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, bp)
                        }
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

        // Scheduled 15m 128 KB anti-TSPU check on active auto-eu / auto-udp nodes (async so health loop never blocks).
        if (plan.autoModeActive && !activeFailoverBypass && (last128KbProbeMs == 0L || (now - last128KbProbeMs) >= 900_000L)) {
            launch128KbWatchdogAsync(plan, proxies)
        }

        // Independent health check & AI_RESTORE for Auto AI (`proxy-ai`) when not in BS failover.
        if (plan.autoAiModeActive && !activeFailoverBypass && proxyAiObj != null) {
            val rawAiNow = proxyAiObj.optString("now", "")
            val aiMembers = collectJsonArrayStrings(proxies.optJSONObject("auto-ai")?.optJSONArray("all"))
            if (rawAiNow == "auto-bypass" || rawAiNow == "proxy-eu" || rawAiNow in bypassSet) {
                val aiRestoreCandidates = buildList {
                    plan.resolvedAiTarget
                        .takeIf { !isClashGroupTag(it) && it !in bypassSet }
                        ?.let { add(it) }
                    for (t in aiMembers) {
                        if (!isClashGroupTag(t) && t !in bypassSet) add(t)
                    }
                }.distinct().filter { cand ->
                    proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, cand)
                }
                val aiWinner = probeFirstAliveMember(
                    clashPort = plan.clashPort,
                    secret = plan.clashSecret,
                    candidates = aiRestoreCandidates.take(6),
                    timeoutMs = 2_800,
                    maxDelayMs = 2_500L,
                )
                if (aiWinner != null) {
                    val autoAiNow = proxies.optJSONObject("auto-ai")?.optString("now", "").orEmpty()
                    val targetAi = if (hasAutoAi && autoAiNow == aiWinner.first) "auto-ai" else aiWinner.first
                    if (putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", targetAi)) {
                        closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-ai")
                        recordUdpTimelineEvent(
                            "AI_RESTORE: $rawAiNow -> $targetAi (${aiWinner.second}ms)",
                            persistAsync = true,
                        )
                    }
                }
            } else if (rawAiNow.isNotBlank()) {
                val aiLeaf = resolveLeafProxy(proxies, "proxy-ai")?.takeIf { !isClashGroupTag(it) } ?: rawAiNow
                val aiDelay1 = if (!isClashGroupTag(aiLeaf)) {
                    probeSingleProxyDelayMs(plan.clashPort, plan.clashSecret, aiLeaf, timeoutMs = 2_800)
                } else {
                    null
                }
                if (aiDelay1 == null || aiDelay1 > 2_500L) {
                    delay(1_500L)
                    if (activePlan == null || currentPhase != TunnelPhase.CONNECTED) return
                    val aiDelay2 = if (!isClashGroupTag(aiLeaf)) {
                        probeSingleProxyDelayUrlMs(
                            plan.clashPort,
                            plan.clashSecret,
                            aiLeaf,
                            "https://www.gstatic.com/generate_204",
                            timeoutMs = 2_800,
                        )
                    } else {
                        null
                    }
                    if (aiDelay2 == null || aiDelay2 > 2_500L) {
                        val altAiCandidates = aiMembers.filter { cand ->
                            cand != aiLeaf && !isClashGroupTag(cand) &&
                                (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, cand))
                        }
                        val altAiWinner = probeFirstAliveMember(
                            clashPort = plan.clashPort,
                            secret = plan.clashSecret,
                            candidates = altAiCandidates.take(6),
                            timeoutMs = 2_800,
                            maxDelayMs = 2_500L,
                        )
                        val fallbackAi: String? = if (altAiWinner != null) {
                            altAiWinner.first
                        } else {
                            val euLeaf = resolveLeafProxy(proxies, "proxy-eu")?.takeIf { !isClashGroupTag(it) }
                            val euOk = euLeaf != null &&
                                (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, "proxy-eu")) &&
                                probeSingleProxyDelayMs(plan.clashPort, plan.clashSecret, euLeaf, timeoutMs = 2_800) != null
                            if (euOk) {
                                "proxy-eu"
                            } else if (hasAutoBypass &&
                                (proxyAiAll == null || proxyAiAll.length() == 0 || jsonArrayContains(proxyAiAll, "auto-bypass")) &&
                                probeFirstAliveMember(plan.clashPort, plan.clashSecret, bypassMembers.take(6), timeoutMs = 2_800) != null
                            ) {
                                "auto-bypass"
                            } else {
                                null
                            }
                        }
                        if (fallbackAi != null && fallbackAi != rawAiNow) {
                            if (putClashSelector(plan.clashPort, plan.clashSecret, "proxy-ai", fallbackAi)) {
                                closeConnectionsByChainTag(plan.clashPort, plan.clashSecret, "proxy-ai")
                                recordUdpTimelineEvent("AI_FAILOVER: $aiLeaf -> $fallbackAi", persistAsync = true)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun probeDirectTlsReachable(ip: String, port: Int, sniHost: String, timeoutMs: Int = 1_800): Boolean {
        val sock = Socket()
        var sslSock: SSLSocket? = null
        return try {
            sock.bind(null)
            if (vpnInterface != null && !protect(sock)) {
                return false
            }
            sock.connect(InetSocketAddress(ip, port), timeoutMs)
            sock.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = (factory.createSocket(sock, sniHost, port, true) as SSLSocket).apply {
                soTimeout = timeoutMs
                startHandshake()
            }
            true
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { sslSock?.close() }
            runCatching { sock.close() }
        }
    }

    private suspend fun detectBypassFailoverReason(): String = coroutineScope {
        val yandexRes = CompletableDeferred<Boolean>()
        val cfRes = CompletableDeferred<Boolean>()
        launch(Dispatchers.IO) {
            yandexRes.complete(probeDirectTlsReachable("77.88.8.8", 443, "dns.yandex.ru", 1_800))
        }
        launch(Dispatchers.IO) {
            cfRes.complete(probeDirectTlsReachable("1.1.1.1", 443, "cloudflare-dns.com", 1_800))
        }
        val yandexLive = yandexRes.await()
        val cfLive = cfRes.await()
        if (yandexLive && !cfLive) {
            return@coroutineScope "whitelist"
        }
        val doh = lastXrayDohSummary.orEmpty().lowercase(Locale.US)
        val hasYandexOk = doh.contains("yandex:") && !doh.contains("yandex:fail") && !doh.contains("yandex:timeout")
        val cfBlocked = doh.contains("cf:fail") || doh.contains("cf:timeout")
        if (hasYandexOk && cfBlocked) "whitelist" else "upstream_down"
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

    private suspend fun probeSingleProxyDelayUrlMs(
        clashPort: Int,
        secret: String,
        proxyName: String,
        targetUrl: String,
        timeoutMs: Int = 2_800,
    ): Long? = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) {
                runCatching { conn?.disconnect() }
            }
        }
        try {
            val encodedGroup = Uri.encode(proxyName)
            val probeUrl = URLEncoder.encode(targetUrl, "UTF-8")
            val fullUrl = "http://127.0.0.1:$clashPort/proxies/$encodedGroup/delay?url=$probeUrl&timeout=$timeoutMs"
            val c = (URL(fullUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 1_200
                readTimeout = (timeoutMs + 500).coerceAtLeast(1_500)
                setRequestProperty("Authorization", "Bearer $secret")
            }
            conn = c
            if (!isActive) return@withContext null
            if (c.responseCode !in 200..299) return@withContext null
            val raw = c.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val delayVal = JSONObject(raw).optLong("delay", 0L)
            if (delayVal > 0L) delayVal else null
        } catch (_: Throwable) {
            null
        } finally {
            cancelHandle?.dispose()
            runCatching { conn?.disconnect() }
        }
    }

    private suspend fun probeSingleProxyDelayMs(
        clashPort: Int,
        secret: String,
        proxyName: String,
        timeoutMs: Int = 2_800,
    ): Long? {
        return probeSingleProxyDelayUrlMs(
            clashPort = clashPort,
            secret = secret,
            proxyName = proxyName,
            targetUrl = "https://cp.cloudflare.com/generate_204",
            timeoutMs = timeoutMs,
        )
    }

    private suspend fun probeFirstAliveMember(
        clashPort: Int,
        secret: String,
        candidates: List<String>,
        timeoutMs: Int = 2_800,
        maxDelayMs: Long = 5_000L,
    ): Pair<String, Long>? {
        val unique = candidates.distinct().filter { it.isNotBlank() && !isClashGroupTag(it) }
        if (unique.isEmpty()) return null
        return coroutineScope {
            val results = Channel<Pair<String, Long>?>(unique.size)
            val jobs = unique.map { member ->
                launch(Dispatchers.IO) {
                    val ms = probeSingleProxyDelayMs(clashPort, secret, member, timeoutMs)
                    val valid = if (ms != null && ms <= maxDelayMs) (member to ms) else null
                    results.trySend(valid)
                }
            }
            var winner: Pair<String, Long>? = null
            try {
                for (i in unique.indices) {
                    val item = results.receive()
                    if (item != null) {
                        winner = item
                        break
                    }
                }
            } finally {
                jobs.forEach { it.cancel() }
                results.close()
            }
            winner
        }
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

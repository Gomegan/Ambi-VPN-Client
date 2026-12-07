package com.ambi.vpn.service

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
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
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
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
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

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val nonVpnNetworks = LinkedHashMap<Long, Pair<Network, NetworkCapabilities>>()

    private var trafficJob: Job? = null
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

    override fun onCreate() {
        super.onCreate()
        NativeSingbox.hostCallbacks = this
        ensureNotificationChannel()
        val filter = IntentFilter(ServiceIpcContract.ACTION_REQUEST_STOP)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(stopRequestReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(stopRequestReceiver, filter)
        }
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
        stopTunnelLocked(broadcastStop = false)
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

        registerNetworkMonitor(isVpnMode = !scanOnly)

        val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
        if (plan.hasXrayBridge && !plan.xrayConfigPath.isNullOrBlank()) {
            val xrayLogPath = File(runtimeDir, "xray.log").absolutePath
            val xrayStart = startXrayBridgeProcess(
                configPath = plan.xrayConfigPath,
                logPath = xrayLogPath,
                fallbackDns = directDns,
                bridgePort = plan.xrayBridgePort,
            )
            if (xrayStart.isFailure) {
                failStart(xrayStart.exceptionOrNull()?.message ?: "Не удалось запустить Xray-мост")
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
            getSystemService(ConnectivityManager::class.java)?.let { cm ->
                refreshBestPhysicalNetwork(cm, isVpnMode = true)
            }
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

        updateControlFilePid(plan.controlFilePath)

        val livePhase = if (scanOnly) TunnelPhase.SCAN_ONLY else TunnelPhase.CONNECTED
        currentPhase = livePhase
        promoteForeground(
            statusText = buildConnectedSummary(plan, downBps = 0L, upBps = 0L, scanOnly = scanOnly),
            showStopAction = !scanOnly,
        )
        broadcastStatus(
            phase = livePhase,
            scenario = plan.activeScenario,
            hasXrayBridge = plan.hasXrayBridge,
        )
        startTrafficTelemetryLoop(plan, scanOnly)
    }

    private suspend fun failStart(reason: String) {
        runCatching {
            val runtimeDir = File(filesDir, "runtime").apply { mkdirs() }
            File(runtimeDir, "runner.log").appendText("[ERROR] $reason\n", Charsets.UTF_8)
        }
        stopTunnelLocked(broadcastStop = false)
        currentPhase = TunnelPhase.ERROR
        broadcastStatus(TunnelPhase.ERROR, error = reason)
        demoteAndStop()
    }

    private suspend fun stopTunnelLocked(broadcastStop: Boolean) {
        trafficJob?.cancel()
        trafficJob = null

        val oldPlan = activePlan
        activePlan = null

        unregisterNetworkMonitor()
        runCatching { NativeSingbox.nativeStop() }
        runCatching { vpnInterface?.close() }
        vpnInterface = null

        if (oldPlan?.hasXrayBridge == true || xrayMessenger != null) {
            stopXrayBridgeProcess()
        }

        if (oldPlan != null) {
            runCatching { File(oldPlan.controlFilePath).delete() }
        } else {
            runCatching { File(filesDir, "runtime/control.json").delete() }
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

    private fun registerNetworkMonitor(isVpnMode: Boolean) {
        unregisterNetworkMonitor()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return

        seedInitialPhysicalNetwork(cm, isVpnMode)

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network) ?: return
                synchronized(nonVpnNetworks) {
                    nonVpnNetworks[network.networkHandle] = network to caps
                }
                refreshBestPhysicalNetwork(cm, isVpnMode)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                synchronized(nonVpnNetworks) {
                    nonVpnNetworks[network.networkHandle] = network to caps
                }
                refreshBestPhysicalNetwork(cm, isVpnMode)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                refreshBestPhysicalNetwork(cm, isVpnMode)
            }

            override fun onLost(network: Network) {
                synchronized(nonVpnNetworks) {
                    nonVpnNetworks.remove(network.networkHandle)
                }
                refreshBestPhysicalNetwork(cm, isVpnMode)
            }
        }

        networkCallback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }
    }

    @Suppress("DEPRECATION")
    private fun seedInitialPhysicalNetwork(cm: ConnectivityManager, isVpnMode: Boolean) {
        synchronized(nonVpnNetworks) {
            nonVpnNetworks.clear()
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    nonVpnNetworks[net.networkHandle] = net to caps
                }
            }
        }
        refreshBestPhysicalNetwork(cm, isVpnMode)
    }

    private fun refreshBestPhysicalNetwork(cm: ConnectivityManager, isVpnMode: Boolean) {
        val chosen = synchronized(nonVpnNetworks) {
            nonVpnNetworks.values.maxByOrNull { (_, caps) ->
                var score = 0
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 30
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 20
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 10
                score
            }
        } ?: return

        val (network, caps) = chosen
        if (isVpnMode && vpnInterface != null) {
            runCatching { setUnderlyingNetworks(arrayOf(network)) }
        }

        val lp = cm.getLinkProperties(network) ?: return
        val ifName = lp.interfaceName?.trim().orEmpty().ifEmpty { "wlan0" }
        val ifIndex = runCatching { NetworkInterface.getByName(ifName)?.index ?: 1 }.getOrDefault(1)
        val cidrsCsv = lp.linkAddresses.mapNotNull { la ->
            val host = la.address?.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }
                ?: return@mapNotNull null
            "$host/${la.prefixLength}"
        }.joinToString(",")
        val dnsCsv = lp.dnsServers.mapNotNull { addr ->
            addr.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }
        }.joinToString(",")
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        runCatching {
            NativeSingbox.nativeUpdateDefaultInterface(ifName, ifIndex, cidrsCsv, dnsCsv, metered)
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(ConnectivityManager::class.java)
        runCatching { cm?.unregisterNetworkCallback(cb) }
        synchronized(nonVpnNetworks) {
            nonVpnNetworks.clear()
        }
    }

    private suspend fun startXrayBridgeProcess(
        configPath: String,
        logPath: String,
        fallbackDns: String,
        bridgePort: Int,
    ): Result<Unit> {
        val boundMessenger = bindXrayService()
            ?: return Result.failure(IllegalStateException("Не удалось привязаться к сервису XrayBridgeService"))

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

        runCatching { boundMessenger.send(msg) }.onFailure {
            pendingXrayReply = null
            return Result.failure(it)
        }

        return try {
            withTimeout(10_000L) { replyDeferred.await() }
        } catch (t: Throwable) {
            pendingXrayReply = null
            Result.failure(IllegalStateException("Таймаут запуска Xray-моста: ${t.message}"))
        }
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
        return runCatching { withTimeout(5_000L) { connected.await() } }.getOrNull()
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
            while (isActive && activePlan != null) {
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
                            while (isActive && activePlan != null) {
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
                                    scenario = plan.activeScenario,
                                    hasXrayBridge = plan.hasXrayBridge,
                                )
                                val now = System.currentTimeMillis()
                                if (now - lastNotifMs >= 1_500L) {
                                    lastNotifMs = now
                                    updateForegroundNotification(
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
                delay(1_000L)
            }
        }
    }

    private fun updateControlFilePid(controlFilePath: String) {
        val file = File(controlFilePath)
        if (!file.isFile) return
        runCatching {
            val json = JSONObject(file.readText(Charsets.UTF_8))
            json.put("pid", Process.myPid())
            val tmp = File("${file.absolutePath}.tmp")
            tmp.writeText(json.toString(2), Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                tmp.copyTo(file, overwrite = true)
                tmp.delete()
            }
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
        scenario: String = activePlan?.activeScenario ?: TrafficScenarios.NORMAL,
        hasXrayBridge: Boolean = activePlan?.hasXrayBridge ?: false,
        error: String? = null,
    ) {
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
        if (downBps == 0L && upBps == 0L) {
            AmbiTileService.requestTileSync(this)
        }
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
        val modeLabel = if (plan.activeScenario == TrafficScenarios.BYPASS) {
            "Обход блокировок"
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

    private fun updateForegroundNotification(statusText: String, showStopAction: Boolean) {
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

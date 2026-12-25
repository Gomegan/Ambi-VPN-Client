package com.ambi.vpn.service

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import com.ambi.vpn.engine.NativeXray
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/**
 * Dedicated `:xray` process hosting `libxray_jni.so` (`Xray-core v26.10.31`) for
 * subscriptions using XHTTP / SplitHTTP / FinalMask transports.
 * Bound with `BIND_AUTO_CREATE | BIND_IMPORTANT` from `AmbiVpnService` so Android
 * elevates `:xray` alongside the foreground VPN service without duplicate notifications.
 */
class XrayBridgeService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val myInstanceGen = instanceGen.incrementAndGet()
    private var networkTracker: PhysicalNetworkTracker? = null
    @Volatile
    private var activeBridgePort: Int = 0

    private val incomingHandler = object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            val replyTo = msg.replyTo
            val seq = msg.arg1
            when (msg.what) {
                ServiceIpcContract.MSG_START_XRAY -> {
                    val data = msg.data
                    val configPath = data.getString(ServiceIpcContract.BUNDLE_CONFIG_PATH).orEmpty()
                    val logPath = data.getString(ServiceIpcContract.BUNDLE_LOG_PATH).orEmpty()
                    val fallbackDns = data.getString(ServiceIpcContract.BUNDLE_FALLBACK_DNS)
                        .orEmpty()
                        .ifBlank { "77.88.8.8" }
                    val bridgePort = data.getInt(ServiceIpcContract.BUNDLE_BRIDGE_PORT, 0)

                    serviceScope.launch {
                        val err = lifecycleMutex.withLock {
                            startXrayCore(configPath, logPath, fallbackDns, bridgePort)
                        }
                        val doh = runCatching { NativeXray.nativeGetDohSummary() }.getOrDefault("")
                        sendReply(
                            replyTo,
                            ok = (err == null),
                            error = err,
                            dohSummary = doh,
                            seq = seq,
                        )
                    }
                }

                ServiceIpcContract.MSG_PING_XRAY -> {
                    val requestedPort = msg.arg2
                    serviceScope.launch {
                        val coreRunning = runCatching { NativeXray.nativeIsRunning() }.getOrDefault(false)
                        val portToProbe = if (requestedPort > 0) requestedPort else activeBridgePort
                        val alive = coreRunning && (
                            portToProbe <= 0 || isBridgePortOpenNow(portToProbe, timeoutMs = 500)
                        )
                        val doh = runCatching { NativeXray.nativeGetDohSummary() }.getOrDefault("")
                        sendPong(replyTo, alive = alive, seq = seq, dohSummary = doh)
                    }
                }

                ServiceIpcContract.MSG_STOP_XRAY -> {
                    serviceScope.launch {
                        val err = lifecycleMutex.withLock {
                            activeBridgePort = 0
                            stopNetworkTracker()
                            synchronized(nativeLifecycleLock) {
                                runCatching { NativeXray.nativeStop() }.getOrElse { it.message }
                            }
                        }
                        sendReply(
                            replyTo,
                            ok = err.isNullOrEmpty(),
                            error = err?.ifEmpty { null },
                            seq = seq,
                        )
                    }
                }

                else -> super.handleMessage(msg)
            }
        }
    }

    private val messenger = Messenger(incomingHandler)

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        stopNetworkTracker()
        serviceScope.cancel()
        // Serialize stop with a process-wide generation guard so a dying service instance never
        // stops a newly bound XrayBridgeService instance in the same `:xray` process.
        val destroyedGen = myInstanceGen
        Thread {
            synchronized(nativeLifecycleLock) {
                if (instanceGen.get() == destroyedGen) {
                    runCatching { NativeXray.nativeStop() }
                }
            }
        }.start()
        super.onDestroy()
    }

    private fun stopNetworkTracker() {
        networkTracker?.stop()
        networkTracker = null
    }

    private fun updatePhysicalSnapshot(snap: PhysicalNetworkSnapshot) {
        val netHandle = snap.network?.networkHandle ?: 0L
        if (runCatching { NativeXray.nativeIsRunning() }.getOrDefault(false)) {
            runCatching { NativeXray.nativeUpdateNetwork(snap.mergedDnsCsv, netHandle) }
        }
    }

    private suspend fun startXrayCore(
        configPath: String,
        logPath: String,
        fallbackDns: String,
        bridgePort: Int,
    ): String? {
        val cfgFile = File(configPath)
        if (!cfgFile.isFile) {
            return "Файл конфигурации Xray не найден: $configPath"
        }
        val cfgJson = runCatching { cfgFile.readText(Charsets.UTF_8) }
            .getOrElse { return "Не удалось прочитать xray.json: ${it.message}" }
        if (cfgJson.isBlank()) {
            return "Пустая конфигурация xray.json"
        }

        stopNetworkTracker()
        val tracker = PhysicalNetworkTracker(this, fallbackDns) { snap ->
            updatePhysicalSnapshot(snap)
        }
        networkTracker = tracker
        val initialSnap = tracker.start()
        val initialHandle = initialSnap.network?.networkHandle ?: 0L

        val err = synchronized(nativeLifecycleLock) {
            runCatching {
                NativeXray.nativeStart(cfgJson, logPath, initialSnap.mergedDnsCsv, initialHandle)
            }.getOrElse { return "Сбой вызова NativeXray.nativeStart: ${it.message}" }
        }
        if (err.isNotEmpty()) {
            stopNetworkTracker()
            return "Ошибка запуска Xray: $err"
        }

        if (bridgePort > 0 && !waitForBridgePort(bridgePort, timeoutMs = 4_500L)) {
            synchronized(nativeLifecycleLock) {
                runCatching { NativeXray.nativeStop() }
            }
            activeBridgePort = 0
            stopNetworkTracker()
            return "Xray не открыл локальный SOCKS5-мост 127.0.0.1:$bridgePort"
        }
        activeBridgePort = bridgePort
        return null
    }

    private fun isBridgePortOpenNow(port: Int, timeoutMs: Int = 500): Boolean {
        return runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
                true
            }
        }.getOrDefault(false)
    }

    private suspend fun waitForBridgePort(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (isBridgePortOpenNow(port, timeoutMs = 150)) return true
            delay(100L)
        }
        return false
    }

    private fun sendReply(
        replyTo: Messenger?,
        ok: Boolean,
        error: String?,
        dohSummary: String = "",
        seq: Int = 0,
    ) {
        if (replyTo == null) return
        val msg = Message.obtain(null, ServiceIpcContract.MSG_XRAY_RESULT, seq, 0).apply {
            data = Bundle().apply {
                putBoolean(ServiceIpcContract.BUNDLE_OK, ok)
                if (!error.isNullOrBlank()) {
                    putString(ServiceIpcContract.BUNDLE_ERROR, error)
                }
                if (dohSummary.isNotBlank()) {
                    putString(ServiceIpcContract.BUNDLE_DOH_SUMMARY, dohSummary)
                }
            }
        }
        runCatching { replyTo.send(msg) }
    }

    private fun sendPong(
        replyTo: Messenger?,
        alive: Boolean,
        seq: Int,
        dohSummary: String,
    ) {
        if (replyTo == null) return
        val msg = Message.obtain(null, ServiceIpcContract.MSG_PONG_XRAY, seq, 0).apply {
            data = Bundle().apply {
                putBoolean(ServiceIpcContract.BUNDLE_OK, alive)
                if (dohSummary.isNotBlank()) {
                    putString(ServiceIpcContract.BUNDLE_DOH_SUMMARY, dohSummary)
                }
            }
        }
        runCatching { replyTo.send(msg) }
    }

    companion object {
        private val nativeLifecycleLock = Any()
        private val instanceGen = AtomicLong(0L)
    }
}

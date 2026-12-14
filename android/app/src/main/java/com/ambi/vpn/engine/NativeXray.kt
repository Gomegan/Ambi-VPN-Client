package com.ambi.vpn.engine

/**
 * JNI bridge to `libxray_jni.so` (`android/go-xray/main.go`).
 * Loaded exclusively inside the isolated `:xray` process (`XrayBridgeService`).
 */
object NativeXray {
    init {
        System.loadLibrary("xray_jni")
    }

    @JvmStatic
    private external fun nativeStartBytes(
        configJsonUtf8: ByteArray,
        logPathUtf8: ByteArray,
        fallbackDnsUtf8: ByteArray,
        netHandle: Long,
    ): ByteArray?

    @JvmStatic
    private external fun nativeUpdateNetworkBytes(dnsCsvUtf8: ByteArray, netHandle: Long)

    @JvmStatic
    private external fun nativeStopBytes(): ByteArray?

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    private external fun nativeVersionBytes(): ByteArray?

    @JvmStatic
    private external fun nativeGetDohSummaryBytes(): ByteArray?

    fun nativeStart(
        configJson: String,
        logPath: String,
        fallbackDns: String,
        netHandle: Long,
    ): String {
        val out = nativeStartBytes(
            configJson.toByteArray(Charsets.UTF_8),
            logPath.toByteArray(Charsets.UTF_8),
            fallbackDns.toByteArray(Charsets.UTF_8),
            netHandle,
        )
        return out?.toString(Charsets.UTF_8) ?: "JNI allocation failed"
    }

    fun nativeUpdateNetwork(dnsCsv: String, netHandle: Long) {
        nativeUpdateNetworkBytes(dnsCsv.toByteArray(Charsets.UTF_8), netHandle)
    }

    fun nativeStop(): String {
        return nativeStopBytes()?.toString(Charsets.UTF_8).orEmpty()
    }

    fun nativeVersion(): String {
        return nativeVersionBytes()?.toString(Charsets.UTF_8).orEmpty()
    }

    fun nativeGetDohSummary(): String {
        return nativeGetDohSummaryBytes()?.toString(Charsets.UTF_8).orEmpty()
    }
}

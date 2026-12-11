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
    external fun nativeStart(
        configJson: String,
        logPath: String,
        fallbackDns: String,
        netHandle: Long,
    ): String

    @JvmStatic
    external fun nativeUpdateNetwork(dnsCsv: String, netHandle: Long)

    @JvmStatic
    external fun nativeStop(): String

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeGetDohSummary(): String
}

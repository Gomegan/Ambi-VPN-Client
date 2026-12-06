package com.ambi.vpn.engine

/**
 * JNI bridge to `libxray_jni.so` (`android/go-xray/main.go`).
 * Loaded exclusively inside the isolated `:xray` process (`XrayBridgeService`).
 */
object NativeXray {
    init {
        System.loadLibrary("xray_jni")
    }

    external fun nativeStart(configJson: String, logPath: String, fallbackDns: String): String

    external fun nativeStop(): String

    external fun nativeIsRunning(): Boolean

    external fun nativeVersion(): String
}

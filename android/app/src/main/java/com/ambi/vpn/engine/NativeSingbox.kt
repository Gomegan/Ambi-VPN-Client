package com.ambi.vpn.engine

/**
 * JNI bridge to `libsingbox_jni.so` (`android/go-singbox/main.go`).
 * Loaded exclusively inside the `:vpn` process (`AmbiVpnService`).
 */
object NativeSingbox {
    interface PlatformBridgeCallbacks {
        fun protectSocket(fd: Int): Boolean
        fun findConnectionOwner(ipProto: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Int
        fun packageNameByUid(uid: Int): String
    }

    @Volatile
    var hostCallbacks: PlatformBridgeCallbacks? = null

    init {
        System.loadLibrary("singbox_jni")
    }

    @JvmStatic
    external fun nativeInit(workingDir: String, tempDir: String): String

    @JvmStatic
    external fun nativeUpdateDefaultInterface(
        ifName: String,
        ifIndex: Int,
        cidrsCsv: String,
        dnsCsv: String,
        isMetered: Boolean,
        netHandle: Long,
    )

    @JvmStatic
    external fun nativeStart(configJson: String, tunFd: Int, logPath: String): String

    @JvmStatic
    external fun nativeStop(): String

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    fun onProtectSocket(fd: Int): Boolean {
        return try {
            hostCallbacks?.protectSocket(fd) ?: true
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic
    fun onFindConnectionOwner(
        ipProto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int {
        return try {
            hostCallbacks?.findConnectionOwner(ipProto, srcIp, srcPort, dstIp, dstPort) ?: -1
        } catch (_: Throwable) {
            -1
        }
    }

    @JvmStatic
    fun onPackageNameByUid(uid: Int): String {
        return try {
            hostCallbacks?.packageNameByUid(uid) ?: ""
        } catch (_: Throwable) {
            ""
        }
    }
}

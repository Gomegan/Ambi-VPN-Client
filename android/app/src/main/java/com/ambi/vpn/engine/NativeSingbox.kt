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
    private external fun nativeInitBytes(workingDirUtf8: ByteArray, tempDirUtf8: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeUpdateDefaultInterfaceBytes(
        ifNameUtf8: ByteArray,
        ifIndex: Int,
        cidrsCsvUtf8: ByteArray,
        dnsCsvUtf8: ByteArray,
        isMetered: Boolean,
        netHandle: Long,
    )

    @JvmStatic
    private external fun nativeStartBytes(
        configJsonUtf8: ByteArray,
        tunFd: Int,
        logPathUtf8: ByteArray,
    ): ByteArray?

    @JvmStatic
    private external fun nativeStopBytes(): ByteArray?

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    private external fun nativeVersionBytes(): ByteArray?

    fun nativeInit(workingDir: String, tempDir: String): String {
        val out = nativeInitBytes(
            workingDir.toByteArray(Charsets.UTF_8),
            tempDir.toByteArray(Charsets.UTF_8),
        )
        return out?.toString(Charsets.UTF_8) ?: "ERR:JNI allocation failed"
    }

    fun nativeUpdateDefaultInterface(
        ifName: String,
        ifIndex: Int,
        cidrsCsv: String,
        dnsCsv: String,
        isMetered: Boolean,
        netHandle: Long,
    ) {
        nativeUpdateDefaultInterfaceBytes(
            ifName.toByteArray(Charsets.UTF_8),
            ifIndex,
            cidrsCsv.toByteArray(Charsets.UTF_8),
            dnsCsv.toByteArray(Charsets.UTF_8),
            isMetered,
            netHandle,
        )
    }

    fun nativeStart(configJson: String, tunFd: Int, logPath: String): String {
        val out = nativeStartBytes(
            configJson.toByteArray(Charsets.UTF_8),
            tunFd,
            logPath.toByteArray(Charsets.UTF_8),
        )
        return out?.toString(Charsets.UTF_8) ?: "JNI allocation failed"
    }

    fun nativeStop(): String {
        return nativeStopBytes()?.toString(Charsets.UTF_8).orEmpty()
    }

    fun nativeVersion(): String {
        return nativeVersionBytes()?.toString(Charsets.UTF_8).orEmpty()
    }

    @JvmStatic
    fun onProtectSocket(fd: Int): Boolean {
        return try {
            // Fail-closed: if hostCallbacks is detached, refuse unprotected sockets.
            hostCallbacks?.protectSocket(fd) ?: false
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

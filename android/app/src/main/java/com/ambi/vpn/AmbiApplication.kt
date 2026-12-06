package com.ambi.vpn

import android.app.ActivityManager
import android.app.Application
import android.os.Build
import android.os.Process
import com.ambi.vpn.core.AmbiRepository

class AmbiApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        if (resolveCurrentProcessName() == packageName) {
            AmbiRepository.getInstance(this)
        }
    }

    private fun resolveCurrentProcessName(): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return getProcessName()
        }
        val pid = Process.myPid()
        val am = getSystemService(ActivityManager::class.java)
        return am?.runningAppProcesses?.firstOrNull { it.pid == pid }?.processName ?: packageName
    }
}

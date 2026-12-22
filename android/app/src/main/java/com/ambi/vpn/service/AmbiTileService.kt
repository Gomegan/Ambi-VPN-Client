package com.ambi.vpn.service

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.ambi.vpn.MainActivity
import com.ambi.vpn.core.AmbiRepository
import com.ambi.vpn.core.TunnelPhase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

class AmbiTileService : TileService() {
    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onStartListening() {
        super.onStartListening()
        tileScope.launch {
            val repo = AmbiRepository.getInstance(applicationContext)
            runCatching { repo.ensureInitialized() }
            val phase = repo.tunnelState.value.phase
            updateTileAppearance(phase)
        }
    }

    override fun onClick() {
        super.onClick()
        val runAction = {
            tileScope.launch {
                val repo = AmbiRepository.getInstance(applicationContext)
                val snap = runCatching { repo.ensureInitialized() }.getOrNull()
                val phase = repo.tunnelState.value.phase
                when (phase) {
                    TunnelPhase.CONNECTED, TunnelPhase.CONNECTING, TunnelPhase.SCAN_ONLY -> {
                        runCatching { repo.disconnectVpn() }
                        updateTileAppearance(TunnelPhase.STOPPING)
                    }

                    else -> {
                        val needsPermission = VpnService.prepare(applicationContext) != null
                        val hasNodes = snap?.nodes?.isNotEmpty() == true
                        if (!needsPermission && hasNodes) {
                            val res = runCatching { repo.connectVpn() }
                            if (res.isSuccess) {
                                updateTileAppearance(TunnelPhase.CONNECTING)
                            } else {
                                updateTileAppearance(TunnelPhase.ERROR)
                                openMainActivity(autoConnect = false)
                            }
                        } else {
                            openMainActivity(autoConnect = !needsPermission && hasNodes)
                        }
                    }
                }
            }
        }
        if (isLocked) {
            unlockAndRun { runAction() }
        } else {
            runAction()
        }
    }

    override fun onDestroy() {
        tileScope.cancel()
        super.onDestroy()
    }

    private fun openMainActivity(autoConnect: Boolean) {
        if (autoConnect) {
            pendingTileAutoConnect.set(true)
        }
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                401,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("StartActivityAndCollapseDeprecated", "DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun updateTileAppearance(phase: TunnelPhase) {
        val tile = qsTile ?: return
        tile.label = "Ambi"
        when (phase) {
            TunnelPhase.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Подключено"
                }
            }

            TunnelPhase.CONNECTING, TunnelPhase.SCAN_ONLY -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (phase == TunnelPhase.SCAN_ONLY) "Тест…" else "Подключение…"
                }
            }

            TunnelPhase.STOPPING -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Отключение…"
                }
            }

            TunnelPhase.DISCONNECTED, TunnelPhase.ERROR -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Отключено"
                }
            }
        }
        tile.updateTile()
    }

    companion object {
        private val pendingTileAutoConnect = AtomicBoolean(false)

        fun consumePendingTileAutoConnect(): Boolean = pendingTileAutoConnect.getAndSet(false)

        fun requestTileSync(context: Context) {
            runCatching {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, AmbiTileService::class.java),
                )
            }
        }
    }
}

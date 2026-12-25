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
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.core.TunnelPhase
import com.ambi.vpn.core.TunnelRuntimeState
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
            updateTileAppearance(repo.tunnelState.value)
        }
    }

    override fun onClick() {
        super.onClick()
        val runAction = {
            tileScope.launch {
                val repo = AmbiRepository.getInstance(applicationContext)
                val snap = runCatching { repo.ensureInitialized() }.getOrNull()
                val curState = repo.tunnelState.value
                when (curState.phase) {
                    TunnelPhase.CONNECTED, TunnelPhase.CONNECTING, TunnelPhase.SCAN_ONLY -> {
                        runCatching { repo.disconnectVpn() }
                        updateTileAppearance(curState.copy(phase = TunnelPhase.STOPPING, bypassReason = null))
                    }

                    else -> {
                        val needsPermission = VpnService.prepare(applicationContext) != null
                        val hasNodes = snap?.nodes?.isNotEmpty() == true
                        if (!needsPermission && hasNodes) {
                            val res = runCatching { repo.connectVpn() }
                            if (res.isSuccess) {
                                updateTileAppearance(curState.copy(phase = TunnelPhase.CONNECTING, bypassReason = null))
                            } else {
                                updateTileAppearance(curState.copy(phase = TunnelPhase.ERROR, bypassReason = null))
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

    private fun updateTileAppearance(state: TunnelRuntimeState) {
        val tile = qsTile ?: return
        tile.label = "Ambi"
        when (state.phase) {
            TunnelPhase.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = when {
                        !state.bypassReason.isNullOrBlank() -> "Автообход"
                        state.activeScenario == TrafficScenarios.BYPASS -> "Обход"
                        else -> "Подключено"
                    }
                }
            }

            TunnelPhase.CONNECTING, TunnelPhase.SCAN_ONLY -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = if (state.phase == TunnelPhase.SCAN_ONLY) "Тест…" else "Подключение…"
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

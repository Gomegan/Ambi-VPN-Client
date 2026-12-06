package com.ambi.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.ambi.vpn.core.AmbiRepository
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.core.TunnelPhase
import com.ambi.vpn.core.TunnelRuntimeState
import kotlinx.coroutines.launch

private val AmbiDarkColors = darkColorScheme(
    primary = Color(0xFF3A7AFE),
    onPrimary = Color.White,
    background = Color(0xFF0F1117),
    onBackground = Color(0xFFE9ECF2),
    surface = Color(0xFF161A23),
    onSurface = Color(0xFFE9ECF2),
    surfaceVariant = Color(0xFF1D2330),
    onSurfaceVariant = Color(0xFF9AA3B5),
    error = Color(0xFFE24C4B),
)

class MainActivity : ComponentActivity() {
    private val pendingDeeplink = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        extractDeeplink(intent)?.let { pendingDeeplink.value = it }

        setContent {
            MaterialTheme(colorScheme = AmbiDarkColors) {
                AmbiBootstrapScreen(
                    incomingDeeplink = pendingDeeplink.value,
                    onDeeplinkConsumed = { pendingDeeplink.value = null },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        extractDeeplink(intent)?.let { pendingDeeplink.value = it }
    }

    private fun extractDeeplink(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_VIEW) return null
        return intent.dataString?.trim()?.takeIf { it.isNotEmpty() }
    }
}

@Composable
private fun AmbiBootstrapScreen(
    incomingDeeplink: String?,
    onDeeplinkConsumed: () -> Unit,
) {
    val context = LocalContext.current
    val repository = remember(context) { AmbiRepository.getInstance(context) }
    val snapshot by repository.snapshot.collectAsState()
    val tunnelState by repository.tunnelState.collectAsState()
    val initError by repository.initError.collectAsState()
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            scope.launch {
                runCatching { repository.connectVpn() }.onFailure { err ->
                    snackbarHostState.showSnackbar(err.message ?: "Не удалось запустить VPN")
                }
            }
        } else {
            scope.launch {
                snackbarHostState.showSnackbar("Разрешение на создание VPN не предоставлено")
            }
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        runCatching { repository.ensureInitialized() }
    }

    LaunchedEffect(incomingDeeplink) {
        val uri = incomingDeeplink ?: return@LaunchedEffect
        onDeeplinkConsumed()
        runCatching { repository.importDeeplink(uri) }
            .onSuccess { snackbarHostState.showSnackbar("Подписка импортирована") }
            .onFailure { err -> snackbarHostState.showSnackbar(err.message ?: "Ошибка импорта") }
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF0F1117))
            .systemBarsPadding(),
        containerColor = Color(0xFF0F1117),
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Ambi VPN",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFE9ECF2),
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color(0xFF1D2330),
                ) {
                    Text(
                        text = if (tunnelState.hasXrayBridge) "sing-box + Xray" else "sing-box",
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = Color(0xFF9AA3B5),
                    )
                }
            }

            if (initError != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF2B181C)),
                    border = BorderStroke(1.dp, Color(0xFFE24C4B)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Ошибка ядра: $initError",
                        modifier = Modifier.padding(14.dp),
                        color = Color(0xFFFFB4B4),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }

            ConnectionSummaryCard(
                snapshot = snapshot,
                tunnelState = tunnelState,
                onConnectClick = {
                    val isBusy = tunnelState.phase == TunnelPhase.CONNECTED ||
                        tunnelState.phase == TunnelPhase.CONNECTING
                    if (isBusy) {
                        scope.launch { repository.disconnectVpn() }
                    } else {
                        val prepareIntent = VpnService.prepare(context)
                        if (prepareIntent != null) {
                            vpnPermissionLauncher.launch(prepareIntent)
                        } else {
                            scope.launch {
                                runCatching { repository.connectVpn() }.onFailure { err ->
                                    snackbarHostState.showSnackbar(err.message ?: "Ошибка подключения")
                                }
                            }
                        }
                    }
                },
                onScenarioClick = { target ->
                    scope.launch {
                        runCatching { repository.setScenario(target) }.onFailure { err ->
                            snackbarHostState.showSnackbar(err.message ?: "Не удалось сменить режим")
                        }
                    }
                },
            )

            EngineStatsCard(snapshot = snapshot)
        }
    }
}

@Composable
private fun ConnectionSummaryCard(
    snapshot: AppSnapshot?,
    tunnelState: TunnelRuntimeState,
    onConnectClick: () -> Unit,
    onScenarioClick: (String) -> Unit,
) {
    val (statusTitle, statusColor) = when (tunnelState.phase) {
        TunnelPhase.CONNECTED -> "Подключено" to Color(0xFF2CC87E)
        TunnelPhase.CONNECTING -> "Подключение…" to Color(0xFF3A7AFE)
        TunnelPhase.SCAN_ONLY -> "Тест серверов…" to Color(0xFFE8A938)
        TunnelPhase.STOPPING -> "Отключение…" to Color(0xFF9AA3B5)
        TunnelPhase.ERROR -> "Ошибка туннеля" to Color(0xFFE24C4B)
        TunnelPhase.DISCONNECTED -> "Отключено" to Color(0xFF9AA3B5)
    }

    val activeScenario = snapshot?.activeScenario ?: tunnelState.activeScenario
    val isConnected = tunnelState.phase == TunnelPhase.CONNECTED ||
        tunnelState.phase == TunnelPhase.CONNECTING

    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF161A23)),
        border = BorderStroke(1.dp, Color(0xFF252B3A)),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = statusTitle,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = statusColor,
            )

            if (tunnelState.phase == TunnelPhase.CONNECTED) {
                Text(
                    text = "↓ ${formatSpeed(tunnelState.downBps)}   ↑ ${formatSpeed(tunnelState.upBps)}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color(0xFF9AA3B5),
                )
            } else if (!tunnelState.lastError.isNullOrBlank()) {
                Text(
                    text = tunnelState.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFFF9C9C),
                )
            }

            Button(
                onClick = onConnectClick,
                enabled = snapshot != null && tunnelState.phase != TunnelPhase.STOPPING,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isConnected) Color(0xFFC94444) else Color(0xFF3A7AFE),
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
            ) {
                Text(
                    text = if (isConnected) "Отключить" else "Подключить",
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ScenarioButton(
                    label = "Обычный",
                    selected = activeScenario == TrafficScenarios.NORMAL,
                    modifier = Modifier.weight(1f),
                    onClick = { onScenarioClick(TrafficScenarios.NORMAL) },
                )
                ScenarioButton(
                    label = "Обход блокировок",
                    selected = activeScenario == TrafficScenarios.BYPASS,
                    modifier = Modifier.weight(1f),
                    onClick = { onScenarioClick(TrafficScenarios.BYPASS) },
                )
            }
        }
    }
}

@Composable
private fun ScenarioButton(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) Color(0xFF3A7AFE) else Color(0xFF283042),
        ),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = if (selected) Color(0xFF1D2942) else Color.Transparent,
            contentColor = if (selected) Color(0xFFE9ECF2) else Color(0xFF9AA3B5),
        ),
    ) {
        Text(text = label, maxLines = 1)
    }
}

@Composable
private fun EngineStatsCard(snapshot: AppSnapshot?) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF161A23)),
        border = BorderStroke(1.dp, Color(0xFF252B3A)),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = "Состояние ядра (каркас Этапа 4)",
                style = MaterialTheme.typography.titleSmall,
                color = Color(0xFFE9ECF2),
            )
            Spacer(modifier = Modifier.height(2.dp))
            if (snapshot == null) {
                Text("Инициализация Rust/Go ядер…", color = Color(0xFF9AA3B5))
            } else {
                val xrayNodes = snapshot.nodes.count { it.needsXrayBridge }
                Text(
                    text = "Подписки: ${snapshot.subscriptions.size} · Серверы: ${snapshot.nodes.size} (XHTTP/Xray: $xrayNodes)",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color(0xFF9AA3B5),
                )
                Text(
                    text = "Стек: ${snapshot.stack} · DNS: ${snapshot.directDns} · Политика: ${snapshot.routePolicy}",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFF7D879B),
                )
            }
        }
    }
}

private fun formatSpeed(bps: Long): String {
    return when {
        bps < 1024L -> "${bps} Б/с"
        bps < 1024L * 1024L -> "${bps / 1024L} КБ/с"
        else -> String.format("%.1f МБ/с", bps / (1024.0 * 1024.0))
    }
}

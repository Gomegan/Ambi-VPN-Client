package com.ambi.vpn

import android.Manifest
import android.app.Activity
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.ambi.vpn.core.AmbiRepository
import com.ambi.vpn.core.AndroidUpdateInfo
import com.ambi.vpn.core.AppUpdater
import com.ambi.vpn.core.DiagnosticsReport
import com.ambi.vpn.core.InstalledAppInfo
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.RoutePolicies
import com.ambi.vpn.core.SubscriptionPublicView
import com.ambi.vpn.core.TunnelPhase
import com.ambi.vpn.service.AmbiTileService
import com.ambi.vpn.ui.modals.ConfirmActionDialog
import com.ambi.vpn.ui.modals.ExportBackupDialog
import com.ambi.vpn.ui.modals.InstalledAppsPickerDialog
import com.ambi.vpn.ui.modals.LicensesDialog
import com.ambi.vpn.ui.modals.NodeRoleDialog
import com.ambi.vpn.ui.modals.PickerTarget
import com.ambi.vpn.ui.modals.ServerPickerDialog
import com.ambi.vpn.ui.modals.SubscriptionFormDialog
import com.ambi.vpn.ui.screens.AppsScreen
import com.ambi.vpn.ui.screens.ConnectScreen
import com.ambi.vpn.ui.screens.ServersScreen
import com.ambi.vpn.ui.screens.SettingsScreen
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class MainTab(val title: String, @DrawableRes val iconRes: Int) {
    CONNECT("Подключение", R.drawable.ic_nav_connect),
    SERVERS("Серверы и подписки", R.drawable.ic_nav_servers),
    APPS("Программы и сайты", R.drawable.ic_nav_apps),
    SETTINGS("Настройки", R.drawable.ic_nav_settings),
}

private sealed interface ActiveModal {
    data class ServerPicker(val target: PickerTarget) : ActiveModal
    data class SubscriptionForm(
        val editSub: SubscriptionPublicView?,
        val prefillSourceType: String = "url",
        val prefillUrlOrRaw: String = "",
        val prefillUaProfile: String? = null,
    ) : ActiveModal
    data class NodeRole(val node: NodePublicView) : ActiveModal
    data object AppsPicker : ActiveModal
    data object ExportBackup : ActiveModal
    data class DeleteSubscription(val sub: SubscriptionPublicView) : ActiveModal
    data object ResetDomains : ActiveModal
    data object ResetSettings : ActiveModal
    data object ConfirmAllowInsecureTls : ActiveModal
    data class ConfirmDeeplinkImport(val rawUri: String) : ActiveModal
    data class ConfirmInsecureHttpSub(
        val warningText: String,
        val onConfirmAllowHttp: () -> Unit,
    ) : ActiveModal
    data object Licenses : ActiveModal
}

class MainActivity : ComponentActivity() {
    private val pendingDeeplink = mutableStateOf<String?>(null)
    private val pendingAutoConnect = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)

        setContent {
            AmbiTheme {
                AmbiAppShell(
                    incomingDeeplink = pendingDeeplink.value,
                    onDeeplinkConsumed = { pendingDeeplink.value = null },
                    tileAutoConnect = pendingAutoConnect.value,
                    onTileAutoConnectConsumed = { pendingAutoConnect.value = false },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (AmbiTileService.consumePendingTileAutoConnect()) {
            pendingAutoConnect.value = true
        }
        // Resume pending verified APK installation after returning from Unknown App Sources settings
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()) {
            AppUpdater.consumePendingApk(this)?.let { apk ->
                lifecycleScope.launch {
                    runCatching { AppUpdater.launchApkInstaller(this@MainActivity, apk) }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (AmbiTileService.consumePendingTileAutoConnect()) {
            pendingAutoConnect.value = true
        }
        if (intent == null) return
        if (intent.action == Intent.ACTION_VIEW) {
            intent.dataString?.trim()?.takeIf { it.isNotEmpty() }?.let {
                pendingDeeplink.value = it
                intent.data = null
            }
        }
    }
}

@Composable
private fun AmbiAppShell(
    incomingDeeplink: String?,
    onDeeplinkConsumed: () -> Unit,
    tileAutoConnect: Boolean,
    onTileAutoConnectConsumed: () -> Unit,
) {
    val context = LocalContext.current
    val repository = remember(context) { AmbiRepository.getInstance(context) }
    val snapshot by repository.snapshot.collectAsState()
    val tunnelState by repository.tunnelState.collectAsState()
    val initError by repository.initError.collectAsState()
    val appRulesDirty by repository.appRulesDirty.collectAsState()
    val tunnelSettingsDirty by repository.tunnelSettingsDirty.collectAsState()
    val autoConnectOnLaunch by repository.autoConnectOnLaunch.collectAsState()

    val scope = rememberCoroutineScope()

    var activeTab by remember { mutableStateOf(MainTab.CONNECT) }
    var activeModal by remember { mutableStateOf<ActiveModal?>(null) }

    var subSaving by remember { mutableStateOf(false) }
    var subError by remember { mutableStateOf<String?>(null) }

    var installedApps by remember { mutableStateOf<List<InstalledAppInfo>>(emptyList()) }
    var appsLoading by remember { mutableStateOf(false) }

    var geoUpdating by remember { mutableStateOf(false) }
    var diagnostics by remember { mutableStateOf<DiagnosticsReport?>(null) }
    var coldAutoConnectChecked by remember { mutableStateOf(false) }
    var availableUpdate by remember { mutableStateOf<AndroidUpdateInfo?>(null) }
    var updateChecking by remember { mutableStateOf(false) }
    var updateInstalling by remember { mutableStateOf(false) }
    var toastMessage by remember { mutableStateOf<String?>(null) }
    var toastIsError by remember { mutableStateOf(false) }
    var toastTimerJob by remember { mutableStateOf<Job?>(null) }

    fun showToast(msg: String, isError: Boolean? = null) {
        val inferredError = isError ?: run {
            val low = msg.lowercase()
            low.startsWith("не удалось") ||
                low.startsWith("ошибка") ||
                low.contains("некоррект") ||
                low.contains("http 4") ||
                low.contains("http 5") ||
                low.contains("failed")
        }
        toastTimerJob?.cancel()
        toastMessage = msg
        toastIsError = inferredError
        toastTimerJob = scope.launch {
            delay(5_000L)
            toastMessage = null
        }
    }

    fun checkForUpdates(manual: Boolean) {
        if (updateChecking || updateInstalling) return
        updateChecking = true
        scope.launch {
            runCatching { repository.checkForUpdate(allowEphemeralFallback = manual) }
                .onSuccess { info ->
                    updateChecking = false
                    availableUpdate = info
                    if (info != null) {
                        if (manual) showToast("Доступно обновление Ambi v${info.latestVersion}")
                    } else if (manual) {
                        showToast("Установлена последняя версия Ambi v${BuildConfig.VERSION_NAME}")
                    }
                }
                .onFailure { err ->
                    updateChecking = false
                    if (manual) showToast("Не удалось проверить обновления: ${err.message}")
                }
        }
    }

    fun installAvailableUpdate() {
        val info = availableUpdate ?: return
        if (updateInstalling) return
        updateInstalling = true
        showToast("Загрузка обновления Ambi v${info.latestVersion}…")
        scope.launch {
            runCatching {
                val apkFile = repository.downloadUpdateApk(info)
                AppUpdater.launchApkInstaller(context, apkFile)
            }.onFailure { err ->
                showToast(err.message ?: "Ошибка загрузки обновления")
            }
            updateInstalling = false
        }
    }

    fun openAddSubscriptionFromClipboard() {
        val cm = context.getSystemService(ClipboardManager::class.java)
        val rawClip = cm?.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.coerceToText(context)
            ?.toString()
            ?.trim()
            .orEmpty()

        val low = rawClip.lowercase()
        val looksLikeLink = low.startsWith("http://") ||
            low.startsWith("https://") ||
            low.startsWith("incy://") ||
            low.startsWith("ambi://") ||
            low.startsWith("happ://") ||
            low.startsWith("vless://") ||
            low.startsWith("vmess://") ||
            low.startsWith("trojan://") ||
            low.startsWith("ss://") ||
            low.startsWith("hysteria2://") ||
            low.startsWith("hy2://") ||
            low.startsWith("tuic://") ||
            low.startsWith("sing-box://") ||
            low.startsWith("hiddify://") ||
            low.startsWith("v2rayng://") ||
            low.startsWith("v2raytun://") ||
            low.startsWith("flclash://") ||
            low.startsWith("clash://")

        subError = null
        if (rawClip.isNotEmpty() && looksLikeLink) {
            val isUrl = low.startsWith("http://") ||
                low.startsWith("https://") ||
                low.startsWith("incy://") ||
                low.startsWith("ambi://") ||
                low.startsWith("happ://") ||
                low.startsWith("sing-box://") ||
                low.startsWith("hiddify://") ||
                low.startsWith("v2rayng://") ||
                low.startsWith("v2raytun://") ||
                low.startsWith("flclash://") ||
                low.startsWith("clash://")
            val ua = if (low.startsWith("incy://")) "incy" else "happ"
            // Never send outbound network requests silently from clipboard; prefill modal for explicit user review.
            activeModal = ActiveModal.SubscriptionForm(
                editSub = null,
                prefillSourceType = if (isUrl) "url" else "raw",
                prefillUrlOrRaw = rawClip,
                prefillUaProfile = ua,
            )
        } else {
            activeModal = ActiveModal.SubscriptionForm(editSub = null)
        }
    }

    fun ensureAppsLoaded() {
        if (installedApps.isNotEmpty() || appsLoading) return
        appsLoading = true
        scope.launch {
            installedApps = runCatching { repository.loadInstalledApps() }.getOrDefault(emptyList())
            appsLoading = false
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            scope.launch {
                runCatching { repository.connectVpn() }.onFailure { err ->
                    if (activeTab != MainTab.CONNECT) {
                        showToast(err.message ?: "Не удалось запустить VPN")
                    }
                }
            }
        } else {
            showToast("Разрешение на создание VPN не предоставлено")
        }
    }

    fun startVpnWithPermissionCheck() {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            scope.launch {
                runCatching { repository.connectVpn() }.onFailure { err ->
                    if (activeTab != MainTab.CONNECT) {
                        showToast(err.message ?: "Не удалось подключиться")
                    }
                }
            }
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { }

    val exportDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val json = repository.pendingBackupExportJson
        repository.pendingBackupExportJson = null
        if (uri == null || json == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(Charsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }.onSuccess {
                showToast("Резервная копия сохранена")
            }.onFailure { err ->
                showToast(err.message ?: "Ошибка сохранения файла")
            }
        }
    }

    val importDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                val raw = withContext(Dispatchers.IO) {
                    val maxBytes = 2 * 1024 * 1024
                    context.contentResolver.openInputStream(uri)?.use { inp ->
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val n = inp.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > maxBytes) {
                                error("Файл резервной копии слишком большой (максимум 2 МБ)")
                            }
                            out.write(buf, 0, n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    } ?: error("Не удалось прочитать выбранный файл")
                }
                repository.importBackup(raw)
            }.onSuccess { res ->
                showToast(
                    "Импортировано: приложений ${res.appsCount}, доменов ${res.domainsCount}, подписок ${res.subscriptionsImported}",
                )
            }.onFailure { err ->
                showToast(err.message ?: "Не удалось импортировать резервную копию")
            }
        }
    }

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
        val snap = runCatching { repository.ensureInitialized() }.getOrNull()
        if (snap != null && !coldAutoConnectChecked) {
            coldAutoConnectChecked = true
            if (autoConnectOnLaunch &&
                snap.nodes.isNotEmpty() &&
                tunnelState.phase == TunnelPhase.DISCONNECTED &&
                VpnService.prepare(context) == null
            ) {
                runCatching { repository.connectVpn() }
            }
        }
        if (repository.claimAutoUpdateCheck()) {
            delay(3_000L)
            checkForUpdates(manual = false)
        }
    }

    LaunchedEffect(activeTab) {
        if (activeTab == MainTab.APPS) {
            ensureAppsLoaded()
        }
    }

    LaunchedEffect(incomingDeeplink) {
        val uri = incomingDeeplink ?: return@LaunchedEffect
        onDeeplinkConsumed()
        // Security: always require explicit user confirmation before importing an external BROWSABLE deep link.
        activeModal = ActiveModal.ConfirmDeeplinkImport(uri)
    }

    LaunchedEffect(tileAutoConnect) {
        if (!tileAutoConnect) return@LaunchedEffect
        onTileAutoConnectConsumed()
        val snap = runCatching { repository.ensureInitialized() }.getOrNull()
        if (snap != null && snap.nodes.isNotEmpty() && tunnelState.phase == TunnelPhase.DISCONNECTED) {
            startVpnWithPermissionCheck()
        }
    }

    var prevScanRunning by remember { mutableStateOf(false) }
    LaunchedEffect(snapshot?.scan?.running, snapshot?.scan?.phase, snapshot?.scan?.message) {
        val scan = snapshot?.scan ?: return@LaunchedEffect
        if (prevScanRunning && !scan.running && scan.phase in setOf("done", "stopped", "error")) {
            val msg = scan.message.ifBlank { "Проверка завершена" }
            showToast(msg, isError = (scan.phase == "error"))
        }
        prevScanRunning = scan.running
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, repository) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> repository.setUiVisible(true)
                Lifecycle.Event.ON_STOP -> repository.setUiVisible(false)
                else -> {}
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            repository.setUiVisible(false)
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    LaunchedEffect(lifecycleOwner, tunnelState.phase, activeTab) {
        if (tunnelState.phase != TunnelPhase.CONNECTED || activeTab != MainTab.CONNECT) {
            return@LaunchedEffect
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            delay(1_000L)
            while (isActive) {
                runCatching { repository.refreshSnapshot(refreshLive = true) }
                delay(25_000L)
            }
        }
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .background(AmbiColors.BgApp)
            .systemBarsPadding(),
        containerColor = AmbiColors.BgApp,
        snackbarHost = { },
        bottomBar = {
            Column {
                HorizontalDivider(thickness = 1.dp, color = AmbiColors.BorderSubtle)
                NavigationBar(
                    containerColor = AmbiColors.BgNav,
                    contentColor = AmbiColors.TextPrimary,
                    tonalElevation = 0.dp,
                ) {
                    for (tab in MainTab.entries) {
                        val selected = activeTab == tab
                        NavigationBarItem(
                            selected = selected,
                            onClick = { activeTab = tab },
                            icon = {
                                Icon(
                                    painter = painterResource(tab.iconRes),
                                    contentDescription = tab.title,
                                    modifier = Modifier.size(20.dp),
                                )
                            },
                            label = {
                                Text(
                                    text = tab.title,
                                    fontSize = 10.sp,
                                    lineHeight = 12.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    textAlign = TextAlign.Center,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = AmbiColors.TextPrimary,
                                selectedTextColor = AmbiColors.TextPrimary,
                                unselectedIconColor = AmbiColors.TextSecondary,
                                unselectedTextColor = AmbiColors.TextSecondary,
                                indicatorColor = AmbiColors.BgElevated,
                            ),
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                val upd = availableUpdate
                if (upd != null) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                        color = AmbiColors.BgSurface,
                        border = BorderStroke(1.dp, AmbiColors.BorderAccent),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "Доступно обновление v${upd.latestVersion}",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = AmbiColors.TextPrimary,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = { installAvailableUpdate() },
                                enabled = !updateInstalling,
                                shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = AmbiColors.AccentPrimary,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                            ) {
                                Text(
                                    text = if (updateInstalling) "Загрузка…" else "Обновить",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                    }
                }
                Box(modifier = Modifier.weight(1f).fillMaxSize()) {
            when (activeTab) {
                MainTab.CONNECT -> ConnectScreen(
                    snapshot = snapshot,
                    tunnelState = tunnelState,
                    appRulesDirty = appRulesDirty,
                    tunnelSettingsDirty = tunnelSettingsDirty,
                    initError = initError,
                    onToggleConnect = {
                        val busy = tunnelState.phase == TunnelPhase.CONNECTED ||
                            tunnelState.phase == TunnelPhase.CONNECTING
                        if (busy) {
                            scope.launch { repository.disconnectVpn() }
                        } else {
                            startVpnWithPermissionCheck()
                        }
                    },
                    onReconnect = {
                        scope.launch {
                            runCatching { repository.reconnectVpn() }
                                .onFailure { showToast(it.message ?: "Ошибка переподключения") }
                        }
                    },
                    onRoutePolicyChange = { policy ->
                        scope.launch {
                            runCatching { repository.setRoutePolicy(policy) }
                                .onFailure { showToast(it.message ?: "Не удалось сменить политику") }
                        }
                    },
                    onOpenPicker = { target ->
                        activeModal = ActiveModal.ServerPicker(target)
                    },
                    onOpenAppsTab = { activeTab = MainTab.APPS },
                    onOpenAddSubscription = {
                        openAddSubscriptionFromClipboard()
                    },
                    onRequestAllowInsecureTls = {
                        activeModal = ActiveModal.ConfirmAllowInsecureTls
                    },
                )

                MainTab.SERVERS -> ServersScreen(
                    snapshot = snapshot,
                    onOpenAddSubscription = {
                        openAddSubscriptionFromClipboard()
                    },
                    onOpenManualSubscription = {
                        subError = null
                        activeModal = ActiveModal.SubscriptionForm(editSub = null)
                    },
                    onOpenEditSubscription = { sub ->
                        subError = null
                        activeModal = ActiveModal.SubscriptionForm(editSub = sub)
                    },
                    onRefreshSubscription = { id ->
                        scope.launch {
                            runCatching { repository.refreshSubscription(id) }
                                .onSuccess { showToast("Подписка обновлена") }
                                .onFailure { showToast(it.message ?: "Ошибка обновления") }
                        }
                    },
                    onRefreshAllSubscriptions = {
                        scope.launch {
                            runCatching { repository.refreshAllSubscriptions() }
                                .onSuccess { showToast("Подписки обновлены") }
                                .onFailure { showToast(it.message ?: "Ошибка обновления подписок") }
                        }
                    },
                    onRequestDeleteSubscription = { sub ->
                        activeModal = ActiveModal.DeleteSubscription(sub)
                    },
                    onStartScan = { kind, nodeTag ->
                        scope.launch {
                            runCatching { repository.startScan(kind, nodeTag) }
                                .onFailure { showToast(it.message ?: "Не удалось запустить проверку") }
                        }
                    },
                    onStopScan = {
                        scope.launch { repository.stopScan() }
                    },
                    onSelectMainNode = { tag ->
                        scope.launch {
                            runCatching { repository.selectMainNode(tag) }
                                .onFailure { showToast(it.message ?: "Не удалось выбрать сервер") }
                        }
                    },
                    onSelectAiNode = { tag ->
                        scope.launch {
                            runCatching { repository.selectAiNode(tag) }
                                .onFailure { showToast(it.message ?: "Не удалось выбрать ИИ-сервер") }
                        }
                    },
                    onOpenNodeRole = { node ->
                        activeModal = ActiveModal.NodeRole(node)
                    },
                )

                MainTab.APPS -> AppsScreen(
                    snapshot = snapshot,
                    installedApps = installedApps,
                    appRulesDirty = appRulesDirty,
                    onRoutePolicyChange = { policy ->
                        scope.launch {
                            runCatching { repository.setRoutePolicy(policy) }
                                .onFailure { showToast(it.message ?: "Не удалось сменить политику") }
                        }
                    },
                    onOpenAppsPicker = {
                        ensureAppsLoaded()
                        activeModal = ActiveModal.AppsPicker
                    },
                    onUpdatePackages = { selected, excluded ->
                        scope.launch {
                            runCatching { repository.setAndroidPackages(selected, excluded) }
                                .onFailure { showToast(it.message ?: "Не удалось сохранить список") }
                        }
                    },
                    onReconnect = {
                        scope.launch {
                            runCatching { repository.reconnectVpn() }
                                .onFailure { showToast(it.message ?: "Ошибка переподключения") }
                        }
                    },
                    onAddDomainRule = { listName, domain ->
                        scope.launch {
                            runCatching { repository.addDomainRule(listName, domain) }
                                .onFailure { showToast(it.message ?: "Некорректный домен") }
                        }
                    },
                    onRemoveDomainRule = { listName, domain ->
                        scope.launch {
                            runCatching { repository.removeDomainRule(listName, domain) }
                                .onFailure { showToast(it.message ?: "Не удалось удалить правило") }
                        }
                    },
                    onRequestResetDomains = { activeModal = ActiveModal.ResetDomains },
                    onApplyPresetMessage = { msg -> showToast(msg) },
                )

                MainTab.SETTINGS -> SettingsScreen(
                    snapshot = snapshot,
                    autoConnectOnLaunch = autoConnectOnLaunch,
                    tunnelSettingsDirty = tunnelSettingsDirty,
                    geoUpdating = geoUpdating,
                    diagnostics = diagnostics,
                    availableUpdate = availableUpdate,
                    updateChecking = updateChecking,
                    updateInstalling = updateInstalling,
                    onSaveDirectDns = { dns ->
                        scope.launch {
                            runCatching { repository.updateSettings(directDns = dns) }
                                .onSuccess { showToast("Прямой DNS обновлён") }
                                .onFailure { showToast(it.message ?: "Некорректный DNS") }
                        }
                    },
                    onSaveHwid = { hwid ->
                        val dns = snapshot?.directDns ?: "77.88.8.8"
                        scope.launch {
                            runCatching { repository.updateSettings(directDns = dns, deviceHwid = hwid) }
                                .onSuccess { showToast("HWID сохранён") }
                                .onFailure { showToast(it.message ?: "Некорректный HWID") }
                        }
                    },
                    onRegenLocalProxy = {
                        scope.launch {
                            runCatching { repository.regenLocalProxy() }
                                .onSuccess { updated ->
                                    showToast(
                                        if (updated.localProxyDirty) {
                                            "Новые логин и пароль сохранены — переподключите VPN"
                                        } else {
                                            "Новые логин и пароль сгенерированы"
                                        },
                                    )
                                }
                                .onFailure { showToast(it.message ?: "Не удалось обновить прокси") }
                        }
                    },
                    onReconnectTunnel = {
                        scope.launch {
                            runCatching { repository.reconnectVpn() }
                                .onFailure { showToast(it.message ?: "Ошибка переподключения") }
                        }
                    },
                    onSetAutoConnect = { enabled ->
                        repository.setAutoConnectOnLaunch(enabled)
                    },
                    onSetAutoUpdateSubs = { enabled ->
                        val dns = snapshot?.directDns ?: "77.88.8.8"
                        scope.launch {
                            runCatching {
                                repository.updateSettings(directDns = dns, autoUpdateSubscriptions = enabled)
                            }
                        }
                    },
                    onSetSubIntervalHours = { hours ->
                        val dns = snapshot?.directDns ?: "77.88.8.8"
                        scope.launch {
                            runCatching {
                                repository.updateSettings(directDns = dns, subUpdateIntervalHours = hours)
                            }
                        }
                    },
                    onRequestAllowInsecureTls = { wantEnable ->
                        if (wantEnable) {
                            activeModal = ActiveModal.ConfirmAllowInsecureTls
                        } else {
                            val dns = snapshot?.directDns ?: "77.88.8.8"
                            scope.launch {
                                runCatching {
                                    repository.updateSettings(directDns = dns, allowInsecureTls = false)
                                }.onSuccess {
                                    showToast("Проверка TLS-сертификатов включена")
                                }.onFailure { showToast(it.message ?: "Ошибка сохранения") }
                            }
                        }
                    },
                    onSetForceTlsFragment = { enabled ->
                        val dns = snapshot?.directDns ?: "77.88.8.8"
                        scope.launch {
                            runCatching {
                                repository.updateSettings(directDns = dns, forceTlsFragment = enabled)
                            }.onSuccess {
                                showToast(
                                    if (enabled) "Фрагментация ClientHello включена (переподключите VPN)"
                                    else "Фрагментация ClientHello отключена",
                                )
                            }.onFailure { showToast(it.message ?: "Ошибка сохранения") }
                        }
                    },
                    onSetTunMtu = { mtu ->
                        val dns = snapshot?.directDns ?: "77.88.8.8"
                        scope.launch {
                            runCatching {
                                repository.updateSettings(directDns = dns, tunMtu = mtu ?: 0)
                            }.onSuccess {
                                showToast(
                                    if (mtu == null) "TUN MTU: Авто (1280) — применится после переподключения"
                                    else "TUN MTU: $mtu — применится после переподключения",
                                )
                            }.onFailure { showToast(it.message ?: "Ошибка сохранения") }
                        }
                    },
                    onUpdateGeoRules = {
                        if (!geoUpdating) {
                            geoUpdating = true
                            scope.launch {
                                runCatching { repository.updateGeoRules() }
                                    .onSuccess { res ->
                                        showToast("Базы РФ обновлены (${res.via})")
                                    }
                                    .onFailure { showToast(it.message ?: "Ошибка обновления баз РФ") }
                                geoUpdating = false
                            }
                        }
                    },
                    onOpenExportBackup = { activeModal = ActiveModal.ExportBackup },
                    onTriggerImportBackup = {
                        importDocumentLauncher.launch(arrayOf("application/json", "*/*"))
                    },
                    onRequestResetSettings = { activeModal = ActiveModal.ResetSettings },
                    onRefreshDiagnostics = {
                        scope.launch {
                            diagnostics = runCatching { repository.readDiagnostics(140) }.getOrNull()
                        }
                    },
                    onOpenLicenses = { activeModal = ActiveModal.Licenses },
                    onCheckForUpdate = { checkForUpdates(manual = true) },
                    onInstallUpdate = { installAvailableUpdate() },
                    onToastMessage = { msg -> showToast(msg) },
                )
            }
                }
            }
            AnimatedVisibility(
                visible = toastMessage != null,
                enter = fadeIn(tween(150)) + slideInVertically(tween(150)) { -it / 2 },
                exit = fadeOut(tween(150)) + slideOutVertically(tween(150)) { -it / 2 },
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 12.dp, start = 16.dp, end = 16.dp)
                    .zIndex(20f),
            ) {
                val msg = toastMessage ?: ""
                Surface(
                    modifier = Modifier
                        .widthIn(max = 380.dp)
                        .clickable {
                            toastTimerJob?.cancel()
                            toastMessage = null
                        },
                    shape = RoundedCornerShape(AmbiDimens.RadiusSegment),
                    color = AmbiColors.BgToast,
                    border = BorderStroke(
                        1.dp,
                        if (toastIsError) AmbiColors.ToastErrorBorder else AmbiColors.BorderToast,
                    ),
                    shadowElevation = 8.dp,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AmbiToastIcon(isError = toastIsError)
                        Text(
                            text = msg,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            lineHeight = 17.sp,
                            color = AmbiColors.TextPrimary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }

    // Active modal dispatcher
    val snap = snapshot
    when (val modal = activeModal) {
        is ActiveModal.ServerPicker -> if (snap != null) {
            ServerPickerDialog(
                snapshot = snap,
                initialTarget = modal.target,
                onSelect = { pickedTarget, tag ->
                    activeModal = null
                    scope.launch {
                        val res = runCatching {
                            if (pickedTarget == PickerTarget.AI) {
                                repository.selectAiNode(tag)
                            } else {
                                repository.selectMainNode(tag)
                            }
                        }
                        res.onFailure { showToast(it.message ?: "Не удалось выбрать сервер") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.SubscriptionForm -> {
            SubscriptionFormDialog(
                editSub = modal.editSub,
                prefillSourceType = modal.prefillSourceType,
                prefillUrlOrRaw = modal.prefillUrlOrRaw,
                prefillUaProfile = modal.prefillUaProfile,
                isSaving = subSaving,
                errorMessage = subError,
                onSaveNew = { name, sourceType, urlOrRaw, uaProfile, customUa, forceReserve ->
                    subSaving = true
                    subError = null
                    scope.launch {
                        runCatching {
                            repository.addSubscription(
                                name = name,
                                sourceType = sourceType,
                                urlOrRaw = urlOrRaw,
                                uaProfile = uaProfile,
                                customUa = customUa,
                                forceReserve = forceReserve,
                                allowHttp = false,
                            )
                        }.onSuccess {
                            subSaving = false
                            activeModal = null
                            showToast("Подписка добавлена")
                        }.onFailure { err ->
                            subSaving = false
                            val msg = err.message.orEmpty()
                            if (msg.startsWith("HTTP_CONFIRM_REQUIRED:")) {
                                val warn = msg.removePrefix("HTTP_CONFIRM_REQUIRED:").trim()
                                activeModal = ActiveModal.ConfirmInsecureHttpSub(
                                    warningText = warn,
                                    onConfirmAllowHttp = {
                                        scope.launch {
                                            runCatching {
                                                repository.addSubscription(
                                                    name = name,
                                                    sourceType = sourceType,
                                                    urlOrRaw = urlOrRaw,
                                                    uaProfile = uaProfile,
                                                    customUa = customUa,
                                                    forceReserve = forceReserve,
                                                    allowHttp = true,
                                                )
                                            }.onSuccess {
                                                showToast("Подписка добавлена")
                                            }.onFailure { err2 ->
                                                showToast(err2.message ?: "Ошибка добавления подписки")
                                            }
                                        }
                                    },
                                )
                            } else {
                                subError = msg.ifBlank { "Ошибка добавления подписки" }
                            }
                        }
                    }
                },
                onSaveEdit = { id, name, uaProfile, customUa, priorityMode ->
                    subSaving = true
                    subError = null
                    scope.launch {
                        runCatching {
                            repository.updateSubscriptionMeta(id, name, uaProfile, customUa, priorityMode)
                        }.onSuccess {
                            subSaving = false
                            activeModal = null
                            showToast("Настройки подписки обновлены")
                        }.onFailure { err ->
                            subSaving = false
                            subError = err.message ?: "Ошибка сохранения подписки"
                        }
                    }
                },
                onDismiss = {
                    if (!subSaving) activeModal = null
                },
            )
        }

        is ActiveModal.NodeRole -> {
            NodeRoleDialog(
                node = modal.node,
                onSelectRole = { role ->
                    activeModal = null
                    scope.launch {
                        runCatching { repository.setNodeRole(modal.node.key, role) }
                            .onFailure { showToast(it.message ?: "Не удалось изменить роль") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.AppsPicker -> if (snap != null) {
            val isVarA = snap.routePolicy == RoutePolicies.VARIANT_A
            val initialSet = if (isVarA) {
                snap.androidSelectedPackages.toSet()
            } else {
                snap.androidExcludedPackages.toSet()
            }
            InstalledAppsPickerDialog(
                allApps = installedApps,
                isLoading = appsLoading,
                initialSelected = initialSet,
                routePolicy = snap.routePolicy,
                onSave = { chosen ->
                    activeModal = null
                    val sorted = chosen.sorted()
                    val (sel, exc) = if (isVarA) {
                        sorted to snap.androidExcludedPackages
                    } else {
                        snap.androidSelectedPackages to sorted
                    }
                    scope.launch {
                        runCatching { repository.setAndroidPackages(sel, exc) }
                            .onFailure { showToast(it.message ?: "Ошибка сохранения списка") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ExportBackup -> {
            ExportBackupDialog(
                onConfirmExport = { includeSubs ->
                    activeModal = null
                    scope.launch {
                        runCatching { repository.exportBackup(includeSubs) }
                            .onSuccess { res ->
                                repository.pendingBackupExportJson = res.backupJson
                                val stamp = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
                                exportDocumentLauncher.launch("ambi-backup-$stamp.json")
                            }
                            .onFailure { showToast(it.message ?: "Ошибка подготовки копии") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.DeleteSubscription -> {
            ConfirmActionDialog(
                title = "Удалить подписку?",
                message = "Подписка «${modal.sub.name}» и её серверы будут удалены с устройства.",
                confirmLabel = "Удалить",
                isDanger = true,
                onConfirm = {
                    activeModal = null
                    scope.launch {
                        runCatching { repository.deleteSubscription(modal.sub.id) }
                            .onSuccess { showToast("Подписка удалена") }
                            .onFailure { showToast(it.message ?: "Не удалось удалить") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ResetDomains -> {
            ConfirmActionDialog(
                title = "Сбросить домены?",
                message = "Списки пользовательских доменов (ИИ, Основной, Прямой, Блок) будут восстановлены к значениям по умолчанию.",
                confirmLabel = "Сбросить",
                isDanger = true,
                onConfirm = {
                    activeModal = null
                    scope.launch {
                        runCatching { repository.resetDomainRules() }
                            .onSuccess { showToast("Списки доменов сброшены") }
                            .onFailure { showToast(it.message ?: "Ошибка сброса") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ResetSettings -> {
            ConfirmActionDialog(
                title = "Сбросить настройки?",
                message = "Будут сброшены стек TUN, прямой DNS, политика приложений, домены и автоподключение. Подписки сохранятся.",
                confirmLabel = "Сбросить",
                isDanger = true,
                onConfirm = {
                    activeModal = null
                    scope.launch {
                        runCatching { repository.resetSettingsToDefaults() }
                            .onSuccess { showToast("Настройки сброшены") }
                            .onFailure { showToast(it.message ?: "Ошибка сброса настроек") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ConfirmAllowInsecureTls -> {
            ConfirmActionDialog(
                title = "Отключить проверку TLS-сертификата?",
                message = "Некоторые серверы в подписке требуют allowInsecure=1. Включение этой опции позволяет подключаться к серверам с самоподписанным или несовпадающим сертификатом, что снижает защиту от подмены трафика (MITM). Применяется после переподключения.",
                confirmLabel = "Разрешить allowInsecure",
                isDanger = true,
                onConfirm = {
                    activeModal = null
                    val dns = snapshot?.directDns ?: "77.88.8.8"
                    scope.launch {
                        runCatching {
                            repository.updateSettings(directDns = dns, allowInsecureTls = true)
                        }.onSuccess {
                            showToast("Небезопасный TLS разрешён (переподключите VPN)")
                        }.onFailure { showToast(it.message ?: "Ошибка сохранения") }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ConfirmDeeplinkImport -> {
            val preview = modal.rawUri.take(120) + if (modal.rawUri.length > 120) "…" else ""
            ConfirmActionDialog(
                title = "Импортировать подписку по ссылке?",
                message = "Внешнее приложение передало ссылку для добавления в Ambi:\n$preview",
                confirmLabel = "Импортировать",
                isDanger = false,
                onConfirm = {
                    val uri = modal.rawUri
                    activeModal = null
                    scope.launch {
                        runCatching { repository.importDeeplink(uri, allowHttp = false) }
                            .onSuccess {
                                activeTab = MainTab.SERVERS
                                showToast("Подписка импортирована")
                            }
                            .onFailure { err ->
                                val msg = err.message.orEmpty()
                                if (msg.startsWith("HTTP_CONFIRM_REQUIRED:")) {
                                    val warn = msg.removePrefix("HTTP_CONFIRM_REQUIRED:").trim()
                                    activeModal = ActiveModal.ConfirmInsecureHttpSub(
                                        warningText = warn,
                                        onConfirmAllowHttp = {
                                            scope.launch {
                                                runCatching { repository.importDeeplink(uri, allowHttp = true) }
                                                    .onSuccess {
                                                        activeTab = MainTab.SERVERS
                                                        showToast("Подписка импортирована")
                                                    }
                                                    .onFailure { err2 ->
                                                        showToast(err2.message ?: "Не удалось импортировать ссылку")
                                                    }
                                            }
                                        },
                                    )
                                } else {
                                    showToast(msg.ifBlank { "Не удалось импортировать ссылку" })
                                }
                            }
                    }
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.ConfirmInsecureHttpSub -> {
            ConfirmActionDialog(
                title = "Незашифрованное HTTP-соединение",
                message = modal.warningText,
                confirmLabel = "Всё равно добавить",
                isDanger = true,
                onConfirm = {
                    val cb = modal.onConfirmAllowHttp
                    activeModal = null
                    cb()
                },
                onDismiss = { activeModal = null },
            )
        }

        is ActiveModal.Licenses -> {
            LicensesDialog(onDismiss = { activeModal = null })
        }

        null -> Unit
    }
}

@Composable
private fun AmbiToastIcon(isError: Boolean) {
    Canvas(modifier = Modifier.size(18.dp)) {
        val w = size.width
        val h = size.height
        drawCircle(color = if (isError) AmbiColors.ToastErrIcon else AmbiColors.ToastInfoIcon)
        val stroke = w * 0.115f
        val iconFg = AmbiColors.OnFilled
        if (isError) {
            drawLine(
                color = iconFg,
                start = Offset(w * 0.5f, h * 0.27f),
                end = Offset(w * 0.5f, h * 0.57f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
            drawCircle(
                color = iconFg,
                radius = w * 0.068f,
                center = Offset(w * 0.5f, h * 0.72f),
            )
        } else {
            drawCircle(
                color = iconFg,
                radius = w * 0.068f,
                center = Offset(w * 0.5f, h * 0.28f),
            )
            drawLine(
                color = iconFg,
                start = Offset(w * 0.5f, h * 0.44f),
                end = Offset(w * 0.5f, h * 0.72f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
        }
    }
}

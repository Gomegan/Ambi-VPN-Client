package com.ambi.vpn.ui.screens

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.clickable
import com.ambi.vpn.R
import com.ambi.vpn.core.AppIconCache
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.RoutePolicies
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.core.TunnelPhase
import com.ambi.vpn.core.TunnelRuntimeState
import com.ambi.vpn.ui.modals.PickerTarget
import com.ambi.vpn.ui.theme.AmbiBadge
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiLinkButton
import com.ambi.vpn.ui.theme.AmbiMascotCanvas
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.BadgeTone
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.MascotState
import com.ambi.vpn.ui.theme.ambiMono
import com.ambi.vpn.ui.theme.formatSpeed
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

@Composable
fun ConnectScreen(
    snapshot: AppSnapshot?,
    tunnelState: TunnelRuntimeState,
    appRulesDirty: Boolean,
    tunnelSettingsDirty: Boolean = false,
    initError: String?,
    onToggleConnect: () -> Unit,
    onReconnect: () -> Unit,
    onRoutePolicyChange: (String) -> Unit,
    onOpenPicker: (PickerTarget) -> Unit,
    onOpenAppsTab: () -> Unit,
    onOpenAddSubscription: () -> Unit,
    onRequestAllowInsecureTls: () -> Unit,
) {
    val phase = tunnelState.phase
    val activeScenario = if (phase == TunnelPhase.CONNECTED) {
        tunnelState.activeScenario
    } else {
        snapshot?.activeScenario ?: tunnelState.activeScenario
    }
    val mascotState = when {
        phase == TunnelPhase.CONNECTED && activeScenario == TrafficScenarios.BYPASS -> MascotState.BYPASS
        phase == TunnelPhase.CONNECTED -> MascotState.NORMAL
        else -> MascotState.OFF
    }

    val statusHeadline = when (phase) {
        TunnelPhase.CONNECTED -> "Подключено"
        TunnelPhase.CONNECTING -> "Подключение…"
        TunnelPhase.SCAN_ONLY -> "Проверка серверов…"
        TunnelPhase.STOPPING -> "Отключение…"
        TunnelPhase.ERROR -> "Ошибка запуска"
        TunnelPhase.DISCONNECTED -> "Отключено"
    }

    val isConnectedOrBusy = phase == TunnelPhase.CONNECTED || phase == TunnelPhase.CONNECTING

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (!initError.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                color = AmbiColors.DangerBg,
                border = BorderStroke(1.dp, AmbiColors.DangerBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "Ошибка ядра: $initError",
                    color = AmbiColors.DangerText,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        // Hero block: animated mascot while connected + status heading + CTA
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 2.dp, bottom = 0.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            AmbiMascotCanvas(
                state = mascotState,
                width = 116.dp,
                height = 116.dp,
                sway = (phase == TunnelPhase.CONNECTED),
            )

            Text(
                text = statusHeadline,
                fontSize = 28.sp,
                lineHeight = 32.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.56).sp,
                color = AmbiColors.TextPrimary,
            )

            if (phase == TunnelPhase.CONNECTED &&
                activeScenario == TrafficScenarios.BYPASS &&
                !tunnelState.bypassReason.isNullOrBlank()
            ) {
                AmbiBadge(
                    text = if (tunnelState.bypassReason == "whitelist") {
                        "Белые списки · Автообход"
                    } else {
                        "Автообход активен"
                    },
                    tone = BadgeTone.WARN,
                )
            }

            if (phase == TunnelPhase.CONNECTED) {
                Text(
                    text = "↓ ${formatSpeed(tunnelState.downBps)}   ↑ ${formatSpeed(tunnelState.upBps)}",
                    style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                    color = AmbiColors.TextMuted,
                )
            } else if (!tunnelState.lastError.isNullOrBlank()) {
                Text(
                    text = tunnelState.lastError,
                    fontSize = 12.sp,
                    color = AmbiColors.DangerText,
                    textAlign = TextAlign.Center,
                )
            }

            Spacer(Modifier.height(2.dp))

            Button(
                onClick = onToggleConnect,
                enabled = snapshot != null && phase != TunnelPhase.STOPPING && phase != TunnelPhase.SCAN_ONLY,
                shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isConnectedOrBusy) AmbiColors.Danger else AmbiColors.AccentConnect,
                    contentColor = AmbiColors.OnFilled,
                ),
                modifier = Modifier
                    .widthIn(min = AmbiDimens.CtaMinWidth, max = 250.dp)
                    .fillMaxWidth(0.66f)
                    .height(AmbiDimens.CtaHeight),
            ) {
                Text(
                    text = when (phase) {
                        TunnelPhase.CONNECTED -> "Отключить"
                        TunnelPhase.CONNECTING -> "Отмена"
                        TunnelPhase.STOPPING -> "Отключение…"
                        else -> "Подключить"
                    },
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }

        if (snapshot != null) {
            val mainSelTag = if (activeScenario == TrafficScenarios.BYPASS) {
                snapshot.selectedBypassTag
            } else {
                snapshot.selectedMainTag
            }
            val mainNode: NodePublicView? = findValidNode(snapshot, mainSelTag, activeScenario)
                ?: findValidNode(snapshot, snapshot.resolvedEuNow, activeScenario)

            val hasStaleScanCache = snapshot.nodes.any { n ->
                n.role != NodeRoles.DIRECT &&
                    !n.isReserve &&
                    nodeScanMetrics(snapshot, n)?.let { m ->
                        m.phase2Mbps != null && m.measuredViaBridge != n.needsXrayBridge
                    } == true
            }
            val mainLabel = if (activeScenario == TrafficScenarios.BYPASS) "Обход" else "Основной трафик"
            val mainName = mainNode?.displayName
                ?: if (activeScenario == TrafficScenarios.BYPASS) "Автообход (LTE)" else "Автовыбор"
            val mainMetricsText = if (mainNode != null) {
                buildPingSpeedLabel(snapshot, mainNode) ?: mainNode.protocol.uppercase()
            } else if (hasStaleScanCache) {
                "нужен замер"
            } else {
                "по пингу и скорости"
            }

            val aiNode: NodePublicView? = findValidNode(snapshot, snapshot.selectedAiTag, activeScenario)
                ?: findValidNode(snapshot, snapshot.resolvedAiNow, activeScenario)
                ?: findValidNode(snapshot, snapshot.autoAiTag, activeScenario)
                ?: snapshot.nodes.firstOrNull { n ->
                    isGeminiOk(nodeScanMetrics(snapshot, n)) &&
                        !n.isReserve &&
                        (activeScenario == TrafficScenarios.BYPASS || n.role != NodeRoles.BYPASS)
                }
            val aiName = aiNode?.displayName ?: "Автовыбор ИИ"
            val aiDelayMs = snapshot.aiDelayMs
            val aiMetricsText = if (phase == TunnelPhase.CONNECTED && aiDelayMs != null && aiDelayMs > 900L) {
                "$aiDelayMs мс · медленно"
            } else if (aiNode != null) {
                buildPingSpeedLabel(snapshot, aiNode) ?: "ИИ · ${aiNode.countryCode}"
            } else {
                "Gemini, ChatGPT"
            }

            // Two route rows inside one borderless surface list
            AmbiPanelList {
                RouteSelectionRow(
                    routeLabel = mainLabel,
                    serverName = mainName,
                    metricsText = mainMetricsText,
                    hasNumericMetrics = mainNode != null && buildPingSpeedLabel(snapshot, mainNode) != null,
                    countryCode = mainNode?.countryCode.orEmpty(),
                    isAi = false,
                    onClick = { onOpenPicker(PickerTarget.MAIN) },
                )
                AmbiPanelDivider()
                RouteSelectionRow(
                    routeLabel = "ИИ-сервисы",
                    serverName = aiName,
                    metricsText = aiMetricsText,
                    hasNumericMetrics = aiNode != null && buildPingSpeedLabel(snapshot, aiNode) != null,
                    countryCode = aiNode?.countryCode.orEmpty(),
                    isAi = true,
                    onClick = { onOpenPicker(PickerTarget.AI) },
                )
            }

            // Mode segmented control directly above "Как пойдёт трафик" card
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AmbiSegmentedControl(
                    items = listOf(
                        RoutePolicies.VARIANT_A to "Только выбранные",
                        RoutePolicies.VARIANT_B to "Все, кроме исключений",
                    ),
                    selected = snapshot.routePolicy,
                    onSelect = onRoutePolicyChange,
                    primaryAccent = true,
                )

                TrafficSummaryCard(
                    snapshot = snapshot,
                    onOpenAllRules = onOpenAppsTab,
                )
            }

            if (snapshot.subscriptions.isEmpty()) {
                AmbiCard {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = "Добавьте подписку, чтобы подключиться к серверам",
                            color = AmbiColors.TextSecondary,
                            fontSize = 13.5.sp,
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "Добавить",
                            onClick = onOpenAddSubscription,
                            kind = AmbiButtonKind.PRIMARY,
                            compact = true,
                        )
                    }
                }
            }

            if (hasStaleScanCache && !snapshot.scan.running) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Старые замеры скорости не учитываются — запустите «Пинг и скорость» во вкладке «Серверы и подписки».",
                        color = AmbiColors.AmberText,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    )
                }
            }

            if (snapshot.routePolicy == RoutePolicies.VARIANT_A && snapshot.androidSelectedPackages.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "В режиме «Только выбранные» не выбрано ни одного приложения.",
                            color = AmbiColors.AmberText,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "Выбрать",
                            onClick = onOpenAppsTab,
                            compact = true,
                        )
                    }
                }
            } else if (appRulesDirty || tunnelSettingsDirty) {
                val dirtyMsg = when {
                    appRulesDirty && tunnelSettingsDirty -> "Настройки туннеля и список приложений изменены — переподключитесь для применения."
                    tunnelSettingsDirty -> "Параметры туннеля изменены — переподключитесь для применения."
                    else -> "Список приложений изменён — переподключитесь для применения."
                }
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = dirtyMsg,
                            color = AmbiColors.AmberText,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "Переподключить",
                            onClick = onReconnect,
                            compact = true,
                        )
                    }
                }
            }

            if (snapshot.hasInsecureNodes && !snapshot.allowInsecureTls) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "Некоторые серверы в подписке требуют отключить проверку TLS-сертификата. По умолчанию это запрещено.",
                            color = AmbiColors.AmberText,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "Разрешить…",
                            onClick = onRequestAllowInsecureTls,
                            compact = true,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RouteSelectionRow(
    routeLabel: String,
    serverName: String,
    metricsText: String,
    hasNumericMetrics: Boolean,
    countryCode: String,
    isAi: Boolean,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = AmbiDimens.RowMinHeight)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        CountryCodeFlag(countryCode = countryCode, isAi = isAi, size = 22.dp)
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = routeLabel,
                fontSize = 11.5.sp,
                color = AmbiColors.TextMuted,
                maxLines = 1,
            )
            Text(
                text = serverName,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = AmbiColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Text(
            text = metricsText,
            style = if (hasNumericMetrics) TextStyle(fontSize = 12.sp).ambiMono() else TextStyle(fontSize = 12.sp),
            color = AmbiColors.TextMuted,
            maxLines = 1,
        )
        Icon(
            painter = painterResource(R.drawable.ic_chevron_right),
            contentDescription = null,
            tint = AmbiColors.TextPrimary,
            modifier = Modifier.size(14.dp),
        )
    }
}

@Composable
private fun TrafficSummaryCard(
    snapshot: AppSnapshot,
    onOpenAllRules: () -> Unit,
) {
    val context = LocalContext.current
    val isVariantA = snapshot.routePolicy == RoutePolicies.VARIANT_A
    val activePkgs = if (isVariantA) snapshot.androidSelectedPackages else snapshot.androidExcludedPackages
    val tunSites = snapshot.domainRules.eu.size + snapshot.domainRules.us.size
    val directSites = snapshot.domainRules.direct.size

    var appNames by remember(activePkgs) {
        mutableStateOf(activePkgs.take(2).map { it.substringAfterLast('.') })
    }
    LaunchedEffect(activePkgs) {
        val sample = activePkgs.take(2)
        if (sample.isNotEmpty()) {
            appNames = withContext(Dispatchers.IO) {
                sample.map { resolveAppLabelSafe(context, it) }
            }
        }
    }

    AmbiCard {
        Column(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Как пойдёт трафик",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = AmbiColors.TextPrimary,
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Column(
                    modifier = Modifier.weight(1.1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Через туннель",
                        fontSize = 11.5.sp,
                        color = AmbiColors.TextMuted,
                    )
                    if (isVariantA) {
                        SummaryPackageBlock(
                            packages = activePkgs,
                            previewNames = appNames,
                            emptyTitle = if (tunSites > 0) "Выбранные сайты" else "Ничего не выбрано",
                            emptySub = if (tunSites > 0) "$tunSites сайтов" else "выберите приложения",
                            extraSuffix = if (tunSites > 0) "$tunSites сайтов" else null,
                        )
                    } else {
                        Text(
                            text = "Всё остальное",
                            fontSize = 12.5.sp,
                            color = AmbiColors.TextPrimary,
                        )
                        Text(
                            text = "кроме исключений",
                            fontSize = 12.sp,
                            color = AmbiColors.TextMuted,
                        )
                    }
                }

                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(AmbiColors.BorderSubtle),
                )

                Column(
                    modifier = Modifier.weight(0.95f),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = if (isVariantA) "Напрямую" else "Напрямую (исключения)",
                        fontSize = 11.5.sp,
                        color = AmbiColors.TextMuted,
                    )
                    if (isVariantA) {
                        Text(
                            text = "Всё остальное",
                            fontSize = 12.5.sp,
                            color = AmbiColors.TextPrimary,
                        )
                        Text(
                            text = if (directSites > 0) "и $directSites сайтов РФ" else "и сайты РФ",
                            fontSize = 12.sp,
                            color = AmbiColors.TextMuted,
                        )
                    } else {
                        SummaryPackageBlock(
                            packages = activePkgs,
                            previewNames = appNames,
                            emptyTitle = "Системные",
                            emptySub = if (directSites > 0) "и $directSites сайтов РФ" else "и сайты РФ",
                            extraSuffix = if (directSites > 0) "$directSites сайтов РФ" else null,
                        )
                    }
                }
            }

            AmbiPanelDivider()

            AmbiLinkButton(
                text = "Все правила",
                onClick = onOpenAllRules,
            )
        }
    }
}

@Composable
private fun SummaryPackageBlock(
    packages: List<String>,
    previewNames: List<String>,
    emptyTitle: String,
    emptySub: String,
    extraSuffix: String?,
) {
    if (packages.isEmpty()) {
        Text(text = emptyTitle, fontSize = 12.5.sp, color = AmbiColors.TextPrimary)
        Text(text = emptySub, fontSize = 12.sp, color = AmbiColors.TextMuted)
        return
    }

    val context = LocalContext.current
    Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        for (pkg in packages.take(3)) {
            var bmp by remember(pkg) { mutableStateOf<ImageBitmap?>(AppIconCache.getCached(pkg)) }
            LaunchedEffect(pkg) {
                if (bmp == null) {
                    bmp = AppIconCache.loadIcon(context, pkg)
                }
            }
            val loaded = bmp
            if (loaded != null) {
                Image(bitmap = loaded, contentDescription = null, modifier = Modifier.size(18.dp))
            } else {
                Icon(
                    painter = painterResource(R.drawable.ic_app_default),
                    contentDescription = null,
                    tint = AmbiColors.TextSecondary,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }

    val rest = (packages.size - 2).coerceAtLeast(0)
    val subParts = buildList {
        if (rest > 0) add("и ещё $rest")
        if (!extraSuffix.isNullOrBlank()) add(extraSuffix)
    }
    Column {
        Text(
            text = previewNames.joinToString(", "),
            fontSize = 12.5.sp,
            color = AmbiColors.TextPrimary,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        if (subParts.isNotEmpty()) {
            Text(
                text = subParts.joinToString(" · "),
                fontSize = 12.sp,
                color = AmbiColors.TextMuted,
            )
        }
    }
}

private fun resolveAppLabelSafe(context: Context, packageName: String): String {
    return runCatching {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(packageName, 0)
        }
        context.packageManager.getApplicationLabel(info).toString().trim()
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: packageName.substringAfterLast('.')
}

private fun findValidNode(
    snap: AppSnapshot,
    tag: String?,
    scenario: String,
): NodePublicView? {
    if (tag.isNullOrBlank()) return null
    return snap.nodes.firstOrNull { n ->
        n.tag == tag && (scenario == TrafficScenarios.BYPASS || n.role != NodeRoles.BYPASS)
    }
}

private fun buildPingSpeedLabel(snap: AppSnapshot, node: NodePublicView): String? {
    val m = nodeScanMetrics(snap, node) ?: return null
    val ping = m.ttfbMs
    val speed = m.phase2Mbps
    return when {
        ping != null && speed != null -> "$ping мс · ${String.format(Locale.US, "%.1f", speed)}"
        ping != null -> "$ping мс"
        speed != null -> "${String.format(Locale.US, "%.1f", speed)} Мбит/с"
        else -> null
    }
}

package com.ambi.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R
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
import com.ambi.vpn.ui.theme.AmbiMascotCanvas
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.BadgeTone
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.MascotState
import com.ambi.vpn.ui.theme.formatSpeed
import com.ambi.vpn.ui.theme.geminiBadgeLabel
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics
import java.util.Locale

@Composable
fun ConnectScreen(
    snapshot: AppSnapshot?,
    tunnelState: TunnelRuntimeState,
    appRulesDirty: Boolean,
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

    val routePolicy = snapshot?.routePolicy ?: RoutePolicies.VARIANT_B
    val policySubtitle = if (routePolicy == RoutePolicies.VARIANT_A) {
        "Только выбранные приложения"
    } else {
        "Все приложения"
    }

    val isConnectedOrBusy = phase == TunnelPhase.CONNECTED || phase == TunnelPhase.CONNECTING

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!initError.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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

        // Frameless hero matching Windows .hero
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 12.dp, bottom = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AmbiMascotCanvas(state = mascotState)

            Text(
                text = statusHeadline,
                fontSize = 21.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.2).sp,
                color = AmbiColors.TextPrimary,
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = policySubtitle,
                    fontSize = 13.sp,
                    color = AmbiColors.TextSecondary,
                )
                if (phase == TunnelPhase.CONNECTED && activeScenario == TrafficScenarios.BYPASS) {
                    AmbiBadge(text = "Автообход активен", tone = BadgeTone.WARN)
                }
            }

            if (phase == TunnelPhase.CONNECTED) {
                Text(
                    text = "↓ ${formatSpeed(tunnelState.downBps)}   ↑ ${formatSpeed(tunnelState.upBps)}",
                    style = TextStyle(
                        fontSize = 13.sp,
                        fontFamily = FontFamily.SansSerif,
                        fontFeatureSettings = "tnum, zero 0",
                    ),
                    color = AmbiColors.OkText,
                )
            } else if (!tunnelState.lastError.isNullOrBlank()) {
                Text(
                    text = tunnelState.lastError,
                    fontSize = 12.5.sp,
                    color = AmbiColors.DangerText,
                )
            }

            Spacer(Modifier.height(4.dp))

            Button(
                onClick = onToggleConnect,
                enabled = snapshot != null && phase != TunnelPhase.STOPPING && phase != TunnelPhase.SCAN_ONLY,
                shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                border = BorderStroke(
                    1.dp,
                    if (isConnectedOrBusy) AmbiColors.BorderDangerBtn else AmbiColors.BorderConnectBtn,
                ),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isConnectedOrBusy) AmbiColors.Danger else AmbiColors.AccentConnect,
                    contentColor = Color.White,
                ),
                modifier = Modifier
                    .widthIn(min = 220.dp, max = 280.dp)
                    .fillMaxWidth(0.7f)
                    .height(44.dp),
            ) {
                Text(
                    text = when (phase) {
                        TunnelPhase.CONNECTED -> "Отключить"
                        TunnelPhase.CONNECTING -> "Отмена"
                        TunnelPhase.STOPPING -> "Отключение…"
                        else -> "Подключить"
                    },
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            if (snapshot != null) {
                Spacer(Modifier.height(4.dp))
                val selectedCount = snapshot.androidSelectedPackages.size
                val excludedCount = snapshot.androidExcludedPackages.size
                AmbiSegmentedControl(
                    items = listOf(
                        RoutePolicies.VARIANT_A to "Только выбранные ($selectedCount)",
                        RoutePolicies.VARIANT_B to "Все, кроме ($excludedCount)",
                    ),
                    selected = snapshot.routePolicy,
                    onSelect = onRoutePolicyChange,
                    modifier = Modifier.widthIn(max = 360.dp),
                )
            }
        }

        if (snapshot != null) {
            // Main / Bypass Route card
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
            val mainTitle = if (activeScenario == TrafficScenarios.BYPASS) "Маршрут обхода" else "Основной маршрут"
            val mainName = mainNode?.displayName
                ?: if (activeScenario == TrafficScenarios.BYPASS) "Автообход (LTE)" else "Автовыбор"
            val mainSubtitle = if (mainNode != null) {
                buildPingSpeedLabel(snapshot, mainNode) ?: "Основной узел · ${mainNode.protocol.uppercase()}"
            } else if (hasStaleScanCache) {
                "Запустите «Пинг и скорость»"
            } else {
                "Лучший по задержке и скорости"
            }

            // AI Route card
            val aiNode: NodePublicView? = findValidNode(snapshot, snapshot.selectedAiTag, activeScenario)
                ?: findValidNode(snapshot, snapshot.resolvedAiNow, activeScenario)
                ?: findValidNode(snapshot, snapshot.autoAiTag, activeScenario)
                ?: snapshot.nodes.firstOrNull { n ->
                    isGeminiOk(nodeScanMetrics(snapshot, n)) &&
                        !n.isReserve &&
                        (activeScenario == TrafficScenarios.BYPASS || n.role != NodeRoles.BYPASS)
                }

            val aiMetrics = aiNode?.let { nodeScanMetrics(snapshot, it) }
            val aiName = aiNode?.displayName ?: "Автовыбор ИИ"
            val aiSubtitle = if (aiNode != null) {
                buildPingSpeedLabel(snapshot, aiNode) ?: "ИИ · ${aiNode.countryCode}"
            } else {
                "Gemini / ChatGPT / Claude"
            }

            BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                if (maxWidth >= 520.dp) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Max),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        RouteSelectionCard(
                            title = mainTitle,
                            serverName = mainName,
                            subtitle = mainSubtitle,
                            countryCode = mainNode?.countryCode.orEmpty(),
                            isAi = false,
                            badgeText = null,
                            onClick = { onOpenPicker(PickerTarget.MAIN) },
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight(),
                        )
                        RouteSelectionCard(
                            title = "ИИ и сервисы",
                            serverName = aiName,
                            subtitle = aiSubtitle,
                            countryCode = aiNode?.countryCode ?: "",
                            isAi = true,
                            badgeText = geminiBadgeLabel(aiMetrics),
                            onClick = { onOpenPicker(PickerTarget.AI) },
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight(),
                        )
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        RouteSelectionCard(
                            title = mainTitle,
                            serverName = mainName,
                            subtitle = mainSubtitle,
                            countryCode = mainNode?.countryCode.orEmpty(),
                            isAi = false,
                            badgeText = null,
                            onClick = { onOpenPicker(PickerTarget.MAIN) },
                        )
                        RouteSelectionCard(
                            title = "ИИ и сервисы",
                            serverName = aiName,
                            subtitle = aiSubtitle,
                            countryCode = aiNode?.countryCode ?: "",
                            isAi = true,
                            badgeText = geminiBadgeLabel(aiMetrics),
                            onClick = { onOpenPicker(PickerTarget.AI) },
                        )
                    }
                }
            }

            if (hasStaleScanCache && !snapshot.scan.running) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Старые замеры скорости не учитываются в v1.0.11+ — запустите «Пинг и скорость» во вкладке «Серверы».",
                        color = AmbiColors.AmberText,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    )
                }
            }

            if (snapshot.subscriptions.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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
                            text = "Нет подписок. Добавьте ссылку для подключения.",
                            color = AmbiColors.AmberText,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "+ Подписка",
                            onClick = onOpenAddSubscription,
                            kind = AmbiButtonKind.PRIMARY,
                            compact = true,
                        )
                    }
                }
            }

            if (snapshot.routePolicy == RoutePolicies.VARIANT_A && snapshot.androidSelectedPackages.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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
            } else if (appRulesDirty) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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
                            text = "Список приложений изменён — переподключитесь для применения.",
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
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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
private fun RouteSelectionCard(
    title: String,
    serverName: String,
    subtitle: String,
    countryCode: String,
    isAi: Boolean,
    badgeText: String?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AmbiCard(
        modifier = modifier.defaultMinSize(minHeight = 96.dp),
        onClick = onClick,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Text(
                    text = title,
                    fontSize = 12.sp,
                    color = AmbiColors.TextSecondary,
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    CountryCodeFlag(countryCode = countryCode, isAi = isAi, size = 18.dp)
                    Text(
                        text = serverName,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row(
                    modifier = Modifier.defaultMinSize(minHeight = 22.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (!badgeText.isNullOrBlank()) {
                        AmbiBadge(text = badgeText, tone = BadgeTone.OK)
                    }
                    val showSub = badgeText.isNullOrBlank() ||
                        subtitle.contains("мс") ||
                        subtitle.contains("Мбит")
                    if (showSub) {
                        val isNumMetric = subtitle.contains("мс") || subtitle.contains("Мбит")
                        Text(
                            text = subtitle,
                            style = TextStyle(
                                fontSize = 12.sp,
                                fontFamily = FontFamily.SansSerif,
                                fontFeatureSettings = "tnum, zero 0",
                            ),
                            color = if (isNumMetric) AmbiColors.TextSecondary else AmbiColors.TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            Icon(
                painter = painterResource(R.drawable.ic_chevron_right),
                contentDescription = null,
                tint = AmbiColors.TextMuted,
                modifier = Modifier.size(16.dp),
            )
        }
    }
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
        ping != null && speed != null -> "$ping мс · ${String.format(Locale.US, "%.1f", speed)} Мбит/с"
        ping != null -> "$ping мс"
        speed != null -> "${String.format(Locale.US, "%.1f", speed)} Мбит/с"
        else -> null
    }
}

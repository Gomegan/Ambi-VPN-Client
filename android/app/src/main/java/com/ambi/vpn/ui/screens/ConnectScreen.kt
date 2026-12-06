package com.ambi.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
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
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiMascotCanvas
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.BadgeTone
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.MascotState
import com.ambi.vpn.ui.theme.RouteLeadCircleIcon
import com.ambi.vpn.ui.theme.flagDrawableRes
import com.ambi.vpn.ui.theme.formatSpeed
import com.ambi.vpn.ui.theme.geminiBadgeLabel
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics

@Composable
fun ConnectScreen(
    snapshot: AppSnapshot?,
    tunnelState: TunnelRuntimeState,
    appRulesDirty: Boolean,
    initError: String?,
    onToggleConnect: () -> Unit,
    onReconnect: () -> Unit,
    onScenarioChange: (String) -> Unit,
    onRoutePolicyChange: (String) -> Unit,
    onOpenPicker: (PickerTarget) -> Unit,
    onOpenAppsTab: () -> Unit,
    onOpenAddSubscription: () -> Unit,
) {
    val activeScenario = snapshot?.activeScenario ?: tunnelState.activeScenario
    val phase = tunnelState.phase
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
        "Выбранные приложения · TUN"
    } else {
        "Все приложения · TUN"
    }

    val isConnectedOrBusy = phase == TunnelPhase.CONNECTED || phase == TunnelPhase.CONNECTING

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!initError.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(10.dp),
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

        // Hero status & action card
        AmbiCard {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                AmbiMascotCanvas(state = mascotState)

                Text(
                    text = statusHeadline,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Bold,
                    color = AmbiColors.TextPrimary,
                )

                Text(
                    text = policySubtitle,
                    fontSize = 13.sp,
                    color = AmbiColors.TextSecondary,
                )

                if (phase == TunnelPhase.CONNECTED) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "↓ ${formatSpeed(tunnelState.downBps)}   ↑ ${formatSpeed(tunnelState.upBps)}",
                            style = TextStyle(
                                fontSize = 13.sp,
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum",
                            ),
                            color = AmbiColors.OkText,
                        )
                        if (tunnelState.hasXrayBridge) {
                            AmbiBadge(text = "Hybrid Xray", tone = BadgeTone.NEUTRAL)
                        }
                    }
                } else if (!tunnelState.lastError.isNullOrBlank()) {
                    Text(
                        text = tunnelState.lastError,
                        fontSize = 12.5.sp,
                        color = AmbiColors.DangerText,
                    )
                }

                Spacer(Modifier.height(2.dp))

                Button(
                    onClick = onToggleConnect,
                    enabled = snapshot != null && phase != TunnelPhase.STOPPING && phase != TunnelPhase.SCAN_ONLY,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isConnectedOrBusy) AmbiColors.Danger else AmbiColors.AccentConnect,
                        contentColor = Color.White,
                    ),
                    modifier = Modifier
                        .fillMaxWidth(0.75f)
                        .height(46.dp),
                ) {
                    Text(
                        text = when (phase) {
                            TunnelPhase.CONNECTED -> "Отключить"
                            TunnelPhase.CONNECTING -> "Отмена"
                            TunnelPhase.STOPPING -> "Отключение…"
                            else -> "Подключить"
                        },
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }

                Spacer(Modifier.height(2.dp))

                AmbiSegmentedControl(
                    items = listOf(
                        TrafficScenarios.NORMAL to "Обычный",
                        TrafficScenarios.BYPASS to "Обход блокировок",
                    ),
                    selected = activeScenario,
                    onSelect = onScenarioChange,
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

            val mainName = mainNode?.displayName
                ?: if (activeScenario == TrafficScenarios.BYPASS) "Автообход (LTE)" else "Автовыбор"
            val mainSubtitle = if (mainNode != null) {
                buildPingSpeedLabel(snapshot, mainNode) ?: "Основной узел · ${mainNode.protocol.uppercase()}"
            } else {
                "Лучший по пингу"
            }

            RouteSelectionCard(
                title = if (activeScenario == TrafficScenarios.BYPASS) "Маршрут обхода" else "Основной маршрут",
                serverName = mainName,
                subtitle = mainSubtitle,
                countryCode = mainNode?.countryCode.orEmpty(),
                isAi = false,
                badgeText = null,
                onClick = { onOpenPicker(PickerTarget.MAIN) },
            )

            // AI Route card
            val aiNode: NodePublicView? = findValidNode(snapshot, snapshot.selectedAiTag, activeScenario)
                ?: findValidNode(snapshot, snapshot.resolvedAiNow, activeScenario)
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

            RouteSelectionCard(
                title = "ИИ и сервисы",
                serverName = aiName,
                subtitle = aiSubtitle,
                countryCode = aiNode?.countryCode ?: "",
                isAi = true,
                badgeText = geminiBadgeLabel(aiMetrics),
                onClick = { onOpenPicker(PickerTarget.AI) },
            )

            // Per-app policy strip
            val selectedCount = snapshot.androidSelectedPackages.size
            val excludedCount = snapshot.androidExcludedPackages.size
            AmbiCard {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    AmbiSegmentedControl(
                        items = listOf(
                            RoutePolicies.VARIANT_A to "Выбранные ($selectedCount)",
                            RoutePolicies.VARIANT_B to "Все, кроме ($excludedCount)",
                        ),
                        selected = snapshot.routePolicy,
                        onSelect = onRoutePolicyChange,
                    )
                    OutlinedButton(
                        onClick = onOpenAppsTab,
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Настроить приложения и домены", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            if (snapshot.subscriptions.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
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
                        OutlinedButton(
                            onClick = onOpenAddSubscription,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Text("+ Подписка", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            if (snapshot.routePolicy == RoutePolicies.VARIANT_A && snapshot.androidSelectedPackages.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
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
                        Button(
                            onClick = onOpenAppsTab,
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.BgElevated),
                        ) {
                            Text("Выбрать", fontSize = 12.sp, color = AmbiColors.TextPrimary)
                        }
                    }
                }
            } else if (appRulesDirty) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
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
                        Button(
                            onClick = onReconnect,
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.BgElevated),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Text("Переподключить", fontSize = 12.sp, color = AmbiColors.TextPrimary)
                        }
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
) {
    val hasCountryFlag = flagDrawableRes(countryCode) != null
    AmbiCard(onClick = onClick) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            RouteLeadCircleIcon(isAi = isAi)

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = title,
                    fontSize = 12.sp,
                    color = AmbiColors.TextSecondary,
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    if (hasCountryFlag) {
                        CountryCodeFlag(countryCode = countryCode, isAi = isAi, size = 18.dp)
                    }
                    Text(
                        text = serverName,
                        fontSize = 14.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (!badgeText.isNullOrBlank()) {
                        AmbiBadge(text = badgeText, tone = BadgeTone.OK)
                    }
                    val showSub = badgeText.isNullOrBlank() ||
                        subtitle.contains("мс") ||
                        subtitle.contains("Мбит")
                    if (showSub) {
                        val isMono = subtitle.contains("мс") || subtitle.contains("Мбит")
                        Text(
                            text = subtitle,
                            style = TextStyle(
                                fontSize = 12.sp,
                                fontFamily = if (isMono) FontFamily.Monospace else FontFamily.SansSerif,
                                fontFeatureSettings = if (isMono) "tnum" else null,
                            ),
                            color = if (isMono) AmbiColors.TextSecondary else AmbiColors.TextMuted,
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
        ping != null && speed != null -> "$ping мс · ${String.format("%.1f", speed)} Мбит/с"
        ping != null -> "$ping мс"
        speed != null -> "${String.format("%.1f", speed)} Мбит/с"
        else -> null
    }
}

package com.ambi.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.SubscriptionPriorities
import com.ambi.vpn.core.SubscriptionPublicView
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.ui.modals.ambiFieldColors
import com.ambi.vpn.ui.theme.AmbiBadge
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.BadgeTone
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.formatBytes
import com.ambi.vpn.ui.theme.formatDateShort
import com.ambi.vpn.ui.theme.geminiBadgeLabel
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics
import com.ambi.vpn.ui.theme.pluralNodesRu
import com.ambi.vpn.ui.theme.roleLabelRu

private enum class ServerFilter(val label: String) {
    ALL("Все"),
    PRIMARY("Основные"),
    RESERVE("Резерв"),
    AI("ИИ"),
    BYPASS("Обход"),
}

private enum class ServerSort(val label: String) {
    DEFAULT("По порядку"),
    PING("По пингу"),
    SPEED("По скорости"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ServersScreen(
    snapshot: AppSnapshot?,
    onOpenAddSubscription: () -> Unit,
    onOpenEditSubscription: (SubscriptionPublicView) -> Unit,
    onRefreshSubscription: (String) -> Unit,
    onRefreshAllSubscriptions: () -> Unit,
    onRequestDeleteSubscription: (SubscriptionPublicView) -> Unit,
    onStartScan: (kind: String, nodeTag: String?) -> Unit,
    onStopScan: () -> Unit,
    onSelectMainNode: (String?) -> Unit,
    onSelectAiNode: (String?) -> Unit,
    onOpenNodeRole: (NodePublicView) -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(ServerFilter.ALL) }
    var sort by remember { mutableStateOf(ServerSort.DEFAULT) }
    var subsExpanded by remember { mutableStateOf(false) }

    if (snapshot == null) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("Инициализация списка серверов…", color = AmbiColors.TextSecondary)
        }
        return
    }

    val scan = snapshot.scan
    val hasReserve = snapshot.subscriptions.any { it.priority == SubscriptionPriorities.RESERVE }

    val filteredNodes = remember(snapshot, search, filter, sort) {
        val q = search.trim().lowercase()
        val base = snapshot.nodes.filter { n ->
            val filterMatch = when (filter) {
                ServerFilter.ALL -> true
                ServerFilter.PRIMARY -> !n.isReserve && n.role != NodeRoles.BYPASS && n.role != NodeRoles.DIRECT
                ServerFilter.RESERVE -> n.isReserve && n.role != NodeRoles.DIRECT
                ServerFilter.AI -> (n.role == NodeRoles.AI_US || isGeminiOk(nodeScanMetrics(snapshot, n))) &&
                    (snapshot.activeScenario == TrafficScenarios.BYPASS || n.role != NodeRoles.BYPASS)
                ServerFilter.BYPASS -> n.role == NodeRoles.BYPASS
            }
            val queryMatch = q.isEmpty() ||
                n.displayName.lowercase().contains(q) ||
                n.countryNameRu.lowercase().contains(q) ||
                n.countryCode.lowercase().contains(q) ||
                n.subscriptionName.lowercase().contains(q)
            filterMatch && queryMatch
        }

        when (sort) {
            ServerSort.DEFAULT -> base
            ServerSort.PING -> base.sortedBy { nodeScanMetrics(snapshot, it)?.ttfbMs ?: Long.MAX_VALUE }
            ServerSort.SPEED -> base.sortedWith(
                compareBy<NodePublicView>(
                    { -(nodeScanMetrics(snapshot, it)?.phase2Mbps ?: -1.0) },
                    { nodeScanMetrics(snapshot, it)?.ttfbMs ?: Long.MAX_VALUE },
                ),
            )
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Text(
                text = "Серверы и подписки",
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                color = AmbiColors.TextPrimary,
            )
        }

        // Top action grid (2 balanced rows — zero horizontal scrolling or clipped labels)
        item {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onOpenAddSubscription,
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.AccentPrimary),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Подписка", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }

                    OutlinedButton(
                        onClick = onRefreshAllSubscriptions,
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Обновить все", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }
                }

                if (scan.running) {
                    Button(
                        onClick = onStopScan,
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.Danger),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 9.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Остановить проверку", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { onStartScan("ping", null) },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Пинг", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { onStartScan("full", null) },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 9.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Пинг и скорость", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }
                }
            }
        }

        // Scan progress card
        if (scan.running) {
            item {
                val progress = if (scan.total > 0) (scan.completed.toFloat() / scan.total).coerceIn(0f, 1f) else 0f
                AmbiCard {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "${scan.message.ifBlank { "Проверка серверов…" }} (${scan.completed}/${scan.total})",
                                fontSize = 12.5.sp,
                                color = AmbiColors.TextPrimary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${(progress * 100).toInt()}%",
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                color = AmbiColors.TextSecondary,
                            )
                        }
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(RoundedCornerShape(4.dp)),
                            color = AmbiColors.AccentPrimary,
                            trackColor = AmbiColors.BgElevated,
                        )
                    }
                }
            }
        }

        // Collapsible Subscriptions header
        item {
            AmbiCard(onClick = { subsExpanded = !subsExpanded }) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        painter = painterResource(
                            if (subsExpanded) R.drawable.ic_chevron_up else R.drawable.ic_chevron_down,
                        ),
                        contentDescription = null,
                        tint = AmbiColors.TextSecondary,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Подписки (${snapshot.subscriptions.size})",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = if (subsExpanded) "Свернуть" else "Показать",
                        fontSize = 12.sp,
                        color = AmbiColors.TextMuted,
                    )
                }
            }
        }

        if (subsExpanded) {
            if (snapshot.subscriptions.isEmpty()) {
                item {
                    AmbiCard(muted = true) {
                        Text(
                            text = "Подписок нет. Нажмите «+ Подписка» или откройте ссылку ambi:// / happ://.",
                            fontSize = 13.sp,
                            color = AmbiColors.TextSecondary,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                }
            } else {
                items(snapshot.subscriptions, key = { "sub_${it.id}" }) { sub ->
                    SubscriptionCard(
                        sub = sub,
                        onRefresh = { onRefreshSubscription(sub.id) },
                        onEdit = { onOpenEditSubscription(sub) },
                        onDelete = { onRequestDeleteSubscription(sub) },
                    )
                }
            }
        }

        // Search + Filter + Sort bar
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text("Поиск сервера или страны…", fontSize = 13.sp) },
                    singleLine = true,
                    colors = ambiFieldColors(),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    for (f in ServerFilter.entries) {
                        AmbiFilterPill(
                            text = f.label,
                            selected = filter == f,
                            onClick = { filter = f },
                        )
                    }
                    if (hasReserve && !scan.running) {
                        AmbiFilterPill(
                            text = "Тест резерва",
                            selected = false,
                            onClick = { onStartScan("reserve", null) },
                        )
                    }
                    AmbiFilterPill(
                        text = sort.label,
                        selected = sort != ServerSort.DEFAULT,
                        onClick = {
                            sort = when (sort) {
                                ServerSort.DEFAULT -> ServerSort.PING
                                ServerSort.PING -> ServerSort.SPEED
                                ServerSort.SPEED -> ServerSort.DEFAULT
                            }
                        },
                    )
                }
            }
        }

        if (filteredNodes.isEmpty()) {
            item {
                AmbiCard(muted = true) {
                    Text(
                        text = if (snapshot.subscriptions.isEmpty()) {
                            "Подписок пока нет. Нажмите «+ Подписка», чтобы добавить серверы."
                        } else {
                            "Ничего не найдено по текущему фильтру."
                        },
                        fontSize = 13.sp,
                        color = AmbiColors.TextSecondary,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(filteredNodes, key = { it.tag }) { node ->
                val isSelectedMain = if (node.role == NodeRoles.BYPASS) {
                    snapshot.selectedBypassTag == node.tag
                } else {
                    snapshot.selectedMainTag == node.tag
                }
                val isSelectedAi = snapshot.selectedAiTag == node.tag &&
                    (snapshot.activeScenario == TrafficScenarios.BYPASS || node.role != NodeRoles.BYPASS)

                ServerCard(
                    snapshot = snapshot,
                    node = node,
                    selectedMain = isSelectedMain,
                    selectedAi = isSelectedAi,
                    aiFilterActive = (filter == ServerFilter.AI),
                    scanning = scan.running,
                    onClick = {
                        if (filter == ServerFilter.AI) {
                            onSelectAiNode(if (isSelectedAi) null else node.tag)
                        } else {
                            onSelectMainNode(if (isSelectedMain) null else node.tag)
                        }
                    },
                    onTestSpeed = { onStartScan("single", node.tag) },
                    onConfigureRole = { onOpenNodeRole(node) },
                )
            }
        }
    }
}

@Composable
private fun SubscriptionCard(
    sub: SubscriptionPublicView,
    onRefresh: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    AmbiCard {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = sub.name,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AmbiColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (sub.priority == SubscriptionPriorities.RESERVE) {
                    AmbiBadge(text = "Резерв", tone = BadgeTone.WARN)
                    Spacer(Modifier.width(6.dp))
                }
                if (sub.hasUrl) {
                    IconButton(onClick = onRefresh, modifier = Modifier.size(32.dp)) {
                        Icon(
                            painter = painterResource(R.drawable.ic_refresh),
                            contentDescription = "Обновить",
                            tint = AmbiColors.TextSecondary,
                            modifier = Modifier.size(17.dp),
                        )
                    }
                }
                IconButton(onClick = onEdit, modifier = Modifier.size(32.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_gear_sm),
                        contentDescription = "Настроить",
                        tint = AmbiColors.TextSecondary,
                        modifier = Modifier.size(17.dp),
                    )
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_trash),
                        contentDescription = "Удалить",
                        tint = AmbiColors.DangerText,
                        modifier = Modifier.size(17.dp),
                    )
                }
            }

            val updatedSuffix = sub.updatedAt?.let { " · обновлена ${formatDateShort(it)}" }.orEmpty()
            Text(
                text = "${pluralNodesRu(sub.nodeCount)}$updatedSuffix",
                fontSize = 12.sp,
                color = AmbiColors.TextSecondary,
            )

            val q = sub.userinfo
            if (q != null) {
                val leftTxt = if (q.totalBytes > 0L) {
                    "Использовано ${formatBytes(q.usedBytes)} / ${formatBytes(q.totalBytes)}"
                } else {
                    "Безлимит по трафику"
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(leftTxt, fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    q.expireAt?.let { exp ->
                        Text("До ${formatDateShort(exp)}", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    }
                }
                if (q.totalBytes > 0L) {
                    val ratio = (q.usedBytes.toFloat() / q.totalBytes.toFloat()).coerceIn(0f, 1f)
                    LinearProgressIndicator(
                        progress = { ratio },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = AmbiColors.AccentPrimary,
                        trackColor = AmbiColors.BgElevated,
                    )
                }
            }

            if (!sub.lastError.isNullOrBlank()) {
                Text(
                    text = sub.lastError,
                    fontSize = 12.sp,
                    color = AmbiColors.DangerText,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ServerCard(
    snapshot: AppSnapshot,
    node: NodePublicView,
    selectedMain: Boolean,
    selectedAi: Boolean,
    aiFilterActive: Boolean,
    scanning: Boolean,
    onClick: () -> Unit,
    onTestSpeed: () -> Unit,
    onConfigureRole: () -> Unit,
) {
    val activeBorder = if (aiFilterActive) selectedAi else (selectedMain || selectedAi)
    val metrics = nodeScanMetrics(snapshot, node)
    val gemini = geminiBadgeLabel(metrics)

    AmbiCard(selected = activeBorder, onClick = onClick) {
        Column(
            modifier = Modifier.padding(horizontal = 13.dp, vertical = 11.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                CountryCodeFlag(
                    countryCode = node.countryCode,
                    isAi = (node.role == NodeRoles.AI_US),
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = node.displayName,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${node.subscriptionName} · ${node.protocol.uppercase()}${if (node.needsXrayBridge) " · Xray" else ""}",
                        fontSize = 12.sp,
                        color = AmbiColors.TextSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                IconButton(
                    onClick = onTestSpeed,
                    enabled = !scanning,
                    modifier = Modifier.size(34.dp),
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_speedometer),
                        contentDescription = "Тест скорости",
                        tint = if (scanning) AmbiColors.TextMuted else AmbiColors.TextSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
                IconButton(
                    onClick = onConfigureRole,
                    modifier = Modifier.size(34.dp),
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_gear_sm),
                        contentDescription = "Роль узла",
                        tint = AmbiColors.TextSecondary,
                        modifier = Modifier.size(17.dp),
                    )
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                when {
                    metrics?.ttfbMs != null -> {
                        Text(
                            text = "${metrics.ttfbMs} мс",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = AmbiColors.OkText,
                        )
                    }

                    metrics != null && metrics.statusText.isNotBlank() && metrics.statusText != "OK" -> {
                        val short = if (metrics.statusText.length > 16) "Ошибка" else metrics.statusText
                        AmbiBadge(text = short, tone = BadgeTone.WARN)
                    }

                    else -> {
                        Text(
                            text = "— мс",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = AmbiColors.TextMuted,
                        )
                    }
                }

                metrics?.phase2Mbps?.let { mbps ->
                    Text(
                        text = "· ${String.format("%.1f", mbps)} Мбит/с",
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.SpeedBlue,
                    )
                }

                if (selectedAi) {
                    AmbiBadge(text = "Выбран для ИИ", tone = BadgeTone.OK)
                } else if (node.role != NodeRoles.EU) {
                    AmbiBadge(text = roleLabelRu(node.role), tone = BadgeTone.NEUTRAL)
                }

                if (selectedMain && !selectedAi) {
                    AmbiBadge(
                        text = if (node.role == NodeRoles.BYPASS) "Выбран (обход)" else "Выбран",
                        tone = BadgeTone.OK,
                    )
                }

                if (gemini != null) {
                    AmbiBadge(text = gemini, tone = BadgeTone.OK)
                }
                if (node.isReserve) {
                    AmbiBadge(text = "Резерв", tone = BadgeTone.WARN)
                }
            }
        }
    }
}

package com.ambi.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.SubscriptionPriorities
import com.ambi.vpn.core.SubscriptionPublicView
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiDropdownMenu
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.AmbiLinkButton
import com.ambi.vpn.ui.theme.AmbiMenuAction
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSearchField
import com.ambi.vpn.ui.theme.AmbiSplitActionButton
import com.ambi.vpn.ui.theme.AmbiSquareIconButton
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.ambiMono
import com.ambi.vpn.ui.theme.formatBytes
import com.ambi.vpn.ui.theme.formatDateShort
import com.ambi.vpn.ui.theme.geminiBadgeLabel
import com.ambi.vpn.ui.theme.isGeminiGeoblocked
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics
import com.ambi.vpn.ui.theme.pluralNodesRu
import com.ambi.vpn.ui.theme.roleLabelRu
import java.util.Locale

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
    onOpenManualSubscription: () -> Unit = onOpenAddSubscription,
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
    var sortMenuExpanded by remember { mutableStateOf(false) }
    var subsExpanded by remember { mutableStateOf(true) }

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
            if (n.role == NodeRoles.DIRECT) return@filter false
            val filterMatch = when (filter) {
                ServerFilter.ALL -> true
                ServerFilter.PRIMARY -> !n.isReserve && n.role != NodeRoles.BYPASS
                ServerFilter.RESERVE -> n.isReserve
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

    val checkMenuActions = buildList {
        add(AmbiMenuAction("Обновить подписки") { onRefreshAllSubscriptions() })
        add(AmbiMenuAction("Пинг", enabled = !scan.running) { onStartScan("ping", null) })
        add(AmbiMenuAction("Пинг и скорость", enabled = !scan.running) { onStartScan("full", null) })
        if (hasReserve) {
            add(AmbiMenuAction("Тест резерва", enabled = !scan.running) { onStartScan("reserve", null) })
        }
        if (scan.running) {
            add(AmbiMenuAction("Остановить тест", isDanger = true) { onStopScan() })
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Text(
                text = "Серверы и подписки",
                fontSize = 20.sp,
                lineHeight = 25.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.20).sp,
                color = AmbiColors.TextPrimary,
            )
        }

        // Top primary action + split check button ("Обновить подписки" + ▾ menu)
        item {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    AmbiButton(
                        text = "Добавить подписку",
                        onClick = onOpenAddSubscription,
                        kind = AmbiButtonKind.PRIMARY,
                        modifier = Modifier.weight(1f),
                    )
                    AmbiSplitActionButton(
                        primaryLabel = "Обновить подписки",
                        onPrimaryClick = onRefreshAllSubscriptions,
                        menuActions = checkMenuActions,
                        menuContentDescription = "Варианты обновления и проверки",
                    )
                }

                if (scan.running) {
                    AmbiButton(
                        text = "Остановить тест",
                        onClick = onStopScan,
                        kind = AmbiButtonKind.DANGER,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }

        if (scan.running) {
            item {
                val progress = if (scan.total > 0) (scan.completed.toFloat() / scan.total).coerceIn(0f, 1f) else 0f
                AmbiCard {
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = scan.message.ifBlank { "Проверка серверов…" },
                                fontSize = 13.sp,
                                color = AmbiColors.TextPrimary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "${scan.completed}/${scan.total}",
                                style = TextStyle(fontSize = 12.sp).ambiMono(),
                                color = AmbiColors.TextSecondary,
                            )
                        }
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(RoundedCornerShape(AmbiDimens.RadiusPill)),
                            color = AmbiColors.AccentConnect,
                            trackColor = AmbiColors.Track,
                        )
                    }
                }
            }
        }

        // Subscriptions surface block (header + expandable rows separated by dividers)
        item {
            AmbiPanelList {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { subsExpanded = !subsExpanded }
                        .padding(horizontal = 14.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = buildAnnotatedString {
                            append("Подписки  ")
                            withStyle(SpanStyle(color = AmbiColors.TextMuted, fontWeight = FontWeight.Medium)) {
                                append(snapshot.subscriptions.size.toString())
                            }
                        },
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    AmbiLinkButton(
                        text = "Вручную…",
                        onClick = onOpenManualSubscription,
                    )
                }

                if (subsExpanded) {
                    if (snapshot.subscriptions.isEmpty()) {
                        AmbiPanelDivider()
                        Text(
                            text = "Нет подписок. Нажмите «Добавить подписку» или «Вручную…».",
                            fontSize = 13.sp,
                            color = AmbiColors.TextMuted,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        )
                    } else {
                        for (sub in snapshot.subscriptions) {
                            AmbiPanelDivider()
                            SubscriptionRow(
                                sub = sub,
                                onRefresh = { onRefreshSubscription(sub.id) },
                                onEdit = { onOpenEditSubscription(sub) },
                                onAddManual = onOpenManualSubscription,
                                onDelete = { onRequestDeleteSubscription(sub) },
                            )
                        }
                    }
                }
            }
        }

        // Loupe-only search + filter strip + sort
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AmbiSearchField(
                    value = search,
                    onValueChange = { search = it },
                    accessibleLabel = "Поиск сервера или страны",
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

                    Box {
                        val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
                        Surface(
                            modifier = Modifier
                                .clip(shape)
                                .clickable { sortMenuExpanded = true },
                            shape = shape,
                            color = AmbiColors.BgSurfaceMuted,
                            border = BorderStroke(1.dp, AmbiColors.BorderSubtle),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Text(
                                    text = sort.label,
                                    fontSize = 12.5.sp,
                                    color = AmbiColors.TextPrimary,
                                    maxLines = 1,
                                )
                                Icon(
                                    painter = painterResource(R.drawable.ic_chevron_down),
                                    contentDescription = null,
                                    tint = AmbiColors.TextSecondary,
                                    modifier = Modifier.size(12.dp),
                                )
                            }
                        }
                        DropdownMenu(
                            expanded = sortMenuExpanded,
                            onDismissRequest = { sortMenuExpanded = false },
                            shape = RoundedCornerShape(AmbiDimens.RadiusSegment),
                            containerColor = AmbiColors.BgDialog,
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                        ) {
                            for (option in ServerSort.entries) {
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = if (option == sort) "✓ ${option.label}" else option.label,
                                            fontSize = 13.sp,
                                            fontWeight = if (option == sort) FontWeight.Medium else FontWeight.Normal,
                                            color = if (option == sort) AmbiColors.TextPrimary else AmbiColors.TextSecondary,
                                        )
                                    },
                                    onClick = {
                                        sort = option
                                        sortMenuExpanded = false
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }

        if (filteredNodes.isEmpty()) {
            item {
                AmbiCard(muted = true) {
                    Text(
                        text = if (snapshot.subscriptions.isEmpty()) {
                            "Подписок пока нет. Нажмите «Добавить подписку», чтобы добавить серверы."
                        } else {
                            "Ничего не найдено по текущему фильтру."
                        },
                        fontSize = 13.sp,
                        color = AmbiColors.TextMuted,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            val lastIdx = filteredNodes.lastIndex
            itemsIndexed(filteredNodes, key = { _, n -> n.tag }) { index, node ->
                val isSelectedMain = if (node.role == NodeRoles.BYPASS) {
                    snapshot.selectedBypassTag == node.tag
                } else {
                    snapshot.selectedMainTag == node.tag
                }
                val isSelectedAi = snapshot.selectedAiTag == node.tag &&
                    (snapshot.activeScenario == TrafficScenarios.BYPASS || node.role != NodeRoles.BYPASS)
                val rowShape = when {
                    filteredNodes.size == 1 -> RoundedCornerShape(AmbiDimens.RadiusSurface)
                    index == 0 -> RoundedCornerShape(topStart = AmbiDimens.RadiusSurface, topEnd = AmbiDimens.RadiusSurface)
                    index == lastIdx -> RoundedCornerShape(bottomStart = AmbiDimens.RadiusSurface, bottomEnd = AmbiDimens.RadiusSurface)
                    else -> RoundedCornerShape(0.dp)
                }

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 0.dp),
                ) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = rowShape,
                        color = AmbiColors.BgSurface,
                    ) {
                        Column {
                            ServerTableRow(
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
                                onSelectMain = { onSelectMainNode(node.tag) },
                                onSelectAi = { onSelectAiNode(node.tag) },
                                onTestSpeed = { onStartScan("single", node.tag) },
                                onConfigureRole = { onOpenNodeRole(node) },
                            )
                            if (index < lastIdx) AmbiPanelDivider()
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SubscriptionRow(
    sub: SubscriptionPublicView,
    onRefresh: () -> Unit,
    onEdit: () -> Unit,
    onAddManual: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuExpanded by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    Text(
                        text = sub.name,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (sub.priority == SubscriptionPriorities.RESERVE) {
                        Text(
                            text = "резерв",
                            style = TextStyle(fontSize = 11.5.sp, fontWeight = FontWeight.Medium).ambiMono(),
                            color = AmbiColors.AmberText,
                        )
                    }
                }
                val updatedSuffix = sub.updatedAt?.let { " · обновлена ${formatDateShort(it)}" }.orEmpty()
                Text(
                    text = "${pluralNodesRu(sub.nodeCount)}$updatedSuffix",
                    fontSize = 12.sp,
                    color = AmbiColors.TextMuted,
                )
            }

            if (sub.hasUrl) {
                AmbiSquareIconButton(
                    onClick = onRefresh,
                    contentDescription = "Обновить подписку",
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_refresh),
                        contentDescription = null,
                        tint = AmbiColors.TextPrimary,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }

            Box {
                AmbiSquareIconButton(
                    onClick = { menuExpanded = true },
                    contentDescription = "Действия с подпиской",
                ) {
                    Text(
                        text = "⋯",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = AmbiColors.TextPrimary,
                    )
                }
                AmbiDropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                    actions = listOf(
                        AmbiMenuAction("Настроить") { onEdit() },
                        AmbiMenuAction("Добавить вручную…") { onAddManual() },
                        AmbiMenuAction("Удалить", isDanger = true) { onDelete() },
                    ),
                )
            }
        }

        val q = sub.userinfo
        if (q != null) {
            val leftTxt = if (q.totalBytes > 0L) {
                "${formatBytes(q.usedBytes)} из ${formatBytes(q.totalBytes)}"
            } else {
                "Безлимит"
            }
            val rightTxt = q.expireAt?.let { "до ${formatDateShort(it)}" }.orEmpty()
            Text(
                text = if (rightTxt.isNotEmpty()) "$leftTxt · $rightTxt" else leftTxt,
                style = TextStyle(fontSize = 12.5.sp).ambiMono(),
                color = AmbiColors.TextSecondary,
            )
            if (q.totalBytes > 0L) {
                val ratio = (q.usedBytes.toFloat() / q.totalBytes.toFloat()).coerceIn(0f, 1f)
                LinearProgressIndicator(
                    progress = { ratio },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(AmbiDimens.RadiusPill)),
                    color = AmbiColors.AccentConnect,
                    trackColor = AmbiColors.Track,
                )
            }
        } else if (!sub.hasUrl) {
            Text(
                text = "Ручной список узлов",
                fontSize = 12.sp,
                color = AmbiColors.TextMuted,
            )
        }

        if (!sub.lastError.isNullOrBlank()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                color = AmbiColors.DangerBg,
                border = BorderStroke(1.dp, AmbiColors.DangerBorder),
            ) {
                Text(
                    text = sub.lastError,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                    color = AmbiColors.DangerText,
                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                )
            }
        }
    }
}

@Composable
private fun ServerTableRow(
    snapshot: AppSnapshot,
    node: NodePublicView,
    selectedMain: Boolean,
    selectedAi: Boolean,
    aiFilterActive: Boolean,
    scanning: Boolean,
    onClick: () -> Unit,
    onSelectMain: () -> Unit,
    onSelectAi: () -> Unit,
    onTestSpeed: () -> Unit,
    onConfigureRole: () -> Unit,
) {
    val active = if (aiFilterActive) selectedAi else (selectedMain || selectedAi)
    val metrics = nodeScanMetrics(snapshot, node)
    var menuExpanded by remember { mutableStateOf(false) }

    val hasProblem = metrics != null && metrics.ttfbMs == null && metrics.statusText.isNotBlank() && metrics.statusText != "OK"
    val isAiGeoblocked = !hasProblem && aiFilterActive && isGeminiGeoblocked(metrics)
    val roleOrIssue = when {
        hasProblem -> if (metrics!!.statusText.length > 20) "Таймаут проверки" else metrics.statusText
        node.isReserve -> "Резерв"
        node.role == NodeRoles.BYPASS -> roleLabelRu(node.role)
        isAiGeoblocked -> "Геоблок ИИ"
        node.role == NodeRoles.AI_US || node.role == NodeRoles.VOICE -> roleLabelRu(node.role)
        isGeminiOk(metrics) -> geminiBadgeLabel(metrics) ?: "ИИ"
        else -> "Основной"
    }
    val speedStr = metrics?.phase2Mbps?.let { String.format(Locale.US, "%.1f", it) } ?: "—"
    val pingStr = metrics?.ttfbMs?.let { "$it мс" } ?: "—"

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = AmbiDimens.RowMinHeight)
            .background(if (active) AmbiColors.BgElevated else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp),
    ) {
        CountryCodeFlag(
            countryCode = node.countryCode,
            isAi = (node.role == NodeRoles.AI_US),
            size = 22.dp,
        )

        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = node.displayName,
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AmbiColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (active) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .background(AmbiColors.FocusRing, CircleShape),
                    )
                }
            }

            Text(
                text = buildAnnotatedString {
                    append("${node.subscriptionName} ")
                    withStyle(
                        SpanStyle(
                            fontFamily = com.ambi.vpn.ui.theme.JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                        ),
                    ) {
                        append(node.protocol.uppercase())
                    }
                    if (node.needsXrayBridge) append(" · Xray")
                    if (metrics?.udpOk == false) {
                        withStyle(SpanStyle(color = AmbiColors.DangerText)) {
                            append(" · UDP ✗")
                        }
                    } else if (metrics?.udpOk == true) {
                        val loss = metrics.udpLossPct ?: 0
                        val rtt = metrics.udpRttMs ?: 0L
                        val udpTone = if (loss >= 3) AmbiColors.AmberText else AmbiColors.OkText
                        withStyle(SpanStyle(color = udpTone)) {
                            if (loss >= 3) append(" · UDP $loss%")
                            else append(" · UDP ${rtt}мс")
                        }
                    }
                    if (metrics?.needsFragment == true) {
                        append(" · фрагм.")
                    }
                },
                fontSize = 11.5.sp,
                color = AmbiColors.TextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            Text(
                text = roleOrIssue,
                fontSize = 11.5.sp,
                color = if (hasProblem || isAiGeoblocked) AmbiColors.AmberText else AmbiColors.TextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Column(
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            Text(
                text = speedStr,
                style = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium).ambiMono(),
                color = AmbiColors.TextPrimary,
                textAlign = TextAlign.End,
            )
            Text(
                text = pingStr,
                style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                color = AmbiColors.TextSecondary,
                textAlign = TextAlign.End,
            )
        }

        Box {
            AmbiSquareIconButton(
                onClick = { menuExpanded = true },
                contentDescription = "Действия с сервером",
            ) {
                Text(
                    text = "⋯",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = AmbiColors.TextPrimary,
                )
            }
            AmbiDropdownMenu(
                expanded = menuExpanded,
                onDismissRequest = { menuExpanded = false },
                actions = listOf(
                    AmbiMenuAction("Выбрать для основного") { onSelectMain() },
                    AmbiMenuAction("Выбрать для ИИ") { onSelectAi() },
                    AmbiMenuAction("Замерить скорость", enabled = !scanning) { onTestSpeed() },
                    AmbiMenuAction("Назначить роль…") { onConfigureRole() },
                ),
            )
        }
    }
}

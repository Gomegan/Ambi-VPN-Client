package com.ambi.vpn.ui.modals

import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ambi.vpn.R
import com.ambi.vpn.core.AppIconCache
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.InstalledAppInfo
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.RoleOverrides
import com.ambi.vpn.core.RoutePolicies
import com.ambi.vpn.core.SubscriptionPriorities
import com.ambi.vpn.core.SubscriptionPublicView
import com.ambi.vpn.core.TrafficScenarios
import com.ambi.vpn.ui.theme.AmbiBadge
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.AmbiSearchField
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.AmbiSquareIconButton
import com.ambi.vpn.ui.theme.BadgeTone
import com.ambi.vpn.ui.theme.CountryCodeFlag
import com.ambi.vpn.ui.theme.OnestFontFamily
import com.ambi.vpn.ui.theme.ambiMono
import com.ambi.vpn.ui.theme.geminiBadgeLabel
import com.ambi.vpn.ui.theme.isGeminiGeoblocked
import com.ambi.vpn.ui.theme.isGeminiOk
import com.ambi.vpn.ui.theme.nodeScanMetrics
import com.ambi.vpn.ui.theme.roleLabelRu
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

enum class PickerTarget {
    MAIN,
    AI,
}

@Composable
private fun AmbiDialogContainer(
    title: String,
    onDismiss: () -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
            color = AmbiColors.BgDialog,
            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = title,
                        fontSize = 14.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    AmbiSquareIconButton(
                        onClick = onDismiss,
                        contentDescription = "Закрыть",
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_close_sm),
                            contentDescription = "Закрыть",
                            tint = AmbiColors.TextSecondary,
                            modifier = Modifier.size(12.dp),
                        )
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = AmbiColors.BorderSubtle)
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    content = content,
                )
            }
        }
    }
}

@Composable
internal fun ambiFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = AmbiColors.BgSurfaceMuted,
    unfocusedContainerColor = AmbiColors.BgSurfaceMuted,
    focusedBorderColor = AmbiColors.BorderAccent,
    unfocusedBorderColor = AmbiColors.BorderSubtle,
    focusedTextColor = AmbiColors.TextPrimary,
    unfocusedTextColor = AmbiColors.TextPrimary,
    cursorColor = AmbiColors.TextPrimary,
    focusedPlaceholderColor = AmbiColors.TextMuted,
    unfocusedPlaceholderColor = AmbiColors.TextMuted,
)

@Composable
fun ServerPickerDialog(
    snapshot: AppSnapshot,
    initialTarget: PickerTarget,
    onSelect: (PickerTarget, String?) -> Unit,
    onDismiss: () -> Unit,
) {
    var target by remember(initialTarget) { mutableStateOf(initialTarget) }
    var search by remember { mutableStateOf("") }
    val isAi = target == PickerTarget.AI
    val scen = snapshot.activeScenario

    val contextNote = when {
        isAi -> "Через этот сервер пойдут запросы к ИИ-сервисам."
        scen == TrafficScenarios.BYPASS -> "Через этот сервер пойдёт трафик при активном обходе блокировок."
        snapshot.routePolicy == RoutePolicies.VARIANT_A -> "Через этот сервер пойдёт всё, что выбрано в «Программах и сайтах»."
        else -> "Через этот сервер пойдёт весь трафик, кроме исключений."
    }

    val currentSelection = remember(snapshot, target) {
        if (isAi) {
            snapshot.selectedAiTag?.takeIf { tag ->
                scen == TrafficScenarios.BYPASS ||
                    snapshot.nodes.any { it.tag == tag && it.role != NodeRoles.BYPASS }
            }
        } else if (scen == TrafficScenarios.BYPASS) {
            snapshot.selectedBypassTag
        } else {
            snapshot.selectedMainTag?.takeIf { tag ->
                snapshot.nodes.any { it.tag == tag && it.role != NodeRoles.BYPASS }
            }
        }
    }

    val filtered = remember(snapshot, target, search) {
        val q = search.trim().lowercase()
        val base = snapshot.nodes
            .asSequence()
            .filter { it.role != NodeRoles.DIRECT }
            .filter { !isAi || scen == TrafficScenarios.BYPASS || it.role != NodeRoles.BYPASS }
            .filter { n ->
                q.isEmpty() ||
                    n.displayName.lowercase().contains(q) ||
                    n.countryNameRu.lowercase().contains(q) ||
                    n.countryCode.lowercase().contains(q) ||
                    n.subscriptionName.lowercase().contains(q)
            }
            .toList()

        when {
            isAi -> base.sortedWith(
                compareBy<NodePublicView>(
                    { if (isGeminiOk(nodeScanMetrics(snapshot, it))) 0 else 1 },
                    { if (it.role == NodeRoles.AI_US) 0 else 1 },
                    { nodeScanMetrics(snapshot, it)?.ttfbMs ?: Long.MAX_VALUE },
                ),
            )

            scen == TrafficScenarios.BYPASS -> base.sortedWith(
                compareBy<NodePublicView>(
                    { if (it.role == NodeRoles.BYPASS) 0 else 1 },
                    { if (it.isReserve) 1 else 0 },
                    { nodeScanMetrics(snapshot, it)?.ttfbMs ?: Long.MAX_VALUE },
                ),
            )

            else -> base.sortedWith(
                compareBy<NodePublicView>(
                    { if (it.isReserve) 1 else 0 },
                    { nodeScanMetrics(snapshot, it)?.ttfbMs ?: Long.MAX_VALUE },
                ),
            )
        }
    }

    AmbiDialogContainer(title = "Выбор сервера", onDismiss = onDismiss) {
        AmbiSegmentedControl(
            items = listOf(
                PickerTarget.MAIN to "Основной трафик",
                PickerTarget.AI to "ИИ-сервисы",
            ),
            selected = target,
            onSelect = { target = it },
        )

        Text(
            text = contextNote,
            fontSize = 13.sp,
            color = AmbiColors.TextSecondary,
        )

        AmbiSearchField(
            value = search,
            onValueChange = { search = it },
            accessibleLabel = "Поиск сервера или страны",
        )

        val autoSubtitle = when {
            isAi -> "Лучший из Топ-5 для ИИ и сервисов"
            scen == TrafficScenarios.BYPASS -> "Автовыбор с обходом блокировок"
            else -> "Лучший из Топ-5 · автообход при блокировке"
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .heightIn(max = 360.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            item {
                val isAuto = currentSelection == null
                val rowShape = RoundedCornerShape(AmbiDimens.RadiusSegment)
                Surface(
                    shape = rowShape,
                    color = if (isAuto) AmbiColors.BgElevated else AmbiColors.BgSurface,
                    border = if (isAuto) BorderStroke(1.dp, AmbiColors.BorderAccent) else null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = AmbiDimens.RowMinHeight)
                        .clip(rowShape)
                        .clickable { onSelect(target, null) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CountryCodeFlag(countryCode = "", isAi = isAi, size = 22.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isAi) "Автовыбор ИИ" else "Автовыбор",
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = AmbiColors.TextPrimary,
                            )
                            Text(
                                text = autoSubtitle,
                                fontSize = 11.5.sp,
                                color = AmbiColors.TextMuted,
                            )
                        }
                    }
                }
            }

            items(filtered, key = { it.tag }) { node ->
                val selected = currentSelection == node.tag
                val metrics = nodeScanMetrics(snapshot, node)
                val isAiGeoblocked = isAi && isGeminiGeoblocked(metrics)
                val roleHint = when {
                    node.isReserve -> "Резерв"
                    node.role == NodeRoles.BYPASS -> "Обход"
                    isAiGeoblocked -> "Геоблок ИИ"
                    node.role == NodeRoles.AI_US -> "ИИ"
                    isGeminiOk(metrics) -> geminiBadgeLabel(metrics) ?: "ИИ"
                    else -> roleLabelRu(node.role)
                }
                val metricsText = buildList {
                    metrics?.ttfbMs?.let { add("$it мс") }
                    metrics?.phase2Mbps?.let { add(String.format(Locale.US, "%.1f", it)) }
                }.joinToString(" · ")
                val rowShape = RoundedCornerShape(AmbiDimens.RadiusSegment)
                Surface(
                    shape = rowShape,
                    color = if (selected) AmbiColors.BgElevated else AmbiColors.BgSurface,
                    border = if (selected) BorderStroke(1.dp, AmbiColors.BorderAccent) else null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = AmbiDimens.RowMinHeight)
                        .clip(rowShape)
                        .clickable { onSelect(target, node.tag) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CountryCodeFlag(countryCode = node.countryCode, isAi = isAi, size = 22.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = node.displayName,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = AmbiColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = buildAnnotatedString {
                                    append("${node.subscriptionName} ${node.protocol.uppercase()}")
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
                                style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                                color = AmbiColors.TextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (roleHint.isNotBlank()) {
                            Text(
                                text = roleHint,
                                fontSize = 12.sp,
                                color = if (isAiGeoblocked) AmbiColors.AmberText else AmbiColors.TextMuted,
                                maxLines = 1,
                            )
                        }
                        if (metricsText.isNotEmpty()) {
                            Text(
                                text = metricsText,
                                style = TextStyle(fontSize = 12.sp).ambiMono(),
                                color = AmbiColors.TextSecondary,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }

            if (filtered.isEmpty() && search.isNotBlank()) {
                item {
                    Text(
                        text = "Ничего не найдено по запросу «${search.trim()}»",
                        fontSize = 13.sp,
                        color = AmbiColors.TextMuted,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 10.dp),
                    )
                }
            }
        }
    }
}

private val UA_PROFILE_OPTIONS = listOf(
    "happ" to "Happ",
    "incy" to "INCY",
    "ambi" to "Ambi",
    "hiddify" to "Hiddify",
    "v2rayn" to "v2rayN",
    "clash" to "Clash",
    "flclash" to "FlClash",
    "custom" to "Свой UA",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SubscriptionFormDialog(
    editSub: SubscriptionPublicView?,
    prefillSourceType: String = "url",
    prefillUrlOrRaw: String = "",
    prefillUaProfile: String? = null,
    onSaveNew: (
        name: String,
        sourceType: String,
        urlOrRaw: String,
        uaProfile: String,
        customUa: String,
        forceReserve: Boolean?,
    ) -> Unit,
    onSaveEdit: (
        id: String,
        name: String,
        uaProfile: String,
        customUa: String,
        priorityMode: String,
    ) -> Unit,
    isSaving: Boolean,
    errorMessage: String?,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val isEdit = editSub != null
    var sourceType by remember(editSub, prefillSourceType) {
        mutableStateOf(if (isEdit) "url" else prefillSourceType)
    }
    var name by remember(editSub) { mutableStateOf(editSub?.name.orEmpty()) }
    var urlOrRaw by remember(editSub, prefillUrlOrRaw) {
        mutableStateOf(if (isEdit) "" else prefillUrlOrRaw)
    }
    var uaProfile by remember(editSub, prefillUaProfile) {
        mutableStateOf(editSub?.uaProfile?.ifBlank { "happ" } ?: prefillUaProfile ?: "happ")
    }
    var customUa by remember(editSub) { mutableStateOf(editSub?.customUa.orEmpty()) }
    var priorityMode by remember(editSub) {
        mutableStateOf(
            when {
                editSub == null -> "auto"
                !editSub.priorityManual -> "auto"
                editSub.priority == SubscriptionPriorities.RESERVE -> "reserve"
                else -> "primary"
            },
        )
    }

    AmbiDialogContainer(
        title = if (isEdit) "Настройка подписки" else "Добавить подписку",
        onDismiss = onDismiss,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 460.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (!isEdit) {
                AmbiSegmentedControl(
                    items = listOf("url" to "Ссылка / incy://", "raw" to "Список узлов"),
                    selected = sourceType,
                    onSelect = { sourceType = it },
                )
            }

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Название (необязательно)", fontSize = 12.sp) },
                placeholder = { Text("Из подписки", fontSize = 13.sp) },
                textStyle = TextStyle(
                    fontSize = 13.sp,
                    fontFamily = OnestFontFamily,
                    color = AmbiColors.TextPrimary,
                ),
                singleLine = true,
                colors = ambiFieldColors(),
                shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                modifier = Modifier.fillMaxWidth(),
            )

            if (!isEdit) {
                OutlinedTextField(
                    value = urlOrRaw,
                    onValueChange = { urlOrRaw = it },
                    label = {
                        Text(
                            if (sourceType == "raw") "Ссылки vless://, vmess://, hy2:// или JSON"
                            else "Ссылка подписки (https://... или incy://crypt1/...)",
                            fontSize = 12.sp,
                        )
                    },
                    textStyle = TextStyle(
                        fontSize = 13.sp,
                        color = AmbiColors.TextPrimary,
                    ).ambiMono(),
                    maxLines = if (sourceType == "raw") 4 else 2,
                    colors = ambiFieldColors(),
                    shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                    modifier = Modifier.fillMaxWidth(),
                )
                AmbiButton(
                    text = "Вставить из буфера обмена",
                    onClick = {
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                        if (!clip.isNullOrBlank()) {
                            urlOrRaw = clip.trim()
                        }
                    },
                    compact = true,
                )
            }

            Text("Приоритет подписки", fontSize = 12.5.sp, color = AmbiColors.TextSecondary)
            AmbiSegmentedControl(
                items = listOf(
                    "auto" to "Авто",
                    "primary" to "Основная",
                    "reserve" to "Резервная",
                ),
                selected = priorityMode,
                onSelect = { priorityMode = it },
            )

            if (!isEdit || editSub?.hasUrl == true) {
                if (sourceType == "url" || isEdit) {
                    Text("Профиль User-Agent", fontSize = 12.5.sp, color = AmbiColors.TextSecondary)
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        for ((id, label) in UA_PROFILE_OPTIONS) {
                            AmbiFilterPill(
                                text = label,
                                selected = uaProfile == id,
                                onClick = { uaProfile = id },
                            )
                        }
                    }

                    if (uaProfile == "custom") {
                        OutlinedTextField(
                            value = customUa,
                            onValueChange = { customUa = it },
                            label = { Text("Свой User-Agent", fontSize = 12.sp) },
                            textStyle = TextStyle(
                                fontSize = 13.sp,
                                color = AmbiColors.TextPrimary,
                            ).ambiMono(),
                            singleLine = true,
                            colors = ambiFieldColors(),
                            shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }

            if (!errorMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                    color = AmbiColors.DangerBg,
                    border = BorderStroke(1.dp, AmbiColors.DangerBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = errorMessage,
                        fontSize = 12.5.sp,
                        color = AmbiColors.DangerText,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                AmbiButton(
                    text = "Отмена",
                    onClick = onDismiss,
                    enabled = !isSaving,
                )
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        if (editSub != null) {
                            onSaveEdit(editSub.id, name, uaProfile, customUa, priorityMode)
                        } else {
                            val forceReserve = when (priorityMode) {
                                "reserve" -> true
                                "primary" -> false
                                else -> null
                            }
                            onSaveNew(name, sourceType, urlOrRaw, uaProfile, customUa, forceReserve)
                        }
                    },
                    enabled = !isSaving,
                    shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                    border = BorderStroke(1.dp, AmbiColors.AccentPrimary),
                    colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.AccentPrimary, contentColor = AmbiColors.OnFilled),
                ) {
                    if (isSaving) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = AmbiColors.OnFilled,
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(if (isEdit) "Сохранить" else "Добавить", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
    }
}

private val ROLE_OVERRIDE_OPTIONS = listOf(
    RoleOverrides.AUTO to "Автоопределение" to "Определяется автоматически по названию/стране",
    RoleOverrides.EU to "Основной (EU)" to "Участвует в обычном основном маршруте",
    RoleOverrides.AI_US to "ИИ и сервисы" to "Отдельный маршрут для ChatGPT / Gemini / Claude",
    RoleOverrides.BYPASS to "Обход блокировок" to "Используется только в сценарии «Обход блокировок»",
    RoleOverrides.VOICE to "Голос / игры" to "Приоритетный узел для Discord и голосовой связи",
    RoleOverrides.DIRECT to "Скрыть узел" to "Исключён из списков маршрутизации",
)

@Composable
fun NodeRoleDialog(
    node: NodePublicView,
    onSelectRole: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    AmbiDialogContainer(
        title = "Назначение узла",
        onDismiss = onDismiss,
    ) {
        Text(
            text = node.displayName,
            fontSize = 13.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = AmbiColors.TextSecondary,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 360.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for ((pair, desc) in ROLE_OVERRIDE_OPTIONS) {
                val (roleValue, roleTitle) = pair
                val selected = node.overrideRole == roleValue
                val itemShape = RoundedCornerShape(AmbiDimens.RadiusControl)
                Surface(
                    shape = itemShape,
                    color = if (selected) AmbiColors.BgElevated else AmbiColors.BgSurface,
                    border = BorderStroke(1.dp, if (selected) AmbiColors.BorderAccent else AmbiColors.BorderSubtle),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(itemShape)
                        .clickable { onSelectRole(roleValue) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = selected,
                            onClick = { onSelectRole(roleValue) },
                            colors = RadioButtonDefaults.colors(
                                selectedColor = AmbiColors.AccentPrimary,
                                unselectedColor = AmbiColors.TextMuted,
                            ),
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(roleTitle, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
                            Text(desc, fontSize = 11.5.sp, color = AmbiColors.TextSecondary)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun InstalledAppsPickerDialog(
    allApps: List<InstalledAppInfo>,
    isLoading: Boolean,
    initialSelected: Set<String>,
    routePolicy: String,
    onSave: (Set<String>) -> Unit,
    onDismiss: () -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var selected by remember(initialSelected) { mutableStateOf(initialSelected) }
    val title = if (routePolicy == RoutePolicies.VARIANT_A) {
        "Выбрать приложения для VPN"
    } else {
        "Исключить приложения из VPN"
    }

    val filtered = remember(allApps, search, showSystem) {
        val q = search.trim().lowercase()
        allApps.filter { app ->
            (showSystem || !app.isSystemApp || app.packageName in selected) &&
                (q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q))
        }
    }

    AmbiDialogContainer(title = title, onDismiss = onDismiss) {
        AmbiSearchField(
            value = search,
            onValueChange = { search = it },
            accessibleLabel = "Поиск приложения или пакета",
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            AmbiFilterPill(
                text = if (showSystem) "Системные: видны" else "Системные: скрыты",
                selected = showSystem,
                onClick = { showSystem = !showSystem },
            )
            AmbiButton(
                text = "Очистить",
                onClick = { selected = emptySet() },
                compact = true,
            )
        }

        if (isLoading) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(180.dp),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator(color = AmbiColors.AccentPrimary)
            }
        } else if (filtered.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .heightIn(min = 100.dp, max = 160.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (search.isNotBlank()) {
                        "Ничего не найдено по запросу «${search.trim()}»"
                    } else {
                        "Список приложений пуст"
                    },
                    fontSize = 13.sp,
                    color = AmbiColors.TextMuted,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .heightIn(min = 120.dp, max = 380.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                items(filtered, key = { it.packageName }) { app ->
                    val checked = app.packageName in selected
                    AppPickerRow(
                        app = app,
                        checked = checked,
                        onToggle = {
                            selected = if (checked) selected - app.packageName else selected + app.packageName
                        },
                    )
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            AmbiButton(
                text = "Отмена",
                onClick = onDismiss,
            )
            Spacer(Modifier.width(8.dp))
            AmbiButton(
                text = "Готово (${selected.size})",
                onClick = { onSave(selected) },
                kind = AmbiButtonKind.PRIMARY,
            )
        }
    }
}

@Composable
private fun AppPickerRow(
    app: InstalledAppInfo,
    checked: Boolean,
    onToggle: () -> Unit,
) {
    val context = LocalContext.current
    var icon by remember(app.packageName) { mutableStateOf<ImageBitmap?>(AppIconCache.getCached(app.packageName)) }
    LaunchedEffect(app.packageName) {
        if (icon == null) {
            icon = AppIconCache.loadIcon(context, app.packageName)
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
            .background(if (checked) AmbiColors.BgElevated else Color.Transparent)
            .clickable(onClick = onToggle)
            .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        val bmp = icon
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = null,
                modifier = Modifier.size(24.dp),
            )
        } else {
            Icon(
                painter = painterResource(R.drawable.ic_app_default),
                contentDescription = null,
                tint = AmbiColors.TextSecondary,
                modifier = Modifier.size(22.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = app.label,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Medium,
                color = AmbiColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = app.packageName,
                style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                color = AmbiColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Checkbox(
            checked = checked,
            onCheckedChange = { onToggle() },
            colors = CheckboxDefaults.colors(
                checkedColor = AmbiColors.AccentPrimary,
                uncheckedColor = AmbiColors.TextMuted,
            ),
        )
    }
}

@Composable
fun ExportBackupDialog(
    onConfirmExport: (includeSubscriptions: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    var includeSubs by remember { mutableStateOf(false) }

    AmbiDialogContainer(title = "Экспорт резервной копии", onDismiss = onDismiss) {
        Text(
            text = "В файл будут сохранены списки приложений, домены, роли серверов, DNS, стек TUN и HWID.",
            fontSize = 13.sp,
            color = AmbiColors.TextSecondary,
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
                .clickable { includeSubs = !includeSubs }
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(
                checked = includeSubs,
                onCheckedChange = { includeSubs = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = AmbiColors.AccentPrimary,
                    uncheckedColor = AmbiColors.TextMuted,
                ),
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = "Включить подписки и ключи доступа",
                fontSize = 13.5.sp,
                color = AmbiColors.TextPrimary,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            AmbiButton(
                text = "Отмена",
                onClick = onDismiss,
            )
            Spacer(Modifier.width(8.dp))
            AmbiButton(
                text = "Сохранить файл…",
                onClick = { onConfirmExport(includeSubs) },
                kind = AmbiButtonKind.PRIMARY,
            )
        }
    }
}

@Composable
fun ConfirmActionDialog(
    title: String,
    message: String,
    confirmLabel: String,
    isDanger: Boolean = false,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AmbiDialogContainer(title = title, onDismiss = onDismiss) {
        Text(text = message, fontSize = 13.5.sp, color = AmbiColors.TextSecondary)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            AmbiButton(
                text = "Отмена",
                onClick = onDismiss,
            )
            Spacer(Modifier.width(8.dp))
            AmbiButton(
                text = confirmLabel,
                onClick = onConfirm,
                kind = if (isDanger) AmbiButtonKind.DANGER else AmbiButtonKind.PRIMARY,
            )
        }
    }
}

@Composable
fun LicensesDialog(
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    var selectedDoc by remember { mutableStateOf("notices") }
    var contentText by remember { mutableStateOf("Загрузка…") }
    LaunchedEffect(selectedDoc) {
        contentText = "Загрузка…"
        val assetPath = if (selectedDoc == "gpl") "licenses/LICENSE" else "licenses/THIRD_PARTY_NOTICES.txt"
        contentText = withContext(Dispatchers.IO) {
            runCatching {
                context.assets.open(assetPath).bufferedReader(Charsets.UTF_8).use { it.readText() }
            }.getOrElse {
                "Файл лицензии недоступен в текущей сборке."
            }
        }
    }

    AmbiDialogContainer(title = "Лицензии и стороннее ПО", onDismiss = onDismiss) {
        AmbiSegmentedControl(
            items = listOf(
                "notices" to "Компоненты",
                "gpl" to "Лицензия GPL-3.0",
            ),
            selected = selectedDoc,
            onSelect = { selectedDoc = it },
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 180.dp, max = 380.dp)
                .background(AmbiColors.BgSurfaceMuted, RoundedCornerShape(AmbiDimens.RadiusControl))
                .verticalScroll(rememberScrollState())
                .padding(10.dp),
        ) {
            Text(
                text = contentText,
                style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                color = AmbiColors.TextSecondary,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            AmbiButton(text = "Закрыть", onClick = onDismiss)
        }
    }
}

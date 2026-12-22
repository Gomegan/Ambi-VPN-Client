package com.ambi.vpn.ui.screens

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R
import com.ambi.vpn.core.AmbiRepository
import com.ambi.vpn.core.AppIconCache
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.InstalledAppInfo
import com.ambi.vpn.core.RoutePolicies
import com.ambi.vpn.ui.modals.ambiFieldColors
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiDropdownMenu
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.AmbiMenuAction
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSearchField
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.AmbiSegmentedControlRich
import com.ambi.vpn.ui.theme.AmbiSquareIconButton
import com.ambi.vpn.ui.theme.JetBrainsMonoFontFamily
import com.ambi.vpn.ui.theme.ambiMono
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class AppsSubTab {
    APPS,
    DOMAINS,
}

private enum class DomainCategory(val apiName: String, val label: String) {
    US("us", "Через ИИ"),
    EU("eu", "Через основной"),
    DIRECT("direct", "Напрямую"),
    BLOCK("block", "Блокировка"),
}

private val AI_PRESET_PACKAGES = listOf(
    AmbiRepository.GOOGLE_GEMINI_STUB_PKG,
    AmbiRepository.GOOGLE_SEARCH_HOST_PKG,
    "com.openai.chatgpt",
    "com.anthropic.claude",
    "com.deepseek.chat",
    "com.moonshot.kimichat",
    "ai.perplexity.app.android",
    "com.microsoft.copilot",
    "ai.x.grok",
)

private val BROWSER_PRESET_PACKAGES = listOf(
    "com.android.chrome",
    "com.chrome.beta",
    "com.sec.android.app.sbrowser",
    "org.mozilla.firefox",
    "com.brave.browser",
    "com.opera.browser",
    "com.yandex.browser",
    "com.microsoft.emmx",
    "com.vivaldi.browser",
    "com.duckduckgo.mobile.android",
)

private val MESSENGER_PRESET_PACKAGES = listOf(
    "org.telegram.messenger",
    "org.telegram.messenger.web",
    "org.thunderdog.challegram",
    "tw.nekomimi.nekogram",
    "com.radolyn.ayugram",
    "com.discord",
    "com.whatsapp",
    "com.instagram.android",
    "com.google.android.youtube",
)

private val RF_BANKS_PRESET_PACKAGES = listOf(
    "ru.sberbankmobile",
    "com.idamob.tinkoff.android",
    "ru.vtb24.mobilebanking.android",
    "ru.alfabank.mobile.android",
    "ru.alfabank.oavdo.amc",
    "ru.rostel",
    "ru.ozon.app.android",
    "com.wildberries.ru",
    "ru.yandex.taxi",
    "ru.yandex.yandexmaps",
    "ru.beru.android",
    "ru.dublgis.dgismobile",
    "com.vkontakte.android",
    "ru.kinopoisk",
    "com.avito.android",
    "ru.nspk.mirpay",
)

private fun isPkgInstalledDirect(context: Context, pkg: String): Boolean {
    return try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(pkg, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }
}

private fun resolvePackageLabel(context: Context, pkg: String, appsByPkg: Map<String, InstalledAppInfo>): String {
    appsByPkg[pkg]?.label?.takeIf { it.isNotBlank() }?.let { return it }
    return runCatching {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(pkg, 0)
        }
        context.packageManager.getApplicationLabel(info).toString().trim()
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: pkg
}

@Composable
fun AppsScreen(
    snapshot: AppSnapshot?,
    installedApps: List<InstalledAppInfo>,
    appRulesDirty: Boolean,
    onRoutePolicyChange: (String) -> Unit,
    onOpenAppsPicker: () -> Unit,
    onUpdatePackages: (selected: List<String>, excluded: List<String>) -> Unit,
    onReconnect: () -> Unit,
    onAddDomainRule: (listName: String, domain: String) -> Unit,
    onRemoveDomainRule: (listName: String, domain: String) -> Unit,
    onRequestResetDomains: () -> Unit,
    onApplyPresetMessage: (String) -> Unit,
) {
    var subTab by remember { mutableStateOf(AppsSubTab.APPS) }
    var domainCategory by remember { mutableStateOf(DomainCategory.US) }
    var domainInput by remember { mutableStateOf("") }

    if (snapshot == null) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("Загрузка правил…", color = AmbiColors.TextSecondary)
        }
        return
    }

    val activeCount = if (snapshot.routePolicy == RoutePolicies.VARIANT_A) {
        snapshot.androidSelectedPackages.size
    } else {
        snapshot.androidExcludedPackages.size
    }
    val totalDomains = snapshot.domainRules.us.size +
        snapshot.domainRules.eu.size +
        snapshot.domainRules.direct.size +
        snapshot.domainRules.block.size

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = "Программы и сайты",
            fontSize = 20.sp,
            lineHeight = 25.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.20).sp,
            color = AmbiColors.TextPrimary,
        )

        AmbiSegmentedControlRich(
            items = listOf(
                AppsSubTab.APPS to buildAnnotatedString {
                    append("Программы ")
                    withStyle(SpanStyle(color = AmbiColors.TextMuted, fontFamily = JetBrainsMonoFontFamily)) {
                        append(activeCount.toString())
                    }
                },
                AppsSubTab.DOMAINS to buildAnnotatedString {
                    append("Сайты и домены ")
                    withStyle(SpanStyle(color = AmbiColors.TextMuted, fontFamily = JetBrainsMonoFontFamily)) {
                        append(totalDomains.toString())
                    }
                },
            ),
            selected = subTab,
            onSelect = { subTab = it },
        )

        if (subTab == AppsSubTab.APPS) {
            AppsSubTabContent(
                snapshot = snapshot,
                installedApps = installedApps,
                appRulesDirty = appRulesDirty,
                onRoutePolicyChange = onRoutePolicyChange,
                onOpenAppsPicker = onOpenAppsPicker,
                onUpdatePackages = onUpdatePackages,
                onReconnect = onReconnect,
                onApplyPresetMessage = onApplyPresetMessage,
            )
        } else {
            DomainsSubTabContent(
                snapshot = snapshot,
                category = domainCategory,
                domainInput = domainInput,
                onCategoryChange = { domainCategory = it },
                onDomainInputChange = { domainInput = it },
                onAddDomain = {
                    val clean = domainInput.trim()
                    if (clean.isNotEmpty()) {
                        onAddDomainRule(domainCategory.apiName, clean)
                        domainInput = ""
                    }
                },
                onRemoveDomain = { dom -> onRemoveDomainRule(domainCategory.apiName, dom) },
                onRequestReset = onRequestResetDomains,
            )
        }
    }
}

@Composable
private fun AppsSubTabContent(
    snapshot: AppSnapshot,
    installedApps: List<InstalledAppInfo>,
    appRulesDirty: Boolean,
    onRoutePolicyChange: (String) -> Unit,
    onOpenAppsPicker: () -> Unit,
    onUpdatePackages: (selected: List<String>, excluded: List<String>) -> Unit,
    onReconnect: () -> Unit,
    onApplyPresetMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val appsByPkg = remember(installedApps) { installedApps.associateBy { it.packageName } }
    val isVariantA = snapshot.routePolicy == RoutePolicies.VARIANT_A
    val currentPackages = if (isVariantA) snapshot.androidSelectedPackages else snapshot.androidExcludedPackages
    var search by remember { mutableStateOf("") }
    var sortAlpha by remember { mutableStateOf(false) }
    var presetsMenuOpen by remember { mutableStateOf(false) }

    fun addPreset(candidates: List<String>, labelRu: String) {
        val matching = candidates.filter { pkg ->
            appsByPkg.containsKey(pkg) || isPkgInstalledDirect(context, pkg)
        }
        if (matching.isEmpty()) {
            onApplyPresetMessage("На устройстве не найдены приложения из набора «$labelRu»")
            return
        }
        val merged = (currentPackages + matching).distinct()
        if (isVariantA) {
            onUpdatePackages(merged, snapshot.androidExcludedPackages)
        } else {
            onUpdatePackages(snapshot.androidSelectedPackages, merged)
        }
        val addedCount = merged.size - currentPackages.size
        onApplyPresetMessage("Добавлено $addedCount прил. из набора «$labelRu»")
    }

    var resolvedLabels by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    LaunchedEffect(currentPackages, appsByPkg) {
        val map = withContext(Dispatchers.IO) {
            currentPackages.associateWith { pkg -> resolvePackageLabel(context, pkg, appsByPkg) }
        }
        resolvedLabels = map
    }

    val displayedPackages = remember(currentPackages, appsByPkg, resolvedLabels, search, sortAlpha) {
        val q = search.trim().lowercase()
        val pairs = currentPackages.map { pkg ->
            val lbl = resolvedLabels[pkg] ?: appsByPkg[pkg]?.label?.takeIf { it.isNotBlank() } ?: pkg
            pkg to lbl
        }.filter { (pkg, lbl) ->
            q.isEmpty() || lbl.lowercase().contains(q) || pkg.lowercase().contains(q)
        }
        if (sortAlpha) {
            pairs.sortedBy { it.second.lowercase() }
        } else {
            pairs
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                AmbiSegmentedControl(
                    items = listOf(
                        RoutePolicies.VARIANT_A to "Только выбранные",
                        RoutePolicies.VARIANT_B to "Все, кроме исключений",
                    ),
                    selected = snapshot.routePolicy,
                    onSelect = onRoutePolicyChange,
                )
                Text(
                    text = if (isVariantA) {
                        "Через туннель пойдут только приложения из списка"
                    } else {
                        "Через туннель пойдут все приложения, кроме исключений"
                    },
                    fontSize = 12.sp,
                    color = AmbiColors.TextSecondary,
                )
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AmbiSearchField(
                    value = search,
                    onValueChange = { search = it },
                    accessibleLabel = "Поиск приложения",
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    AmbiButton(
                        text = if (isVariantA) "Выбрать приложения…" else "Выбрать исключения…",
                        onClick = onOpenAppsPicker,
                        kind = AmbiButtonKind.PRIMARY,
                        modifier = Modifier.weight(1f),
                    )
                    Box {
                        val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
                        Surface(
                            modifier = Modifier
                                .defaultMinSize(minHeight = AmbiDimens.ButtonHeight)
                                .clip(shape)
                                .clickable { presetsMenuOpen = true },
                            shape = shape,
                            color = AmbiColors.BgElevated,
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Text(
                                    text = "Набор",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = AmbiColors.TextPrimary,
                                )
                                Icon(
                                    painter = painterResource(R.drawable.ic_chevron_down),
                                    contentDescription = null,
                                    tint = AmbiColors.TextPrimary,
                                    modifier = Modifier.size(12.dp),
                                )
                            }
                        }
                        AmbiDropdownMenu(
                            expanded = presetsMenuOpen,
                            onDismissRequest = { presetsMenuOpen = false },
                            actions = listOf(
                                AmbiMenuAction("ИИ-сервисы") { addPreset(AI_PRESET_PACKAGES, "ИИ-сервисы") },
                                AmbiMenuAction("Браузеры") { addPreset(BROWSER_PRESET_PACKAGES, "Браузеры") },
                                AmbiMenuAction("Мессенджеры") { addPreset(MESSENGER_PRESET_PACKAGES, "Мессенджеры") },
                                AmbiMenuAction("Банки и РФ") { addPreset(RF_BANKS_PRESET_PACKAGES, "Банки и РФ") },
                            ),
                        )
                    }
                }
            }
        }

        if (appRulesDirty) {
            item {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                    color = AmbiColors.AmberBg,
                    border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Переподключите TUN для применения изменений.",
                            fontSize = 12.5.sp,
                            color = AmbiColors.AmberText,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        AmbiButton(
                            text = "Переподключить",
                            onClick = onReconnect,
                            compact = true,
                        )
                    }
                }
            }
        }

        if (currentPackages.isEmpty()) {
            item {
                AmbiCard(muted = true) {
                    Text(
                        text = if (isVariantA) {
                            "Список пуст. Сейчас ни одно приложение не направляется в VPN — выберите приложения выше."
                        } else {
                            "Исключений нет. Весь трафик приложений (кроме Ambi) идёт через VPN."
                        },
                        fontSize = 13.5.sp,
                        color = AmbiColors.TextMuted,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            item(key = "apps_list_header") {
                val hdrShape = if (displayedPackages.isEmpty()) {
                    RoundedCornerShape(AmbiDimens.RadiusSurface)
                } else {
                    RoundedCornerShape(topStart = AmbiDimens.RadiusSurface, topEnd = AmbiDimens.RadiusSurface)
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = hdrShape,
                    color = AmbiColors.BgSurface,
                ) {
                    Column {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "Выбрано ${currentPackages.size}",
                                style = TextStyle(fontSize = 12.sp).ambiMono(),
                                color = AmbiColors.TextSecondary,
                            )
                            Text(
                                text = if (sortAlpha) "По алфавиту" else "По порядку",
                                fontSize = 12.sp,
                                color = AmbiColors.TextSecondary,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
                                    .clickable { sortAlpha = !sortAlpha }
                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                        AmbiPanelDivider()
                        if (displayedPackages.isEmpty()) {
                            Text(
                                text = "Ничего не найдено",
                                fontSize = 13.sp,
                                color = AmbiColors.TextMuted,
                                modifier = Modifier.padding(16.dp),
                            )
                        }
                    }
                }
            }
            val lastIdx = displayedPackages.lastIndex
            itemsIndexed(displayedPackages, key = { _, (pkg, _) -> pkg }) { index, (pkg, label) ->
                val rowShape = if (index == lastIdx) {
                    RoundedCornerShape(bottomStart = AmbiDimens.RadiusSurface, bottomEnd = AmbiDimens.RadiusSurface)
                } else {
                    RoundedCornerShape(0.dp)
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = rowShape,
                    color = AmbiColors.BgSurface,
                ) {
                    Column {
                        SelectedPackageRow(
                            packageName = pkg,
                            label = label,
                            isVariantA = isVariantA,
                            onRemove = {
                                val updated = currentPackages.filterNot { it == pkg }
                                if (isVariantA) {
                                    onUpdatePackages(updated, snapshot.androidExcludedPackages)
                                } else {
                                    onUpdatePackages(snapshot.androidSelectedPackages, updated)
                                }
                            },
                        )
                        if (index < lastIdx) AmbiPanelDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun SelectedPackageRow(
    packageName: String,
    label: String,
    isVariantA: Boolean,
    onRemove: () -> Unit,
) {
    val context = LocalContext.current
    var icon by remember(packageName) { mutableStateOf<ImageBitmap?>(AppIconCache.getCached(packageName)) }
    LaunchedEffect(packageName) {
        if (icon == null) {
            icon = AppIconCache.loadIcon(context, packageName)
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = AmbiDimens.RowLargeHeight)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        val bmp = icon
        if (bmp != null) {
            Image(bitmap = bmp, contentDescription = null, modifier = Modifier.size(20.dp))
        } else {
            Icon(
                painter = painterResource(R.drawable.ic_app_default),
                contentDescription = null,
                tint = AmbiColors.TextSecondary,
                modifier = Modifier.size(20.dp),
            )
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = label,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Medium,
                color = AmbiColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            val subtitle = if (isVariantA && packageName == AmbiRepository.GOOGLE_GEMINI_STUB_PKG) {
                "$packageName · через приложение Google"
            } else {
                packageName
            }
            Text(
                text = subtitle,
                style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                color = AmbiColors.TextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        AmbiSquareIconButton(
            onClick = onRemove,
            contentDescription = "Удалить",
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_close_sm),
                contentDescription = null,
                tint = AmbiColors.TextPrimary,
                modifier = Modifier.size(12.dp),
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DomainsSubTabContent(
    snapshot: AppSnapshot,
    category: DomainCategory,
    domainInput: String,
    onCategoryChange: (DomainCategory) -> Unit,
    onDomainInputChange: (String) -> Unit,
    onAddDomain: () -> Unit,
    onRemoveDomain: (String) -> Unit,
    onRequestReset: () -> Unit,
) {
    val domains = when (category) {
        DomainCategory.US -> snapshot.domainRules.us
        DomainCategory.EU -> snapshot.domainRules.eu
        DomainCategory.DIRECT -> snapshot.domainRules.direct
        DomainCategory.BLOCK -> snapshot.domainRules.block
    }

    fun categoryCount(cat: DomainCategory): Int = when (cat) {
        DomainCategory.US -> snapshot.domainRules.us.size
        DomainCategory.EU -> snapshot.domainRules.eu.size
        DomainCategory.DIRECT -> snapshot.domainRules.direct.size
        DomainCategory.BLOCK -> snapshot.domainRules.block.size
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                for (c in DomainCategory.entries) {
                    AmbiFilterPill(
                        text = "${c.label} ${categoryCount(c)}",
                        selected = c == category,
                        onClick = { onCategoryChange(c) },
                    )
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = onDomainInputChange,
                    placeholder = { Text("Например, chatgpt.com", fontSize = 13.sp) },
                    textStyle = TextStyle(
                        fontSize = 13.sp,
                        color = AmbiColors.TextPrimary,
                    ).ambiMono(),
                    singleLine = true,
                    colors = ambiFieldColors(),
                    shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                    modifier = Modifier.weight(1f),
                )
                AmbiButton(
                    text = "Добавить",
                    onClick = onAddDomain,
                    kind = AmbiButtonKind.PRIMARY,
                )
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Правил в списке: ${domains.size}",
                    style = TextStyle(fontSize = 12.5.sp).ambiMono(),
                    color = AmbiColors.TextSecondary,
                )
                AmbiButton(
                    text = "Сбросить домены",
                    onClick = onRequestReset,
                    compact = true,
                )
            }
        }

        if (domains.isEmpty()) {
            item {
                AmbiCard(muted = true) {
                    Text(
                        text = "Доменов в этой категории нет.",
                        fontSize = 13.sp,
                        color = AmbiColors.TextMuted,
                        modifier = Modifier.padding(14.dp),
                    )
                }
            }
        } else {
            val lastIdx = domains.lastIndex
            itemsIndexed(domains, key = { _, d -> "${category.apiName}:$d" }) { index, domain ->
                val rowShape = when {
                    domains.size == 1 -> RoundedCornerShape(AmbiDimens.RadiusSurface)
                    index == 0 -> RoundedCornerShape(topStart = AmbiDimens.RadiusSurface, topEnd = AmbiDimens.RadiusSurface)
                    index == lastIdx -> RoundedCornerShape(bottomStart = AmbiDimens.RadiusSurface, bottomEnd = AmbiDimens.RadiusSurface)
                    else -> RoundedCornerShape(0.dp)
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = rowShape,
                    color = AmbiColors.BgSurface,
                ) {
                    Column {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = domain,
                                style = TextStyle(fontSize = 12.5.sp).ambiMono(),
                                color = AmbiColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            AmbiSquareIconButton(
                                onClick = { onRemoveDomain(domain) },
                                contentDescription = "Удалить домен",
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_close_sm),
                                    contentDescription = null,
                                    tint = AmbiColors.TextPrimary,
                                    modifier = Modifier.size(12.dp),
                                )
                            }
                        }
                        if (index < lastIdx) AmbiPanelDivider()
                    }
                }
            }
        }
    }
}

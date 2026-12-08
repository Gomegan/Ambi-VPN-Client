package com.ambi.vpn.ui.screens

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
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
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.AmbiSquareIconButton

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
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "Приложения и сайты",
            fontSize = 18.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.15).sp,
            color = AmbiColors.TextPrimary,
        )

        AmbiSegmentedControl(
            items = listOf(
                AppsSubTab.APPS to "Приложения ($activeCount)",
                AppsSubTab.DOMAINS to "Сайты и домены ($totalDomains)",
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

@OptIn(ExperimentalLayoutApi::class)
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

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            AmbiSegmentedControl(
                items = listOf(
                    RoutePolicies.VARIANT_A to "Только выбранные (${snapshot.androidSelectedPackages.size})",
                    RoutePolicies.VARIANT_B to "Все, кроме (${snapshot.androidExcludedPackages.size})",
                ),
                selected = snapshot.routePolicy,
                onSelect = onRoutePolicyChange,
            )
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AmbiButton(
                    text = if (isVariantA) "Выбрать приложения…" else "Выбрать исключения…",
                    onClick = onOpenAppsPicker,
                    kind = AmbiButtonKind.PRIMARY,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Наборы:",
                        fontSize = 12.sp,
                        color = AmbiColors.TextMuted,
                        maxLines = 1,
                    )
                    AmbiFilterPill(
                        text = "+ ИИ-сервисы",
                        selected = false,
                        onClick = { addPreset(AI_PRESET_PACKAGES, "ИИ-сервисы") },
                    )
                    AmbiFilterPill(
                        text = "+ Браузеры",
                        selected = false,
                        onClick = { addPreset(BROWSER_PRESET_PACKAGES, "Браузеры") },
                    )
                    AmbiFilterPill(
                        text = "+ Мессенджеры",
                        selected = false,
                        onClick = { addPreset(MESSENGER_PRESET_PACKAGES, "Мессенджеры") },
                    )
                    AmbiFilterPill(
                        text = "+ Банки и РФ",
                        selected = false,
                        onClick = { addPreset(RF_BANKS_PRESET_PACKAGES, "Банки и РФ") },
                    )
                }
            }
        }

        if (appRulesDirty) {
            item {
                Surface(
                    shape = RoundedCornerShape(AmbiDimens.RadiusCard),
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
                        fontSize = 13.sp,
                        color = AmbiColors.TextSecondary,
                        modifier = Modifier.padding(14.dp),
                    )
                }
            }
        } else {
            item {
                AmbiPanelList {
                    currentPackages.forEachIndexed { index, pkg ->
                        if (index > 0) AmbiPanelDivider()
                        val info = appsByPkg[pkg]
                        SelectedPackageRow(
                            packageName = pkg,
                            label = info?.label,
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
                    }
                }
            }
        }
    }
}

@Composable
private fun SelectedPackageRow(
    packageName: String,
    label: String?,
    isVariantA: Boolean,
    onRemove: () -> Unit,
) {
    val context = LocalContext.current
    val resolvedLabel = remember(packageName, label) {
        if (!label.isNullOrBlank()) {
            label
        } else {
            runCatching {
                val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.packageManager.getApplicationInfo(
                        packageName,
                        PackageManager.ApplicationInfoFlags.of(0L),
                    )
                } else {
                    @Suppress("DEPRECATION")
                    context.packageManager.getApplicationInfo(packageName, 0)
                }
                context.packageManager.getApplicationLabel(appInfo).toString().trim()
            }.getOrNull()?.takeIf { it.isNotBlank() } ?: packageName
        }
    }
    var icon by remember(packageName) { mutableStateOf<ImageBitmap?>(AppIconCache.getCached(packageName)) }
    LaunchedEffect(packageName) {
        if (icon == null) {
            icon = AppIconCache.loadIcon(context, packageName)
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        val bmp = icon
        if (bmp != null) {
            Image(bitmap = bmp, contentDescription = null, modifier = Modifier.size(24.dp))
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
                text = resolvedLabel,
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
                style = TextStyle(
                    fontSize = 12.sp,
                    fontFamily = FontFamily.SansSerif,
                    fontFeatureSettings = "tnum, zero 0",
                ),
                color = AmbiColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        AmbiSquareIconButton(
            onClick = onRemove,
            contentDescription = "Удалить",
            isDanger = true,
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_close_sm),
                contentDescription = "Удалить",
                tint = AmbiColors.DangerText,
                modifier = Modifier.size(13.dp),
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
                        text = "${c.label} (${categoryCount(c)})",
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
                        fontFamily = FontFamily.SansSerif,
                        fontFeatureSettings = "tnum, zero 0",
                        color = AmbiColors.TextPrimary,
                    ),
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
                    style = TextStyle(
                        fontSize = 12.5.sp,
                        fontFamily = FontFamily.SansSerif,
                        fontFeatureSettings = "tnum, zero 0",
                    ),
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
                        color = AmbiColors.TextSecondary,
                        modifier = Modifier.padding(14.dp),
                    )
                }
            }
        } else {
            item {
                AmbiPanelList {
                    domains.forEachIndexed { index, domain ->
                        if (index > 0) AmbiPanelDivider()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = domain,
                                style = TextStyle(
                                    fontSize = 13.sp,
                                    fontFamily = FontFamily.SansSerif,
                                    fontFeatureSettings = "tnum, zero 0",
                                ),
                                color = AmbiColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            AmbiButton(
                                text = "Удалить",
                                onClick = { onRemoveDomain(domain) },
                                compact = true,
                            )
                        }
                    }
                }
            }
        }
    }
}

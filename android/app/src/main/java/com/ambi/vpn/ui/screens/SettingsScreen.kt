package com.ambi.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.BuildConfig
import com.ambi.vpn.core.AndroidUpdateInfo
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.DiagnosticsReport
import com.ambi.vpn.core.RuleAssetsSeeder
import com.ambi.vpn.ui.modals.ambiFieldColors
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiMascotCanvas
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSectionLabel
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.AmbiSwitch
import com.ambi.vpn.ui.theme.MascotState
import com.ambi.vpn.ui.theme.formatDateShort

private enum class DiagLogTab {
    REPORT,
    SINGBOX,
    XRAY,
}

@Composable
fun SettingsScreen(
    snapshot: AppSnapshot?,
    autoConnectOnLaunch: Boolean,
    geoUpdating: Boolean,
    diagnostics: DiagnosticsReport?,
    availableUpdate: AndroidUpdateInfo?,
    updateChecking: Boolean,
    updateInstalling: Boolean,
    onSaveDirectDns: (String) -> Unit,
    onSaveHwid: (String) -> Unit,
    onRegenLocalProxy: () -> Unit,
    onReconnectTunnel: () -> Unit,
    onSetAutoConnect: (Boolean) -> Unit,
    onSetAutoUpdateSubs: (Boolean) -> Unit,
    onSetSubIntervalHours: (Int) -> Unit,
    onRequestAllowInsecureTls: (Boolean) -> Unit,
    onUpdateGeoRules: () -> Unit,
    onOpenExportBackup: () -> Unit,
    onTriggerImportBackup: () -> Unit,
    onRequestResetSettings: () -> Unit,
    onRefreshDiagnostics: () -> Unit,
    onOpenLicenses: () -> Unit,
    onCheckForUpdate: () -> Unit,
    onInstallUpdate: () -> Unit,
    onToastMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    if (snapshot == null) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("Загрузка настроек…", color = AmbiColors.TextSecondary)
        }
        return
    }

    var dnsInput by remember(snapshot.directDns) { mutableStateOf(snapshot.directDns) }
    var hwidInput by remember(snapshot.deviceHwid) { mutableStateOf(snapshot.deviceHwid) }
    var advancedExpanded by remember { mutableStateOf(false) }
    var diagExpanded by remember { mutableStateOf(false) }
    var logTab by remember { mutableStateOf(DiagLogTab.REPORT) }

    LaunchedEffect(advancedExpanded, diagExpanded) {
        if (advancedExpanded && diagExpanded) {
            onRefreshDiagnostics()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "Настройки",
            fontSize = 18.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.15).sp,
            color = AmbiColors.TextPrimary,
        )

        // Behavior settings (consumer-facing)
        AmbiSectionLabel("Поведение")
        AmbiPanelList {
            SettingsToggleRow(
                title = "Подключаться при запуске Ambi",
                subtitle = "Автоматически поднимать VPN при открытии приложения",
                checked = autoConnectOnLaunch,
                onCheckedChange = onSetAutoConnect,
            )

            AmbiPanelDivider()

            SettingsToggleRow(
                title = "Автообновление подписок",
                subtitle = "Обновлять основные подписки в фоне (без резервных)",
                checked = snapshot.autoUpdateSubscriptions,
                onCheckedChange = onSetAutoUpdateSubs,
            )

            AmbiPanelDivider()

            Column(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Интервал обновления", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                AmbiSegmentedControl(
                    items = listOf(6 to "6 ч", 12 to "12 ч", 24 to "24 ч", 72 to "72 ч"),
                    selected = snapshot.subUpdateIntervalHours,
                    onSelect = onSetSubIntervalHours,
                )
            }
        }

        // Geo databases & backup
        AmbiSectionLabel("Базы и резервные копии")
        AmbiPanelList {
            val geoDate = snapshot.geoUpdatedAt?.let { "Обновлены: ${formatDateShort(it)}" }
                ?: "Встроенная база активна"
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("Базы российских сайтов", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text(
                        text = geoDate,
                        style = TextStyle(
                            fontSize = 12.sp,
                            fontFamily = FontFamily.SansSerif,
                            fontFeatureSettings = "tnum, zero 0",
                        ),
                        color = AmbiColors.TextSecondary,
                    )
                }
                AmbiButton(
                    text = if (geoUpdating) "Обновление…" else "Обновить базы РФ",
                    onClick = onUpdateGeoRules,
                    enabled = !geoUpdating,
                    compact = true,
                )
            }

            AmbiPanelDivider()

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("Резервная копия настроек", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text("Приложения, домены, роли серверов и параметры", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                }
                AmbiButton(
                    text = "Экспорт",
                    onClick = onOpenExportBackup,
                    compact = true,
                )
                AmbiButton(
                    text = "Импорт",
                    onClick = onTriggerImportBackup,
                    compact = true,
                )
            }

            AmbiPanelDivider()

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("Сброс настроек", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text("Вернуть параметры, списки приложений и доменов к исходным", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                }
                AmbiButton(
                    text = "Сбросить настройки",
                    onClick = onRequestResetSettings,
                    compact = true,
                )
            }
        }

        // Collapsed Advanced Settings section (engineering parameters: TUN stack, DNS, HWID, proxy ports, TLS, logs)
        AmbiCard(onClick = { advancedExpanded = !advancedExpanded }) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Расширенные настройки",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                    )
                    Text(
                        text = "Стек TUN, локальный прокси, DNS, HWID и логи",
                        fontSize = 12.sp,
                        color = AmbiColors.TextSecondary,
                    )
                }
                Text(
                    text = if (advancedExpanded) "Свернуть" else "Показать",
                    fontSize = 12.sp,
                    color = AmbiColors.TextSecondary,
                )
            }
        }

        if (advancedExpanded) {
            AmbiPanelList {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Стек TUN",
                            fontSize = 13.5.sp,
                            color = AmbiColors.TextPrimary,
                        )
                        Text(
                            text = "Userspace-стек gVisor для стабильной работы Android VpnService",
                            fontSize = 12.sp,
                            color = AmbiColors.TextSecondary,
                        )
                    }
                    Text(
                        text = "gVisor",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = AmbiColors.TextSecondary,
                    )
                }

                AmbiPanelDivider()

                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Прямой РФ DNS", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text("DNS для российских сайтов и исключений", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = dnsInput,
                            onValueChange = { dnsInput = it },
                            placeholder = {
                                Text(
                                    text = "77.88.8.8",
                                    style = TextStyle(
                                        fontSize = 13.sp,
                                        fontFamily = FontFamily.Monospace,
                                        fontFeatureSettings = "tnum, zero 0",
                                    ),
                                )
                            },
                            textStyle = TextStyle(
                                fontSize = 13.sp,
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum, zero 0",
                                color = AmbiColors.TextPrimary,
                            ),
                            singleLine = true,
                            colors = ambiFieldColors(),
                            shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                            modifier = Modifier.weight(1f),
                        )
                        AmbiButton(
                            text = "Применить",
                            onClick = { onSaveDirectDns(dnsInput) },
                            compact = true,
                        )
                    }
                }

                AmbiPanelDivider()

                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Device HWID (для подписок)", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text("Идентификатор устройства для привязки подписки", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    OutlinedTextField(
                        value = hwidInput,
                        onValueChange = { hwidInput = it },
                        textStyle = TextStyle(
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontFeatureSettings = "tnum, zero 0",
                            color = AmbiColors.TextPrimary,
                        ),
                        singleLine = true,
                        colors = ambiFieldColors(),
                        shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        AmbiButton(
                            text = "Сохранить",
                            onClick = { onSaveHwid(hwidInput) },
                            compact = true,
                        )
                        AmbiButton(
                            text = "Сбросить",
                            onClick = {
                                val def = RuleAssetsSeeder.computeDefaultDeviceHwid(context)
                                hwidInput = def
                                onSaveHwid(def)
                            },
                            compact = true,
                        )
                    }
                }

                AmbiPanelDivider()

                SettingsToggleRow(
                    title = "Разрешить небезопасный TLS (allowInsecure)",
                    subtitle = "Отключает проверку сертификата для узлов с allowInsecure=1. Включайте только при доверии к провайдеру.",
                    checked = snapshot.allowInsecureTls,
                    onCheckedChange = onRequestAllowInsecureTls,
                )

                AmbiPanelDivider()

                val mixedPort = snapshot.mixedPort ?: 17808
                val lpUser = snapshot.localProxyUser
                val lpPass = snapshot.localProxyPassword
                val proxyAddr = "127.0.0.1:$mixedPort"
                val authPrefix = if (lpUser.isNotEmpty() && lpPass.isNotEmpty()) "$lpUser:$lpPass@" else ""
                val httpUrl = "http://$authPrefix$proxyAddr"
                val socksUrl = "socks5://$authPrefix$proxyAddr"
                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text("Локальный прокси (HTTP / SOCKS5)", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                            Text(
                                text = if (snapshot.tunnelRunning && snapshot.mixedPort != null) {
                                    "Активен сейчас · один общий прокси со случайными логином и паролем"
                                } else {
                                    "Активируется при запуске VPN · случайные логин и пароль сохраняются"
                                },
                                fontSize = 12.sp,
                                color = AmbiColors.TextSecondary,
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AmbiButton(
                            text = "Сгенерировать заново",
                            onClick = onRegenLocalProxy,
                            compact = true,
                        )
                    }
                    if (snapshot.localProxyDirty) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(AmbiColors.AmberBg, RoundedCornerShape(AmbiDimens.RadiusControl))
                                .border(1.dp, AmbiColors.AmberBorder, RoundedCornerShape(AmbiDimens.RadiusControl))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "Новые логин и пароль вступят в силу после переподключения.",
                                fontSize = 11.5.sp,
                                color = AmbiColors.AmberText,
                                modifier = Modifier.weight(1f),
                            )
                            AmbiButton(
                                text = "Переподключить",
                                onClick = onReconnectTunnel,
                                compact = true,
                            )
                        }
                    }
                    ProxyCopyRow(
                        label = "Адрес",
                        value = "127.0.0.1",
                        clipLabel = "Ambi Proxy Host",
                        toastText = "Адрес 127.0.0.1 скопирован",
                        onToastMessage = onToastMessage,
                    )
                    ProxyCopyRow(
                        label = "Порт",
                        value = mixedPort.toString(),
                        clipLabel = "Ambi Proxy Port",
                        toastText = "Порт $mixedPort скопирован",
                        onToastMessage = onToastMessage,
                    )
                    ProxyCopyRow(
                        label = "Логин",
                        value = lpUser.ifEmpty { "—" },
                        copyValue = lpUser,
                        clipLabel = "Ambi Proxy Username",
                        toastText = "Логин скопирован",
                        onToastMessage = onToastMessage,
                    )
                    ProxyCopyRow(
                        label = "Пароль",
                        value = lpPass.ifEmpty { "—" },
                        copyValue = lpPass,
                        clipLabel = "Ambi Proxy Password",
                        toastText = "Пароль скопирован",
                        onToastMessage = onToastMessage,
                    )
                    ProxyCopyRow(
                        label = "SOCKS5",
                        value = socksUrl,
                        clipLabel = "Ambi SOCKS5 Proxy",
                        toastText = "SOCKS5-прокси скопирован",
                        onToastMessage = onToastMessage,
                    )
                    ProxyCopyRow(
                        label = "HTTP",
                        value = httpUrl,
                        clipLabel = "Ambi HTTP Proxy",
                        toastText = "HTTP-прокси скопирован",
                        onToastMessage = onToastMessage,
                    )
                }
            }

            AmbiCard(onClick = { diagExpanded = !diagExpanded }) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Диагностика и логи ядер",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = if (diagExpanded) "Свернуть" else "Открыть",
                        fontSize = 12.sp,
                        color = AmbiColors.TextSecondary,
                    )
                }
            }

            if (diagExpanded) {
                val activeLogText = when (logTab) {
                    DiagLogTab.REPORT -> diagnostics?.reportText.orEmpty().ifBlank { "Формирование диагностического отчёта…" }
                    DiagLogTab.SINGBOX -> diagnostics?.singboxLog.orEmpty().ifBlank { "Лог sing-box пока пуст" }
                    DiagLogTab.XRAY -> diagnostics?.xrayLog.orEmpty().ifBlank { "Лог Xray пока пуст" }
                }
                AmbiCard {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AmbiSegmentedControl(
                            items = listOf(
                                DiagLogTab.REPORT to "Отчёт",
                                DiagLogTab.SINGBOX to "sing-box",
                                DiagLogTab.XRAY to "Xray",
                            ),
                            selected = logTab,
                            onSelect = { logTab = it },
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AmbiButton(
                                text = "Обновить",
                                onClick = onRefreshDiagnostics,
                                compact = true,
                            )
                            AmbiButton(
                                text = "Скопировать",
                                onClick = {
                                    val cm = context.getSystemService(ClipboardManager::class.java)
                                    cm?.setPrimaryClip(ClipData.newPlainText("Ambi Log", activeLogText))
                                    onToastMessage("Лог скопирован")
                                },
                                compact = true,
                            )
                        }

                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 120.dp, max = 260.dp)
                                .background(AmbiColors.BgSurfaceMuted, RoundedCornerShape(AmbiDimens.RadiusControl))
                                .border(1.dp, AmbiColors.BorderSubtle, RoundedCornerShape(AmbiDimens.RadiusControl))
                                .padding(10.dp)
                                .verticalScroll(rememberScrollState())
                                .horizontalScroll(rememberScrollState()),
                        ) {
                            Text(
                                text = activeLogText,
                                style = TextStyle(
                                    fontSize = 11.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontFeatureSettings = "zero 0",
                                ),
                                color = AmbiColors.TextSecondary,
                            )
                        }
                    }
                }
            }
        }

        // Bottom About & Updates card matching Windows settings About panel
        AmbiCard {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    AmbiMascotCanvas(
                        state = MascotState.NORMAL,
                        width = 34.dp,
                        height = 24.dp,
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Ambi v${BuildConfig.VERSION_NAME} · Android",
                            style = TextStyle(
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.SansSerif,
                                fontFeatureSettings = "tnum, zero 0",
                            ),
                            color = AmbiColors.TextPrimary,
                        )
                        Text(
                            text = "Умная маршрутизация трафика",
                            fontSize = 12.sp,
                            color = AmbiColors.TextSecondary,
                        )
                    }
                }

                AmbiPanelDivider()

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    if (availableUpdate != null) {
                        AmbiButton(
                            text = if (updateInstalling) "Загрузка…" else "Обновить до v${availableUpdate.latestVersion}",
                            onClick = onInstallUpdate,
                            kind = AmbiButtonKind.PRIMARY,
                            enabled = !updateInstalling,
                            compact = true,
                        )
                    } else {
                        AmbiButton(
                            text = if (updateChecking) "Проверка…" else "Проверить обновления",
                            onClick = onCheckForUpdate,
                            enabled = !updateChecking,
                            compact = true,
                        )
                    }
                    AmbiButton(
                        text = "Лицензии",
                        onClick = onOpenLicenses,
                        compact = true,
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
            Text(subtitle, fontSize = 12.sp, color = AmbiColors.TextSecondary)
        }
        AmbiSwitch(
            checked = checked,
            onCheckedChange = onCheckedChange,
        )
    }
}

@Composable
private fun ProxyCopyRow(
    label: String,
    value: String,
    clipLabel: String,
    toastText: String,
    onToastMessage: (String) -> Unit,
    copyValue: String = value,
) {
    val context = LocalContext.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = label,
            fontSize = 12.5.sp,
            color = AmbiColors.TextSecondary,
            modifier = Modifier.width(64.dp),
        )
        Text(
            text = value,
            style = TextStyle(
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                fontFeatureSettings = "tnum, zero 0",
            ),
            color = AmbiColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        AmbiButton(
            text = "Копировать",
            onClick = {
                val cm = context.getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText(clipLabel, copyValue))
                onToastMessage(toastText)
            },
            enabled = copyValue.isNotEmpty(),
            compact = true,
        )
    }
}

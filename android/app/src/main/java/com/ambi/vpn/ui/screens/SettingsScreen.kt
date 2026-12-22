package com.ambi.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.ui.draw.rotate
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
import com.ambi.vpn.BuildConfig
import com.ambi.vpn.R
import com.ambi.vpn.core.AndroidUpdateInfo
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.DiagnosticsReport
import com.ambi.vpn.core.RuleAssetsSeeder
import com.ambi.vpn.ui.modals.ambiFieldColors
import com.ambi.vpn.ui.theme.AmbiButton
import com.ambi.vpn.ui.theme.AmbiButtonKind
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiDimens
import com.ambi.vpn.ui.theme.AmbiFilterPill
import com.ambi.vpn.ui.theme.AmbiPanelDivider
import com.ambi.vpn.ui.theme.AmbiPanelList
import com.ambi.vpn.ui.theme.AmbiSectionLabel
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
import com.ambi.vpn.ui.theme.AmbiSwitch
import com.ambi.vpn.ui.theme.JetBrainsMonoFontFamily
import com.ambi.vpn.ui.theme.ambiMono
import com.ambi.vpn.ui.theme.formatDateShort

private enum class DiagLogTab {
    REPORT,
    SINGBOX,
    XRAY,
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    snapshot: AppSnapshot?,
    autoConnectOnLaunch: Boolean,
    tunnelSettingsDirty: Boolean = false,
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
    onSetForceTlsFragment: (Boolean) -> Unit,
    onSetTunMtu: (Int?) -> Unit,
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

    LaunchedEffect(diagExpanded) {
        if (diagExpanded) {
            onRefreshDiagnostics()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = "Настройки",
            fontSize = 20.sp,
            lineHeight = 25.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.20).sp,
            color = AmbiColors.TextPrimary,
        )

        if (tunnelSettingsDirty) {
            Surface(
                shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
                color = AmbiColors.AmberBg,
                border = BorderStroke(1.dp, AmbiColors.AmberBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Параметры туннеля изменены — переподключитесь для применения.",
                        fontSize = 12.5.sp,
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
        }

        // 1. Поведение
        AmbiSectionLabel("Поведение")
        AmbiPanelList {
            SettingsToggleRow(
                title = "Подключаться при запуске",
                subtitle = "Автоматически поднимать VPN при открытии приложения",
                checked = autoConnectOnLaunch,
                onCheckedChange = onSetAutoConnect,
            )

            AmbiPanelDivider()

            SettingsToggleRow(
                title = "Автообновление подписок",
                subtitle = "Основные подписки, в фоне",
                checked = snapshot.autoUpdateSubscriptions,
                onCheckedChange = onSetAutoUpdateSubs,
            )

            AmbiPanelDivider()

            Column(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                Text("Интервал обновления", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
                AmbiSegmentedControl(
                    items = listOf(6 to "6 ч", 12 to "12 ч", 24 to "24 ч", 72 to "72 ч"),
                    selected = snapshot.subUpdateIntervalHours,
                    onSelect = onSetSubIntervalHours,
                )
            }
        }

        // 2. Данные
        AmbiSectionLabel("Данные")
        AmbiPanelList {
            val geoDate = snapshot.geoUpdatedAt?.let { "Обновлены ${formatDateShort(it)}" }
                ?: "Встроенная база активна"
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text("Базы российских сайтов", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
                    Text(
                        text = geoDate,
                        style = TextStyle(fontSize = 12.sp).ambiMono(),
                        color = AmbiColors.TextMuted,
                    )
                }
                AmbiButton(
                    text = if (geoUpdating) "Обновление…" else "Обновить",
                    onClick = onUpdateGeoRules,
                    enabled = !geoUpdating,
                    compact = true,
                )
            }

            AmbiPanelDivider()

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text("Резервная копия", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
                    Text("Программы, домены, роли серверов", fontSize = 12.sp, color = AmbiColors.TextMuted)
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
        }

        // 3. Дополнительно
        AmbiSectionLabel("Дополнительно")
        AmbiPanelList {
            SettingsDisclosureRow(
                title = "Расширенные настройки",
                subtitle = "Стек TUN, DNS, HWID, локальный прокси",
                expanded = advancedExpanded,
                onClick = { advancedExpanded = !advancedExpanded },
            )

            if (advancedExpanded) {
                AmbiPanelDivider()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(AmbiColors.BgInput),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Стек TUN", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = AmbiColors.TextPrimary)
                            Text("Фиксирован на gVisor (встроен в Android VpnService, переключение недоступно)", fontSize = 12.sp, color = AmbiColors.TextMuted)
                        }
                        Text(
                            text = "gVisor",
                            style = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.Medium).ambiMono(),
                            color = AmbiColors.TextSecondary,
                        )
                    }

                    AmbiPanelDivider()

                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("TUN MTU", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = AmbiColors.TextPrimary)
                        Text("Размер пакета туннеля (применится после переподключения)", fontSize = 12.sp, color = AmbiColors.TextMuted)
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            val currentMtu = snapshot.tunMtu ?: 0
                            for ((mtuVal, mtuLabel) in listOf(
                                0 to "Авто (1280)",
                                1280 to "1280",
                                1360 to "1360",
                                1400 to "1400",
                                1420 to "1420",
                            )) {
                                AmbiFilterPill(
                                    text = mtuLabel,
                                    selected = currentMtu == mtuVal,
                                    onClick = { onSetTunMtu(if (mtuVal == 0) null else mtuVal) },
                                )
                            }
                        }
                    }

                    AmbiPanelDivider()

                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Прямой РФ DNS", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = AmbiColors.TextPrimary)
                        Text("DNS для российских сайтов и исключений", fontSize = 12.sp, color = AmbiColors.TextMuted)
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
                                        style = TextStyle(fontSize = 13.sp).ambiMono(),
                                    )
                                },
                                textStyle = TextStyle(fontSize = 13.sp, color = AmbiColors.TextPrimary).ambiMono(),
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
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Device HWID", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = AmbiColors.TextPrimary)
                        Text("Идентификатор устройства для привязки подписки", fontSize = 12.sp, color = AmbiColors.TextMuted)
                        OutlinedTextField(
                            value = hwidInput,
                            onValueChange = { hwidInput = it },
                            textStyle = TextStyle(fontSize = 12.5.sp, color = AmbiColors.TextPrimary).ambiMono(),
                            singleLine = true,
                            colors = ambiFieldColors(),
                            shape = RoundedCornerShape(AmbiDimens.RadiusControl),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AmbiButton(text = "Сохранить", onClick = { onSaveHwid(hwidInput) }, compact = true)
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
                        subtitle = "Отключает проверку сертификата для узлов с allowInsecure=1",
                        checked = snapshot.allowInsecureTls,
                        onCheckedChange = onRequestAllowInsecureTls,
                    )

                    AmbiPanelDivider()

                    SettingsToggleRow(
                        title = "Усиленный обход ТСПУ (ClientHello)",
                        subtitle = "Дробит TLS ClientHello для серверов без встроенного finalmask (после переподключения)",
                        checked = snapshot.forceTlsFragment,
                        onCheckedChange = onSetForceTlsFragment,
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
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Локальный прокси (HTTP / SOCKS5)", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = AmbiColors.TextPrimary)
                        Text(
                            text = if (snapshot.tunnelRunning && snapshot.mixedPort != null) {
                                "Активен сейчас · один общий прокси со случайными логином и паролем"
                            } else {
                                "Активируется при запуске VPN · случайные логин и пароль сохраняются"
                            },
                            fontSize = 12.sp,
                            color = AmbiColors.TextMuted,
                        )
                        AmbiButton(text = "Сгенерировать заново", onClick = onRegenLocalProxy, compact = true)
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
                                AmbiButton(text = "Переподключить", onClick = onReconnectTunnel, compact = true)
                            }
                        }
                        ProxyCopyRow("Адрес", "127.0.0.1", "Ambi Proxy Host", "Адрес 127.0.0.1 скопирован", onToastMessage)
                        ProxyCopyRow("Порт", mixedPort.toString(), "Ambi Proxy Port", "Порт $mixedPort скопирован", onToastMessage)
                        ProxyCopyRow("Логин", lpUser.ifEmpty { "—" }, "Ambi Proxy Username", "Логин скопирован", onToastMessage, copyValue = lpUser)
                        ProxyCopyRow("Пароль", lpPass.ifEmpty { "—" }, "Ambi Proxy Password", "Пароль скопирован", onToastMessage, copyValue = lpPass)
                        ProxyCopyRow("SOCKS5", socksUrl, "Ambi SOCKS5 Proxy", "SOCKS5-прокси скопирован", onToastMessage)
                        ProxyCopyRow("HTTP", httpUrl, "Ambi HTTP Proxy", "HTTP-прокси скопирован", onToastMessage)
                    }
                }
            }

            AmbiPanelDivider()

            SettingsDisclosureRow(
                title = "Диагностика и логи",
                subtitle = "Ядра, отчёт, логи sing-box и Xray",
                expanded = diagExpanded,
                onClick = { diagExpanded = !diagExpanded },
            )

            if (diagExpanded) {
                AmbiPanelDivider()
                val activeLogText = when (logTab) {
                    DiagLogTab.REPORT -> diagnostics?.reportText.orEmpty().ifBlank { "Формирование диагностического отчёта…" }
                    DiagLogTab.SINGBOX -> diagnostics?.singboxLog.orEmpty().ifBlank { "Лог sing-box пока пуст" }
                    DiagLogTab.XRAY -> diagnostics?.xrayLog.orEmpty().ifBlank { "Лог Xray пока пуст" }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(AmbiColors.BgInput)
                        .padding(horizontal = 16.dp, vertical = 14.dp),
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
                        AmbiButton(text = "Обновить", onClick = onRefreshDiagnostics, compact = true)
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
                            .background(AmbiColors.BgApp, RoundedCornerShape(AmbiDimens.RadiusControl))
                            .border(1.dp, AmbiColors.BorderSubtle, RoundedCornerShape(AmbiDimens.RadiusControl))
                            .padding(10.dp)
                            .verticalScroll(rememberScrollState())
                            .horizontalScroll(rememberScrollState()),
                    ) {
                        Text(
                            text = activeLogText,
                            style = TextStyle(fontSize = 11.5.sp).ambiMono(),
                            color = AmbiColors.TextSecondary,
                        )
                    }
                }
            }
        }

        // 4. О программе (отдельная группа)
        AmbiSectionLabel("О программе")
        AmbiPanelList {
            val versionSub = if (availableUpdate != null) {
                "Android · доступна v${availableUpdate.latestVersion}"
            } else {
                "Android · установлена последняя версия"
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = buildAnnotatedString {
                            append("Ambi ")
                            withStyle(SpanStyle(fontFamily = JetBrainsMonoFontFamily)) {
                                append(BuildConfig.VERSION_NAME)
                            }
                        },
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                    )
                    Text(
                        text = versionSub,
                        fontSize = 12.sp,
                        color = AmbiColors.TextMuted,
                    )
                }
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
            }

            AmbiPanelDivider()

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenLicenses)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Лицензии",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AmbiColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    painter = painterResource(R.drawable.ic_chevron_right),
                    contentDescription = null,
                    tint = AmbiColors.TextSecondary,
                    modifier = Modifier.size(14.dp),
                )
            }
        }

        // 5. Опасная зона (последней)
        AmbiSectionLabel("Опасная зона")
        AmbiPanelList {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = "Сбросить настройки",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                    )
                    Text(
                        text = "Параметры, приложения и домены вернутся к исходным",
                        fontSize = 12.sp,
                        color = AmbiColors.TextMuted,
                    )
                }
                AmbiButton(
                    text = "Сбросить",
                    onClick = onRequestResetSettings,
                    kind = AmbiButtonKind.OUTLINE_DANGER,
                    compact = true,
                )
            }
        }
    }
}

@Composable
private fun SettingsDisclosureRow(
    title: String,
    subtitle: String,
    expanded: Boolean,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(title, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
            Text(subtitle, fontSize = 12.sp, color = AmbiColors.TextMuted)
        }
        Icon(
            painter = painterResource(R.drawable.ic_chevron_right),
            contentDescription = null,
            tint = AmbiColors.TextSecondary,
            modifier = Modifier
                .size(14.dp)
                .rotate(if (expanded) 90f else 0f),
        )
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
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(title, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)
            Text(subtitle, fontSize = 12.sp, color = AmbiColors.TextMuted)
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
            style = TextStyle(fontSize = 12.sp).ambiMono(),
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

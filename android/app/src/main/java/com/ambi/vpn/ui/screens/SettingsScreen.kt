package com.ambi.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.BuildConfig
import com.ambi.vpn.R
import com.ambi.vpn.core.AndroidUpdateInfo
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.DiagnosticsReport
import com.ambi.vpn.core.RuleAssetsSeeder
import com.ambi.vpn.core.TunStacks
import com.ambi.vpn.ui.modals.ambiFieldColors
import com.ambi.vpn.ui.theme.AmbiCard
import com.ambi.vpn.ui.theme.AmbiColors
import com.ambi.vpn.ui.theme.AmbiSegmentedControl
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
    onSetStack: (String) -> Unit,
    onSaveDirectDns: (String) -> Unit,
    onSaveHwid: (String) -> Unit,
    onSetAutoConnect: (Boolean) -> Unit,
    onSetAutoUpdateSubs: (Boolean) -> Unit,
    onSetSubIntervalHours: (Int) -> Unit,
    onUpdateGeoRules: () -> Unit,
    onOpenExportBackup: () -> Unit,
    onTriggerImportBackup: () -> Unit,
    onRequestResetSettings: () -> Unit,
    onRefreshDiagnostics: () -> Unit,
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
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "Настройки",
            fontSize = 19.sp,
            fontWeight = FontWeight.Bold,
            color = AmbiColors.TextPrimary,
        )

        // Connection settings
        AmbiCard {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Подключение", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Стек TUN", fontSize = 13.sp, color = AmbiColors.TextSecondary)
                    AmbiSegmentedControl(
                        items = listOf(
                            TunStacks.GVISOR to "gVisor",
                            TunStacks.MIXED to "Mixed",
                        ),
                        selected = snapshot.stack,
                        onSelect = onSetStack,
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Прямой РФ DNS", fontSize = 13.sp, color = AmbiColors.TextPrimary)
                    Text("DNS для российских сайтов и исключений", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = dnsInput,
                            onValueChange = { dnsInput = it },
                            placeholder = { Text("77.88.8.8", fontFamily = FontFamily.Monospace) },
                            singleLine = true,
                            colors = ambiFieldColors(),
                            shape = RoundedCornerShape(9.dp),
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            onClick = { onSaveDirectDns(dnsInput) },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                        ) {
                            Text("Применить", fontSize = 12.5.sp)
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Device HWID (для подписок)", fontSize = 13.sp, color = AmbiColors.TextPrimary)
                    OutlinedTextField(
                        value = hwidInput,
                        onValueChange = { hwidInput = it },
                        singleLine = true,
                        colors = ambiFieldColors(),
                        shape = RoundedCornerShape(9.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { onSaveHwid(hwidInput) },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Сохранить", fontSize = 12.5.sp)
                        }
                        OutlinedButton(
                            onClick = {
                                val def = RuleAssetsSeeder.computeDefaultDeviceHwid(context)
                                hwidInput = def
                                onSaveHwid(def)
                            },
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextSecondary),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Сбросить HWID", fontSize = 12.5.sp)
                        }
                    }
                }

                HorizontalDivider(color = AmbiColors.BorderSubtle)

                val mixedPort = snapshot.mixedPort ?: 17808
                val proxyAddr = "127.0.0.1:$mixedPort"
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Локальные прокси-порты", fontSize = 13.sp, color = AmbiColors.TextPrimary)
                    Text(
                        text = if (snapshot.tunnelRunning && snapshot.mixedPort != null) {
                            "Активен сейчас (HTTP и SOCKS5 на одном mixed-порту)"
                        } else {
                            "Порт по умолчанию (активируется при запуске VPN)"
                        },
                        fontSize = 12.sp,
                        color = AmbiColors.TextSecondary,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "HTTP: $proxyAddr",
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            color = AmbiColors.TextPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(ClipboardManager::class.java)
                                cm?.setPrimaryClip(ClipData.newPlainText("Ambi HTTP Proxy", "http://$proxyAddr"))
                                onToastMessage("HTTP-прокси http://$proxyAddr скопирован")
                            },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text("Копировать", fontSize = 11.5.sp)
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "SOCKS5: $proxyAddr",
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            color = AmbiColors.TextPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(ClipboardManager::class.java)
                                cm?.setPrimaryClip(ClipData.newPlainText("Ambi SOCKS5 Proxy", "socks5://$proxyAddr"))
                                onToastMessage("SOCKS5-прокси socks5://$proxyAddr скопирован")
                            },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text("Копировать", fontSize = 11.5.sp)
                        }
                    }
                }
            }
        }

        // Behavior settings
        AmbiCard {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text("Поведение", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)

                SettingsToggleRow(
                    title = "Подключаться при запуске Ambi",
                    subtitle = "Автоматически поднимать VPN при открытии приложения",
                    checked = autoConnectOnLaunch,
                    onCheckedChange = onSetAutoConnect,
                )

                HorizontalDivider(color = AmbiColors.BorderSubtle)

                SettingsToggleRow(
                    title = "Автообновление подписок",
                    subtitle = "Обновлять основные подписки (без резервных)",
                    checked = snapshot.autoUpdateSubscriptions,
                    onCheckedChange = onSetAutoUpdateSubs,
                )

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Интервал обновления", fontSize = 12.5.sp, color = AmbiColors.TextSecondary)
                    AmbiSegmentedControl(
                        items = listOf(6 to "6 ч", 12 to "12 ч", 24 to "24 ч", 72 to "72 ч"),
                        selected = snapshot.subUpdateIntervalHours,
                        onSelect = onSetSubIntervalHours,
                    )
                }
            }
        }

        // Geo databases & backup
        AmbiCard {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Базы и резервные копии", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = AmbiColors.TextPrimary)

                val geoDate = snapshot.geoUpdatedAt?.let { "Обновлены: ${formatDateShort(it)}" }
                    ?: "Встроенная база активна"
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Базы РФ (.srs)", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                        Text(geoDate, fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    }
                    OutlinedButton(
                        onClick = onUpdateGeoRules,
                        enabled = !geoUpdating,
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                    ) {
                        Text(if (geoUpdating) "Обновление…" else "Обновить базы РФ", fontSize = 12.5.sp)
                    }
                }

                HorizontalDivider(color = AmbiColors.BorderSubtle)

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Резервная копия настроек", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                    Text("Приложения, домены, роли серверов и параметры", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = onOpenExportBackup,
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Экспорт", fontSize = 12.5.sp)
                        }
                        OutlinedButton(
                            onClick = onTriggerImportBackup,
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Импорт", fontSize = 12.5.sp)
                        }
                    }
                }

                HorizontalDivider(color = AmbiColors.BorderSubtle)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Сброс настроек", fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
                        Text("Вернуть DNS, домены и политику приложений к исходным", fontSize = 12.sp, color = AmbiColors.TextSecondary)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onRequestResetSettings,
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.Danger),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Сбросить", fontSize = 12.5.sp)
                    }
                }
            }
        }

        // Diagnostics & logs
        AmbiCard(onClick = { diagExpanded = !diagExpanded }) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    painter = painterResource(
                        if (diagExpanded) R.drawable.ic_chevron_up else R.drawable.ic_chevron_down,
                    ),
                    contentDescription = null,
                    tint = AmbiColors.TextSecondary,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "Диагностика и логи",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AmbiColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = if (diagExpanded) "Свернуть" else "Показать",
                    fontSize = 12.sp,
                    color = AmbiColors.TextMuted,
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
                        OutlinedButton(
                            onClick = onRefreshDiagnostics,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                        ) {
                            Text("Обновить", fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(ClipboardManager::class.java)
                                cm?.setPrimaryClip(ClipData.newPlainText("Ambi Log", activeLogText))
                                onToastMessage("Лог скопирован")
                            },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                        ) {
                            Text("Скопировать", fontSize = 12.sp)
                        }
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 120.dp, max = 260.dp)
                            .background(AmbiColors.BgSurfaceMuted, RoundedCornerShape(8.dp))
                            .padding(10.dp)
                            .verticalScroll(rememberScrollState())
                            .horizontalScroll(rememberScrollState()),
                    ) {
                        Text(
                            text = activeLogText,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            color = AmbiColors.TextSecondary,
                        )
                    }
                }
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 2.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Ambi Android · v${BuildConfig.VERSION_NAME}",
                fontSize = 12.sp,
                color = AmbiColors.TextMuted,
                modifier = Modifier.weight(1f),
            )
            if (availableUpdate != null) {
                Button(
                    onClick = onInstallUpdate,
                    enabled = !updateInstalling,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AmbiColors.AccentPrimary),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = if (updateInstalling) "Загрузка…" else "Обновить до v${availableUpdate.latestVersion}",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            } else {
                OutlinedButton(
                    onClick = onCheckForUpdate,
                    enabled = !updateChecking,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, AmbiColors.BorderStrong),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AmbiColors.TextPrimary),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = if (updateChecking) "Проверка…" else "Проверить обновления",
                        fontSize = 12.sp,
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
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, fontSize = 13.5.sp, color = AmbiColors.TextPrimary)
            Text(subtitle, fontSize = 12.sp, color = AmbiColors.TextSecondary)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = AmbiColors.AccentSwitchOn,
                uncheckedThumbColor = AmbiColors.TextSecondary,
                uncheckedTrackColor = AmbiColors.BgElevated,
                uncheckedBorderColor = AmbiColors.BorderStrong,
            ),
        )
    }
}

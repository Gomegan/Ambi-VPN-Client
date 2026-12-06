package com.ambi.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.NodeScanMetrics
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object AmbiColors {
    val BgApp = Color(0xFF121214)
    val BgNav = Color(0xFF161619)
    val BgSurface = Color(0xFF19191D)
    val BgSurfaceMuted = Color(0xFF141417)
    val BgElevated = Color(0xFF202026)
    val BgHover = Color(0xFF24242B)
    val BorderSubtle = Color(0xFF222229)
    val BorderStrong = Color(0xFF2B2B34)
    val BorderAccent = Color(0xFF355A7E)

    val TextPrimary = Color(0xFFE6E8EC)
    val TextSecondary = Color(0xFFA8ADB8)
    val TextMuted = Color(0xFF8E94A1)

    val AccentPrimary = Color(0xFF376894)
    val AccentConnect = Color(0xFF2C7A56)
    val AccentSwitchOn = Color(0xFF347C5B)

    val OkText = Color(0xFFA7D7BC)
    val OkBg = Color(0x1A4ADE80)
    val AmberText = Color(0xFFD6A442)
    val AmberBg = Color(0x1FD6A442)
    val AmberBorder = Color(0xFF4E3C1F)
    val Danger = Color(0xFF9C3838)
    val DangerText = Color(0xFFEBA4A4)
    val DangerBg = Color(0x2E9C3838)
    val DangerBorder = Color(0xFF5C2E2E)
    val SpeedBlue = Color(0xFF9CC8F5)
}

private val AmbiDarkScheme = darkColorScheme(
    primary = AmbiColors.AccentPrimary,
    onPrimary = Color.White,
    secondary = AmbiColors.AccentConnect,
    onSecondary = Color.White,
    background = AmbiColors.BgApp,
    onBackground = AmbiColors.TextPrimary,
    surface = AmbiColors.BgSurface,
    onSurface = AmbiColors.TextPrimary,
    surfaceVariant = AmbiColors.BgElevated,
    onSurfaceVariant = AmbiColors.TextSecondary,
    outline = AmbiColors.BorderStrong,
    error = AmbiColors.Danger,
    onError = Color.White,
)

private val AmbiTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 21.sp,
        color = AmbiColors.TextPrimary,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 19.sp,
        color = AmbiColors.TextPrimary,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        color = AmbiColors.TextPrimary,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        color = AmbiColors.TextPrimary,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        color = AmbiColors.TextPrimary,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        color = AmbiColors.TextSecondary,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 12.sp,
    ),
)

@Composable
fun AmbiTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AmbiDarkScheme,
        typography = AmbiTypography,
        content = content,
    )
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 Б"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    val tb = gb * 1024.0
    return when {
        bytes >= tb -> String.format(Locale.US, "%.2f ТБ", bytes / tb)
        bytes >= gb -> String.format(Locale.US, "%.1f ГБ", bytes / gb)
        bytes >= mb -> String.format(Locale.US, "%.1f МБ", bytes / mb)
        bytes >= kb -> "${bytes / 1024L} КБ"
        else -> "$bytes Б"
    }
}

fun formatSpeed(bps: Long): String {
    return when {
        bps < 1024L -> "$bps Б/с"
        bps < 1024L * 1024L -> "${bps / 1024L} КБ/с"
        else -> String.format(Locale.US, "%.1f МБ/с", bps / (1024.0 * 1024.0))
    }
}

fun formatDateShort(unixSec: Long): String {
    val sdf = SimpleDateFormat("dd.MM.yyyy", Locale.getDefault())
    return sdf.format(Date(unixSec * 1000L))
}

fun pluralNodesRu(n: Int): String {
    val rem100 = n % 100
    val rem10 = n % 10
    val word = when {
        rem100 in 11..14 -> "узлов"
        rem10 == 1 -> "узел"
        rem10 in 2..4 -> "узла"
        else -> "узлов"
    }
    return "$n $word"
}

fun roleLabelRu(role: String): String = when (role) {
    NodeRoles.EU -> "Основной"
    NodeRoles.AI_US -> "ИИ"
    NodeRoles.BYPASS -> "Обход"
    NodeRoles.VOICE -> "Голос"
    NodeRoles.DIRECT -> "Скрыт"
    else -> "Другое"
}

fun nodeScanMetrics(snap: AppSnapshot, node: NodePublicView): NodeScanMetrics? {
    return snap.scan.results[node.tag] ?: snap.scan.results[node.key]
}

fun isGeminiOk(metrics: NodeScanMetrics?): Boolean {
    val status = metrics?.geminiStatus ?: return false
    return status.startsWith("ОК") || status.startsWith("OK")
}

fun geminiBadgeLabel(metrics: NodeScanMetrics?): String? {
    val status = metrics?.geminiStatus ?: return null
    if (!(status.startsWith("ОК") || status.startsWith("OK"))) return null
    val open = status.indexOf('(')
    val close = status.indexOf(')')
    if (open >= 0 && close > open + 1) {
        return "Gemini · ${status.substring(open + 1, close)}"
    }
    return "Gemini"
}

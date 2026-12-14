package com.ambi.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.NodeScanMetrics
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object AmbiColors {
    val BgApp = Color(0xFF0D0D0F)
    val BgNav = Color(0xFF111114)
    val BgSurface = Color(0xFF151519)
    val BgSurfaceMuted = Color(0xFF121216)
    val BgElevated = Color(0xFF1C1C22)
    val BgHover = Color(0xFF23232B)
    val BgDialog = Color(0xFF18181D)
    val BgToast = Color(0xFF1D1E24)

    val BorderSubtle = Color(0xFF202028)
    val BorderStrong = Color(0xFF2D2D38)
    val BorderToast = Color(0xFF2E303B)
    val BorderAccent = Color(0xFF3B6FA8)
    val BorderPrimaryBtn = Color(0xFF487CAB)
    val BorderConnectBtn = Color(0xFF348A62)
    val BorderDangerBtn = Color(0xFFB34A4A)

    val TextPrimary = Color(0xFFF0F2F6)
    val TextSecondary = Color(0xFF9BA1AE)
    val TextMuted = Color(0xFF6C7280)

    val AccentPrimary = Color(0xFF3B6FA8)
    val AccentConnect = Color(0xFF238056)
    val AccentSwitchOn = Color(0xFF238056)
    val SwitchOffTrack = Color(0xFF2B2B34)

    val OkText = Color(0xFF9DD4B5)
    val OkBg = Color(0x26238056)
    val OkBorder = Color(0x59238056)

    val AmberText = Color(0xFFE0B458)
    val AmberBg = Color(0x24D9A848)
    val AmberBorder = Color(0x59D9A848)

    val Danger = Color(0xFF9E3B3B)
    val DangerText = Color(0xFFEEA8A8)
    val DangerBg = Color(0x299E3B3B)
    val DangerBorder = Color(0x73B24646)
    val ToastErrorBorder = Color(0x8CB24646)

    val ToastInfoIcon = Color(0xFF2F8BF0)
    val ToastErrIcon = Color(0xFFD94B4B)
    val SpeedBlue = Color(0xFF8ABAF0)
}

object AmbiDimens {
    val RadiusCard = 8.dp
    val RadiusControl = 7.dp
    val RadiusBadge = 5.dp
    val RadiusDialog = 10.dp
    val RadiusToast = 10.dp
    val RadiusSegmentedTrack = 8.dp
    val RadiusSegmentedItem = 6.dp
    val SquareBtnSize = 34.dp
    val MinTouchTarget = 48.dp
}

fun TextStyle.ambiNum(): TextStyle = copy(
    fontFamily = FontFamily.SansSerif,
    fontFeatureSettings = "tnum, zero 0",
)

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
    inverseSurface = AmbiColors.BgToast,
    inverseOnSurface = AmbiColors.TextPrimary,
    inversePrimary = AmbiColors.SpeedBlue,
    outline = AmbiColors.BorderStrong,
    error = AmbiColors.Danger,
    onError = Color.White,
)

private val AmbiTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 21.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.15).sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.5.sp,
        lineHeight = 20.sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.5.sp,
        lineHeight = 19.sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 17.sp,
        fontFeatureSettings = "tnum, zero 0",
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontFeatureSettings = "tnum, zero 0",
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

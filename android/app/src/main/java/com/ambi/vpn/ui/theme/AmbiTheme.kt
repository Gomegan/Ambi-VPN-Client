package com.ambi.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R
import com.ambi.vpn.core.AppSnapshot
import com.ambi.vpn.core.NodePublicView
import com.ambi.vpn.core.NodeRoles
import com.ambi.vpn.core.NodeScanMetrics
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

val OnestFontFamily: FontFamily = FontFamily(
    Font(R.font.onest_regular, FontWeight.Normal),
    Font(R.font.onest_medium, FontWeight.Medium),
    Font(R.font.onest_semibold, FontWeight.SemiBold),
    Font(R.font.onest_bold, FontWeight.Bold),
)

val JetBrainsMonoFontFamily: FontFamily = FontFamily(
    Font(R.font.jetbrains_mono_regular, FontWeight.Normal),
    Font(R.font.jetbrains_mono_medium, FontWeight.Medium),
)

object AmbiColors {
    val BgApp = Color(0xFF0D0D0F)
    val BgNav = Color(0xFF111114)
    val BgSurface = Color(0xFF151519)
    val BgInput = Color(0xFF121216)
    val BgSurfaceMuted = BgInput
    val BgElevated = Color(0xFF1C1C22)
    val BgHover = Color(0xFF23232B)
    val Track = BgHover
    val BgDialog = Color(0xFF18181D)
    val BgModal = BgDialog
    val BgToast = BgDialog

    val BorderSubtle = Color(0xFF202028)
    val BorderStrong = Color(0xFF2D2D38)
    val BorderToast = BorderStrong
    val BorderAccent = Color(0xFF3B6FA8)
    val FlagBorder = Color(0x24FFFFFF)

    val TextPrimary = Color(0xFFF0F2F6)
    val TextSecondary = Color(0xFF9BA1AE)
    val TextMuted = Color(0xFF858C9B)

    val AccentPrimary = Color(0xFF3B6FA8)
    val AccentConnect = Color(0xFF238056)
    val AccentSwitchOn = AccentConnect
    val SwitchOffTrack = Color(0xFF2B2B34)
    val SwitchOffThumb = Color(0xFFD0D5DF)

    val OnFilled = Color(0xFFF4F7FB)
    val Link = Color(0xFF9CC8F5)
    val FocusRing = Color(0xFF5B93D1)

    val OkText = Color(0xFF9DD4B5)
    val OkBg = Color(0x26238056)
    val OkBorder = Color(0x59238056)

    val AmberText = Color(0xFFE0B458)
    val AmberBg = Color(0x24E0B458)
    val AmberBorder = Color(0x59E0B458)

    val Danger = Color(0xFF9E3B3B)
    val DangerText = Color(0xFFEEA8A8)
    val DangerBg = Color(0x299E3B3B)
    val DangerBorder = Color(0x8C9E3B3B)
    val ToastErrorBorder = DangerBorder

    val ToastInfoIcon = Color(0xFF2F8BF0)
    val ToastErrIcon = Color(0xFFD94B4B)
    val SpeedBlue = Link

    val MascotGillOn = Color(0xFFD47A74)
    val MascotGillOff = Color(0xFF5A5E68)
    val MascotGillBypass = Color(0xFFD49B54)
    val MascotBody = Color(0xFFE6E8EC)
    val MascotBodyOff = Color(0xFFC8CCD4)
    val MascotEyes = Color(0xFF18181C)
}

object AmbiDimens {
    // Strictly 4 spec radii: 6 / 8 / 12 / 999 dp
    val RadiusControl = 6.dp
    val RadiusSegment = 8.dp
    val RadiusSurface = 12.dp
    val RadiusPill = 999.dp

    val SwitchWidth = 34.dp
    val SwitchHeight = 20.dp
    val SwitchThumbSize = 14.dp
    val SquareBtnSize = 32.dp
    val ButtonHeight = 32.dp
    val CtaHeight = 44.dp
    val CtaMinWidth = 188.dp
    val RowMinHeight = 46.dp
    val RowLargeHeight = 50.dp
    val MinTouchTarget = 44.dp
}

fun TextStyle.ambiMono(): TextStyle = copy(
    fontFamily = JetBrainsMonoFontFamily,
    fontFeatureSettings = "tnum, zero 0",
)

fun TextStyle.ambiNum(): TextStyle = ambiMono()

private val AmbiDarkScheme = darkColorScheme(
    primary = AmbiColors.AccentPrimary,
    onPrimary = AmbiColors.OnFilled,
    secondary = AmbiColors.AccentConnect,
    onSecondary = AmbiColors.OnFilled,
    background = AmbiColors.BgApp,
    onBackground = AmbiColors.TextPrimary,
    surface = AmbiColors.BgSurface,
    onSurface = AmbiColors.TextPrimary,
    surfaceVariant = AmbiColors.BgElevated,
    onSurfaceVariant = AmbiColors.TextSecondary,
    inverseSurface = AmbiColors.BgDialog,
    inverseOnSurface = AmbiColors.TextPrimary,
    inversePrimary = AmbiColors.Link,
    outline = AmbiColors.BorderStrong,
    error = AmbiColors.Danger,
    onError = AmbiColors.OnFilled,
)

private val AmbiTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 28.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.56).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.22).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        lineHeight = 25.sp,
        letterSpacing = (-0.20).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 19.sp,
    ),
    titleSmall = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 19.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 13.sp,
        lineHeight = 17.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = OnestFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 11.5.sp,
        lineHeight = 15.sp,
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

fun isGeminiGeoblocked(metrics: NodeScanMetrics?): Boolean {
    val status = metrics?.geminiStatus ?: return false
    return status.startsWith("Геоблок", ignoreCase = true) ||
        status.startsWith("Нет доступа", ignoreCase = true)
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

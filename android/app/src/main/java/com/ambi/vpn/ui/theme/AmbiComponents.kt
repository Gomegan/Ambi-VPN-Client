package com.ambi.vpn.ui.theme

import androidx.annotation.DrawableRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ambi.vpn.R

enum class BadgeTone {
    OK,
    NEUTRAL,
    WARN,
}

enum class MascotState {
    OFF,
    NORMAL,
    BYPASS,
}

@Composable
fun AmbiCard(
    modifier: Modifier = Modifier,
    selected: Boolean = false,
    muted: Boolean = false,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val bg = when {
        selected -> Color(0xFF1C2330)
        muted -> AmbiColors.BgSurfaceMuted
        else -> AmbiColors.BgSurface
    }
    val border = if (selected) AmbiColors.BorderAccent else AmbiColors.BorderSubtle
    val shape = RoundedCornerShape(12.dp)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clip(shape).clickable(onClick = onClick) else Modifier),
        shape = shape,
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Column(content = content)
    }
}

@Composable
fun AmbiBadge(
    text: String,
    tone: BadgeTone,
    modifier: Modifier = Modifier,
) {
    val (bg, fg, border) = when (tone) {
        BadgeTone.OK -> Triple(AmbiColors.OkBg, AmbiColors.OkText, Color(0xFF284735))
        BadgeTone.WARN -> Triple(AmbiColors.AmberBg, AmbiColors.AmberText, AmbiColors.AmberBorder)
        BadgeTone.NEUTRAL -> Triple(AmbiColors.BgElevated, AmbiColors.TextSecondary, AmbiColors.BorderStrong)
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
            fontSize = 11.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = fg,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun AmbiFilterPill(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(8.dp)
    val bg = if (selected) AmbiColors.AccentPrimary else AmbiColors.BgSurface
    val fg = if (selected) Color.White else AmbiColors.TextSecondary
    val border = if (selected) AmbiColors.AccentPrimary else AmbiColors.BorderStrong

    Surface(
        modifier = modifier.clip(shape).clickable(onClick = onClick),
        shape = shape,
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
            fontSize = 12.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = fg,
            maxLines = 1,
        )
    }
}

@Composable
fun <T> AmbiSegmentedControl(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val trackShape = RoundedCornerShape(10.dp)
    val itemShape = RoundedCornerShape(8.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(AmbiColors.BgSurfaceMuted, trackShape)
            .border(1.dp, AmbiColors.BorderSubtle, trackShape)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for ((value, label) in items) {
            val isSelected = value == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(itemShape)
                    .background(if (isSelected) AmbiColors.BgHover else Color.Transparent, itemShape)
                    .then(
                        if (isSelected) {
                            Modifier.border(1.dp, AmbiColors.BorderStrong, itemShape)
                        } else {
                            Modifier
                        },
                    )
                    .clickable { onSelect(value) }
                    .padding(horizontal = 6.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    style = TextStyle(
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        platformStyle = PlatformTextStyle(includeFontPadding = false),
                    ),
                    color = if (isSelected) AmbiColors.TextPrimary else AmbiColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun AmbiMascotCanvas(
    state: MascotState,
    modifier: Modifier = Modifier,
) {
    val gillColor = when (state) {
        MascotState.OFF -> Color(0xFF60646E)
        MascotState.NORMAL -> Color(0xFFD47A74)
        MascotState.BYPASS -> Color(0xFFD49B54)
    }
    val headColor = when (state) {
        MascotState.OFF -> Color(0xFFC8CCD4)
        MascotState.NORMAL, MascotState.BYPASS -> Color(0xFFE6E8EC)
    }

    // Exact proportions from crates/ambi-ui/src/icons.rs (viewBox 38 112 436 296)
    Canvas(modifier = modifier.size(width = 82.dp, height = 56.dp)) {
        val w = size.width
        val h = size.height
        fun sx(v: Float) = ((v - 38f) / 436f) * w
        fun sy(v: Float) = ((v - 112f) / 296f) * h
        val gillStroke = (46f / 436f) * w

        fun gill(x1: Float, y1: Float, x2: Float, y2: Float) {
            drawLine(
                color = gillColor,
                start = Offset(sx(x1), sy(y1)),
                end = Offset(sx(x2), sy(y2)),
                strokeWidth = gillStroke,
                cap = StrokeCap.Round,
            )
        }

        gill(156f, 212f, 108f, 164f)
        gill(144f, 260f, 84f, 244f)
        gill(152f, 304f, 102f, 318f)
        gill(356f, 212f, 404f, 164f)
        gill(368f, 260f, 428f, 244f)
        gill(360f, 304f, 410f, 318f)

        val headPath = Path().apply {
            moveTo(sx(256f), sy(168f))
            cubicTo(sx(334f), sy(168f), sx(386f), sy(210f), sx(386f), sy(274f))
            cubicTo(sx(386f), sy(330f), sx(336f), sy(360f), sx(256f), sy(360f))
            cubicTo(sx(176f), sy(360f), sx(126f), sy(330f), sx(126f), sy(274f))
            cubicTo(sx(126f), sy(210f), sx(178f), sy(168f), sx(256f), sy(168f))
            close()
        }
        drawPath(path = headPath, color = headColor)

        val eyeColor = Color(0xFF18181C)
        if (state == MascotState.OFF) {
            val sleepStroke = (14f / 436f) * w
            drawLine(
                color = eyeColor,
                start = Offset(sx(168f), sy(272f)),
                end = Offset(sx(208f), sy(272f)),
                strokeWidth = sleepStroke,
                cap = StrokeCap.Round,
            )
            drawLine(
                color = eyeColor,
                start = Offset(sx(304f), sy(272f)),
                end = Offset(sx(344f), sy(272f)),
                strokeWidth = sleepStroke,
                cap = StrokeCap.Round,
            )
        } else {
            val eyeR = (18f / 436f) * w
            drawCircle(color = eyeColor, radius = eyeR, center = Offset(sx(188f), sy(272f)))
            drawCircle(color = eyeColor, radius = eyeR, center = Offset(sx(324f), sy(272f)))
        }
    }
}

@DrawableRes
fun flagDrawableRes(countryCode: String): Int? {
    val norm = when (val cc = countryCode.trim().uppercase()) {
        "UK" -> "GB"
        else -> cc
    }
    return when (norm) {
        "AE" -> R.drawable.flag_ae
        "AL" -> R.drawable.flag_al
        "AM" -> R.drawable.flag_am
        "AT" -> R.drawable.flag_at
        "AU" -> R.drawable.flag_au
        "BG" -> R.drawable.flag_bg
        "BR" -> R.drawable.flag_br
        "BY" -> R.drawable.flag_by
        "CA" -> R.drawable.flag_ca
        "CH" -> R.drawable.flag_ch
        "CY" -> R.drawable.flag_cy
        "CZ" -> R.drawable.flag_cz
        "DE" -> R.drawable.flag_de
        "EE" -> R.drawable.flag_ee
        "ES" -> R.drawable.flag_es
        "EU" -> R.drawable.flag_eu
        "FI" -> R.drawable.flag_fi
        "FR" -> R.drawable.flag_fr
        "GB" -> R.drawable.flag_gb
        "GE" -> R.drawable.flag_ge
        "HK" -> R.drawable.flag_hk
        "HU" -> R.drawable.flag_hu
        "IE" -> R.drawable.flag_ie
        "IL" -> R.drawable.flag_il
        "IT" -> R.drawable.flag_it
        "JP" -> R.drawable.flag_jp
        "KR" -> R.drawable.flag_kr
        "KZ" -> R.drawable.flag_kz
        "LT" -> R.drawable.flag_lt
        "LV" -> R.drawable.flag_lv
        "MD" -> R.drawable.flag_md
        "NL" -> R.drawable.flag_nl
        "NO" -> R.drawable.flag_no
        "PL" -> R.drawable.flag_pl
        "PT" -> R.drawable.flag_pt
        "RO" -> R.drawable.flag_ro
        "RS" -> R.drawable.flag_rs
        "RU" -> R.drawable.flag_ru
        "SE" -> R.drawable.flag_se
        "SG" -> R.drawable.flag_sg
        "TR" -> R.drawable.flag_tr
        "UA" -> R.drawable.flag_ua
        "US" -> R.drawable.flag_us
        else -> null
    }
}

@Composable
fun RouteLeadCircleIcon(
    isAi: Boolean,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .size(36.dp)
            .background(AmbiColors.BgElevated, CircleShape)
            .border(1.dp, Color(0xFF282832), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        if (isAi) {
            Icon(
                painter = painterResource(R.drawable.ic_ai_monogram),
                contentDescription = "AI",
                tint = AmbiColors.TextPrimary,
                modifier = Modifier.size(20.dp),
            )
        } else {
            Icon(
                painter = painterResource(R.drawable.ic_globe_route),
                contentDescription = null,
                tint = Color(0xFFC8CDD6),
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
fun CountryCodeFlag(
    countryCode: String,
    isAi: Boolean = false,
    size: Dp = 20.dp,
    modifier: Modifier = Modifier,
) {
    val cc = countryCode.trim().uppercase()
    val resId = flagDrawableRes(cc)

    if (resId != null) {
        Image(
            painter = painterResource(resId),
            contentDescription = cc,
            modifier = modifier
                .size(size)
                .clip(CircleShape)
                .border(0.5.dp, Color(0x2EFFFFFF), CircleShape),
        )
        return
    }

    if (cc.isEmpty() || cc == "WW" || cc == "AUTO") {
        if (isAi) {
            Image(
                painter = painterResource(R.drawable.ic_ai_badge),
                contentDescription = "AI",
                modifier = modifier.size(size),
            )
        } else {
            Icon(
                painter = painterResource(R.drawable.ic_globe_route),
                contentDescription = null,
                tint = AmbiColors.TextSecondary,
                modifier = modifier.size(size),
            )
        }
        return
    }

    Box(
        modifier = modifier
            .size(size)
            .background(AmbiColors.BgElevated, CircleShape)
            .border(1.dp, AmbiColors.BorderStrong, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = cc.take(2),
            style = TextStyle(
                fontSize = 8.5.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                platformStyle = PlatformTextStyle(includeFontPadding = false),
            ),
            color = AmbiColors.TextSecondary,
            maxLines = 1,
        )
    }
}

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
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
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
    DANGER,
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
        selected -> AmbiColors.BgElevated
        muted -> AmbiColors.BgSurfaceMuted
        else -> AmbiColors.BgSurface
    }
    val border = if (selected) AmbiColors.BorderAccent else AmbiColors.BorderSubtle
    val shape = RoundedCornerShape(AmbiDimens.RadiusCard)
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
fun AmbiPanelList(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(AmbiDimens.RadiusCard),
        color = AmbiColors.BgSurface,
        border = BorderStroke(1.dp, AmbiColors.BorderSubtle),
    ) {
        Column(content = content)
    }
}

@Composable
fun AmbiPanelDivider() {
    HorizontalDivider(thickness = 1.dp, color = AmbiColors.BorderSubtle)
}

@Composable
fun AmbiSectionLabel(
    text: String,
    modifier: Modifier = Modifier,
) {
    Text(
        text = text,
        modifier = modifier.padding(bottom = 2.dp),
        fontSize = 12.5.sp,
        fontWeight = FontWeight.SemiBold,
        color = AmbiColors.TextSecondary,
    )
}

enum class AmbiButtonKind {
    SECONDARY,
    PRIMARY,
    CONNECT,
    DANGER,
}

@Composable
fun AmbiButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: AmbiButtonKind = AmbiButtonKind.SECONDARY,
    compact: Boolean = false,
    enabled: Boolean = true,
) {
    val (bg, border, fg) = when (kind) {
        AmbiButtonKind.PRIMARY -> Triple(AmbiColors.AccentPrimary, AmbiColors.BorderPrimaryBtn, Color.White)
        AmbiButtonKind.CONNECT -> Triple(AmbiColors.AccentConnect, AmbiColors.BorderConnectBtn, Color.White)
        AmbiButtonKind.DANGER -> Triple(AmbiColors.Danger, AmbiColors.BorderDangerBtn, Color.White)
        AmbiButtonKind.SECONDARY -> Triple(AmbiColors.BgElevated, AmbiColors.BorderSubtle, AmbiColors.TextPrimary)
    }
    val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
    val padV = if (compact) 6.dp else 9.dp
    val padH = if (compact) 11.dp else 14.dp
    Surface(
        modifier = modifier
            .clip(shape)
            .clickable(enabled = enabled, onClick = onClick),
        shape = shape,
        color = if (enabled) bg else bg.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, if (enabled) border else border.copy(alpha = 0.5f)),
    ) {
        Box(
            modifier = Modifier.padding(horizontal = padH, vertical = padV),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = text,
                fontSize = if (compact) 12.5.sp else 13.sp,
                fontWeight = FontWeight.Medium,
                color = if (enabled) fg else fg.copy(alpha = 0.6f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun AmbiSquareIconButton(
    onClick: () -> Unit,
    contentDescription: String?,
    modifier: Modifier = Modifier,
    isDanger: Boolean = false,
    enabled: Boolean = true,
    icon: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
    Box(
        modifier = modifier
            .defaultMinSize(minWidth = AmbiDimens.MinTouchTarget, minHeight = AmbiDimens.MinTouchTarget)
            .clip(shape)
            .semantics {
                if (!contentDescription.isNullOrBlank()) {
                    this.contentDescription = contentDescription
                }
            }
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier.size(AmbiDimens.SquareBtnSize),
            shape = shape,
            color = AmbiColors.BgElevated,
            border = BorderStroke(1.dp, if (isDanger) AmbiColors.DangerBorder else AmbiColors.BorderSubtle),
        ) {
            Box(contentAlignment = Alignment.Center) {
                icon()
            }
        }
    }
}

@Composable
fun AmbiBadge(
    text: String,
    tone: BadgeTone,
    modifier: Modifier = Modifier,
) {
    val (bg, fg, border) = when (tone) {
        BadgeTone.OK -> Triple(AmbiColors.OkBg, AmbiColors.OkText, AmbiColors.OkBorder)
        BadgeTone.WARN -> Triple(AmbiColors.AmberBg, AmbiColors.AmberText, AmbiColors.AmberBorder)
        BadgeTone.DANGER -> Triple(AmbiColors.DangerBg, AmbiColors.DangerText, AmbiColors.DangerBorder)
        BadgeTone.NEUTRAL -> Triple(AmbiColors.BgElevated, AmbiColors.TextSecondary, AmbiColors.BorderSubtle)
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(AmbiDimens.RadiusBadge),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
            fontSize = 11.5.sp,
            fontWeight = FontWeight.Medium,
            color = fg,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = androidx.compose.ui.text.TextStyle(fontFeatureSettings = "tnum, zero 0"),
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
    val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
    val bg = if (selected) AmbiColors.BgElevated else AmbiColors.BgSurfaceMuted
    val fg = if (selected) AmbiColors.TextPrimary else AmbiColors.TextSecondary
    val border = if (selected) AmbiColors.BorderStrong else AmbiColors.BorderSubtle

    Surface(
        modifier = modifier.clip(shape).clickable(onClick = onClick),
        shape = shape,
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            fontSize = 12.5.sp,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            color = fg,
            maxLines = 1,
            style = androidx.compose.ui.text.TextStyle(fontFeatureSettings = "tnum, zero 0"),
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
    val trackShape = RoundedCornerShape(AmbiDimens.RadiusSegmentedTrack)
    val itemShape = RoundedCornerShape(AmbiDimens.RadiusSegmentedItem)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(AmbiColors.BgSurfaceMuted, trackShape)
            .border(1.dp, AmbiColors.BorderSubtle, trackShape)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        for ((value, label) in items) {
            val isSelected = value == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(itemShape)
                    .background(if (isSelected) AmbiColors.BgElevated else Color.Transparent, itemShape)
                    .clickable { onSelect(value) }
                    .padding(horizontal = 8.dp, vertical = 7.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    style = TextStyle(
                        fontFamily = FontFamily.SansSerif,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        fontFeatureSettings = "tnum, zero 0",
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
fun AmbiSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val trackBg = if (checked) AmbiColors.AccentConnect else AmbiColors.SwitchOffTrack
    val trackBorder = if (checked) AmbiColors.AccentConnect else AmbiColors.BorderSubtle
    val thumbColor = if (checked) Color.White else AmbiColors.TextSecondary
    Box(
        modifier = modifier
            .defaultMinSize(minWidth = AmbiDimens.MinTouchTarget, minHeight = AmbiDimens.MinTouchTarget)
            .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(width = 42.dp, height = 24.dp)
                .clip(CircleShape)
                .background(if (enabled) trackBg else trackBg.copy(alpha = 0.5f), CircleShape)
                .border(1.dp, trackBorder, CircleShape)
                .padding(horizontal = 3.dp),
            contentAlignment = if (checked) Alignment.CenterEnd else Alignment.CenterStart,
        ) {
            Box(
                modifier = Modifier
                    .size(18.dp)
                    .clip(CircleShape)
                    .background(if (enabled) thumbColor else thumbColor.copy(alpha = 0.55f), CircleShape),
            )
        }
    }
}

@Composable
fun AmbiMascotCanvas(
    state: MascotState,
    modifier: Modifier = Modifier,
    width: Dp = 76.dp,
    height: Dp = 54.dp,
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
    Canvas(modifier = modifier.size(width = width, height = height)) {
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
                .border(0.5.dp, Color(0x14FFFFFF), CircleShape),
        )
        return
    }

    if (cc.isEmpty() || cc == "WW" || cc == "AUTO") {
        Icon(
            painter = painterResource(R.drawable.ic_globe_route),
            contentDescription = if (isAi) "AI" else null,
            tint = AmbiColors.TextSecondary,
            modifier = modifier.size(size),
        )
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
                fontWeight = FontWeight.SemiBold,
                fontFamily = FontFamily.SansSerif,
                fontFeatureSettings = "tnum, zero 0",
                platformStyle = PlatformTextStyle(includeFontPadding = false),
            ),
            color = AmbiColors.TextSecondary,
            maxLines = 1,
        )
    }
}

package com.ambi.vpn.ui.theme

import android.provider.Settings
import androidx.annotation.DrawableRes
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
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
    bordered: Boolean = false,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val bg = when {
        selected -> AmbiColors.BgElevated
        muted -> AmbiColors.BgSurfaceMuted
        else -> AmbiColors.BgSurface
    }
    val borderStroke = when {
        selected -> BorderStroke(1.dp, AmbiColors.BorderAccent)
        bordered -> BorderStroke(1.dp, AmbiColors.BorderSubtle)
        else -> null
    }
    val shape = RoundedCornerShape(AmbiDimens.RadiusSurface)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clip(shape).clickable(onClick = onClick) else Modifier),
        shape = shape,
        color = bg,
        border = borderStroke,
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
        shape = RoundedCornerShape(AmbiDimens.RadiusSurface),
        color = AmbiColors.BgSurface,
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
        modifier = modifier.padding(top = 4.dp, bottom = 2.dp),
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
        color = AmbiColors.TextMuted,
    )
}

enum class AmbiButtonKind {
    SECONDARY,
    PRIMARY,
    CONNECT,
    DANGER,
    OUTLINE_DANGER,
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
        AmbiButtonKind.PRIMARY -> Triple(AmbiColors.AccentPrimary, AmbiColors.AccentPrimary, AmbiColors.OnFilled)
        AmbiButtonKind.CONNECT -> Triple(AmbiColors.AccentConnect, AmbiColors.AccentConnect, AmbiColors.OnFilled)
        AmbiButtonKind.DANGER -> Triple(AmbiColors.Danger, AmbiColors.Danger, AmbiColors.OnFilled)
        AmbiButtonKind.OUTLINE_DANGER -> Triple(Color.Transparent, AmbiColors.Danger, AmbiColors.DangerText)
        AmbiButtonKind.SECONDARY -> Triple(AmbiColors.BgElevated, AmbiColors.BorderStrong, AmbiColors.TextPrimary)
    }
    val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
    val padV = if (compact) 6.dp else 8.dp
    val padH = if (compact) 11.dp else 14.dp
    Surface(
        modifier = modifier
            .defaultMinSize(minHeight = if (compact) 32.dp else AmbiDimens.ButtonHeight)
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
                fontSize = if (compact) 12.5.sp else 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) fg else fg.copy(alpha = 0.6f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

data class AmbiMenuAction(
    val label: String,
    val isDanger: Boolean = false,
    val enabled: Boolean = true,
    val onClick: () -> Unit,
)

@Composable
fun AmbiSplitActionButton(
    primaryLabel: String,
    onPrimaryClick: () -> Unit,
    menuActions: List<AmbiMenuAction>,
    menuContentDescription: String,
    modifier: Modifier = Modifier,
) {
    var expanded by remember { mutableStateOf(false) }
    val groupShape = RoundedCornerShape(AmbiDimens.RadiusControl)
    Box(modifier = modifier) {
        Surface(
            shape = groupShape,
            color = AmbiColors.BgElevated,
            border = BorderStroke(1.dp, AmbiColors.BorderStrong),
        ) {
            Row(
                modifier = Modifier.defaultMinSize(minHeight = AmbiDimens.ButtonHeight),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .defaultMinSize(minHeight = AmbiDimens.ButtonHeight)
                        .clickable(onClick = onPrimaryClick)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = primaryLabel,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = AmbiColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .heightIn(min = 24.dp)
                        .background(AmbiColors.BorderStrong),
                )
                Box(
                    modifier = Modifier
                        .size(width = 36.dp, height = AmbiDimens.ButtonHeight)
                        .semantics { this.contentDescription = menuContentDescription }
                        .clickable(role = Role.Button) { expanded = true },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_chevron_down),
                        contentDescription = null,
                        tint = AmbiColors.TextPrimary,
                        modifier = Modifier.size(14.dp),
                    )
                }
            }
        }
        AmbiDropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            actions = menuActions,
        )
    }
}

@Composable
fun AmbiDropdownMenu(
    expanded: Boolean,
    onDismissRequest: () -> Unit,
    actions: List<AmbiMenuAction>,
) {
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = onDismissRequest,
        shape = RoundedCornerShape(AmbiDimens.RadiusSegment),
        containerColor = AmbiColors.BgDialog,
        border = BorderStroke(1.dp, AmbiColors.BorderStrong),
    ) {
        for (action in actions) {
            DropdownMenuItem(
                text = {
                    Text(
                        text = action.label,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Medium,
                        color = when {
                            !action.enabled -> AmbiColors.TextMuted
                            action.isDanger -> AmbiColors.DangerText
                            else -> AmbiColors.TextPrimary
                        },
                    )
                },
                enabled = action.enabled,
                onClick = {
                    onDismissRequest()
                    action.onClick()
                },
            )
        }
    }
}

@Composable
fun AmbiSearchField(
    value: String,
    onValueChange: (String) -> Unit,
    accessibleLabel: String,
    modifier: Modifier = Modifier,
) {
    var focused by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(AmbiDimens.RadiusControl)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 40.dp)
            .semantics { this.contentDescription = accessibleLabel },
        shape = shape,
        color = AmbiColors.BgInput,
        border = BorderStroke(1.dp, if (focused) AmbiColors.FocusRing else AmbiColors.BorderSubtle),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_search),
                contentDescription = null,
                tint = AmbiColors.TextMuted,
                modifier = Modifier.size(18.dp),
            )
            Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = true,
                    textStyle = TextStyle(
                        fontFamily = OnestFontFamily,
                        fontSize = 14.sp,
                        color = AmbiColors.TextPrimary,
                    ),
                    cursorBrush = SolidColor(AmbiColors.TextPrimary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { focused = it.isFocused },
                )
            }
            if (value.isNotEmpty()) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
                        .semantics { this.contentDescription = "Очистить поиск" }
                        .clickable { onValueChange("") },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_close_sm),
                        contentDescription = null,
                        tint = AmbiColors.TextSecondary,
                        modifier = Modifier.size(12.dp),
                    )
                }
            }
        }
    }
}

@Composable
fun AmbiLinkButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .defaultMinSize(minHeight = 32.dp)
            .clip(RoundedCornerShape(AmbiDimens.RadiusControl))
            .clickable(onClick = onClick)
            .padding(horizontal = 2.dp, vertical = 6.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text(
            text = text,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            color = AmbiColors.Link,
        )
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
            border = BorderStroke(1.dp, if (isDanger) AmbiColors.DangerBorder else AmbiColors.BorderStrong),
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
        shape = RoundedCornerShape(AmbiDimens.RadiusControl),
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
            style = TextStyle().ambiMono(),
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
            style = TextStyle(fontFamily = OnestFontFamily),
        )
    }
}

@Composable
fun <T> AmbiSegmentedControl(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    primaryAccent: Boolean = false,
) {
    AmbiSegmentedControlRich(
        items = items.map { (v, l) -> v to AnnotatedString(l) },
        selected = selected,
        onSelect = onSelect,
        modifier = modifier,
        primaryAccent = primaryAccent,
    )
}

@Composable
fun <T> AmbiSegmentedControlRich(
    items: List<Pair<T, AnnotatedString>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    primaryAccent: Boolean = false,
) {
    val trackShape = RoundedCornerShape(AmbiDimens.RadiusSegment)
    val itemShape = RoundedCornerShape(AmbiDimens.RadiusControl)
    val trackBg = if (primaryAccent) AmbiColors.BgInput else AmbiColors.BgSurface
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(trackBg, trackShape)
            .border(1.dp, AmbiColors.BorderSubtle, trackShape)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        for ((value, label) in items) {
            val isSelected = value == selected
            val activeBg = if (primaryAccent) AmbiColors.AccentPrimary else AmbiColors.BgElevated
            val activeFg = if (primaryAccent) AmbiColors.OnFilled else AmbiColors.TextPrimary
            Box(
                modifier = Modifier
                    .weight(1f)
                    .defaultMinSize(minHeight = if (primaryAccent) 36.dp else 32.dp)
                    .clip(itemShape)
                    .background(if (isSelected) activeBg else Color.Transparent, itemShape)
                    .clickable { onSelect(value) }
                    .padding(horizontal = 6.dp, vertical = 7.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    style = TextStyle(
                        fontFamily = OnestFontFamily,
                        fontSize = if (primaryAccent) 12.5.sp else 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        platformStyle = PlatformTextStyle(includeFontPadding = false),
                    ),
                    color = if (isSelected) activeFg else AmbiColors.TextSecondary,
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
    val trackBg = if (checked) AmbiColors.AccentSwitchOn else AmbiColors.SwitchOffTrack
    val thumbColor = if (checked) AmbiColors.OnFilled else AmbiColors.SwitchOffThumb
    val pillShape = RoundedCornerShape(AmbiDimens.RadiusPill)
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
                .size(width = AmbiDimens.SwitchWidth, height = AmbiDimens.SwitchHeight)
                .clip(pillShape)
                .background(if (enabled) trackBg else trackBg.copy(alpha = 0.5f), pillShape)
                .padding(horizontal = 3.dp),
            contentAlignment = if (checked) Alignment.CenterEnd else Alignment.CenterStart,
        ) {
            Box(
                modifier = Modifier
                    .size(AmbiDimens.SwitchThumbSize)
                    .clip(pillShape)
                    .background(if (enabled) thumbColor else thumbColor.copy(alpha = 0.55f), pillShape),
            )
        }
    }
}

@Composable
fun AmbiMascotCanvas(
    state: MascotState,
    modifier: Modifier = Modifier,
    width: Dp = 156.dp,
    height: Dp = 156.dp,
    sway: Boolean = false,
) {
    val context = LocalContext.current
    val animatorEnabled = remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) > 0f
        }.getOrDefault(true)
    }

    val shouldAnimate = sway && animatorEnabled && state != MascotState.OFF
    val swayDeg: Float = if (shouldAnimate) {
        val transition = rememberInfiniteTransition(label = "mascot_gill_sway")
        val value by transition.animateFloat(
            initialValue = -4f,
            targetValue = 5f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1800, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "gill_angle",
        )
        value
    } else {
        0f
    }

    val gillColor = when (state) {
        MascotState.OFF -> AmbiColors.MascotGillOff
        MascotState.NORMAL -> AmbiColors.MascotGillOn
        MascotState.BYPASS -> AmbiColors.MascotGillBypass
    }
    val headColor = when (state) {
        MascotState.OFF -> AmbiColors.MascotBodyOff
        MascotState.NORMAL, MascotState.BYPASS -> AmbiColors.MascotBody
    }

    // Exact proportions from crates/ambi-ui/src/icons.rs (viewBox 48 48 416 416)
    Canvas(modifier = modifier.size(width = width, height = height)) {
        val w = size.width
        val h = size.height
        fun sx(v: Float) = ((v - 48f) / 416f) * w
        fun sy(v: Float) = ((v - 48f) / 416f) * h
        val gillStroke = (50f / 416f) * w

        fun gill(x1: Float, y1: Float, x2: Float, y2: Float) {
            drawLine(
                color = gillColor,
                start = Offset(sx(x1), sy(y1)),
                end = Offset(sx(x2), sy(y2)),
                strokeWidth = gillStroke,
                cap = StrokeCap.Round,
            )
        }

        rotate(degrees = swayDeg, pivot = Offset(sx(156f), sy(260f))) {
            gill(156f, 212f, 108f, 164f)
            gill(144f, 260f, 84f, 244f)
            gill(152f, 304f, 102f, 318f)
        }
        rotate(degrees = -swayDeg, pivot = Offset(sx(356f), sy(260f))) {
            gill(356f, 212f, 404f, 164f)
            gill(368f, 260f, 428f, 244f)
            gill(360f, 304f, 410f, 318f)
        }

        val headPath = Path().apply {
            moveTo(sx(256f), sy(168f))
            cubicTo(sx(334f), sy(168f), sx(386f), sy(210f), sx(386f), sy(274f))
            cubicTo(sx(386f), sy(330f), sx(336f), sy(360f), sx(256f), sy(360f))
            cubicTo(sx(176f), sy(360f), sx(126f), sy(330f), sx(126f), sy(274f))
            cubicTo(sx(126f), sy(210f), sx(178f), sy(168f), sx(256f), sy(168f))
            close()
        }
        drawPath(path = headPath, color = headColor)

        val eyeColor = AmbiColors.MascotEyes
        if (state == MascotState.OFF) {
            val sleepStroke = (20f / 416f) * w
            drawLine(
                color = eyeColor,
                start = Offset(sx(162f), sy(272f)),
                end = Offset(sx(214f), sy(272f)),
                strokeWidth = sleepStroke,
                cap = StrokeCap.Round,
            )
            drawLine(
                color = eyeColor,
                start = Offset(sx(298f), sy(272f)),
                end = Offset(sx(350f), sy(272f)),
                strokeWidth = sleepStroke,
                cap = StrokeCap.Round,
            )
        } else {
            val eyeR = (22f / 416f) * w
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
    size: Dp = 24.dp,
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
                .border(0.5.dp, AmbiColors.FlagBorder, CircleShape),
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
                fontSize = 9.sp,
                fontWeight = FontWeight.SemiBold,
                platformStyle = PlatformTextStyle(includeFontPadding = false),
            ).ambiMono(),
            color = AmbiColors.TextSecondary,
            maxLines = 1,
        )
    }
}

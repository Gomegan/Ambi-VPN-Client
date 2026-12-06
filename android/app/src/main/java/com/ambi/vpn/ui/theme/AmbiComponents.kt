package com.ambi.vpn.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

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
                    .padding(horizontal = 8.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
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
        MascotState.OFF -> Color(0xFF666C7A)
        MascotState.NORMAL -> Color(0xFFE96D7C)
        MascotState.BYPASS -> Color(0xFFD6A442)
    }
    val bodyColor = when (state) {
        MascotState.OFF -> Color(0xFF9EA4B0)
        MascotState.NORMAL -> Color(0xFFF7D7DC)
        MascotState.BYPASS -> Color(0xFFF3DEC0)
    }
    val cheekColor = when (state) {
        MascotState.OFF -> Color(0xFF7D8391)
        MascotState.NORMAL -> Color(0xFFEFA1AB)
        MascotState.BYPASS -> Color(0xFFE0B46B)
    }

    Canvas(modifier = modifier.size(width = 76.dp, height = 54.dp)) {
        val w = size.width
        val h = size.height

        fun drawGill(x1: Float, y1: Float, x2: Float, y2: Float, x3: Float, y3: Float) {
            val path = Path().apply {
                moveTo(x1 * w, y1 * h)
                lineTo(x2 * w, y2 * h)
                lineTo(x3 * w, y3 * h)
                close()
            }
            drawPath(path = path, color = gillColor)
        }

        // Left & right gill plumes
        drawGill(0.06f, 0.25f, 0.25f, 0.36f, 0.10f, 0.43f)
        drawGill(0.02f, 0.48f, 0.24f, 0.50f, 0.06f, 0.64f)
        drawGill(0.08f, 0.72f, 0.26f, 0.64f, 0.15f, 0.83f)

        drawGill(0.94f, 0.25f, 0.75f, 0.36f, 0.90f, 0.43f)
        drawGill(0.98f, 0.48f, 0.76f, 0.50f, 0.94f, 0.64f)
        drawGill(0.92f, 0.72f, 0.74f, 0.64f, 0.85f, 0.83f)

        // Rounded head
        drawRoundRect(
            color = bodyColor,
            topLeft = Offset(0.22f * w, 0.14f * h),
            size = Size(0.56f * w, 0.76f * h),
            cornerRadius = CornerRadius(0.28f * w, 0.38f * h),
        )

        // Subtle cheeks
        drawCircle(color = cheekColor, radius = 0.045f * w, center = Offset(0.32f * w, 0.62f * h))
        drawCircle(color = cheekColor, radius = 0.045f * w, center = Offset(0.68f * w, 0.62f * h))

        // Eyes
        drawCircle(color = Color(0xFF181C24), radius = 0.042f * w, center = Offset(0.38f * w, 0.48f * h))
        drawCircle(color = Color(0xFF181C24), radius = 0.042f * w, center = Offset(0.62f * w, 0.48f * h))

        // Mouth
        val smile = Path().apply {
            moveTo(0.43f * w, 0.66f * h)
            quadraticTo(0.50f * w, 0.76f * h, 0.57f * w, 0.66f * h)
        }
        drawPath(
            path = smile,
            color = Color(0xFF4F3E45),
            style = Stroke(width = 2.5f, cap = StrokeCap.Round),
        )
    }
}

@Composable
fun CountryCodeFlag(
    countryCode: String,
    isAi: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val cc = countryCode.trim().uppercase()
    val shape = RoundedCornerShape(4.dp)

    if (cc.isEmpty() && isAi) {
        Box(
            modifier = modifier
                .size(width = 24.dp, height = 17.dp)
                .background(AmbiColors.BgElevated, shape)
                .border(1.dp, AmbiColors.BorderStrong, shape),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "AI",
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                color = AmbiColors.TextPrimary,
            )
        }
        return
    }

    val knownTriOrBi = setOf("DE", "NL", "RU", "FR", "PL", "FI", "SE", "US", "GB", "UK", "LT", "LV", "EE", "AT", "EU")
    if (cc !in knownTriOrBi) {
        Box(
            modifier = modifier
                .size(width = 24.dp, height = 17.dp)
                .background(AmbiColors.BgElevated, shape)
                .border(1.dp, AmbiColors.BorderStrong, shape),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = cc.ifEmpty { "--" }.take(2),
                fontSize = 9.5.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = FontFamily.Monospace,
                color = AmbiColors.TextSecondary,
            )
        }
        return
    }

    Canvas(
        modifier = modifier
            .size(width = 24.dp, height = 17.dp)
            .clip(shape)
            .border(0.5.dp, Color(0x40FFFFFF), shape),
    ) {
        val w = size.width
        val h = size.height

        fun hBand(topFrac: Float, heightFrac: Float, c: Color) {
            drawRect(c, topLeft = Offset(0f, h * topFrac), size = Size(w, h * heightFrac))
        }

        fun vBand(leftFrac: Float, widthFrac: Float, c: Color) {
            drawRect(c, topLeft = Offset(w * leftFrac, 0f), size = Size(w * widthFrac, h))
        }

        when (cc) {
            "DE" -> {
                hBand(0f, 0.34f, Color(0xFF151515))
                hBand(0.33f, 0.34f, Color(0xFFD02828))
                hBand(0.66f, 0.35f, Color(0xFFF3C623))
            }
            "NL" -> {
                hBand(0f, 0.34f, Color(0xFFAE1C28))
                hBand(0.33f, 0.34f, Color(0xFFF4F5F7))
                hBand(0.66f, 0.35f, Color(0xFF21468B))
            }
            "RU" -> {
                hBand(0f, 0.34f, Color(0xFFF4F5F7))
                hBand(0.33f, 0.34f, Color(0xFF1F4EA3))
                hBand(0.66f, 0.35f, Color(0xFFD52B1E))
            }
            "FR" -> {
                vBand(0f, 0.34f, Color(0xFF1B4596))
                vBand(0.33f, 0.34f, Color(0xFFF4F5F7))
                vBand(0.66f, 0.35f, Color(0xFFCE2B37))
            }
            "PL" -> {
                hBand(0f, 0.5f, Color(0xFFF4F5F7))
                hBand(0.5f, 0.5f, Color(0xFFDC143C))
            }
            "LT" -> {
                hBand(0f, 0.34f, Color(0xFFFDB913))
                hBand(0.33f, 0.34f, Color(0xFF006A44))
                hBand(0.66f, 0.35f, Color(0xFFC1272D))
            }
            "LV" -> {
                hBand(0f, 0.4f, Color(0xFF9E3039))
                hBand(0.4f, 0.2f, Color(0xFFF4F5F7))
                hBand(0.6f, 0.4f, Color(0xFF9E3039))
            }
            "EE" -> {
                hBand(0f, 0.34f, Color(0xFF0072CE))
                hBand(0.33f, 0.34f, Color(0xFF141414))
                hBand(0.66f, 0.35f, Color(0xFFF4F5F7))
            }
            "AT" -> {
                hBand(0f, 0.34f, Color(0xFFED2939))
                hBand(0.33f, 0.34f, Color(0xFFF4F5F7))
                hBand(0.66f, 0.35f, Color(0xFFED2939))
            }
            "FI" -> {
                drawRect(Color(0xFFF4F5F7))
                drawRect(Color(0xFF003580), topLeft = Offset(0.28f * w, 0f), size = Size(0.18f * w, h))
                drawRect(Color(0xFF003580), topLeft = Offset(0f, 0.38f * h), size = Size(w, 0.24f * h))
            }
            "SE" -> {
                drawRect(Color(0xFF005AA7))
                drawRect(Color(0xFFFECC02), topLeft = Offset(0.28f * w, 0f), size = Size(0.16f * w, h))
                drawRect(Color(0xFFFECC02), topLeft = Offset(0f, 0.40f * h), size = Size(w, 0.20f * h))
            }
            "US" -> {
                for (i in 0 until 7) {
                    val c = if (i % 2 == 0) Color(0xFFB22234) else Color(0xFFF4F5F7)
                    drawRect(c, topLeft = Offset(0f, h * (i / 7f)), size = Size(w, h / 7f + 0.5f))
                }
                drawRect(Color(0xFF3C3B6E), topLeft = Offset(0f, 0f), size = Size(w * 0.44f, h * 0.54f))
            }
            "GB", "UK" -> {
                drawRect(Color(0xFF012169))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0.40f * w, 0f), size = Size(0.20f * w, h))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0f, 0.36f * h), size = Size(w, 0.28f * h))
                drawRect(Color(0xFFC8102E), topLeft = Offset(0.44f * w, 0f), size = Size(0.12f * w, h))
                drawRect(Color(0xFFC8102E), topLeft = Offset(0f, 0.42f * h), size = Size(w, 0.16f * h))
            }
            "EU" -> {
                drawRect(Color(0xFF1F3C88))
                drawCircle(
                    color = Color(0xFFF4C430),
                    radius = h * 0.24f,
                    center = Offset(w * 0.5f, h * 0.5f),
                    style = Stroke(width = 1.6f),
                )
            }
        }
    }
}

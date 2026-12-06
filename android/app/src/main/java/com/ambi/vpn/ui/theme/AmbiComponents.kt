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

@Composable
fun CountryCodeFlag(
    countryCode: String,
    isAi: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val cc = countryCode.trim().uppercase()
    val shape = RoundedCornerShape(4.dp)

    if ((cc.isEmpty() || cc == "WW") && isAi) {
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

    if (cc.isEmpty() || cc == "WW") {
        Canvas(modifier = modifier.size(width = 22.dp, height = 18.dp)) {
            val stroke = 1.6f
            val r = size.minDimension * 0.42f
            val cx = size.width * 0.5f
            val cy = size.height * 0.5f
            drawCircle(
                color = AmbiColors.TextSecondary,
                radius = r,
                center = Offset(cx, cy),
                style = Stroke(width = stroke),
            )
            drawLine(
                color = AmbiColors.TextSecondary,
                start = Offset(cx - r, cy),
                end = Offset(cx + r, cy),
                strokeWidth = stroke,
            )
            drawOval(
                color = AmbiColors.TextSecondary,
                topLeft = Offset(cx - r * 0.45f, cy - r),
                size = Size(r * 0.9f, r * 2f),
                style = Stroke(width = stroke),
            )
        }
        return
    }

    val knownFlags = setOf(
        "DE", "NL", "RU", "FR", "PL", "FI", "SE", "US", "GB", "UK", "LT", "LV", "EE",
        "AT", "EU", "UA", "CH", "CZ", "NO", "IT", "ES", "JP", "TR",
    )
    if (cc !in knownFlags) {
        Box(
            modifier = modifier
                .size(width = 24.dp, height = 17.dp)
                .background(AmbiColors.BgElevated, shape)
                .border(1.dp, AmbiColors.BorderStrong, shape),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = cc.take(2),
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
            "UA" -> {
                hBand(0f, 0.5f, Color(0xFF0057B7))
                hBand(0.5f, 0.5f, Color(0xFFFFD700))
            }
            "FR" -> {
                vBand(0f, 0.34f, Color(0xFF1B4596))
                vBand(0.33f, 0.34f, Color(0xFFF4F5F7))
                vBand(0.66f, 0.35f, Color(0xFFCE2B37))
            }
            "IT" -> {
                vBand(0f, 0.34f, Color(0xFF009246))
                vBand(0.33f, 0.34f, Color(0xFFF4F5F7))
                vBand(0.66f, 0.35f, Color(0xFFCE2B37))
            }
            "PL" -> {
                hBand(0f, 0.5f, Color(0xFFF4F5F7))
                hBand(0.5f, 0.5f, Color(0xFFDC143C))
            }
            "ES" -> {
                hBand(0f, 0.25f, Color(0xFFAA151B))
                hBand(0.25f, 0.50f, Color(0xFFF1BF00))
                hBand(0.75f, 0.25f, Color(0xFFAA151B))
            }
            "CZ" -> {
                hBand(0f, 0.5f, Color(0xFFF4F5F7))
                hBand(0.5f, 0.5f, Color(0xFFD7141A))
                val tri = Path().apply {
                    moveTo(0f, 0f)
                    lineTo(w * 0.48f, h * 0.5f)
                    lineTo(0f, h)
                    close()
                }
                drawPath(tri, Color(0xFF11457E))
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
            "CH" -> {
                drawRect(Color(0xFFD52B1E))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0.42f * w, 0.22f * h), size = Size(0.16f * w, 0.56f * h))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0.30f * w, 0.38f * h), size = Size(0.40f * w, 0.24f * h))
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
            "NO" -> {
                drawRect(Color(0xFFBA0C2F))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0.26f * w, 0f), size = Size(0.22f * w, h))
                drawRect(Color(0xFFF4F5F7), topLeft = Offset(0f, 0.35f * h), size = Size(w, 0.30f * h))
                drawRect(Color(0xFF00205B), topLeft = Offset(0.31f * w, 0f), size = Size(0.12f * w, h))
                drawRect(Color(0xFF00205B), topLeft = Offset(0f, 0.42f * h), size = Size(w, 0.16f * h))
            }
            "JP" -> {
                drawRect(Color(0xFFF4F5F7))
                drawCircle(color = Color(0xFFBC002D), radius = h * 0.28f, center = Offset(w * 0.5f, h * 0.5f))
            }
            "TR" -> {
                drawRect(Color(0xFFE30A17))
                drawCircle(color = Color(0xFFF4F5F7), radius = h * 0.25f, center = Offset(w * 0.42f, h * 0.5f))
                drawCircle(color = Color(0xFFE30A17), radius = h * 0.20f, center = Offset(w * 0.47f, h * 0.5f))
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

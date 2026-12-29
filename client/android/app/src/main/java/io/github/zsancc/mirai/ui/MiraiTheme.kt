package io.github.zsancc.mirai.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class MiraiPalette(
    val id: String,
    val label: String,
    val swatch: Color,
    val isDark: Boolean,
    val canvasTop: Color,
    val canvasBottom: Color,
    val cardBg: Color,
    val cardElevated: Color,
    val cardBorder: Color,
    val navBg: Color,
    val inputBg: Color,
    val accent: Color,
    val accentDark: Color,
    val accentSoft: Color,
    val heroConnectedStart: Color,
    val heroConnectedEnd: Color,
    val heroIdleStart: Color,
    val heroIdleEnd: Color,
    val heroConnectingStart: Color,
    val heroConnectingEnd: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val danger: Color,
    val dangerSoft: Color,
    val warn: Color,
    val warnSoft: Color,
    val ok: Color,
    val okSoft: Color,
)

val MiraiPalettes: List<MiraiPalette> = listOf(
    MiraiPalette(
        id = "emerald",
        label = "翡翠清泉",
        swatch = Color(0xFF0D9488),
        isDark = false,
        canvasTop = Color(0xFFEDF7F4),
        canvasBottom = Color(0xFFF6FBF9),
        cardBg = Color(0xFFFFFFFF),
        cardElevated = Color(0xFFF3FAF7),
        cardBorder = Color(0xFFD7EBE4),
        navBg = Color(0xFFFCFFFE),
        inputBg = Color(0xFFF1F7F5),
        accent = Color(0xFF0D9488),
        accentDark = Color(0xFF0F766E),
        accentSoft = Color(0xFFDCF5EE),
        heroConnectedStart = Color(0xFF0F766E),
        heroConnectedEnd = Color(0xFF059669),
        heroIdleStart = Color(0xFF334155),
        heroIdleEnd = Color(0xFF1E293B),
        heroConnectingStart = Color(0xFFD97706),
        heroConnectingEnd = Color(0xFFEA580C),
        textPrimary = Color(0xFF0F172A),
        textSecondary = Color(0xFF475569),
        textMuted = Color(0xFF64748B),
        danger = Color(0xFFDC2626),
        dangerSoft = Color(0xFFFEE2E2),
        warn = Color(0xFFD97706),
        warnSoft = Color(0xFFFEF3C7),
        ok = Color(0xFF059669),
        okSoft = Color(0xFFD1FAE5),
    ),
    MiraiPalette(
        id = "ocean",
        label = "晴海蔚蓝",
        swatch = Color(0xFF2563EB),
        isDark = false,
        canvasTop = Color(0xFFEEF5FF),
        canvasBottom = Color(0xFFF7FAFF),
        cardBg = Color(0xFFFFFFFF),
        cardElevated = Color(0xFFF3F7FF),
        cardBorder = Color(0xFFD7E5FB),
        navBg = Color(0xFFFCFDFE),
        inputBg = Color(0xFFF0F5FD),
        accent = Color(0xFF2563EB),
        accentDark = Color(0xFF1D4ED8),
        accentSoft = Color(0xFFDBEAFE),
        heroConnectedStart = Color(0xFF1D4ED8),
        heroConnectedEnd = Color(0xFF0284C7),
        heroIdleStart = Color(0xFF334155),
        heroIdleEnd = Color(0xFF1E293B),
        heroConnectingStart = Color(0xFFD97706),
        heroConnectingEnd = Color(0xFFEA580C),
        textPrimary = Color(0xFF0F172A),
        textSecondary = Color(0xFF475569),
        textMuted = Color(0xFF64748B),
        danger = Color(0xFFDC2626),
        dangerSoft = Color(0xFFFEE2E2),
        warn = Color(0xFFD97706),
        warnSoft = Color(0xFFFEF3C7),
        ok = Color(0xFF059669),
        okSoft = Color(0xFFD1FAE5),
    ),
    MiraiPalette(
        id = "amber",
        label = "暖珀琥珀",
        swatch = Color(0xFFD97706),
        isDark = false,
        canvasTop = Color(0xFFFFF6EB),
        canvasBottom = Color(0xFFFFFBF5),
        cardBg = Color(0xFFFFFFFF),
        cardElevated = Color(0xFFFFF8EE),
        cardBorder = Color(0xFFF6E0C2),
        navBg = Color(0xFFFFFDF9),
        inputBg = Color(0xFFFDF4E7),
        accent = Color(0xFFD97706),
        accentDark = Color(0xFFB45309),
        accentSoft = Color(0xFFFEF3C7),
        heroConnectedStart = Color(0xFFB45309),
        heroConnectedEnd = Color(0xFFEA580C),
        heroIdleStart = Color(0xFF44403C),
        heroIdleEnd = Color(0xFF292524),
        heroConnectingStart = Color(0xFF0284C7),
        heroConnectingEnd = Color(0xFF2563EB),
        textPrimary = Color(0xFF1C1917),
        textSecondary = Color(0xFF57534E),
        textMuted = Color(0xFF78716C),
        danger = Color(0xFFDC2626),
        dangerSoft = Color(0xFFFEE2E2),
        warn = Color(0xFFB45309),
        warnSoft = Color(0xFFFEF3C7),
        ok = Color(0xFF059669),
        okSoft = Color(0xFFD1FAE5),
    ),
    MiraiPalette(
        id = "lavender",
        label = "雾紫星云",
        swatch = Color(0xFF7C3AED),
        isDark = false,
        canvasTop = Color(0xFFF4F1FF),
        canvasBottom = Color(0xFFFAF8FF),
        cardBg = Color(0xFFFFFFFF),
        cardElevated = Color(0xFFF6F3FF),
        cardBorder = Color(0xFFE2D9FB),
        navBg = Color(0xFFFDFCFF),
        inputBg = Color(0xFFF3EFFD),
        accent = Color(0xFF7C3AED),
        accentDark = Color(0xFF6D28D9),
        accentSoft = Color(0xFFEDE9FE),
        heroConnectedStart = Color(0xFF6D28D9),
        heroConnectedEnd = Color(0xFF4F46E5),
        heroIdleStart = Color(0xFF334155),
        heroIdleEnd = Color(0xFF1E293B),
        heroConnectingStart = Color(0xFFD97706),
        heroConnectingEnd = Color(0xFFEA580C),
        textPrimary = Color(0xFF1E1B4B),
        textSecondary = Color(0xFF4C4972),
        textMuted = Color(0xFF6D6A8F),
        danger = Color(0xFFDC2626),
        dangerSoft = Color(0xFFFEE2E2),
        warn = Color(0xFFD97706),
        warnSoft = Color(0xFFFEF3C7),
        ok = Color(0xFF059669),
        okSoft = Color(0xFFD1FAE5),
    ),
    MiraiPalette(
        id = "midnight",
        label = "曜夜暗色",
        swatch = Color(0xFF10B981),
        isDark = true,
        canvasTop = Color(0xFF0B1120),
        canvasBottom = Color(0xFF111827),
        cardBg = Color(0xFF162033),
        cardElevated = Color(0xFF1E293B),
        cardBorder = Color(0xFF283548),
        navBg = Color(0xFF101827),
        inputBg = Color(0xFF1E293B),
        accent = Color(0xFF10B981),
        accentDark = Color(0xFF059669),
        accentSoft = Color(0xFF0E3A2F),
        heroConnectedStart = Color(0xFF047857),
        heroConnectedEnd = Color(0xFF0D9488),
        heroIdleStart = Color(0xFF1E293B),
        heroIdleEnd = Color(0xFF0F172A),
        heroConnectingStart = Color(0xFFB45309),
        heroConnectingEnd = Color(0xFFC2410C),
        textPrimary = Color(0xFFF1F5F9),
        textSecondary = Color(0xFFCBD5E1),
        textMuted = Color(0xFF94A3B8),
        danger = Color(0xFFF87171),
        dangerSoft = Color(0xFF3F1D24),
        warn = Color(0xFFFBBF24),
        warnSoft = Color(0xFF3F2E14),
        ok = Color(0xFF34D399),
        okSoft = Color(0xFF0D3329),
    ),
)

fun resolveMiraiPalette(themeId: String?): MiraiPalette {
    val clean = when (themeId?.trim()?.lowercase().orEmpty()) {
        "coral" -> "amber"
        "violet" -> "lavender"
        "obsidian" -> "midnight"
        else -> themeId?.trim()?.lowercase().orEmpty()
    }
    return MiraiPalettes.firstOrNull { it.id == clean } ?: MiraiPalettes.first()
}

val LocalMiraiPalette = staticCompositionLocalOf { MiraiPalettes.first() }

@Composable
fun MiraiTheme(
    palette: MiraiPalette,
    content: @Composable () -> Unit,
) {
    val colorScheme = if (palette.isDark) {
        darkColorScheme(
            primary = palette.accent,
            onPrimary = Color.White,
            secondary = palette.accentDark,
            background = palette.canvasTop,
            surface = palette.cardBg,
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            outline = palette.cardBorder,
        )
    } else {
        lightColorScheme(
            primary = palette.accent,
            onPrimary = Color.White,
            secondary = palette.accentDark,
            background = palette.canvasTop,
            surface = palette.cardBg,
            onBackground = palette.textPrimary,
            onSurface = palette.textPrimary,
            outline = palette.cardBorder,
        )
    }
    CompositionLocalProvider(LocalMiraiPalette provides palette) {
        MaterialTheme(colorScheme = colorScheme, content = content)
    }
}

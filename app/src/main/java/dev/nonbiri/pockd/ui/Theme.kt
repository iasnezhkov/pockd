// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.View
import android.view.Window
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import dev.nonbiri.pockd.terminal.TerminalTheme

val PockdDark: ColorScheme = darkColorScheme(
    primary = Color(0xFF93C0E8),
    onPrimary = Color(0xFF081C2E),
    primaryContainer = Color(0xFF14212E),
    onPrimaryContainer = Color(0xFFD5E9FA),
    secondary = Color(0xFF7FD6C8),
    onSecondary = Color(0xFF00322C),
    secondaryContainer = Color(0xFF123A35),
    onSecondaryContainer = Color(0xFFB4F1E5),
    tertiary = Color(0xFFE3AC7D),
    onTertiary = Color(0xFF261405),
    tertiaryContainer = Color(0xFF2D1E12),
    onTertiaryContainer = Color(0xFFFFE0C4),
    error = Color(0xFFF28B82),
    onError = Color(0xFF2D0606),
    errorContainer = Color(0xFF331717),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF000000),
    onBackground = Color(0xFFF2F2F2),
    surface = Color(0xFF000000),
    onSurface = Color(0xFFF2F2F2),
    surfaceVariant = Color(0xFF161616),
    onSurfaceVariant = Color(0xFF9C9C9C),
    outline = Color(0xFF5E5E5E),
    outlineVariant = Color(0xFF202020),
    inverseSurface = Color(0xFFEAEAEA),
    inverseOnSurface = Color(0xFF141414),
    inversePrimary = Color(0xFF2C5E8A),
    surfaceDim = Color(0xFF000000),
    surfaceBright = Color(0xFF242424),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF000000),
    surfaceContainerLowest = Color(0xFF000000),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF101010),
    surfaceContainerHigh = Color(0xFF171717),
    surfaceContainerHighest = Color(0xFF222222),
)

private fun amoledOverlay(dynamic: ColorScheme): ColorScheme = PockdDark.copy(
    primary = dynamic.primary,
    onPrimary = dynamic.onPrimary,
    primaryContainer = lerp(Color(0xFF0A0A0A), dynamic.primary, 0.16f),
    onPrimaryContainer = lerp(Color(0xFFF2F2F2), dynamic.primary, 0.26f),
    secondary = Color(0xFFC2C8CE),
    onSecondary = Color(0xFF131618),
    secondaryContainer = Color(0xFF1A1E22),
    onSecondaryContainer = Color(0xFFE6EAEF),
    tertiary = dynamic.tertiary,
    onTertiary = dynamic.onTertiary,
    tertiaryContainer = lerp(Color(0xFF0A0A0A), dynamic.tertiary, 0.18f),
    onTertiaryContainer = lerp(Color(0xFFF2F2F2), dynamic.tertiary, 0.28f),
    inversePrimary = dynamic.inversePrimary,
)

private val PockdTypography = Typography(
    headlineSmall = TextStyle(
        fontSize = 21.sp,
        lineHeight = 26.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.2).sp,
    ),
    titleLarge = TextStyle(
        fontSize = 18.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    titleMedium = TextStyle(
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.1.sp,
    ),
    titleSmall = TextStyle(
        fontSize = 13.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.1.sp,
    ),
    bodyLarge = TextStyle(
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodyMedium = TextStyle(
        fontSize = 13.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.Normal,
    ),
    labelLarge = TextStyle(
        fontSize = 13.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.Medium,
        fontFeatureSettings = "tnum",
    ),
    labelMedium = TextStyle(
        fontSize = 11.5.sp,
        lineHeight = 15.sp,
        fontWeight = FontWeight.Medium,
        fontFeatureSettings = "tnum",
    ),
    labelSmall = TextStyle(
        fontSize = 10.5.sp,
        lineHeight = 14.sp,
        fontWeight = FontWeight.Medium,
        letterSpacing = 0.2.sp,
        fontFeatureSettings = "tnum",
    ),
)

private val PockdShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

private fun Context.findActivity(): Activity? {
    var current = this
    while (current is ContextWrapper) {
        if (current is Activity) {
            return current
        }
        current = current.baseContext
    }
    return null
}

private val OneDarkScheme: ColorScheme = darkColorScheme(
    primary = Color(0xFF61AFEF),
    onPrimary = Color(0xFF0C2133),
    primaryContainer = Color(0xFF24384B),
    onPrimaryContainer = Color(0xFFD4ECFF),
    secondary = Color(0xFF98C379),
    onSecondary = Color(0xFF162410),
    secondaryContainer = Color(0xFF283724),
    onSecondaryContainer = Color(0xFFD7F0C5),
    tertiary = Color(0xFFE5C07B),
    onTertiary = Color(0xFF2B1F0A),
    tertiaryContainer = Color(0xFF3D3220),
    onTertiaryContainer = Color(0xFFFCE8C0),
    error = Color(0xFFE06C75),
    onError = Color(0xFF2F0C10),
    errorContainer = Color(0xFF442327),
    onErrorContainer = Color(0xFFFFD9DC),
    background = Color(0xFF21252B),
    onBackground = Color(0xFFE6EBF2),
    surface = Color(0xFF21252B),
    onSurface = Color(0xFFE6EBF2),
    surfaceVariant = Color(0xFF2C313A),
    onSurfaceVariant = Color(0xFF9DA5B4),
    outline = Color(0xFF5C6370),
    outlineVariant = Color(0xFF363C47),
    inverseSurface = Color(0xFFE6EBF2),
    inverseOnSurface = Color(0xFF21252B),
    inversePrimary = Color(0xFF2C5E8A),
    surfaceDim = Color(0xFF1B1F24),
    surfaceBright = Color(0xFF3C4350),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF000000),
    surfaceContainerLowest = Color(0xFF1B1F24),
    surfaceContainerLow = Color(0xFF262B33),
    surfaceContainer = Color(0xFF2C313A),
    surfaceContainerHigh = Color(0xFF333944),
    surfaceContainerHighest = Color(0xFF3C4350),
)

private val GruvboxScheme: ColorScheme = darkColorScheme(
    primary = Color(0xFFFABD2F),
    onPrimary = Color(0xFF281D00),
    primaryContainer = Color(0xFF44361A),
    onPrimaryContainer = Color(0xFFFDE4A2),
    secondary = Color(0xFFB8BB26),
    onSecondary = Color(0xFF1E2100),
    secondaryContainer = Color(0xFF35381A),
    onSecondaryContainer = Color(0xFFE2E59B),
    tertiary = Color(0xFFFE8019),
    onTertiary = Color(0xFF2E1400),
    tertiaryContainer = Color(0xFF482B16),
    onTertiaryContainer = Color(0xFFFFD6B3),
    error = Color(0xFFFB4934),
    onError = Color(0xFF320804),
    errorContainer = Color(0xFF4A221E),
    onErrorContainer = Color(0xFFFFDAD4),
    background = Color(0xFF1D2021),
    onBackground = Color(0xFFEBDBB2),
    surface = Color(0xFF1D2021),
    onSurface = Color(0xFFEBDBB2),
    surfaceVariant = Color(0xFF282828),
    onSurfaceVariant = Color(0xFFA89984),
    outline = Color(0xFF665C54),
    outlineVariant = Color(0xFF3C3836),
    inverseSurface = Color(0xFFEBDBB2),
    inverseOnSurface = Color(0xFF1D2021),
    inversePrimary = Color(0xFF9A6F00),
    surfaceDim = Color(0xFF17191A),
    surfaceBright = Color(0xFF3C3836),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF000000),
    surfaceContainerLowest = Color(0xFF17191A),
    surfaceContainerLow = Color(0xFF242626),
    surfaceContainer = Color(0xFF282828),
    surfaceContainerHigh = Color(0xFF32302F),
    surfaceContainerHighest = Color(0xFF3C3836),
)

private val CatppuccinScheme: ColorScheme = darkColorScheme(
    primary = Color(0xFFCBA6F7),
    onPrimary = Color(0xFF1E1133),
    primaryContainer = Color(0xFF362B4E),
    onPrimaryContainer = Color(0xFFECDCFF),
    secondary = Color(0xFF94E2D5),
    onSecondary = Color(0xFF0C2925),
    secondaryContainer = Color(0xFF243D3B),
    onSecondaryContainer = Color(0xFFCCF5EE),
    tertiary = Color(0xFFFAB387),
    onTertiary = Color(0xFF331B0B),
    tertiaryContainer = Color(0xFF443028),
    onTertiaryContainer = Color(0xFFFFE0CC),
    error = Color(0xFFF38BA8),
    onError = Color(0xFF360D1A),
    errorContainer = Color(0xFF472534),
    onErrorContainer = Color(0xFFFFD9E3),
    background = Color(0xFF1E1E2E),
    onBackground = Color(0xFFCDD6F4),
    surface = Color(0xFF1E1E2E),
    onSurface = Color(0xFFCDD6F4),
    surfaceVariant = Color(0xFF252538),
    onSurfaceVariant = Color(0xFFA6ADC8),
    outline = Color(0xFF6C7086),
    outlineVariant = Color(0xFF3B3D52),
    inverseSurface = Color(0xFFCDD6F4),
    inverseOnSurface = Color(0xFF1E1E2E),
    inversePrimary = Color(0xFF6E4EA3),
    surfaceDim = Color(0xFF181825),
    surfaceBright = Color(0xFF45475A),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF000000),
    surfaceContainerLowest = Color(0xFF11111B),
    surfaceContainerLow = Color(0xFF181825),
    surfaceContainer = Color(0xFF252538),
    surfaceContainerHigh = Color(0xFF313244),
    surfaceContainerHighest = Color(0xFF45475A),
)

private val NordScheme: ColorScheme = darkColorScheme(
    primary = Color(0xFF88C0D0),
    onPrimary = Color(0xFF0E252D),
    primaryContainer = Color(0xFF2D4550),
    onPrimaryContainer = Color(0xFFD6F0F7),
    secondary = Color(0xFF8FBCBB),
    onSecondary = Color(0xFF102626),
    secondaryContainer = Color(0xFF2F4546),
    onSecondaryContainer = Color(0xFFD6F0EF),
    tertiary = Color(0xFFEBCB8B),
    onTertiary = Color(0xFF2E2208),
    tertiaryContainer = Color(0xFF493F2D),
    onTertiaryContainer = Color(0xFFFBEAC4),
    error = Color(0xFFBF616A),
    onError = Color(0xFF2F0C10),
    errorContainer = Color(0xFF4A2E34),
    onErrorContainer = Color(0xFFFAD7DA),
    background = Color(0xFF2E3440),
    onBackground = Color(0xFFECEFF4),
    surface = Color(0xFF2E3440),
    onSurface = Color(0xFFECEFF4),
    surfaceVariant = Color(0xFF3B4252),
    onSurfaceVariant = Color(0xFFB8C2D4),
    outline = Color(0xFF616E88),
    outlineVariant = Color(0xFF434C5E),
    inverseSurface = Color(0xFFECEFF4),
    inverseOnSurface = Color(0xFF2E3440),
    inversePrimary = Color(0xFF3E6F80),
    surfaceDim = Color(0xFF252A34),
    surfaceBright = Color(0xFF4C566A),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF000000),
    surfaceContainerLowest = Color(0xFF252A34),
    surfaceContainerLow = Color(0xFF343B48),
    surfaceContainer = Color(0xFF3B4252),
    surfaceContainerHigh = Color(0xFF434C5E),
    surfaceContainerHighest = Color(0xFF4C566A),
)

private val SolarizedLightScheme: ColorScheme = lightColorScheme(
    primary = Color(0xFF1D72B8),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD7E7F2),
    onPrimaryContainer = Color(0xFF073642),
    secondary = Color(0xFF1E827A),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD4EAE3),
    onSecondaryContainer = Color(0xFF073642),
    tertiary = Color(0xFFCB4B16),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFF6DDD0),
    onTertiaryContainer = Color(0xFF4A1905),
    error = Color(0xFFC82B28),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFF9D8D6),
    onErrorContainer = Color(0xFF4C0E0D),
    background = Color(0xFFFDF6E3),
    onBackground = Color(0xFF073642),
    surface = Color(0xFFFDF6E3),
    onSurface = Color(0xFF073642),
    surfaceVariant = Color(0xFFEEE8D5),
    onSurfaceVariant = Color(0xFF586E75),
    outline = Color(0xFF93A1A1),
    outlineVariant = Color(0xFFD8D0B9),
    inverseSurface = Color(0xFF073642),
    inverseOnSurface = Color(0xFFFDF6E3),
    inversePrimary = Color(0xFF85C1E9),
    surfaceDim = Color(0xFFEEE8D5),
    surfaceBright = Color(0xFFFFFDF6),
    surfaceTint = Color.Transparent,
    scrim = Color(0xFF073642),
    surfaceContainerLowest = Color(0xFFFFFDF6),
    surfaceContainerLow = Color(0xFFF5EEDB),
    surfaceContainer = Color(0xFFEEE8D5),
    surfaceContainerHigh = Color(0xFFE5DEC9),
    surfaceContainerHighest = Color(0xFFDBD3BC),
)

internal fun appColorSchemeFor(
    theme: TerminalTheme,
    context: Context,
    dynamicColor: Boolean,
): ColorScheme = when (theme) {
    TerminalTheme.OLED -> if (dynamicColor) {
        runCatching { amoledOverlay(dynamicDarkColorScheme(context)) }.getOrDefault(PockdDark)
    } else {
        PockdDark
    }

    TerminalTheme.ONE_DARK -> OneDarkScheme
    TerminalTheme.GRUVBOX -> GruvboxScheme
    TerminalTheme.CATPPUCCIN -> CatppuccinScheme
    TerminalTheme.NORD -> NordScheme
    TerminalTheme.SOLARIZED_LIGHT -> SolarizedLightScheme
}

internal fun applySystemBars(
    window: Window,
    view: View,
    fullscreen: Boolean,
    lightBars: Boolean = false,
) {
    val controller = WindowInsetsControllerCompat(window, view)
    controller.isAppearanceLightStatusBars = lightBars
    controller.isAppearanceLightNavigationBars = lightBars
    controller.systemBarsBehavior =
        WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
    if (fullscreen) {
        controller.hide(WindowInsetsCompat.Type.systemBars())
    } else {
        controller.show(WindowInsetsCompat.Type.systemBars())
    }
}

@Composable
fun PockdTheme(
    theme: TerminalTheme = TerminalTheme.OLED,
    fullscreen: Boolean = true,
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val view = LocalView.current
    val scheme = appColorSchemeFor(theme, context, dynamicColor)
    if (!view.isInEditMode) {
        LaunchedEffect(view, fullscreen, theme) {
            val window = context.findActivity()?.window ?: return@LaunchedEffect
            window.decorView.setBackgroundColor(theme.background)
            applySystemBars(window, view, fullscreen, theme.isLight)
        }
    }
    MaterialTheme(
        colorScheme = scheme,
        typography = PockdTypography,
        shapes = PockdShapes,
        content = content,
    )
}

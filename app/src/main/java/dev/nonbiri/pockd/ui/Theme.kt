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

internal fun applySystemBars(window: Window, view: View, fullscreen: Boolean) {
    val controller = WindowInsetsControllerCompat(window, view)
    controller.isAppearanceLightStatusBars = false
    controller.isAppearanceLightNavigationBars = false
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
    fullscreen: Boolean = true,
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val view = LocalView.current
    val scheme = if (dynamicColor) {
        runCatching { amoledOverlay(dynamicDarkColorScheme(context)) }.getOrDefault(PockdDark)
    } else {
        PockdDark
    }
    if (!view.isInEditMode) {
        LaunchedEffect(view, fullscreen) {
            val window = context.findActivity()?.window ?: return@LaunchedEffect
            applySystemBars(window, view, fullscreen)
        }
    }
    MaterialTheme(
        colorScheme = scheme,
        typography = PockdTypography,
        shapes = PockdShapes,
        content = content,
    )
}

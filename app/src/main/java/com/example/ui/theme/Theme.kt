package com.example.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

val CordonShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

private val CordonDarkColorScheme = darkColorScheme(
    primary = CordonEmerald,
    onPrimary = CordonObsidian,
    primaryContainer = CordonEmeraldDeep,
    onPrimaryContainer = CordonEmerald,
    secondary = CordonCyan,
    onSecondary = CordonObsidian,
    secondaryContainer = CordonCyanDeep,
    onSecondaryContainer = CordonCyan,
    tertiary = CordonAmber,
    onTertiary = CordonObsidian,
    tertiaryContainer = CordonAmberDeep,
    onTertiaryContainer = CordonAmber,
    error = CordonCrimson,
    onError = Color.White,
    errorContainer = CordonCrimsonDeep,
    onErrorContainer = CordonCrimson,
    background = CordonObsidian,
    onBackground = TextPrimaryDark,
    surface = CordonCarbon,
    onSurface = TextPrimaryDark,
    surfaceVariant = CordonSlate,
    onSurfaceVariant = TextSecondaryDark,
    surfaceContainerLowest = CordonObsidian,
    surfaceContainerLow = CordonCarbon,
    surfaceContainer = CordonSlate,
    surfaceContainerHigh = CordonSlateElevated,
    surfaceContainerHighest = CordonSlateHighest,
    outline = CordonOutline,
    outlineVariant = CordonHairline
)

private val CordonLightColorScheme = lightColorScheme(
    primary = LightEmerald,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD2F8E6),
    onPrimaryContainer = Color(0xFF003820),
    secondary = Color(0xFF0284C7),
    onSecondary = Color.White,
    tertiary = Color(0xFFD97706),
    onTertiary = Color.White,
    error = Color(0xFFDC2626),
    onError = Color.White,
    background = LightBg,
    onBackground = TextPrimaryLight,
    surface = LightSurface,
    onSurface = TextPrimaryLight,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = TextSecondaryLight,
    surfaceContainerLowest = LightBg,
    surfaceContainerLow = LightSurface,
    surfaceContainer = LightSurface,
    surfaceContainerHigh = LightSurfaceVariant,
    surfaceContainerHighest = Color(0xFFDCE5EE),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0)
)

@Composable
fun LeakCordonTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> CordonDarkColorScheme
        else -> CordonLightColorScheme
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = LeakCordonTypography,
        shapes = CordonShapes,
        content = content
    )
}

// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

enum class TerminalTheme(
    val wire: String,
    val isLight: Boolean,
    val background: Int,
    val foreground: Int,
    val cursor: Int,
    val accent: Int,
    private val ansi16: IntArray,
) {
    OLED(
        wire = "oled",
        isLight = false,
        background = 0xFF000000.toInt(),
        foreground = 0xFFE6E6E6.toInt(),
        cursor = 0xFF7FD6C8.toInt(),
        accent = 0xFF7FD6C8.toInt(),
        ansi16 = intArrayOf(
            0xFF1A1A1A.toInt(),
            0xFFE05561.toInt(),
            0xFF00C200.toInt(),
            0xFFD6A35C.toInt(),
            0xFF61AFEF.toInt(),
            0xFFC678DD.toInt(),
            0xFF56B6C2.toInt(),
            0xFFABB2BF.toInt(),
            0xFF3A3F4B.toInt(),
            0xFFFF6E6E.toInt(),
            0xFF58E790.toInt(),
            0xFFF5C06F.toInt(),
            0xFF7FBBFF.toInt(),
            0xFFDE8BF0.toInt(),
            0xFF60FDFF.toInt(),
            0xFFFFFFFF.toInt(),
        ),
    ),
    ONE_DARK(
        wire = "one_dark",
        isLight = false,
        background = 0xFF21252B.toInt(),
        foreground = 0xFFABB2BF.toInt(),
        cursor = 0xFF528BFF.toInt(),
        accent = 0xFF528BFF.toInt(),
        ansi16 = intArrayOf(
            0xFF282C34.toInt(),
            0xFFE06C75.toInt(),
            0xFF98C379.toInt(),
            0xFFE5C07B.toInt(),
            0xFF61AFEF.toInt(),
            0xFFC678DD.toInt(),
            0xFF56B6C2.toInt(),
            0xFFDCDFE4.toInt(),
            0xFF5C6370.toInt(),
            0xFFEF7B84.toInt(),
            0xFFA9D68A.toInt(),
            0xFFF0CE8B.toInt(),
            0xFF76BEFA.toInt(),
            0xFFD58AE8.toInt(),
            0xFF68C7D3.toInt(),
            0xFFF5F7FA.toInt(),
        ),
    ),
    GRUVBOX(
        wire = "gruvbox",
        isLight = false,
        background = 0xFF1D2021.toInt(),
        foreground = 0xFFEBDBB2.toInt(),
        cursor = 0xFFFE8019.toInt(),
        accent = 0xFFFE8019.toInt(),
        ansi16 = intArrayOf(
            0xFF282828.toInt(),
            0xFFCC241D.toInt(),
            0xFF98971A.toInt(),
            0xFFD79921.toInt(),
            0xFF458588.toInt(),
            0xFFB16286.toInt(),
            0xFF689D6A.toInt(),
            0xFFA89984.toInt(),
            0xFF928374.toInt(),
            0xFFFB4934.toInt(),
            0xFFB8BB26.toInt(),
            0xFFFABD2F.toInt(),
            0xFF83A598.toInt(),
            0xFFD3869B.toInt(),
            0xFF8EC07C.toInt(),
            0xFFEBDBB2.toInt(),
        ),
    ),
    CATPPUCCIN(
        wire = "catppuccin",
        isLight = false,
        background = 0xFF1E1E2E.toInt(),
        foreground = 0xFFCDD6F4.toInt(),
        cursor = 0xFFF5E0DC.toInt(),
        accent = 0xFFCBA6F7.toInt(),
        ansi16 = intArrayOf(
            0xFF313244.toInt(),
            0xFFF38BA8.toInt(),
            0xFFA6E3A1.toInt(),
            0xFFF9E2AF.toInt(),
            0xFF89B4FA.toInt(),
            0xFFF5C2E7.toInt(),
            0xFF94E2D5.toInt(),
            0xFFBAC2DE.toInt(),
            0xFF6C7086.toInt(),
            0xFFF59BB4.toInt(),
            0xFFB5EAB0.toInt(),
            0xFFFCE8BD.toInt(),
            0xFF9AC0FB.toInt(),
            0xFFCBA6F7.toInt(),
            0xFF89DCEB.toInt(),
            0xFFF2F5FF.toInt(),
        ),
    ),
    NORD(
        wire = "nord",
        isLight = false,
        background = 0xFF2E3440.toInt(),
        foreground = 0xFFD8DEE9.toInt(),
        cursor = 0xFF7CC4D8.toInt(),
        accent = 0xFF88C0D0.toInt(),
        ansi16 = intArrayOf(
            0xFF3B4252.toInt(),
            0xFFBF616A.toInt(),
            0xFFA3BE8C.toInt(),
            0xFFEBCB8B.toInt(),
            0xFF81A1C1.toInt(),
            0xFFB48EAD.toInt(),
            0xFF88C0D0.toInt(),
            0xFFE5E9F0.toInt(),
            0xFF616E88.toInt(),
            0xFFD0737C.toInt(),
            0xFFB5CF9E.toInt(),
            0xFFF2D69E.toInt(),
            0xFF8EB0D1.toInt(),
            0xFFC59FBE.toInt(),
            0xFF8FBCBB.toInt(),
            0xFFECEFF4.toInt(),
        ),
    ),
    SOLARIZED_LIGHT(
        wire = "solarized_light",
        isLight = true,
        background = 0xFFFDF6E3.toInt(),
        foreground = 0xFF495A61.toInt(),
        cursor = 0xFFCB4B16.toInt(),
        accent = 0xFFCB4B16.toInt(),
        ansi16 = intArrayOf(
            0xFF073642.toInt(),
            0xFFDC322F.toInt(),
            0xFF587A00.toInt(),
            0xFF9A7200.toInt(),
            0xFF1D72B8.toInt(),
            0xFFD33682.toInt(),
            0xFF1E827A.toInt(),
            0xFFE5DEC9.toInt(),
            0xFF657B83.toInt(),
            0xFFB83E10.toInt(),
            0xFF4B6B00.toInt(),
            0xFF856100.toInt(),
            0xFF17609C.toInt(),
            0xFF5D62B5.toInt(),
            0xFF186F68.toInt(),
            0xFFFFFFFF.toInt(),
        ),
    ),
    ;

    val ansiColorCount: Int
        get() = ansi16.size

    fun ansiColor(index: Int): Int = ansi16[index]

    companion object {
        fun fromWire(raw: String?): TerminalTheme {
            if (raw.isNullOrEmpty()) {
                return OLED
            }
            return entries.firstOrNull { it.wire == raw } ?: OLED
        }
    }
}

enum class TerminalCursorStyle(val wire: String) {
    BLOCK("block"),
    BAR("bar"),
    UNDERLINE("underline"),
    ;

    companion object {
        fun fromWire(raw: String?): TerminalCursorStyle {
            if (raw.isNullOrEmpty()) {
                return BLOCK
            }
            return entries.firstOrNull { it.wire == raw } ?: BLOCK
        }
    }
}

enum class TerminalFont(val wire: String) {
    NERD("nerd"),
    SYSTEM("system"),
    ;

    companion object {
        fun fromWire(raw: String?): TerminalFont {
            if (raw.isNullOrEmpty()) {
                return NERD
            }
            return entries.firstOrNull { it.wire == raw } ?: NERD
        }
    }
}

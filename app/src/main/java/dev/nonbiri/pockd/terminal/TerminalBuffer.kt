// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

object CellAttr {
    const val NONE: Int = 0
    const val BOLD: Int = 1
    const val DIM: Int = 2
    const val ITALIC: Int = 4
    const val UNDERLINE: Int = 8
    const val BLINK: Int = 16
    const val INVERSE: Int = 32
    const val HIDDEN: Int = 64
    const val STRIKE: Int = 128
}

object TerminalColor {
    const val DEFAULT: Int = -1
    const val TRUE_COLOR_FLAG: Int = 0x1000000

    fun palette(index: Int): Int = index and 0xFF

    fun trueColor(red: Int, green: Int, blue: Int): Int =
        TRUE_COLOR_FLAG or ((red and 0xFF) shl 16) or ((green and 0xFF) shl 8) or (blue and 0xFF)

    fun isTrueColor(value: Int): Boolean = value >= TRUE_COLOR_FLAG

    fun isDefault(value: Int): Boolean = value == DEFAULT

    fun red(value: Int): Int = (value shr 16) and 0xFF

    fun green(value: Int): Int = (value shr 8) and 0xFF

    fun blue(value: Int): Int = value and 0xFF
}

class TerminalLine(cols: Int) {
    var codes: IntArray = IntArray(cols) { BLANK }
        private set
    var foreground: IntArray = IntArray(cols) { TerminalColor.DEFAULT }
        private set
    var background: IntArray = IntArray(cols) { TerminalColor.DEFAULT }
        private set
    var attributes: IntArray = IntArray(cols)
        private set
    var wrapped: Boolean = false

    val cols: Int get() = codes.size

    fun resize(newCols: Int) {
        if (newCols == codes.size) {
            return
        }
        val previous = codes.size
        codes = codes.copyOf(newCols)
        foreground = foreground.copyOf(newCols)
        background = background.copyOf(newCols)
        attributes = attributes.copyOf(newCols)
        for (index in previous until newCols) {
            codes[index] = BLANK
            foreground[index] = TerminalColor.DEFAULT
            background[index] = TerminalColor.DEFAULT
            attributes[index] = CellAttr.NONE
        }
    }

    fun set(column: Int, code: Int, fg: Int, bg: Int, attrs: Int) {
        if (column < 0 || column >= codes.size) {
            return
        }
        codes[column] = code
        foreground[column] = fg
        background[column] = bg
        attributes[column] = attrs
    }

    fun clear(from: Int, toExclusive: Int, fg: Int, bg: Int) {
        val start = from.coerceAtLeast(0)
        val end = toExclusive.coerceAtMost(codes.size)
        for (index in start until end) {
            codes[index] = BLANK
            foreground[index] = fg
            background[index] = bg
            attributes[index] = CellAttr.NONE
        }
        if (start == 0 && end >= codes.size) {
            wrapped = false
        }
    }

    fun shiftRight(column: Int, count: Int, fg: Int, bg: Int) {
        if (count <= 0 || column < 0 || column >= codes.size) {
            return
        }
        val safeCount = count.coerceAtMost(codes.size - column)
        var target = codes.size - 1
        while (target >= column + safeCount) {
            codes[target] = codes[target - safeCount]
            foreground[target] = foreground[target - safeCount]
            background[target] = background[target - safeCount]
            attributes[target] = attributes[target - safeCount]
            target -= 1
        }
        clear(column, column + safeCount, fg, bg)
    }

    fun shiftLeft(column: Int, count: Int, fg: Int, bg: Int) {
        if (count <= 0 || column < 0 || column >= codes.size) {
            return
        }
        val safeCount = count.coerceAtMost(codes.size - column)
        var target = column
        while (target + safeCount < codes.size) {
            codes[target] = codes[target + safeCount]
            foreground[target] = foreground[target + safeCount]
            background[target] = background[target + safeCount]
            attributes[target] = attributes[target + safeCount]
            target += 1
        }
        clear(target, codes.size, fg, bg)
    }

    fun text(): String {
        val builder = StringBuilder(codes.size)
        for (code in codes) {
            builder.appendCodePoint(if (code <= 0) BLANK else code)
        }
        return builder.toString()
    }

    fun trimmedText(): String = text().trimEnd(' ')

    fun copy(): TerminalLine {
        val clone = TerminalLine(codes.size)
        codes.copyInto(clone.codes)
        foreground.copyInto(clone.foreground)
        background.copyInto(clone.background)
        attributes.copyInto(clone.attributes)
        clone.wrapped = wrapped
        return clone
    }

    companion object {
        const val BLANK: Int = ' '.code
    }
}

class TerminalBuffer(cols: Int = 80, rows: Int = 24, val scrollbackLimit: Int = DEFAULT_SCROLLBACK) {
    var cols: Int = cols.coerceIn(1, MAX_DIMENSION)
        private set
    var rows: Int = rows.coerceIn(1, MAX_DIMENSION)
        private set

    private var lines = ArrayList<TerminalLine>(this.rows)
    private val scrollback = ArrayDeque<TerminalLine>()
    private var savedPrimary: ArrayList<TerminalLine>? = null
    private var tabStops = BooleanArray(this.cols)

    var cursorRow: Int = 0
        private set
    var cursorCol: Int = 0
        private set
    var currentForeground: Int = TerminalColor.DEFAULT
        private set
    var currentBackground: Int = TerminalColor.DEFAULT
        private set
    var currentAttributes: Int = CellAttr.NONE
        private set
    var scrollTop: Int = 0
        private set
    var scrollBottom: Int = this.rows - 1
        private set
    var alternateScreen: Boolean = false
        private set
    var cursorVisible: Boolean = true
        private set
    var applicationCursorKeys: Boolean = false
        private set
    var autoWrap: Boolean = true
        private set
    var insertMode: Boolean = false
        private set
    var bracketedPaste: Boolean = false
        private set
    var title: String = ""
        private set
    var viewOffset: Int = 0
        private set
    var revision: Long = 0L
        private set

    private var wrapPending = false
    private var savedCursorRow = 0
    private var savedCursorCol = 0
    private var savedForeground = TerminalColor.DEFAULT
    private var savedBackground = TerminalColor.DEFAULT
    private var savedAttributes = CellAttr.NONE
    private var savedWrapPending = false
    private var altSavedCursorRow = 0
    private var altSavedCursorCol = 0

    init {
        for (index in 0 until this.rows) {
            lines.add(TerminalLine(this.cols))
        }
        resetTabStops()
    }

    val scrollbackSize: Int get() = scrollback.size

    val maxViewOffset: Int get() = if (alternateScreen) 0 else scrollback.size

    fun lineAt(row: Int): TerminalLine {
        if (row < 0) {
            return TerminalLine(cols)
        }
        if (viewOffset <= 0) {
            return lines.getOrElse(row) { TerminalLine(cols) }
        }
        val absolute = row - viewOffset
        if (absolute >= 0) {
            return lines.getOrElse(absolute) { TerminalLine(cols) }
        }
        val index = scrollback.size + absolute
        return scrollback.getOrElse(index) { TerminalLine(cols) }
    }

    fun activeLine(row: Int): TerminalLine = lines.getOrElse(row) { TerminalLine(cols) }

    fun screenText(): String = (0 until rows).joinToString("\n") { lines[it].trimmedText() }

    fun visibleText(): String = (0 until rows).joinToString("\n") { lineAt(it).trimmedText() }

    fun scrollbackText(): String = scrollback.joinToString("\n") { it.trimmedText() }

    fun historyText(): String {
        val builder = StringBuilder()
        for (line in scrollback) {
            builder.append(line.trimmedText()).append('\n')
        }
        for (index in 0 until rows) {
            builder.append(lines[index].trimmedText())
            if (index < rows - 1) {
                builder.append('\n')
            }
        }
        return builder.toString()
    }

    fun setViewOffset(offset: Int) {
        val clamped = offset.coerceIn(0, maxViewOffset)
        if (clamped != viewOffset) {
            viewOffset = clamped
            touch()
        }
    }

    fun scrollView(deltaLines: Int) {
        setViewOffset(viewOffset + deltaLines)
    }

    fun putCodePoint(code: Int) {
        if (code == 0) {
            return
        }
        if (wrapPending && autoWrap) {
            lines[cursorRow].wrapped = true
            wrapPending = false
            cursorCol = 0
            index()
        }
        if (cursorCol >= cols) {
            cursorCol = cols - 1
        }
        if (insertMode) {
            lines[cursorRow].shiftRight(cursorCol, 1, currentForeground, currentBackground)
        }
        lines[cursorRow].set(cursorCol, code, currentForeground, currentBackground, currentAttributes)
        if (cursorCol == cols - 1) {
            wrapPending = autoWrap
        } else {
            cursorCol += 1
        }
        touch()
    }

    fun putText(text: String) {
        var index = 0
        while (index < text.length) {
            val code = text.codePointAt(index)
            putCodePoint(code)
            index += Character.charCount(code)
        }
    }

    fun carriageReturn() {
        cursorCol = 0
        wrapPending = false
        touch()
    }

    fun lineFeed() {
        wrapPending = false
        index()
        touch()
    }

    fun nextLine() {
        cursorCol = 0
        lineFeed()
    }

    fun backspace() {
        wrapPending = false
        if (cursorCol > 0) {
            cursorCol -= 1
            touch()
        }
    }

    fun tab(count: Int = 1) {
        wrapPending = false
        val limit = count.coerceIn(1, cols)
        for (step in 0 until limit) {
            if (cursorCol >= cols - 1) {
                break
            }
            var column = cursorCol + 1
            while (column < cols && !tabStops[column]) {
                column += 1
            }
            cursorCol = column.coerceAtMost(cols - 1)
        }
        touch()
    }

    fun backTab(count: Int = 1) {
        wrapPending = false
        val limit = count.coerceIn(1, cols)
        for (step in 0 until limit) {
            if (cursorCol <= 0) {
                break
            }
            var column = cursorCol - 1
            while (column > 0 && !tabStops[column]) {
                column -= 1
            }
            cursorCol = column.coerceAtLeast(0)
        }
        touch()
    }

    fun setTabStop() {
        if (cursorCol in 0 until cols) {
            tabStops[cursorCol] = true
        }
    }

    fun clearTabStop(all: Boolean) {
        if (all) {
            tabStops = BooleanArray(cols)
        } else if (cursorCol in 0 until cols) {
            tabStops[cursorCol] = false
        }
    }

    fun index() {
        if (cursorRow == scrollBottom) {
            scrollUp(1)
        } else if (cursorRow < rows - 1) {
            cursorRow += 1
        }
    }

    fun reverseIndex() {
        wrapPending = false
        if (cursorRow == scrollTop) {
            scrollDown(1)
        } else if (cursorRow > 0) {
            cursorRow -= 1
        }
        touch()
    }

    fun moveTo(row: Int, column: Int) {
        cursorRow = row.coerceIn(0, rows - 1)
        cursorCol = column.coerceIn(0, cols - 1)
        wrapPending = false
        touch()
    }

    fun moveUp(count: Int) {
        cursorRow = (cursorRow - count.coerceAtLeast(1)).coerceAtLeast(if (cursorRow >= scrollTop) scrollTop else 0)
        wrapPending = false
        touch()
    }

    fun moveDown(count: Int) {
        val limit = if (cursorRow <= scrollBottom) scrollBottom else rows - 1
        cursorRow = (cursorRow + count.coerceAtLeast(1)).coerceAtMost(limit)
        wrapPending = false
        touch()
    }

    fun moveLeft(count: Int) {
        cursorCol = (cursorCol - count.coerceAtLeast(1)).coerceAtLeast(0)
        wrapPending = false
        touch()
    }

    fun moveRight(count: Int) {
        cursorCol = (cursorCol + count.coerceAtLeast(1)).coerceAtMost(cols - 1)
        wrapPending = false
        touch()
    }

    fun setColumn(column: Int) {
        cursorCol = column.coerceIn(0, cols - 1)
        wrapPending = false
        touch()
    }

    fun setRow(row: Int) {
        cursorRow = row.coerceIn(0, rows - 1)
        wrapPending = false
        touch()
    }

    fun setScrollRegion(top: Int, bottom: Int) {
        val safeTop = top.coerceIn(0, rows - 1)
        val safeBottom = bottom.coerceIn(safeTop, rows - 1)
        scrollTop = safeTop
        scrollBottom = safeBottom
        moveTo(safeTop, 0)
    }

    fun resetScrollRegion() {
        scrollTop = 0
        scrollBottom = rows - 1
    }

    fun scrollUp(count: Int) {
        val regionHeight = (scrollBottom - scrollTop + 1).coerceAtLeast(1)
        val amount = count.coerceIn(1, regionHeight)
        if (!alternateScreen && scrollTop == 0 && scrollBottom == rows - 1) {
            repeat(amount) {
                val removed = lines.removeAt(scrollTop)
                pushScrollback(removed)
                lines.add(scrollBottom, TerminalLine(cols))
            }
        } else if (amount >= regionHeight) {
            for (row in scrollTop..scrollBottom) {
                lines[row].clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
            }
        } else {
            repeat(amount) {
                val recycled = lines.removeAt(scrollTop)
                recycled.clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
                lines.add(scrollBottom, recycled)
            }
        }
        touch()
    }

    fun scrollDown(count: Int) {
        val regionHeight = (scrollBottom - scrollTop + 1).coerceAtLeast(1)
        val amount = count.coerceIn(1, regionHeight)
        if (amount >= regionHeight) {
            for (row in scrollTop..scrollBottom) {
                lines[row].clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
            }
        } else {
            repeat(amount) {
                val recycled = lines.removeAt(scrollBottom)
                recycled.clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
                lines.add(scrollTop, recycled)
            }
        }
        touch()
    }

    fun insertLines(count: Int) {
        if (cursorRow < scrollTop || cursorRow > scrollBottom) {
            return
        }
        val span = scrollBottom - cursorRow + 1
        val amount = count.coerceIn(1, span)
        if (amount >= span) {
            for (row in cursorRow..scrollBottom) {
                lines[row].clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
            }
        } else {
            repeat(amount) {
                val recycled = lines.removeAt(scrollBottom)
                recycled.clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
                lines.add(cursorRow, recycled)
            }
        }
        cursorCol = 0
        touch()
    }

    fun deleteLines(count: Int) {
        if (cursorRow < scrollTop || cursorRow > scrollBottom) {
            return
        }
        val span = scrollBottom - cursorRow + 1
        val amount = count.coerceIn(1, span)
        if (amount >= span) {
            for (row in cursorRow..scrollBottom) {
                lines[row].clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
            }
        } else {
            repeat(amount) {
                val recycled = lines.removeAt(cursorRow)
                recycled.clear(0, cols, TerminalColor.DEFAULT, TerminalColor.DEFAULT)
                lines.add(scrollBottom, recycled)
            }
        }
        cursorCol = 0
        touch()
    }

    fun insertChars(count: Int) {
        lines[cursorRow].shiftRight(cursorCol, count.coerceIn(1, cols), currentForeground, currentBackground)
        touch()
    }

    fun deleteChars(count: Int) {
        lines[cursorRow].shiftLeft(cursorCol, count.coerceIn(1, cols), currentForeground, currentBackground)
        touch()
    }

    fun eraseChars(count: Int) {
        val amount = count.coerceIn(1, (cols - cursorCol).coerceAtLeast(1))
        lines[cursorRow].clear(cursorCol, cursorCol + amount, currentForeground, currentBackground)
        touch()
    }

    fun eraseInLine(mode: Int) {
        val line = lines[cursorRow]
        when (mode) {
            0 -> line.clear(cursorCol, cols, currentForeground, currentBackground)
            1 -> line.clear(0, cursorCol + 1, currentForeground, currentBackground)
            2 -> line.clear(0, cols, currentForeground, currentBackground)
        }
        wrapPending = false
        touch()
    }

    fun eraseInDisplay(mode: Int) {
        when (mode) {
            0 -> {
                lines[cursorRow].clear(cursorCol, cols, currentForeground, currentBackground)
                for (row in cursorRow + 1 until rows) {
                    lines[row].clear(0, cols, currentForeground, currentBackground)
                }
            }

            1 -> {
                for (row in 0 until cursorRow) {
                    lines[row].clear(0, cols, currentForeground, currentBackground)
                }
                lines[cursorRow].clear(0, cursorCol + 1, currentForeground, currentBackground)
            }

            2 -> for (row in 0 until rows) {
                lines[row].clear(0, cols, currentForeground, currentBackground)
            }

            3 -> {
                scrollback.clear()
                viewOffset = 0
                for (row in 0 until rows) {
                    lines[row].clear(0, cols, currentForeground, currentBackground)
                }
            }
        }
        wrapPending = false
        touch()
    }

    fun applySgr(params: List<Int>) {
        if (params.isEmpty()) {
            resetSgr()
            return
        }
        var index = 0
        while (index < params.size) {
            when (val code = params[index]) {
                0 -> resetSgr()
                1 -> currentAttributes = currentAttributes or CellAttr.BOLD
                2 -> currentAttributes = currentAttributes or CellAttr.DIM
                3 -> currentAttributes = currentAttributes or CellAttr.ITALIC
                4 -> currentAttributes = currentAttributes or CellAttr.UNDERLINE
                5, 6 -> currentAttributes = currentAttributes or CellAttr.BLINK
                7 -> currentAttributes = currentAttributes or CellAttr.INVERSE
                8 -> currentAttributes = currentAttributes or CellAttr.HIDDEN
                9 -> currentAttributes = currentAttributes or CellAttr.STRIKE
                21, 22 -> currentAttributes = currentAttributes and (CellAttr.BOLD or CellAttr.DIM).inv()
                23 -> currentAttributes = currentAttributes and CellAttr.ITALIC.inv()
                24 -> currentAttributes = currentAttributes and CellAttr.UNDERLINE.inv()
                25 -> currentAttributes = currentAttributes and CellAttr.BLINK.inv()
                27 -> currentAttributes = currentAttributes and CellAttr.INVERSE.inv()
                28 -> currentAttributes = currentAttributes and CellAttr.HIDDEN.inv()
                29 -> currentAttributes = currentAttributes and CellAttr.STRIKE.inv()
                in 30..37 -> currentForeground = TerminalColor.palette(code - 30)
                38 -> index = applyExtendedColor(params, index, true)
                39 -> currentForeground = TerminalColor.DEFAULT
                in 40..47 -> currentBackground = TerminalColor.palette(code - 40)
                48 -> index = applyExtendedColor(params, index, false)
                49 -> currentBackground = TerminalColor.DEFAULT
                58 -> index = skipExtendedColor(params, index)
                59 -> Unit
                in 90..97 -> currentForeground = TerminalColor.palette(code - 90 + 8)
                in 100..107 -> currentBackground = TerminalColor.palette(code - 100 + 8)
            }
            index += 1
        }
    }

    private fun skipExtendedColor(params: List<Int>, start: Int): Int {
        if (start + 1 >= params.size) {
            return start
        }
        return when (params[start + 1]) {
            5 -> (start + 2).coerceAtMost(params.lastIndex)
            2 -> (start + 4).coerceAtMost(params.lastIndex)
            else -> start
        }
    }

    fun resetSgr() {
        currentForeground = TerminalColor.DEFAULT
        currentBackground = TerminalColor.DEFAULT
        currentAttributes = CellAttr.NONE
    }

    fun saveCursor() {
        savedCursorRow = cursorRow
        savedCursorCol = cursorCol
        savedForeground = currentForeground
        savedBackground = currentBackground
        savedAttributes = currentAttributes
        savedWrapPending = wrapPending
    }

    fun restoreCursor() {
        cursorRow = savedCursorRow.coerceIn(0, rows - 1)
        cursorCol = savedCursorCol.coerceIn(0, cols - 1)
        currentForeground = savedForeground
        currentBackground = savedBackground
        currentAttributes = savedAttributes
        wrapPending = savedWrapPending
        touch()
    }

    fun setCursorVisible(visible: Boolean) {
        cursorVisible = visible
        touch()
    }

    fun setApplicationCursorKeys(enabled: Boolean) {
        applicationCursorKeys = enabled
    }

    fun setAutoWrap(enabled: Boolean) {
        autoWrap = enabled
    }

    fun setInsertMode(enabled: Boolean) {
        insertMode = enabled
    }

    fun setBracketedPaste(enabled: Boolean) {
        bracketedPaste = enabled
    }

    fun setTitle(value: String) {
        title = value.take(MAX_TITLE_LENGTH)
        touch()
    }

    fun setAlternateScreen(enabled: Boolean) {
        if (enabled == alternateScreen) {
            return
        }
        if (enabled) {
            altSavedCursorRow = cursorRow
            altSavedCursorCol = cursorCol
            savedPrimary = lines
            lines = ArrayList(rows)
            for (index in 0 until rows) {
                lines.add(TerminalLine(cols))
            }
            alternateScreen = true
            viewOffset = 0
            resetScrollRegion()
            moveTo(0, 0)
        } else {
            val primary = savedPrimary
            savedPrimary = null
            alternateScreen = false
            if (primary != null) {
                lines = primary
                while (lines.size < rows) {
                    lines.add(TerminalLine(cols))
                }
                while (lines.size > rows) {
                    lines.removeAt(lines.size - 1)
                }
                for (line in lines) {
                    line.resize(cols)
                }
            }
            resetScrollRegion()
            cursorRow = altSavedCursorRow.coerceIn(0, rows - 1)
            cursorCol = altSavedCursorCol.coerceIn(0, cols - 1)
        }
        touch()
    }

    fun resize(newCols: Int, newRows: Int) {
        val targetCols = newCols.coerceIn(1, MAX_DIMENSION)
        val targetRows = newRows.coerceIn(1, MAX_DIMENSION)
        if (targetCols == cols && targetRows == rows) {
            return
        }
        if (targetCols != cols) {
            for (line in lines) {
                line.resize(targetCols)
            }
            for (line in scrollback) {
                line.resize(targetCols)
            }
            savedPrimary?.forEach { it.resize(targetCols) }
            cols = targetCols
            tabStops = BooleanArray(cols)
            resetTabStops()
        }
        if (targetRows < rows) {
            var removable = rows - targetRows
            while (removable > 0 && lines.size > targetRows) {
                if (cursorRow >= targetRows) {
                    val removed = lines.removeAt(0)
                    if (!alternateScreen) {
                        pushScrollback(removed)
                    }
                    cursorRow -= 1
                } else {
                    lines.removeAt(lines.size - 1)
                }
                removable -= 1
            }
        } else if (targetRows > rows) {
            var missing = targetRows - rows
            while (missing > 0) {
                val recovered = if (!alternateScreen) scrollback.removeLastOrNull() else null
                if (recovered != null) {
                    recovered.resize(cols)
                    lines.add(0, recovered)
                    cursorRow += 1
                } else {
                    lines.add(TerminalLine(cols))
                }
                missing -= 1
            }
        }
        savedPrimary?.let { primary ->
            while (primary.size < targetRows) {
                primary.add(TerminalLine(cols))
            }
            while (primary.size > targetRows) {
                primary.removeAt(primary.size - 1)
            }
        }
        rows = targetRows
        resetScrollRegion()
        cursorRow = cursorRow.coerceIn(0, rows - 1)
        cursorCol = cursorCol.coerceIn(0, cols - 1)
        viewOffset = viewOffset.coerceIn(0, maxViewOffset)
        wrapPending = false
        touch()
    }

    fun reset() {
        scrollback.clear()
        savedPrimary = null
        alternateScreen = false
        lines = ArrayList(rows)
        for (index in 0 until rows) {
            lines.add(TerminalLine(cols))
        }
        cursorRow = 0
        cursorCol = 0
        viewOffset = 0
        wrapPending = false
        cursorVisible = true
        applicationCursorKeys = false
        autoWrap = true
        insertMode = false
        bracketedPaste = false
        title = ""
        resetSgr()
        resetScrollRegion()
        resetTabStops()
        touch()
    }

    private fun applyExtendedColor(params: List<Int>, start: Int, foreground: Boolean): Int {
        if (start + 1 >= params.size) {
            return start
        }
        return when (params[start + 1]) {
            5 -> {
                if (start + 2 >= params.size) {
                    return start + 1
                }
                val value = TerminalColor.palette(params[start + 2])
                if (foreground) currentForeground = value else currentBackground = value
                start + 2
            }

            2 -> {
                if (start + 4 >= params.size) {
                    return params.size
                }
                val value = TerminalColor.trueColor(params[start + 2], params[start + 3], params[start + 4])
                if (foreground) currentForeground = value else currentBackground = value
                start + 4
            }

            else -> start + 1
        }
    }

    private fun pushScrollback(line: TerminalLine) {
        if (scrollbackLimit <= 0) {
            return
        }
        scrollback.addLast(line)
        while (scrollback.size > scrollbackLimit) {
            scrollback.removeFirst()
        }
        if (viewOffset > 0) {
            viewOffset = (viewOffset + 1).coerceAtMost(scrollback.size)
        }
    }

    private fun resetTabStops() {
        for (column in 0 until cols) {
            tabStops[column] = column % TAB_WIDTH == 0
        }
    }

    private fun touch() {
        revision += 1
    }

    companion object {
        const val DEFAULT_SCROLLBACK: Int = 2000
        const val MAX_DIMENSION: Int = 1000
        const val TAB_WIDTH: Int = 8
        const val MAX_TITLE_LENGTH: Int = 160
    }
}

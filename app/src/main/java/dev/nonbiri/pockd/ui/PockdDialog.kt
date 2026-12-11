// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LocalMinimumInteractiveComponentSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
internal fun PockdDialog(
    title: String,
    onDismissRequest: () -> Unit,
    centerTitle: Boolean = false,
    titleDirectionLtr: Boolean = false,
    dismissOnBackPress: Boolean = true,
    dismissOnClickOutside: Boolean = true,
    footerLeading: (@Composable () -> Unit)? = null,
    dismissButton: (@Composable RowScope.() -> Unit)? = null,
    confirmButton: @Composable RowScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val baseTitleStyle = MaterialTheme.typography.titleMedium
    val titleStyle = if (titleDirectionLtr) {
        baseTitleStyle.copy(textDirection = TextDirection.Ltr)
    } else {
        baseTitleStyle
    }
    Dialog(
        onDismissRequest = onDismissRequest,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = dismissOnBackPress,
            dismissOnClickOutside = dismissOnClickOutside,
        ),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(DIALOG_WIDTH_FRACTION)
                .widthIn(max = DIALOG_MAX_WIDTH)
                .padding(vertical = DIALOG_OUTER_MARGIN_V),
            shape = DIALOG_SHAPE,
            color = colors.surfaceContainerHigh,
            contentColor = colors.onSurface,
            border = BorderStroke(1.dp, colors.outlineVariant),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = DIALOG_PADDING_H, vertical = DIALOG_PADDING_V),
            ) {
                Text(
                    text = title,
                    style = titleStyle,
                    color = colors.onSurface,
                    textAlign = if (centerTitle) TextAlign.Center else TextAlign.Start,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(DIALOG_TITLE_GAP))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false),
                    content = content,
                )
                Spacer(modifier = Modifier.height(DIALOG_ACTIONS_GAP))
                CompositionLocalProvider(
                    LocalMinimumInteractiveComponentSize provides Dp.Unspecified,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (footerLeading != null) {
                            Box(
                                modifier = Modifier.weight(1f),
                                contentAlignment = Alignment.CenterStart,
                            ) {
                                footerLeading()
                            }
                        } else {
                            Spacer(modifier = Modifier.weight(1f))
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            dismissButton?.invoke(this)
                            confirmButton()
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun PockdDialogAction(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    color: Color = MaterialTheme.colorScheme.primary,
) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.height(DIALOG_ACTION_HEIGHT),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
        colors = ButtonDefaults.textButtonColors(
            contentColor = color,
            disabledContentColor = color.copy(alpha = 0.38f),
        ),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
        )
    }
}

private const val DIALOG_WIDTH_FRACTION = 0.92f
private val DIALOG_MAX_WIDTH = 420.dp
private val DIALOG_OUTER_MARGIN_V = 12.dp
private val DIALOG_SHAPE = RoundedCornerShape(20.dp)
private val DIALOG_PADDING_H = 16.dp
private val DIALOG_PADDING_V = 14.dp
private val DIALOG_TITLE_GAP = 10.dp
private val DIALOG_ACTIONS_GAP = 12.dp
private val DIALOG_ACTION_HEIGHT = 36.dp

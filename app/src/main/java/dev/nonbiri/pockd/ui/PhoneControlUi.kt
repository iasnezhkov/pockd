// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.PhoneAuditTail
import dev.nonbiri.pockd.protocol.PhoneControlStatus
import dev.nonbiri.pockd.protocol.PhoneLeaseSummary
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.service.phone.PhonePolicy
import dev.nonbiri.pockd.service.phone.PockdAccessibilityService
import dev.nonbiri.pockd.service.phone.PockdNotificationListener
import org.json.JSONObject

private val ALL_PHONE_CATEGORIES = listOf(
    "telemetry",
    "intents",
    "notify",
    "chat",
    "ui",
    "location",
    "clipboard",
    "appfunctions",
)

@Composable
internal fun PhoneControlCard(
    status: PhoneControlStatus,
    running: Boolean,
    onToggleEnabled: (Boolean) -> Unit,
    onKillAll: () -> Unit,
    onManage: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(
            1.dp,
            if (status.enabled) colors.primary.copy(alpha = 0.45f) else colors.outlineVariant,
        ),
        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.label_phone_control),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = if (status.enabled) {
                            stringResource(
                                R.string.phone_control_summary_on,
                                status.leases.size,
                                status.categories.size,
                            )
                        } else {
                            stringResource(R.string.phone_control_summary_off)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Switch(
                    checked = status.enabled,
                    enabled = running,
                    onCheckedChange = onToggleEnabled,
                )
            }

            if (status.circuitBreakerTrips > 0L) {
                Text(
                    text = stringResource(R.string.phone_control_circuit_breaker_tripped, status.circuitBreakerTrips),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onManage,
                    enabled = running,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(text = stringResource(R.string.action_phone_control_manage))
                }
                if (status.enabled || status.leases.isNotEmpty()) {
                    Button(
                        onClick = onKillAll,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.error,
                            contentColor = colors.onError,
                        ),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(text = stringResource(R.string.phone_action_kill_short))
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun PhoneControlDialog(
    status: PhoneControlStatus,
    auditTail: PhoneAuditTail,
    onDismiss: () -> Unit,
    onRefresh: () -> Unit,
    onToggleEnabled: (Boolean, Set<String>?) -> Unit,
    onGrantLease: (Set<String>, Set<String>, Int, Int, Boolean, JSONObject?, String?) -> Unit,
    onRevokeLease: (String?) -> Unit,
    onKillAll: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    var showAudit by remember { mutableStateOf(false) }
    var packageInput by remember { mutableStateOf("") }
    var chatConvInput by remember { mutableStateOf("") }
    var chatMaxInput by remember { mutableStateOf("5") }
    var locationPrecision by remember { mutableStateOf("coarse") }
    var selectedLeaseCats by remember { mutableStateOf(setOf("clipboard")) }
    val notificationAccessEnabled = remember(status) {
        runCatching { PockdNotificationListener.isEnabledInSettings(context) }.getOrDefault(false)
    }
    val accessibilityEnabled = remember(status) {
        runCatching { PockdAccessibilityService.isEnabledInSettings(context) }.getOrDefault(false)
    }

    LaunchedEffect(Unit) {
        onRefresh()
    }

    PockdDialog(
        title = stringResource(R.string.title_phone_control),
        onDismissRequest = onDismiss,
        footerLeading = {
            if (status.enabled || status.leases.isNotEmpty()) {
                PockdDialogAction(
                    text = stringResource(R.string.phone_action_kill_short),
                    color = colors.error,
                    onClick = onKillAll,
                )
            }
        },
        dismissButton = {
            PockdDialogAction(
                text = if (showAudit) {
                    stringResource(R.string.phone_tab_leases)
                } else {
                    stringResource(R.string.phone_tab_audit)
                },
                onClick = {
                    showAudit = !showAudit
                    onRefresh()
                },
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_close),
                onClick = onDismiss,
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 380.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (showAudit) {
                PhoneAuditSection(auditTail = auditTail)
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.phone_master_switch),
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )
                    Switch(
                        checked = status.enabled,
                        onCheckedChange = { enabled -> onToggleEnabled(enabled, null) },
                    )
                }

                if (status.enabled) {
                    Text(
                        text = stringResource(R.string.phone_categories_label),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.onSurfaceVariant,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        for (cat in ALL_PHONE_CATEGORIES) {
                            val selected = status.categories.contains(cat)
                            FilterChip(
                                selected = selected,
                                onClick = {
                                    val next = if (selected) {
                                        status.categories - cat
                                    } else {
                                        status.categories + cat
                                    }
                                    onToggleEnabled(true, next)
                                },
                                label = { Text(text = cat, style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }

                    HorizontalDivider(color = colors.outlineVariant)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = stringResource(R.string.phone_active_leases_count, status.leases.size),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.onSurfaceVariant,
                        )
                        if (status.leases.isNotEmpty()) {
                            TextButton(onClick = { onRevokeLease(null) }) {
                                Text(
                                    text = stringResource(R.string.phone_action_revoke_all),
                                    color = colors.error,
                                )
                            }
                        }
                    }

                    if (status.leases.isEmpty()) {
                        Text(
                            text = stringResource(R.string.phone_no_active_leases),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurfaceVariant,
                        )
                    } else {
                        for (lease in status.leases) {
                            LeaseRow(lease = lease, onRevoke = { onRevokeLease(lease.id) })
                        }
                    }

                    HorizontalDivider(color = colors.outlineVariant)

                    Text(
                        text = stringResource(R.string.phone_grant_lease_title),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.onSurfaceVariant,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        for (cat in listOf("clipboard", "notify", "chat", "ui", "location", "appfunctions")) {
                            val checked = selectedLeaseCats.contains(cat)
                            FilterChip(
                                selected = checked,
                                onClick = {
                                    selectedLeaseCats = if (checked) {
                                        selectedLeaseCats - cat
                                    } else {
                                        selectedLeaseCats + cat
                                    }
                                },
                                label = { Text(text = cat, style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = packageInput,
                        onValueChange = { packageInput = it },
                        label = { Text(stringResource(R.string.phone_packages_hint)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (selectedLeaseCats.contains("chat")) {
                        OutlinedTextField(
                            value = chatConvInput,
                            onValueChange = { chatConvInput = it },
                            label = { Text(stringResource(R.string.phone_chat_scope_conv_hint)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (chatConvInput.isNotBlank()) {
                            OutlinedTextField(
                                value = chatMaxInput,
                                onValueChange = { chatMaxInput = it.filter { ch -> ch.isDigit() }.take(2) },
                                label = { Text(stringResource(R.string.phone_chat_scope_max_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                    if (selectedLeaseCats.contains("location")) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(
                                selected = locationPrecision == "coarse",
                                onClick = { locationPrecision = "coarse" },
                                label = { Text(stringResource(R.string.phone_location_coarse), style = MaterialTheme.typography.labelSmall) },
                            )
                            FilterChip(
                                selected = locationPrecision == "fine",
                                onClick = { locationPrecision = "fine" },
                                label = { Text(stringResource(R.string.phone_location_fine), style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }
                    Button(
                        onClick = {
                            val pkgs = packageInput.split(',', ' ')
                                .map { it.trim() }
                                .filter { it.isNotEmpty() }
                                .toSet()
                            val conv = chatConvInput.trim()
                            val chatScope = if (selectedLeaseCats.contains("chat") && conv.isNotEmpty() && pkgs.size == 1) {
                                val maxMsgs = chatMaxInput.toIntOrNull()?.coerceIn(1, 20) ?: 5
                                JSONObject()
                                    .put("package", pkgs.first())
                                    .put("conversation_id", conv)
                                    .put("max_messages", maxMsgs)
                            } else {
                                null
                            }
                            val locPrec = if (selectedLeaseCats.contains("location")) locationPrecision else null
                            if (selectedLeaseCats.isNotEmpty()) {
                                onGrantLease(selectedLeaseCats, pkgs, 900, 60, true, chatScope, locPrec)
                                packageInput = ""
                                chatConvInput = ""
                            }
                        },
                        enabled = selectedLeaseCats.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(text = stringResource(R.string.phone_action_grant_15m))
                    }

                    HorizontalDivider(color = colors.outlineVariant)

                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surfaceContainer,
                        border = BorderStroke(1.dp, colors.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = stringResource(
                                        if (notificationAccessEnabled) {
                                            R.string.phone_notify_access_on
                                        } else {
                                            R.string.phone_notify_access_off
                                        },
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    onClick = {
                                        runCatching {
                                            context.startActivity(
                                                Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
                                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                            )
                                        }
                                    },
                                ) {
                                    Text(text = stringResource(R.string.phone_action_open_settings))
                                }
                            }
                            if (!notificationAccessEnabled) {
                                Text(
                                    text = stringResource(R.string.phone_restricted_settings_hint),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.onSurfaceVariant,
                                )
                            }
                            HorizontalDivider(color = colors.outlineVariant)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = stringResource(
                                        if (accessibilityEnabled) {
                                            R.string.phone_a11y_access_on
                                        } else {
                                            R.string.phone_a11y_access_off
                                        },
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    onClick = {
                                        runCatching {
                                            context.startActivity(
                                                Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
                                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                            )
                                        }
                                    },
                                ) {
                                    Text(text = stringResource(R.string.phone_action_open_settings))
                                }
                            }
                            if (!accessibilityEnabled && notificationAccessEnabled) {
                                Text(
                                    text = stringResource(R.string.phone_restricted_settings_hint),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LeaseRow(lease: PhoneLeaseSummary, onRevoke: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.surfaceContainer,
        border = BorderStroke(1.dp, colors.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "${lease.id} · ${lease.categories.joinToString(", ")}",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val pkgPart = if (lease.packages.isEmpty()) "no package scope" else lease.packages.joinToString(", ")
                val scopePart = if (lease.chatScopeConversation.isNotEmpty()) {
                    " · auto ${lease.chatScopeConversation} (${lease.chatRemainingMessages} left)"
                } else {
                    ""
                }
                val locPart = if (lease.locationPrecision.isNotEmpty()) {
                    " · loc:${lease.locationPrecision}"
                } else {
                    ""
                }
                Text(
                    text = "${lease.usedCalls}/${lease.maxCalls} calls · ${lease.remainingSeconds}s · $pkgPart$scopePart$locPart",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = stringResource(R.string.action_usb_revoke),
                style = MaterialTheme.typography.labelMedium,
                color = colors.error,
                modifier = Modifier
                    .clickable(onClick = onRevoke)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            )
        }
    }
}

@Composable
private fun PhoneAuditSection(auditTail: PhoneAuditTail) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = if (auditTail.chainValid) colors.primaryContainer else colors.errorContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = if (auditTail.chainValid) {
                stringResource(R.string.phone_audit_chain_ok, auditTail.headHash.take(12))
            } else {
                stringResource(R.string.phone_audit_chain_broken)
            },
            style = MaterialTheme.typography.labelSmall,
            color = if (auditTail.chainValid) colors.onPrimaryContainer else colors.onErrorContainer,
            modifier = Modifier.padding(8.dp),
        )
    }

    if (auditTail.entries.isEmpty()) {
        Text(
            text = stringResource(R.string.phone_audit_empty),
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant,
        )
        return
    }

    for (entry in auditTail.entries.asReversed()) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.surfaceContainer, RoundedCornerShape(8.dp))
                .padding(8.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "#${entry.seq} ${entry.event} ${entry.op} [${entry.decision}]",
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontFamily = FontFamily.Monospace,
                        textDirection = TextDirection.Ltr,
                    ),
                    color = if (entry.decision == "denied" || entry.decision == "killed") {
                        colors.error
                    } else {
                        colors.onSurface
                    },
                )
                Text(
                    text = buildString {
                        append("caller=")
                        append(PhonePolicy.sanitizeDisplay(entry.callerComm, 24, false))
                        if (entry.callerPid > 0) append(":${entry.callerPid}")
                        if (entry.code.isNotEmpty()) append(" code=${entry.code}")
                        if (entry.targetPackage.isNotEmpty()) append(" pkg=${entry.targetPackage}")
                        if (entry.tainted) append(" TAINTED")
                        if (entry.redactions > 0) append(" redacted=${entry.redactions}")
                    },
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontFamily = FontFamily.Monospace,
                        textDirection = TextDirection.Ltr,
                    ),
                    color = colors.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
internal fun PhoneApprovalDialog(
    request: PhoneRpcRequestEvent,
    biometricError: String? = null,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    onKillAll: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    PockdDialog(
        title = stringResource(R.string.phone_approval_title),
        onDismissRequest = onDeny,
        dismissOnClickOutside = false,
        footerLeading = {
            PockdDialogAction(
                text = stringResource(R.string.phone_action_kill_short),
                color = colors.error,
                onClick = onKillAll,
            )
        },
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.phone_action_deny),
                onClick = onDeny,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = if (request.requiresBiometric) {
                    stringResource(R.string.phone_action_approve_biometric)
                } else {
                    stringResource(R.string.phone_action_approve)
                },
                onClick = onApprove,
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 300.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (request.taint.active) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    border = BorderStroke(1.dp, colors.error),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = stringResource(
                            R.string.phone_approval_taint_warning,
                            request.taint.ageSeconds,
                            PhonePolicy.sanitizeDisplay(
                                request.taint.sourcePackage.ifEmpty { "external app" },
                                64,
                                false,
                            ),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onErrorContainer,
                        modifier = Modifier.padding(8.dp),
                    )
                }
            }
            Text(
                text = "${request.op} · Tier ${request.tier}",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = "${PhonePolicy.sanitizeDisplay(request.caller.comm, 32, false)} (pid ${request.caller.pid})",
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
            if (request.targetPackage.isNotEmpty()) {
                Text(
                    text = PhonePolicy.sanitizeDisplay(request.targetPackage, 96, false),
                    style = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                    color = colors.primary,
                )
            }
            if (!biometricError.isNullOrEmpty()) {
                Text(
                    text = biometricError,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                )
            }
            if (request.paramsJson != "{}") {
                val payloadDisplay = PhonePolicy.formatApprovalPayload(request.paramsJson, 4096)
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = stringResource(
                        R.string.phone_approval_payload_header,
                        payloadDisplay.totalBytes,
                        payloadDisplay.totalChars,
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 200.dp)
                        .background(colors.surfaceContainerLowest, RoundedCornerShape(8.dp))
                        .verticalScroll(rememberScrollState())
                        .padding(8.dp),
                ) {
                    Text(
                        text = payloadDisplay.text,
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                            textDirection = TextDirection.Ltr,
                        ),
                    )
                }
                if (payloadDisplay.truncated) {
                    Text(
                        text = stringResource(
                            R.string.phone_approval_payload_truncated,
                            payloadDisplay.text.toByteArray(Charsets.UTF_8).size,
                            payloadDisplay.totalBytes,
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.error,
                    )
                }
            }
        }
    }
}

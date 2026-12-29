// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.service.LinuxRepository
import dev.nonbiri.pockd.service.phone.PhoneKeystoreAttestation
import dev.nonbiri.pockd.service.phone.PhonePolicy
import kotlinx.coroutines.launch
import org.json.JSONObject

class ApprovalActivity : ComponentActivity() {
    private lateinit var repository: LinuxRepository
    private var requestedRpcId: String = ""
    private var biometricError by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        window.decorView.filterTouchesWhenObscured = true
        repository = (application as LinuxApplication).repository
        requestedRpcId = intent?.getStringExtra(EXTRA_RPC_ID).orEmpty()

        setContent {
            val state by repository.state.collectAsStateWithLifecycle()
            val pending = state.pendingPhoneApprovals.firstOrNull {
                requestedRpcId.isEmpty() || it.id == requestedRpcId
            } ?: state.pendingPhoneApprovals.firstOrNull()

            PockdTheme(theme = state.terminalTheme, fullscreen = false) {
                Surface(
                    modifier = Modifier
                        .fillMaxSize()
                        .safeDrawingPadding(),
                    color = MaterialTheme.colorScheme.background,
                    contentColor = MaterialTheme.colorScheme.onBackground,
                ) {
                    if (pending == null) {
                        EmptyApprovalContent(onClose = { finish() })
                    } else {
                        ApprovalCardContent(
                            request = pending,
                            biometricError = biometricError,
                            onApprove = { approveRequest(pending) },
                            onDeny = { denyRequest(pending) },
                            onKillAll = { killAllAndFinish() },
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        repository.setApprovalActivityVisible(true)
    }

    override fun onPause() {
        repository.setApprovalActivityVisible(false)
        super.onPause()
    }

    private fun approveRequest(request: PhoneRpcRequestEvent) {
        biometricError = null
        if (request.requiresBiometric) {
            PhoneKeystoreAttestation.authenticateAndSign(
                context = this,
                request = request,
                onSuccess = { attestation -> finishWithApproval(request, attestation) },
                onError = { err -> biometricError = err },
            )
            return
        }
        finishWithApproval(request, null)
    }

    private fun finishWithApproval(request: PhoneRpcRequestEvent, attestation: JSONObject?) {
        repository.setApprovalActivityVisible(false)
        if (request.op == "clipboard.read") {
            lifecycleScope.launch {
                repository.approvePhoneRpc(request, isForeground = true, attestation = attestation)
                finish()
            }
        } else {
            repository.approvePhoneRpcDetached(request, attestation = attestation)
            finish()
        }
    }

    private fun denyRequest(request: PhoneRpcRequestEvent) {
        lifecycleScope.launch {
            repository.denyPhoneRpc(request, "owner denied request")
            finish()
        }
    }

    private fun killAllAndFinish() {
        lifecycleScope.launch {
            repository.killPhoneControl()
            finish()
        }
    }

    companion object {
        const val EXTRA_RPC_ID: String = "dev.nonbiri.pockd.extra.PHONE_RPC_ID"
    }
}

@Composable
private fun EmptyApprovalContent(onClose: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = stringResource(R.string.phone_approval_expired),
            style = MaterialTheme.typography.titleMedium,
        )
        Spacer(modifier = Modifier.height(12.dp))
        OutlinedButton(onClick = onClose) {
            Text(text = stringResource(R.string.action_close))
        }
    }
}

@Composable
internal fun ApprovalCardContent(
    request: PhoneRpcRequestEvent,
    biometricError: String? = null,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    onKillAll: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(14.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = stringResource(R.string.phone_approval_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )

        if (request.taint.active) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.errorContainer,
                border = BorderStroke(1.dp, colors.error),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(
                        R.string.phone_approval_taint_warning,
                        request.taint.ageSeconds,
                        PhonePolicy.sanitizeDisplay(request.taint.sourcePackage.ifEmpty { "external app" }, 64, false),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onErrorContainer,
                    modifier = Modifier.padding(10.dp),
                )
            }
        }

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = colors.surfaceContainerHigh,
            border = BorderStroke(1.dp, colors.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                ApprovalMetaRow(
                    label = stringResource(R.string.phone_approval_caller),
                    value = buildString {
                        append(PhonePolicy.sanitizeDisplay(request.caller.comm, 32, false))
                        append(" (pid ")
                        append(request.caller.pid)
                        if (request.caller.session.isNotEmpty()) {
                            append(", tab ")
                            append(PhonePolicy.sanitizeDisplay(request.caller.session, 32, false))
                        }
                        append(")")
                    },
                )
                ApprovalMetaRow(
                    label = stringResource(R.string.phone_approval_operation),
                    value = "${request.op} (Tier ${request.tier})",
                )
                if (request.targetPackage.isNotEmpty()) {
                    ApprovalMetaRow(
                        label = stringResource(R.string.phone_approval_package),
                        value = PhonePolicy.sanitizeDisplay(request.targetPackage, 96, false),
                    )
                }
                if (request.paramsJson != "{}") {
                    val payloadDisplay = PhonePolicy.formatApprovalPayload(request.paramsJson, 4096)
                    Spacer(modifier = Modifier.height(4.dp))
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
                            .heightIn(max = 220.dp)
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
                            color = colors.onSurface,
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

        if (!biometricError.isNullOrEmpty()) {
            Text(
                text = biometricError,
                style = MaterialTheme.typography.bodySmall,
                color = colors.error,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = onDeny,
                modifier = Modifier.weight(1f),
            ) {
                Text(text = stringResource(R.string.phone_action_deny))
            }
            Button(
                onClick = onApprove,
                modifier = Modifier.weight(1f),
            ) {
                Text(
                    text = if (request.requiresBiometric) {
                        stringResource(R.string.phone_action_approve_biometric)
                    } else {
                        stringResource(R.string.phone_action_approve)
                    },
                )
            }
        }

        OutlinedButton(
            onClick = onKillAll,
            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.error),
            border = BorderStroke(1.dp, colors.error.copy(alpha = 0.6f)),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.phone_action_kill_switch))
        }
    }
}

@Composable
private fun ApprovalMetaRow(label: String, value: String) {
    val colors = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = colors.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
            color = colors.onSurface,
            fontWeight = FontWeight.Medium,
        )
    }
}

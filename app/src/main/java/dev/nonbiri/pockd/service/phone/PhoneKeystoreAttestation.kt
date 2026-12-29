// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.json.JSONObject

object PhoneKeystoreAttestation {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "pockd_phone_approval_ec_v2"
    private const val SIGNATURE_ALG = "SHA256withECDSA"

    fun buildChallengePayload(rpcId: String, op: String, nonce: String): ByteArray =
        "pockd-phone-approval-v1\n$rpcId\n$op\n$nonce".toByteArray(Charsets.UTF_8)

    fun buildAttestationJson(
        rpcId: String,
        op: String,
        nonce: String,
        pubKeyDer: ByteArray,
        signatureDer: ByteArray,
    ): JSONObject = JSONObject()
        .put("alg", "ES256")
        .put("rpc_id", rpcId)
        .put("op", op)
        .put("nonce", nonce)
        .put("validity_sec", 0)
        .put("pubkey_b64", Base64.getEncoder().encodeToString(pubKeyDer))
        .put("sig_b64", Base64.getEncoder().encodeToString(signatureDer))

    fun authenticateAndSign(
        context: Context,
        request: PhoneRpcRequestEvent,
        onSuccess: (JSONObject) -> Unit,
        onError: (String) -> Unit,
    ) {
        val manager = context.getSystemService(BiometricManager::class.java)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (manager == null || manager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            onError("device biometric or screen lock authentication is not configured")
            return
        }

        val cryptoSignature = runCatching { initSigningSignature() }.getOrElse { err ->
            onError(err.message ?: "hardware keystore signing key unavailable")
            return
        }
        val prompt = BiometricPrompt.Builder(context)
            .setTitle(context.getString(R.string.phone_biometric_title))
            .setSubtitle(
                context.getString(
                    R.string.phone_biometric_subtitle,
                    request.op,
                    PhonePolicy.sanitizeDisplay(request.caller.comm, 24, false),
                ),
            )
            .setAllowedAuthenticators(authenticators)
            .build()

        val cancellation = CancellationSignal()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val signed = runCatching {
                    val sig = result.cryptoObject?.signature
                        ?: throw IllegalStateException("keystore crypto signature missing after authentication")
                    val pubKey = loadPublicKeyDer()
                        ?: throw IllegalStateException("keystore approval public key missing")
                    sig.update(buildChallengePayload(request.id, request.op, request.approvalNonce))
                    val sigBytes = sig.sign()
                    buildAttestationJson(
                        rpcId = request.id,
                        op = request.op,
                        nonce = request.approvalNonce,
                        pubKeyDer = pubKey,
                        signatureDer = sigBytes,
                    )
                }
                signed.fold(
                    onSuccess = onSuccess,
                    onFailure = { err -> onError(err.message ?: "attestation signing failed") },
                )
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString.toString().ifEmpty { "biometric authentication cancelled ($errorCode)" })
            }
        }

        val executor = context.mainExecutor
        prompt.authenticate(BiometricPrompt.CryptoObject(cryptoSignature), cancellation, executor, callback)
    }

    private fun ensureKeyPair(keyStore: KeyStore) {
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return
        }
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
            .build()
        gen.initialize(spec)
        gen.generateKeyPair()
    }

    private fun initSigningSignature(): Signature {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        ensureKeyPair(keyStore)
        val entry = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("keystore approval key missing")
        return Signature.getInstance(SIGNATURE_ALG).apply {
            initSign(entry.privateKey)
        }
    }

    private fun loadPublicKeyDer(): ByteArray? = runCatching {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        keyStore.getCertificate(KEY_ALIAS)?.publicKey?.encoded
    }.getOrNull()
}

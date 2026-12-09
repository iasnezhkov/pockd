// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.File

class TokenStore(private val file: File) {
    fun read(): String? = runCatching {
        if (!file.isFile) {
            return null
        }
        file.readText(Charsets.UTF_8).trim().lowercase().takeIf(::isBearerToken)
    }.getOrNull()

    fun isPaired(): Boolean = read() != null

    fun store(token: String) {
        val clean = normalize(token) ?: throw IllegalArgumentException("token must be 64 hex characters")
        file.parentFile?.mkdirs()
        file.writeText("$clean\n", Charsets.UTF_8)
        file.setReadable(false, false)
        file.setWritable(false, false)
        file.setExecutable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
    }

    fun clear() {
        if (file.exists()) {
            file.delete()
        }
    }

    companion object {
        const val FILE_NAME: String = "daemon.token"
        const val TOKEN_LENGTH: Int = 64

        fun normalize(token: String?): String? {
            val clean = token?.trim()?.lowercase() ?: return null
            return if (isBearerToken(clean)) clean else null
        }

        fun isBearerToken(token: String): Boolean {
            if (token.length != TOKEN_LENGTH) {
                return false
            }
            return token.all { it in '0'..'9' || it in 'a'..'f' }
        }
    }
}

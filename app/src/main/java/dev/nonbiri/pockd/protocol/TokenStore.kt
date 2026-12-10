// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.File
import java.io.FileOutputStream
import java.io.IOException

class TokenStore(private val file: File) {
    private val lock = Any()
    private var loaded = false
    private var cached: String? = null

    fun read(): String? = synchronized(lock) {
        if (loaded) {
            return cached
        }
        val value = readFromDisk()
        cached = value
        loaded = true
        value
    }

    fun isPaired(): Boolean = read() != null

    fun store(token: String) {
        val clean = normalize(token) ?: throw IllegalArgumentException("token must be 64 hex characters")
        synchronized(lock) {
            val parent = file.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            val tmp = File(parent ?: File("."), "${file.name}.tmp.${System.nanoTime()}")
            try {
                if (tmp.exists()) {
                    tmp.delete()
                }
                if (!tmp.createNewFile()) {
                    throw IOException("cannot create temporary token file")
                }
                restrictOwnerOnly(tmp)
                FileOutputStream(tmp).use { stream ->
                    stream.write("$clean\n".toByteArray(Charsets.UTF_8))
                    stream.flush()
                    stream.fd.sync()
                }
                restrictOwnerOnly(tmp)
                if (!tmp.renameTo(file)) {
                    throw IOException("cannot replace token file atomically")
                }
                restrictOwnerOnly(file)
                cached = clean
                loaded = true
            } catch (error: Throwable) {
                tmp.delete()
                throw error
            }
        }
    }

    fun clear() {
        synchronized(lock) {
            if (file.exists()) {
                file.delete()
            }
            cached = null
            loaded = true
        }
    }

    private fun readFromDisk(): String? = runCatching {
        if (!file.isFile) {
            return null
        }
        file.readText(Charsets.UTF_8).trim().lowercase().takeIf(::isBearerToken)
    }.getOrNull()

    private fun restrictOwnerOnly(target: File) {
        target.setReadable(false, false)
        target.setWritable(false, false)
        target.setExecutable(false, false)
        target.setReadable(true, true)
        target.setWritable(true, true)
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

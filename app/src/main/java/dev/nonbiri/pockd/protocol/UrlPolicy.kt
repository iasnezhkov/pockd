// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

object UrlPolicy {
    const val MAX_LENGTH: Int = 2048
    const val HTTP_PREFIX: String = "http://"
    const val HTTPS_PREFIX: String = "https://"

    private const val FORBIDDEN = "\"<>\\^`{|}"

    fun isAllowed(candidate: String?): Boolean = reject(candidate) == null

    fun sanitize(candidate: String?): String? = if (isAllowed(candidate)) candidate else null

    fun reject(candidate: String?): Rejection? {
        if (candidate == null) {
            return Rejection.EMPTY
        }
        if (candidate.isEmpty()) {
            return Rejection.EMPTY
        }
        if (candidate.length > MAX_LENGTH) {
            return Rejection.TOO_LONG
        }
        for (index in candidate.indices) {
            val code = candidate[index].code
            if (code <= 0x20 || code >= 0x7F) {
                return Rejection.BAD_CHARACTER
            }
            if (FORBIDDEN.indexOf(candidate[index]) >= 0) {
                return Rejection.BAD_CHARACTER
            }
        }
        val lower = candidate.lowercase()
        val hostStart = when {
            lower.startsWith(HTTP_PREFIX) -> HTTP_PREFIX.length
            lower.startsWith(HTTPS_PREFIX) -> HTTPS_PREFIX.length
            else -> return Rejection.BAD_SCHEME
        }
        var hostEnd = candidate.length
        for (index in hostStart until candidate.length) {
            val symbol = candidate[index]
            if (symbol == '/' || symbol == '?' || symbol == '#') {
                hostEnd = index
                break
            }
        }
        val authority = candidate.substring(hostStart, hostEnd)
        if (authority.isEmpty()) {
            return Rejection.EMPTY_HOST
        }
        if (authority.contains('@')) {
            return Rejection.USERINFO
        }
        if (!hasNonEmptyHost(authority)) {
            return Rejection.EMPTY_HOST
        }
        return null
    }

    private fun isValidPort(portText: String): Boolean {
        if (portText.isEmpty() || portText.length > 5 || !portText.all { it in '0'..'9' }) {
            return false
        }
        val value = portText.toIntOrNull() ?: return false
        return value in 1..65535
    }

    private fun isValidIpv6Literal(literal: String): Boolean {
        if (literal.length < 2 || literal.length > 45 || !literal.contains(':')) {
            return false
        }
        return literal.all { ch ->
            ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.'
        }
    }

    private fun hasNonEmptyHost(authority: String): Boolean {
        if (authority.startsWith("[")) {
            val closing = authority.indexOf(']')
            if (closing < 2) {
                return false
            }
            if (!isValidIpv6Literal(authority.substring(1, closing))) {
                return false
            }
            val rest = authority.substring(closing + 1)
            if (rest.isEmpty()) {
                return true
            }
            if (!rest.startsWith(":")) {
                return false
            }
            return isValidPort(rest.substring(1))
        }
        val colon = authority.indexOf(':')
        val host = if (colon >= 0) {
            val portPart = authority.substring(colon + 1)
            if (portPart.contains(':') || !isValidPort(portPart)) {
                return false
            }
            authority.substring(0, colon)
        } else {
            authority
        }
        if (host.isEmpty() || host.startsWith('.') || host.contains("..")) {
            return false
        }
        return host.all { ch ->
            ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '.' || ch == '-'
        }
    }

    enum class Rejection {
        EMPTY,
        TOO_LONG,
        BAD_CHARACTER,
        BAD_SCHEME,
        EMPTY_HOST,
        USERINFO,
    }
}

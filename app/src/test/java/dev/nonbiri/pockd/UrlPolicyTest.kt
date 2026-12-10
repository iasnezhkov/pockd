// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.UrlPolicy

class UrlPolicyTest {
    @Test
    fun acceptsLoopbackAndPublicHttpUrls() {
        assertTrue(UrlPolicy.isAllowed("http://127.0.0.1:52341/"))
        assertTrue(UrlPolicy.isAllowed("http://127.0.0.1:52341/board?tab=1#top"))
        assertTrue(UrlPolicy.isAllowed("https://nonbiri.dev/pockd"))
        assertTrue(UrlPolicy.isAllowed("https://[::1]:8080/page"))
        assertTrue(UrlPolicy.isAllowed("http://localhost"))
    }

    @Test
    fun schemeComparisonIsCaseInsensitive() {
        assertTrue(UrlPolicy.isAllowed("HTTP://127.0.0.1/"))
        assertTrue(UrlPolicy.isAllowed("HtTpS://nonbiri.dev/"))
    }

    @Test
    fun rejectsEveryNonHttpScheme() {
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("file:///etc/passwd"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("intent://scan/#Intent;end"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("javascript:alert(1)"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("content://settings/secure"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("data:text/html,hi"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("ftp://example.org/"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("//127.0.0.1/"))
        assertEquals(UrlPolicy.Rejection.BAD_SCHEME, UrlPolicy.reject("127.0.0.1"))
    }

    @Test
    fun rejectsEmptyAndOversizedUrls() {
        assertEquals(UrlPolicy.Rejection.EMPTY, UrlPolicy.reject(null))
        assertEquals(UrlPolicy.Rejection.EMPTY, UrlPolicy.reject(""))
        val longest = "http://h/" + "a".repeat(UrlPolicy.MAX_LENGTH - 9)
        assertEquals(UrlPolicy.MAX_LENGTH, longest.length)
        assertTrue(UrlPolicy.isAllowed(longest))
        assertEquals(UrlPolicy.Rejection.TOO_LONG, UrlPolicy.reject(longest + "a"))
    }

    @Test
    fun rejectsControlCharactersWhitespaceAndUnsafeSymbols() {
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a\tb"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a\nb"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a\u0000b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/\u007F"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/é"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a\"b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a<b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a>b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a\\b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a^b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a`b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a{b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a|b"))
        assertEquals(UrlPolicy.Rejection.BAD_CHARACTER, UrlPolicy.reject("http://host/a}b"))
    }

    @Test
    fun rejectsAnEmptyHost() {
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("http://"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("https://"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("http:///board"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("http://:8080/"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("http://#x"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("http://?q=1"))
        assertEquals(UrlPolicy.Rejection.EMPTY_HOST, UrlPolicy.reject("https://[]/x"))
    }

    @Test
    fun rejectsUserinfoBeforeTheHost() {
        assertEquals(UrlPolicy.Rejection.USERINFO, UrlPolicy.reject("http://user@"))
        assertEquals(UrlPolicy.Rejection.USERINFO, UrlPolicy.reject("http://user@/board"))
        assertEquals(UrlPolicy.Rejection.USERINFO, UrlPolicy.reject("http://user@:8080/"))
        assertEquals(UrlPolicy.Rejection.USERINFO, UrlPolicy.reject("http://user:pass@host/x"))
        assertEquals(UrlPolicy.Rejection.USERINFO, UrlPolicy.reject("http://user@host:8080/x"))
        assertFalse(UrlPolicy.isAllowed("http://evil@127.0.0.1/"))
    }

    @Test
    fun keepsQueryAndFragmentUserinfoLookalikesAllowed() {
        assertTrue(UrlPolicy.isAllowed("http://127.0.0.1:8777/board?mail=a@b"))
        assertTrue(UrlPolicy.isAllowed("https://nonbiri.dev/x#user@host"))
    }

    @Test
    fun sanitizeKeepsAllowedAndDropsRejected() {
        assertEquals("http://127.0.0.1:8080/x", UrlPolicy.sanitize("http://127.0.0.1:8080/x"))
        assertNull(UrlPolicy.sanitize("javascript:alert(1)"))
        assertNull(UrlPolicy.sanitize(null))
        assertFalse(UrlPolicy.isAllowed("intent://x"))
    }

    @Test
    fun rejectsInvalidPortsMalformedIpv6AndBadHostnames() {
        assertFalse(UrlPolicy.isAllowed("http://127.0.0.1:0/"))
        assertFalse(UrlPolicy.isAllowed("http://127.0.0.1:65536/"))
        assertFalse(UrlPolicy.isAllowed("http://127.0.0.1:99999/"))
        assertFalse(UrlPolicy.isAllowed("http://127.0.0.1:abc/"))
        assertFalse(UrlPolicy.isAllowed("http://[::1/"))
        assertFalse(UrlPolicy.isAllowed("http://[::1]extra/"))
        assertFalse(UrlPolicy.isAllowed("http://[::1]:70000/"))
        assertFalse(UrlPolicy.isAllowed("http://bad_host!/"))
        assertTrue(UrlPolicy.isAllowed("http://127.0.0.1:65535/"))
        assertTrue(UrlPolicy.isAllowed("https://[2001:db8::1]:443/ok"))
    }
}

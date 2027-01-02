package com.privon.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainRulesTest {
    @Test fun normalizesUrlAndWww() {
        assertEquals("example.com", DomainRules.normalize("https://www.example.com/path"))
    }
    @Test fun normalizesCaseAndWhitespace() {
        assertEquals("example.com", DomainRules.normalize("  EXAMPLE.COM  "))
    }
    @Test fun rejectsInvalidDomains() {
        assertNull(DomainRules.normalize(""))
        assertNull(DomainRules.normalize("localhost"))
        assertNull(DomainRules.normalize(".example.com"))
        assertNull(DomainRules.normalize("example..com"))
        assertNull(DomainRules.normalize("example-.com"))
        assertNull(DomainRules.normalize("-example.com"))
        assertNull(DomainRules.normalize("example.com."))
        assertNull(DomainRules.normalize("user@example.com"))
        assertNull(DomainRules.normalize("bad domain.com"))
    }
    @Test fun matchesExactDomainAndSubdomain() {
        assertTrue(DomainRules.matches("example.com", "example.com"))
        assertTrue(DomainRules.matches("shop.example.com", "example.com"))
    }
    @Test fun doesNotMatchLookalikeDomain() {
        assertFalse(DomainRules.matches("notexample.com", "example.com"))
        assertFalse(DomainRules.matches("example.com.attacker.net", "example.com"))
    }
    @Test fun rejectsInvalidHostOrRule() {
        assertFalse(DomainRules.matches("bad host", "example.com"))
        assertFalse(DomainRules.matches("example.com", "bad..com"))
    }
}
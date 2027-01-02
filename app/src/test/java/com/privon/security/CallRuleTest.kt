package com.privon.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CallRuleTest {
    @Test fun hiddenNeverBlocked() {
        assertFalse(CallRule.shouldBlock(null, emptySet()))
        assertFalse(CallRule.shouldBlock("", emptySet()))
    }
    @Test fun shortBlocked() = assertTrue(CallRule.shouldBlock("16247", emptySet()))
    @Test fun exceptionAllowed() = assertFalse(CallRule.shouldBlock("16247", setOf("16247")))
    @Test fun longAllowed() = assertFalse(CallRule.shouldBlock("+8801712345678", emptySet()))
    @Test fun digitsRemovesFormatting() {
        assertEquals("8801712345678", CallRule.digits("+880 1712-345678"))
    }
    @Test fun sevenDigitNumberIsBlocked() =
        assertTrue(CallRule.shouldBlock("1234567", emptySet()))
    @Test fun eightDigitNumberIsNotBlocked() =
        assertFalse(CallRule.shouldBlock("12345678", emptySet()))
}
package com.privon.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockPinValidationTest {
    @Test
    fun acceptsFourToSixDigits() {
        assertTrue(AppLockStore.isValidPin("1234"))
        assertTrue(AppLockStore.isValidPin("12345"))
        assertTrue(AppLockStore.isValidPin("123456"))
    }

    @Test
    fun rejectsInvalidPins() {
        assertFalse(AppLockStore.isValidPin(""))
        assertFalse(AppLockStore.isValidPin("123"))
        assertFalse(AppLockStore.isValidPin("1234567"))
        assertFalse(AppLockStore.isValidPin("12a4"))
        assertFalse(AppLockStore.isValidPin("\uFF11\uFF12\uFF13\uFF14"))
    }
}
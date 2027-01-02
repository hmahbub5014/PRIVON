package com.privon.security

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

object AppLockStore {
    private const val PREF = "privon_security"
    private const val SALT = "pin_salt"
    private const val HASH = "pin_hash"
    private const val LOCKED = "locked_apps"
    private const val KNOWN = "known_apps"
    private const val AUTO = "auto_lock_new"
    @Volatile private var temporarilyUnlockedPackage: String? = null
    @Volatile private var temporarilyUnlockedUntilElapsed: Long = 0L
    private const val FAILED_ATTEMPTS = "pin_failed_attempts"
    private const val LOCKOUT_COUNT = "pin_lockout_count"
    private const val LOCKOUT_UNTIL_WALL = "pin_lockout_until_wall"

    private const val UNLOCK_DURATION_MS = 15_000L

    private val cooldowns = longArrayOf(
        30_000L,
        60_000L,
        120_000L,
        300_000L,
        900_000L
    )

    private fun db(c: Context) =
        c.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    private fun derive(pin: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin.toCharArray(), salt, 150000, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun isValidPin(pin: String): Boolean =
        pin.length in 4..6 && pin.all { it in '0'..'9' }

    fun hasPin(c: Context): Boolean =
        db(c).contains(SALT) && db(c).contains(HASH)

    fun setPin(c: Context, pin: String) {
        require(isValidPin(pin)) {
            "PIN must contain 4 to 6 digits."
        }

        val salt = ByteArray(16).also {
            SecureRandom().nextBytes(it)
        }

        db(c).edit()
            .putString(SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString(HASH, Base64.encodeToString(derive(pin, salt), Base64.NO_WRAP))
            .remove(FAILED_ATTEMPTS)
            .remove(LOCKOUT_UNTIL_WALL)
            .remove(LOCKOUT_COUNT)
            .apply()
    }

    fun remainingPinLockoutMs(c: Context): Long {
        val until = db(c).getLong(LOCKOUT_UNTIL_WALL, 0L)
        return (until - System.currentTimeMillis()).coerceAtLeast(0L)
    }

    fun verify(c: Context, pin: String): Boolean {
        if (!isValidPin(pin)) return false

        val prefs = db(c)

        if (remainingPinLockoutMs(c) > 0L) return false

        val matches = try {
            val saltText = prefs.getString(SALT, null) ?: return false
            val hashText = prefs.getString(HASH, null) ?: return false
            val salt = Base64.decode(saltText, Base64.NO_WRAP)
            val expected = Base64.decode(hashText, Base64.NO_WRAP)
            MessageDigest.isEqual(expected, derive(pin, salt))
        } catch (_: Exception) {
            false
        }

        if (matches) {
            prefs.edit()
                .remove(FAILED_ATTEMPTS)
                .remove(LOCKOUT_UNTIL_WALL)
            .remove(LOCKOUT_COUNT)
                .apply()
            return true
        }

        val attempts = prefs.getInt(FAILED_ATTEMPTS, 0) + 1
        val editor = prefs.edit().putInt(FAILED_ATTEMPTS, attempts)

        if (attempts >= 5) {
            val lockoutCount = prefs.getInt(LOCKOUT_COUNT, 0)
            val index = lockoutCount.coerceIn(0, cooldowns.lastIndex)
            val cooldown = cooldowns[index]

            editor.putInt(LOCKOUT_COUNT, lockoutCount + 1)
                .putInt(FAILED_ATTEMPTS, 0)
                .putLong(LOCKOUT_UNTIL_WALL, System.currentTimeMillis() + cooldown)
        }

        editor.apply()
        return false
    }

    fun isLocked(c: Context, pkg: String): Boolean =
        db(c).getStringSet(LOCKED, emptySet())?.contains(pkg) == true

    fun setLocked(c: Context, pkg: String, value: Boolean) {
        val packages = db(c).getStringSet(LOCKED, emptySet())
            ?.toMutableSet() ?: mutableSetOf()

        if (value) packages.add(pkg) else packages.remove(pkg)

        db(c).edit().putStringSet(LOCKED, packages).apply()
    }

    fun lockedPackages(c: Context): Set<String> =
        db(c).getStringSet(LOCKED, emptySet())?.toSet() ?: emptySet()

    fun autoLock(c: Context): Boolean =
        db(c).getBoolean(AUTO, true)

    fun setAutoLock(c: Context, value: Boolean) {
        db(c).edit().putBoolean(AUTO, value).apply()
    }

    fun syncApps(c: Context, installed: Set<String>) {
        val prefs = db(c)
        val previous = prefs.getStringSet(KNOWN, null)

        if (previous == null) {
            prefs.edit()
                .putStringSet(KNOWN, installed.toSet())
                .apply()
            return
        }

        val locks = prefs.getStringSet(LOCKED, emptySet())
            ?.toMutableSet() ?: mutableSetOf()

        if (autoLock(c)) {
            locks.addAll(installed - previous)
        }

        locks.retainAll(installed)

        prefs.edit()
            .putStringSet(LOCKED, locks)
            .putStringSet(KNOWN, installed.toSet())
            .apply()
    }

    fun unlockTemporarily(c: Context, pkg: String) {
        temporarilyUnlockedPackage = pkg
        temporarilyUnlockedUntilElapsed =
            SystemClock.elapsedRealtime() + UNLOCK_DURATION_MS
    }

    fun isTemporarilyUnlocked(c: Context, pkg: String): Boolean {
        val active = temporarilyUnlockedPackage == pkg &&
            SystemClock.elapsedRealtime() < temporarilyUnlockedUntilElapsed

        if (!active && temporarilyUnlockedPackage == pkg) {
            temporarilyUnlockedPackage = null
            temporarilyUnlockedUntilElapsed = 0L
        }

        return active
    }
}

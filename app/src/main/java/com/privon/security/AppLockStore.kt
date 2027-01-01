package com.privon.security

import android.content.Context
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
    private const val UNLOCKED = "unlocked_package"
    private const val UNTIL = "unlocked_until"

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

    fun hasPin(c: Context) =
        db(c).contains(SALT) && db(c).contains(HASH)

    fun setPin(c: Context, pin: String) {
        require(pin.length == 6 && pin.all { it.isDigit() })
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        db(c).edit()
            .putString(SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString(HASH, Base64.encodeToString(derive(pin, salt), Base64.NO_WRAP))
            .apply()
    }

    fun verify(c: Context, pin: String): Boolean {
        return try {
            val p = db(c)
            val salt = Base64.decode(p.getString(SALT, "")!!, Base64.NO_WRAP)
            val expected = Base64.decode(p.getString(HASH, "")!!, Base64.NO_WRAP)
            MessageDigest.isEqual(expected, derive(pin, salt))
        } catch (_: Exception) { false }
    }

    fun isLocked(c: Context, pkg: String) =
        db(c).getStringSet(LOCKED, emptySet())?.contains(pkg) == true

    fun setLocked(c: Context, pkg: String, value: Boolean) {
        val s = db(c).getStringSet(LOCKED, emptySet())?.toMutableSet()
            ?: mutableSetOf()
        if (value) s.add(pkg) else s.remove(pkg)
        db(c).edit().putStringSet(LOCKED, s).apply()
    }

    fun lockedPackages(c: Context) =
        db(c).getStringSet(LOCKED, emptySet())?.toSet() ?: emptySet()

    fun autoLock(c: Context) = db(c).getBoolean(AUTO, true)

    fun setAutoLock(c: Context, value: Boolean) {
        db(c).edit().putBoolean(AUTO, value).apply()
    }

    fun syncApps(c: Context, installed: Set<String>) {
        val p = db(c)
        val previous = p.getStringSet(KNOWN, null)
        if (previous == null) {
            p.edit().putStringSet(KNOWN, installed.toSet()).apply()
            return
        }
        val locks = p.getStringSet(LOCKED, emptySet())?.toMutableSet()
            ?: mutableSetOf()
        if (autoLock(c)) locks.addAll(installed - previous)
        p.edit()
            .putStringSet(LOCKED, locks)
            .putStringSet(KNOWN, installed.toSet())
            .apply()
    }

    fun unlockTemporarily(c: Context, pkg: String) {
        db(c).edit()
            .putString(UNLOCKED, pkg)
            .putLong(UNTIL, System.currentTimeMillis() + 15000)
            .apply()
    }

    fun isTemporarilyUnlocked(c: Context, pkg: String): Boolean {
        val p = db(c)
        return p.getString(UNLOCKED, null) == pkg &&
            System.currentTimeMillis() < p.getLong(UNTIL, 0)
    }
}
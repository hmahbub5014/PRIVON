package com.privon.security

import android.content.Context
import android.net.Uri

object WebProtectionStore {
    private const val PREF = "privon_web_protection"
    private const val PASSWORD = "password_before_web"
    private const val ADULT = "adult_blocking"
    private const val TRUSTED = "trusted_domains"
    private const val CUSTOM = "custom_blocked_domains"

    private val starterAdultDomains = setOf(
        "pornhub.com",
        "xvideos.com",
        "xnxx.com",
        "onlyfans.com"
    )

    private fun prefs(c: Context) =
        c.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    fun passwordEnabled(c: Context) =
        prefs(c).getBoolean(PASSWORD, true)

    fun setPasswordEnabled(c: Context, enabled: Boolean) {
        prefs(c).edit().putBoolean(PASSWORD, enabled).apply()
    }

    fun adultEnabled(c: Context) =
        prefs(c).getBoolean(ADULT, true)

    fun setAdultEnabled(c: Context, enabled: Boolean) {
        prefs(c).edit().putBoolean(ADULT, enabled).apply()
    }

    fun trusted(c: Context): Set<String> =
        prefs(c).getStringSet(TRUSTED, emptySet())?.toSet() ?: emptySet()

    fun blocked(c: Context): Set<String> =
        prefs(c).getStringSet(CUSTOM, emptySet())?.toSet() ?: emptySet()

    fun addTrusted(c: Context, domain: String) {
        val values = trusted(c).toMutableSet()
        normalize(domain)?.let { values.add(it) }
        prefs(c).edit().putStringSet(TRUSTED, values).apply()
    }

    fun removeTrusted(c: Context, domain: String) {
        val values = trusted(c).toMutableSet()
        values.remove(domain)
        prefs(c).edit().putStringSet(TRUSTED, values).apply()
    }

    fun addBlocked(c: Context, domain: String) {
        val values = blocked(c).toMutableSet()
        normalize(domain)?.let { values.add(it) }
        prefs(c).edit().putStringSet(CUSTOM, values).apply()
    }

    fun removeBlocked(c: Context, domain: String) {
        val values = blocked(c).toMutableSet()
        values.remove(domain)
        prefs(c).edit().putStringSet(CUSTOM, values).apply()
    }

    fun normalize(input: String): String? {
        val raw = input.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .substringBefore(":")
            .removePrefix("www.")

        if (raw.isBlank() || raw.contains(" ") || raw.startsWith(".")) return null
        if (!raw.contains(".") || raw.endsWith(".")) return null
        if (!raw.matches(Regex("[a-z0-9.-]+"))) return null
        if (raw.split(".").any { it.isBlank() || it.startsWith("-") || it.endsWith("-") }) return null
        return raw
    }

    fun host(url: String): String? {
        return try {
            normalize(Uri.parse(url).host ?: return null)
        } catch (_: Exception) {
            null
        }
    }

    private fun matches(host: String, domain: String) =
        host == domain || host.endsWith(".$domain")

    fun isTrusted(c: Context, host: String): Boolean =
        trusted(c).any { matches(host, it) }

    fun isBlocked(c: Context, host: String): Boolean {
        if (blocked(c).any { matches(host, it) }) return true
        return adultEnabled(c) && starterAdultDomains.any { matches(host, it) }
    }
}
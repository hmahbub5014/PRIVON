package com.privon.security

import android.content.Context

object AdBlockStore {
    private const val PREFS = "privon_ad_protection"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_CUSTOM_BLOCKED = "custom_blocked"
    private const val KEY_ALLOWED = "allowed"

    private val defaultBlocked = setOf(
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "adnxs.com",
        "adsrvr.org",
        "adform.net",
        "taboola.com",
        "outbrain.com",
        "scorecardresearch.com",
        "amazon-adsystem.com",
        "app-measurement.com"
    )

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    fun blockedDomains(context: Context): Set<String> {
        return defaultBlocked + prefs(context)
            .getStringSet(KEY_CUSTOM_BLOCKED, emptySet()).orEmpty()
    }

    fun allowedDomains(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_ALLOWED, emptySet()).orEmpty()

    fun addBlocked(context: Context, domain: String) {
        val clean = normalize(domain) ?: return
        val values = prefs(context)
            .getStringSet(KEY_CUSTOM_BLOCKED, emptySet())
            .orEmpty().toMutableSet()
        values.add(clean)
        prefs(context).edit().putStringSet(KEY_CUSTOM_BLOCKED, values).apply()
    }

    fun removeBlocked(context: Context, domain: String) {
        val clean = normalize(domain) ?: return
        val values = prefs(context)
            .getStringSet(KEY_CUSTOM_BLOCKED, emptySet())
            .orEmpty().toMutableSet()
        values.remove(clean)
        prefs(context).edit().putStringSet(KEY_CUSTOM_BLOCKED, values).apply()
    }

    fun addAllowed(context: Context, domain: String) {
        val clean = normalize(domain) ?: return
        val values = allowedDomains(context).toMutableSet()
        values.add(clean)
        prefs(context).edit().putStringSet(KEY_ALLOWED, values).apply()
    }

    fun removeAllowed(context: Context, domain: String) {
        val clean = normalize(domain) ?: return
        val values = allowedDomains(context).toMutableSet()
        values.remove(clean)
        prefs(context).edit().putStringSet(KEY_ALLOWED, values).apply()
    }

    fun shouldBlock(context: Context, host: String): Boolean {
        if (!isEnabled(context)) return false

        val domain = normalize(host) ?: return false

        if (allowedDomains(context).any {
                domain == it || domain.endsWith(".$it")
            }) return false

        return blockedDomains(context).any {
            domain == it || domain.endsWith(".$it")
        }
    }

    private fun normalize(value: String): String? {
        val clean = value.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(":")
            .trim('.')

        if (clean.isBlank() || clean.length > 253) return null
        if (!clean.matches(Regex("[a-z0-9.-]+"))) return null
        if (".." in clean || clean.startsWith("-")) return null

        return clean
    }
}

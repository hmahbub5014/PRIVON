package com.privon.security

object DomainRules {
    fun normalize(input: String): String? {
        var value = input.trim().lowercase()
        value = value.removePrefix("https://").removePrefix("http://")
        value = value.substringBefore("/").substringBefore("?").substringBefore("#")

        if (value.isBlank() || value.contains("@") || value.contains(" ")) return null

        value = value.substringBefore(":").removePrefix("www.")

        if (value.isBlank() || value.length > 253 || value.endsWith(".")) return null
        if (!value.matches(Regex("[a-z0-9.-]+"))) return null

        val labels = value.split(".")
        if (labels.size < 2) return null
        if (labels.any {
            it.isBlank() || it.length > 63 ||
                it.startsWith("-") || it.endsWith("-")
        }) return null

        return value
    }

    fun matches(host: String, domain: String): Boolean {
        val cleanHost = normalize(host) ?: return false
        val cleanDomain = normalize(domain) ?: return false
        return cleanHost == cleanDomain || cleanHost.endsWith(".$cleanDomain")
    }
}
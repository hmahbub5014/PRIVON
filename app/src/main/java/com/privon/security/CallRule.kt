package com.privon.security

object CallRule {
    fun digits(s: String) = s.filter(Char::isDigit)

    // Hidden or empty numbers are never blocked.
    fun shouldBlock(number: String?, exceptions: Set<String>): Boolean {
        val d = digits(number.orEmpty())
        return d.length in 1..7 && d !in exceptions
    }
}
package com.privon.security

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import java.util.Locale

class SmsLinkSafetyActivity : ComponentActivity() {

    private val navy = Color(0xFF101B2B)
    private val orange = Color(0xFFFF7A1A)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val sharedText = when (intent?.action) {
            Intent.ACTION_SEND ->
                intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
            Intent.ACTION_PROCESS_TEXT ->
                intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
            else -> ""
        }

        val extractedUrl = extractUrl(sharedText)

        setContent {
            var showDetails by remember { mutableStateOf(false) }

            MaterialTheme(colorScheme = darkColorScheme(primary = orange)) {
                Surface(Modifier.fillMaxSize(), color = navy) {
                    Column(
                        Modifier.fillMaxSize().padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        Text(
                            "PRIVON SMS LINK SAFETY",
                            color = orange,
                            style = MaterialTheme.typography.titleLarge
                        )

                        Text(
                            "Review a shared link before opening it.",
                            color = Color.White
                        )

                        if (extractedUrl == null) {
                            Text(
                                "No valid web link was found.",
                                color = Color(0xFFFF8A80)
                            )
                        } else {
                            val assessment = assess(extractedUrl)

                            Text("Detected destination", color = orange)
                            Text(extractedUrl, color = Color.White)

                            Text(
                                assessment.first,
                                color = if (assessment.second)
                                    Color(0xFFFF8A80)
                                else Color(0xFFFFD180)
                            )

                            Text(
                                "Basic inspection only. This is not a malware scan or a safety guarantee.",
                                color = Color.LightGray
                            )

                            TextButton(
                                onClick = { showDetails = !showDetails }
                            ) {
                                Text(
                                    if (showDetails) "Hide details"
                                    else "Why was it flagged?"
                                )
                            }

                            if (showDetails) {
                                Text(assessment.third, color = Color.LightGray)
                            }

                            Spacer(Modifier.weight(1f))

                            Button(
                                onClick = {
                                    startActivity(
                                        Intent(
                                            this@SmsLinkSafetyActivity,
                                            SecureBrowserActivity::class.java
                                        ).putExtra(
                                            "privon_initial_url",
                                            extractedUrl
                                        )
                                    )
                                    finish()
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Review in Secure Browser")
                            }
                        }

                        OutlinedButton(
                            onClick = { finish() },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Cancel")
                        }
                    }
                }
            }
        }
    }

    private fun extractUrl(text: String): String? {
        val regex = Regex(
            """https?://[^\s<>"']+|(?:www\.)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>"']*)?""",
            RegexOption.IGNORE_CASE
        )

        val candidate = regex.find(text)?.value
            ?.trimEnd('.', ',', ')', ']', '}', '!', '?', ';', ':')
            ?: return null

        val normalized = if (
            candidate.startsWith("http://", true) ||
            candidate.startsWith("https://", true)
        ) candidate else "https://$candidate"

        val uri = runCatching { Uri.parse(normalized) }.getOrNull()
            ?: return null

        val host = uri.host ?: return null

        if (uri.scheme !in listOf("http", "https")) return null
        if (host.isBlank() || !host.contains(".")) return null

        return normalized
    }

    private fun assess(url: String): Triple<String, Boolean, String> {
        val uri = runCatching { Uri.parse(url) }.getOrNull()
            ?: return Triple(
                "Suspicious: invalid URL",
                true,
                "The URL could not be parsed."
            )

        val host = uri.host?.lowercase(Locale.ROOT).orEmpty()

        if (uri.scheme != "https") {
            return Triple(
                "Warning: connection is not HTTPS",
                true,
                "The link uses HTTP instead of HTTPS."
            )
        }

        if (uri.userInfo != null) {
            return Triple(
                "High risk: deceptive URL format",
                true,
                "The URL contains user information before the hostname."
            )
        }

        if (host.startsWith("xn--") ||
            host.split(".").any { it.startsWith("xn--") }
        ) {
            return Triple(
                "Warning: internationalized domain",
                true,
                "The hostname contains Punycode. Inspect the destination carefully."
            )
        }

        val shorteners = setOf(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "is.gd",
            "cutt.ly",
            "shorturl.at",
            "rb.gy"
        )

        if (host in shorteners) {
            return Triple(
                "Warning: shortened URL",
                true,
                "The final destination is hidden behind a URL shortener."
            )
        }

        val ipHost = host.matches(
            Regex("""\d{1,3}(\.\d{1,3}){3}""")
        )

        if (ipHost) {
            return Triple(
                "Warning: direct IP address",
                true,
                "The link uses an IP address instead of a conventional domain."
            )
        }

        return Triple(
            "No obvious URL warning detected",
            false,
            "Basic checks found no known warning pattern. This does not prove the destination is safe."
        )
    }
}

package com.privon.security

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

class SecureBrowserActivity : ComponentActivity() {

    private val navy = Color(0xFF101B2B)
    private val orange = Color(0xFFFF7A1A)

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)


        ScreenProtectionStore.apply(window, this)
setContent {
            var address by remember { mutableStateOf(intent.getStringExtra("privon_initial_url") ?: "https://www.google.com") }
            var pendingUrl by remember { mutableStateOf<String?>(null) }
            var pin by remember { mutableStateOf("") }
            var error by remember { mutableStateOf("") }
            var passwordEnabled by remember {
                mutableStateOf(WebProtectionStore.passwordEnabled(this))
            }
            var adultEnabled by remember {
                mutableStateOf(WebProtectionStore.adultEnabled(this))
            }
            var trusted by remember { mutableStateOf(WebProtectionStore.trusted(this)) }
            var blocked by remember { mutableStateOf(WebProtectionStore.blocked(this)) }
            var trustedInput by remember { mutableStateOf("") }
            var blockedInput by remember { mutableStateOf("") }
            var showSettings by remember { mutableStateOf(false) }
            var webView by remember { mutableStateOf<WebView?>(null) }
            val unlockedHosts = remember { mutableStateListOf<String>() }

            fun allowed(host: String): Boolean =
                unlockedHosts.any { host == it || host.endsWith(".$it") }

            fun requestUrl(raw: String) {
                val input = raw.trim()
                if (input.startsWith("http://", ignoreCase = true)) {
                    error = "HTTP is not allowed. Use a secure HTTPS website."
                    return
                }
                val candidate = if (input.startsWith("https://", ignoreCase = true)) {
                    input
                } else {
                    "https://$input"
                }
                val host = WebProtectionStore.host(candidate)
                if (host == null) {
                    error = "Enter a valid website address."
                    return
                }
                if (WebProtectionStore.isBlocked(this, host)) {
                    error = "This website is blocked by PRIVON."
                    return
                }
                error = ""
                if (passwordEnabled &&
                    !WebProtectionStore.isTrusted(this, host) &&
                    !allowed(host)
                ) {
                    pendingUrl = candidate
                    pin = ""
                } else {
                    address = candidate
                    webView?.loadUrl(candidate)
                }
            }

            LaunchedEffect(webView) {
                if (webView != null) requestUrl(address)
            }

            MaterialTheme(colorScheme = darkColorScheme(primary = orange)) {
                Surface(Modifier.fillMaxSize(), color = navy) {
                    Column(Modifier.fillMaxSize().padding(12.dp)) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("PRIVON SECURE BROWSER", color = orange,
                                style = MaterialTheme.typography.titleMedium)
                            TextButton(onClick = { showSettings = !showSettings }) {
                                Text(if (showSettings) "Browser" else "Protection")
                            }
                        }

                        if (showSettings) {
                            Text("Website Protection", color = Color.White)
                            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                                Text("Require PIN before websites", color = Color.White,
                                    modifier = Modifier.weight(1f))
                                Switch(passwordEnabled, {
                                    passwordEnabled = it
                                    WebProtectionStore.setPasswordEnabled(this@SecureBrowserActivity, it)
                                })
                            }
                            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                                Text("Adult website blocking", color = Color.White,
                                    modifier = Modifier.weight(1f))
                                Switch(adultEnabled, {
                                    adultEnabled = it
                                    WebProtectionStore.setAdultEnabled(this@SecureBrowserActivity, it)
                                })
                            }

                            Text("Trusted websites (subdomains included)", color = Color.White)
                            Row {
                                OutlinedTextField(
                                    trustedInput, { trustedInput = it },
                                    modifier = Modifier.weight(1f),
                                    label = { Text("example.com") },
                                    singleLine = true
                                )
                                Button(onClick = {
                                    WebProtectionStore.addTrusted(this@SecureBrowserActivity, trustedInput)
                                    trusted = WebProtectionStore.trusted(this@SecureBrowserActivity)
                                    trustedInput = ""
                                }) { Text("Add") }
                            }
                            LazyColumn(Modifier.heightIn(max = 100.dp)) {
                                items(trusted.toList()) { domain ->
                                    Row(Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(domain, color = Color.White)
                                        TextButton(onClick = {
                                            WebProtectionStore.removeTrusted(this@SecureBrowserActivity, domain)
                                            trusted = WebProtectionStore.trusted(this@SecureBrowserActivity)
                                        }) { Text("Remove") }
                                    }
                                }
                            }

                            Text("Custom blocked websites", color = Color.White)
                            Row {
                                OutlinedTextField(
                                    blockedInput, { blockedInput = it },
                                    modifier = Modifier.weight(1f),
                                    label = { Text("blocked.example") },
                                    singleLine = true
                                )
                                Button(onClick = {
                                    WebProtectionStore.addBlocked(this@SecureBrowserActivity, blockedInput)
                                    blocked = WebProtectionStore.blocked(this@SecureBrowserActivity)
                                    blockedInput = ""
                                }) { Text("Add") }
                            }
                            LazyColumn(Modifier.heightIn(max = 100.dp)) {
                                items(blocked.toList()) { domain ->
                                    Row(Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(domain, color = Color.White)
                                        TextButton(onClick = {
                                            WebProtectionStore.removeBlocked(this@SecureBrowserActivity, domain)
                                            blocked = WebProtectionStore.blocked(this@SecureBrowserActivity)
                                        }) { Text("Remove") }
                                    }
                                }
                            }
                        } else {
                            Row {
                                OutlinedTextField(
                                    address, { address = it },
                                    modifier = Modifier.weight(1f),
                                    label = { Text("Website address") },
                                    singleLine = true
                                )
                                Button(onClick = { requestUrl(address) }) { Text("Go") }
                            }
                            if (error.isNotEmpty()) {
                                Text(error, color = Color(0xFFFF8A80))
                            }
                            AndroidView(
                                modifier = Modifier.weight(1f).fillMaxWidth(),
                                factory = { context ->
                                    WebView(context).apply {
                                        settings.javaScriptEnabled = true
                                        settings.domStorageEnabled = true
                                        settings.allowFileAccess = false
                                        settings.allowContentAccess = false
                                        webViewClient = object : WebViewClient() {
                                            override fun shouldOverrideUrlLoading(
                                                view: WebView,
                                                request: WebResourceRequest
                                            ): Boolean {
                                                if (!request.isForMainFrame) return false
                                                val url = request.url.toString()
                                                if (!request.url.scheme.equals("https", ignoreCase = true)) {
                                                    error = "Only HTTPS websites are allowed."
                                                    return true
                                                }
                                                val host = WebProtectionStore.host(url)
                                                    ?: return true
                                                if (WebProtectionStore.isBlocked(this@SecureBrowserActivity, host)) {
                                                    error = "This website is blocked by PRIVON."
                                                    return true
                                                }
                                                if (passwordEnabled &&
                                                    !WebProtectionStore.isTrusted(this@SecureBrowserActivity, host) &&
                                                    !allowed(host)
                                                ) {
                                                    pendingUrl = url
                                                    pin = ""
                                                    return true
                                                }
                                                return false
                                            }
                                        }
                                        webView = this
                                    }
                                }
                            )
                        }
                    }
                }

                if (pendingUrl != null) {
                    AlertDialog(
                        onDismissRequest = { pendingUrl = null },
                        title = { Text("Website password required") },
                        text = {
                            Column {
                                Text("Enter your PRIVON 4–6 digit PIN to continue.")
                                OutlinedTextField(
                                    value = pin,
                                    onValueChange = { pin = it.filter { digit -> digit in '0'..'9' }.take(6) },
                                    label = { Text("Security PIN") },
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                                    singleLine = true
                                )
                                if (error == "Incorrect PIN") {
                                    Text(error, color = MaterialTheme.colorScheme.error)
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                if (AppLockStore.verify(this@SecureBrowserActivity, pin)) {
                                    val url = pendingUrl!!
                                    val host = WebProtectionStore.host(url)
                                    if (host != null) unlockedHosts.add(host)
                                    pendingUrl = null
                                    error = ""
                                    address = url
                                    webView?.loadUrl(url)
                                } else {
                                    error = "Incorrect PIN"
                                }
                            }, enabled = AppLockStore.isValidPin(pin)) { Text("Continue") }
                        },
                        dismissButton = {
                            TextButton(onClick = { pendingUrl = null; pin = "" }) {
                                Text("Cancel")
                            }
                        }
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
    }
}

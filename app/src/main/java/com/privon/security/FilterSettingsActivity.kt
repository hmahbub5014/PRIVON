package com.privon.security

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class FilterSettingsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ScreenProtectionStore.apply(window, this)
        val calls = getSharedPreferences("privon_calls", MODE_PRIVATE)
        val ctx = this
        setContent {
            var version by remember { mutableIntStateOf(0) }
            var enabled by remember { mutableStateOf(calls.getBoolean("enabled", true)) }
            fun exceptions() = calls.getStringSet("exceptions", emptySet()).orEmpty()
            fun save(v: Set<String>) {
                calls.edit().putStringSet("exceptions", v).apply()
                version++
            }
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    Column(
                        Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
                        Arrangement.spacedBy(12.dp)
                    ) {
                        key(version) {
                            Text("Short number blocking", style = MaterialTheme.typography.titleLarge)
                            Switch(enabled, { enabled = it; calls.edit().putBoolean("enabled", it).apply() })
                            Text("Calls blocked: ${calls.getInt("blocked", 0)}")
                            Editor("Allowed short numbers", exceptions(),
                                { val n = CallRule.digits(it); if (n.isNotEmpty()) save(exceptions() + n) },
                                { save(exceptions() - it) })
                            Editor("Blocked ad domains (built-in ones stay)", AdBlockStore.blockedDomains(ctx),
                                { AdBlockStore.addBlocked(ctx, it); version++ },
                                { AdBlockStore.removeBlocked(ctx, it); version++ })
                            Editor("Ad whitelist", AdBlockStore.allowedDomains(ctx),
                                { AdBlockStore.addAllowed(ctx, it); version++ },
                                { AdBlockStore.removeAllowed(ctx, it); version++ })
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun Editor(title: String, items: Set<String>, add: (String) -> Unit, remove: (String) -> Unit) {
        var text by remember { mutableStateOf("") }
        Text(title, style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), singleLine = true)
        Button({ add(text); text = "" }) { Text("Add") }
        items.sorted().forEach { item -> TextButton({ remove(item) }) { Text("Remove: $item") } }
    }
}
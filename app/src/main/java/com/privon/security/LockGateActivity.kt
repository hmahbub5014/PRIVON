package com.privon.security

import android.os.Bundle
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class LockGateActivity : ComponentActivity() {
    companion object { const val TARGET = "target_package" }

    private var target = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        ScreenProtectionStore.apply(window, this)
target = intent.getStringExtra(TARGET).orEmpty()

        setContent {
            var pin by remember { mutableStateOf("") }
            var error by remember { mutableStateOf(false) }

            MaterialTheme(colorScheme = darkColorScheme(primary = Color(0xFFFF7A1A))) {
                Surface(Modifier.fillMaxSize(), color = Color(0xFF101B2B)) {
                    Column(
                        Modifier.fillMaxSize().padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Text("PRIVON", color = Color(0xFFFF7A1A),
                            fontSize = 30.sp, fontWeight = FontWeight.ExtraBold)
                        Spacer(Modifier.height(18.dp))
                        Text("Application Locked", color = Color.White, fontSize = 23.sp)
                        Text("Enter your six-digit security PIN.", color = Color.LightGray)

                        Spacer(Modifier.height(20.dp))
                        OutlinedTextField(
                            value = pin,
                            onValueChange = {
                                pin = it.filter(Char::isDigit).take(6)
                                error = false
                            },
                            label = { Text("Security PIN") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.NumberPassword
                            )
                        )

                        if (error) {
                            Text("Incorrect PIN", color = MaterialTheme.colorScheme.error)
                        }

                        Spacer(Modifier.height(16.dp))
                        Button(
                            enabled = pin.length == 6,
                            onClick = {
                                if (AppLockStore.verify(this@LockGateActivity, pin)) {
                                    AppLockStore.unlockTemporarily(this@LockGateActivity, target)
                                    finish()
                                } else error = true
                            }
                        ) { Text("Unlock App") }

                        TextButton(onClick = {
                                val home = Intent(Intent.ACTION_MAIN).apply {
                                    addCategory(Intent.CATEGORY_HOME)
                                    flags = Intent.FLAG_ACTIVITY_NEW_TASK
                                }
                                startActivity(home)
                                finish()
                            }) { Text("Cancel") }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        target = intent.getStringExtra(TARGET).orEmpty()
    }
}
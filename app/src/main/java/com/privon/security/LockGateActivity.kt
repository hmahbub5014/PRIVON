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
import kotlinx.coroutines.delay

class LockGateActivity : ComponentActivity() {
    companion object {
        const val TARGET = "target_package"
    }

    private var target = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        ScreenProtectionStore.apply(window, this)
        target = intent.getStringExtra(TARGET).orEmpty()

        setContent {
            var pin by remember { mutableStateOf("") }
            var error by remember { mutableStateOf(false) }
            var lockoutRemaining by remember {
                mutableLongStateOf(AppLockStore.remainingPinLockoutMs(this@LockGateActivity))
            }

            LaunchedEffect(Unit) {
                while (true) {
                    lockoutRemaining =
                        AppLockStore.remainingPinLockoutMs(this@LockGateActivity)
                    delay(1000)
                }
            }

            MaterialTheme(colorScheme = darkColorScheme(primary = Color(0xFFFF7A1A))) {
                Surface(Modifier.fillMaxSize(), color = Color(0xFF101B2B)) {
                    Column(
                        Modifier.fillMaxSize().padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        Text(
                            "PRIVON",
                            color = Color(0xFFFF7A1A),
                            fontSize = 30.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Spacer(Modifier.height(18.dp))
                        Text("Application Locked", color = Color.White, fontSize = 23.sp)
                        Text("Enter your 4-6 digit security PIN.", color = Color.LightGray)

                        Spacer(Modifier.height(20.dp))
                        OutlinedTextField(
                            value = pin,
                            onValueChange = {
                                pin = it.filter { digit -> digit in '0'..'9' }.take(6)
                                error = false
                            },
                            label = { Text("Security PIN") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.NumberPassword
                            )
                        )

                        if (lockoutRemaining > 0L) {
                            Text(
                                "Too many incorrect attempts. Try again in ${((lockoutRemaining + 999) / 1000)} seconds.",
                                color = MaterialTheme.colorScheme.error
                            )
                        } else if (error) {
                            Text("Incorrect PIN", color = MaterialTheme.colorScheme.error)
                        }

                        Spacer(Modifier.height(16.dp))
                        Button(
                            enabled = AppLockStore.isValidPin(pin) && lockoutRemaining <= 0L,
                            onClick = {
                                if (AppLockStore.verify(this@LockGateActivity, pin)) {
                                    AppLockStore.unlockTemporarily(this@LockGateActivity, target)
                                    finish()
                                } else {
                                    error = true
                                    lockoutRemaining =
                                        AppLockStore.remainingPinLockoutMs(this@LockGateActivity)
                                }
                            }
                        ) {
                            Text("Unlock App")
                        }

                        TextButton(onClick = {
                            val home = Intent(Intent.ACTION_MAIN).apply {
                                addCategory(Intent.CATEGORY_HOME)
                                flags = Intent.FLAG_ACTIVITY_NEW_TASK
                            }
                            startActivity(home)
                            finish()
                        }) {
                            Text("Cancel")
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)

        val newTarget = intent.getStringExtra(TARGET).orEmpty()
        setIntent(intent)

        if (newTarget.isNotBlank() && newTarget != target) {
            target = newTarget
            recreate()
        }
    }
}

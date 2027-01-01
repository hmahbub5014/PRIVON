package com.privon.security

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class UninstallProtectionActivity : ComponentActivity() {

    private val navy = Color(0xFF101B2B)
    private val orange = Color(0xFFFF7A1A)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            var pin by remember { mutableStateOf("") }
            var message by remember { mutableStateOf("") }
            val policy = getSystemService(DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admin = ComponentName(this, PrivonAdminReceiver::class.java)
            val isOwner = policy.isDeviceOwnerApp(packageName)
            val isAdmin = policy.isAdminActive(admin)

            var enabled by remember(isOwner, isAdmin) {
                mutableStateOf(
                    isOwner && isAdmin &&
                        policy.isUninstallBlocked(admin, packageName)
                )
            }

            MaterialTheme(colorScheme = darkColorScheme(primary = orange)) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = navy
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        Text(
                            "Uninstall Protection",
                            color = orange,
                            fontSize = 25.sp,
                            fontWeight = FontWeight.Bold
                        )

                        Text(
                            if (enabled) "Protection active" else "Protection not active",
                            color = if (enabled) Color.Green else Color.LightGray
                        )

                        Text(
                            "Standard Mode cannot reliably prevent PRIVON from being uninstalled. " +
                                "Android Device Owner mode is required for enforced uninstall blocking.",
                            color = Color.White
                        )

                        if (isOwner && isAdmin) {
                            Text(
                                "Full Protection Mode is available on this device.",
                                color = Color.Green
                            )

                            Text(
                                if (enabled) "Enter your PRIVON PIN to disable uninstall protection." else "Enter your PRIVON PIN to enable uninstall protection.",
                                color = Color.LightGray
                            )

                            OutlinedTextField(
                                value = pin,
                                onValueChange = { value -> if (value.length <= 6 && value.all { it.isDigit() }) pin = value },
                                label = { Text("PRIVON PIN") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true
                            )

                            Button(
                                onClick = {
                                    if (!AppLockStore.verify(this@UninstallProtectionActivity, pin)) {
                                        message = "Incorrect PIN."
                                        pin = ""
                                    } else {
                                        try {
                                            policy.setUninstallBlocked(
                                                admin,
                                                packageName,
                                                !enabled
                                            )
                                            enabled = !enabled
                                            message = if (enabled) {
                                                "Uninstall protection enabled."
                                            } else {
                                                "Uninstall protection disabled."
                                            }
                                            pin = ""
                                        } catch (error: Exception) {
                                            message = "Android could not change the uninstall restriction: ${error.message}"
                                        }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                                enabled = pin.length == 6
                            ) {
                                Text(
                                    if (enabled) "Disable Protection (PIN required)"
                                    else "Enable Protection (PIN required)"
                                )
                            }
                        } else {
                            Text(
                                "Device Owner mode is not active. Uninstall blocking cannot be enforced in Standard Mode.",
                                color = Color(0xFFFFB36B)
                            )
                        }

                        if (message.isNotBlank()) {
                            Text(message, color = Color.White)
                        }

                        Text(
                            "Device Owner enrollment requires an authorized Android provisioning process. " +
                                "PRIVON will not silently enroll or take control of your device.",
                            color = Color.LightGray,
                            fontSize = 12.sp
                        )

                        OutlinedButton(
                            onClick = { finish() },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Back")
                        }
                    }
                }
            }
        }
    }
}
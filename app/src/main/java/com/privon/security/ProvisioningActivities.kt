package com.privon.security

import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.content.ComponentName
import android.os.Build

import android.os.Bundle
import android.os.PersistableBundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

private val PrivonNavy = Color(0xFF101B2B)
private val PrivonOrange = Color(0xFFFF7A1A)
@Suppress("DEPRECATION")
private fun Intent.getProvisioningAdminExtras(): PersistableBundle? {
    val key = DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE

    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getParcelableExtra(key, PersistableBundle::class.java)
    } else {
        getParcelableExtra(key) as? PersistableBundle
    }
}

class GetProvisioningModeActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val allowedModes = intent.getIntegerArrayListExtra(
            DevicePolicyManager.EXTRA_PROVISIONING_ALLOWED_PROVISIONING_MODES
        )

        val fullManagedMode =
            DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE

        val modeAllowed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            allowedModes?.contains(fullManagedMode) == true
        } else {
            true
        }

        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = PrivonOrange)) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = PrivonNavy
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text(
                            "PRIVON FULL PROTECTION",
                            color = PrivonOrange,
                            style = MaterialTheme.typography.headlineSmall
                        )

                        Text(
                            "This setup will enroll PRIVON as the Device Owner " +
                                "of this Android device."
                        )

                        Text(
                            "Important: Fully managed provisioning is intended " +
                                "for a new or factory-reset device. It gives PRIVON " +
                                "device-management authority. Existing device data " +
                                "may need to be erased as part of setup."
                        )

                        Text(
                            if (modeAllowed) {
                                "Fully Managed Device provisioning is available."
                            } else {
                                "Android did not allow Fully Managed Device mode " +
                                    "in this provisioning session."
                            },
                            color = if (modeAllowed) Color.Green else Color(0xFFFFB36B)
                        )

                        Spacer(Modifier.weight(1f))

                        Button(
                            onClick = {
                                val resultIntent = Intent().putExtra(
                                    DevicePolicyManager.EXTRA_PROVISIONING_MODE,
                                    fullManagedMode
                                )
                                intent.getProvisioningAdminExtras()?.let { adminExtras ->
                                    resultIntent.putExtra(
                                        DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
                                        adminExtras
                                    )
                                }
                                setResult(RESULT_OK, resultIntent)
                                finish()
                            },
                            enabled = modeAllowed,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("I Agree - Continue")
                        }

                        OutlinedButton(
                            onClick = {
                                setResult(RESULT_CANCELED)
                                finish()
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Cancel")
                        }
                    }
                }
            }
        }
    }
}

class AdminPolicyComplianceActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val policy = getSystemService(DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val isDeviceOwner = policy.isDeviceOwnerApp(packageName)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = PrivonOrange)) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = PrivonNavy
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text(
                            "PRIVON SETUP COMPLIANCE",
                            color = PrivonOrange,
                            style = MaterialTheme.typography.headlineSmall
                        )

                        Text(
                            if (isDeviceOwner) {
                                "PRIVON is registered as Device Owner."
                            } else {
                                "Device Owner registration could not be verified."
                            }
                        )

                        Text(
                            "Continue Setup will enable uninstall protection " +
                                "for PRIVON on this fully managed device. Other " +
                                "protection policies remain separately configurable."
                        )

                        Spacer(Modifier.weight(1f))

                        Button(
                            onClick = {
                                if (!isDeviceOwner) {
                                    setResult(RESULT_CANCELED)
                                    finish()
                                    return@Button
                                }

                                try {
                                    val admin = ComponentName(
                                        this@AdminPolicyComplianceActivity,
                                        PrivonAdminReceiver::class.java
                                    )

                                    policy.setUninstallBlocked(
                                        admin,
                                        packageName,
                                        true
                                    )

                                    val protectionEnabled =
                                        policy.isUninstallBlocked(admin, packageName)

                                    if (!protectionEnabled) {
                                        throw IllegalStateException(
                                            "Android did not confirm uninstall protection."
                                        )
                                    }

                                    val resultIntent = Intent()
                                    intent.getProvisioningAdminExtras()?.let { adminExtras ->
                                        resultIntent.putExtra(
                                            DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE,
                                            adminExtras
                                        )
                                    }

                                    setResult(RESULT_OK, resultIntent)
                                    finish()
                                } catch (error: Exception) {
                                    Toast.makeText(
                                        this@AdminPolicyComplianceActivity,
                                        "Could not enable uninstall protection: ${error.message}",
                                        Toast.LENGTH_LONG
                                    ).show()
                                }
                            },
                            enabled = isDeviceOwner,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Continue Setup")
                        }
                    }
                }
            }
        }
    }
}
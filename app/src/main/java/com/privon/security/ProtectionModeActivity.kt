package com.privon.security

import android.app.admin.DevicePolicyManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

class ProtectionModeActivity : ComponentActivity() {

    private val deviceOwnerState = mutableStateOf(false)

    override fun onResume() {
        super.onResume()
        refreshDeviceOwnerStatus()
    }

    private fun refreshDeviceOwnerStatus() {
        val policy = getSystemService(DEVICE_POLICY_SERVICE) as DevicePolicyManager
        deviceOwnerState.value = policy.isDeviceOwnerApp(packageName)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        refreshDeviceOwnerStatus()

        setContent {
            ProtectionModeScreen(
                isDeviceOwner = deviceOwnerState.value,
                onBack = { finish() }
            )
        }
    }
}

@Composable
private fun ProtectionModeScreen(
    isDeviceOwner: Boolean,
    onBack: () -> Unit
) {
    val navy = Color(0xFF101B2B)
    val orange = Color(0xFFFF7A1A)

    MaterialTheme(colorScheme = darkColorScheme(primary = orange)) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = navy
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Text(
                    "PRIVON PROTECTION MODE",
                    color = orange,
                    style = MaterialTheme.typography.headlineSmall
                )

                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("STANDARD MODE")
                        Text(
                            "Uses normal Android permissions and user-authorized services."
                        )
                        Text(
                            "Available on ordinary Android installations.",
                            color = Color.Gray
                        )
                    }
                }

                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("FULL PROTECTION MODE")
                        Text(
                            if (isDeviceOwner) {
                                "Device Owner status detected. Full Protection capabilities can be evaluated."
                            } else {
                                "Device Owner provisioning has not been completed."
                            }
                        )
                        Text(
                            "Device Owner: ${if (isDeviceOwner) "Active" else "Inactive"}"
                        )
                    }
                }

                Text(
                    "Full Protection requires an authorized Android managed-device provisioning process. This screen does not enroll or change device ownership.",
                    color = Color.LightGray
                )

                Spacer(Modifier.weight(1f))

                OutlinedButton(
                    onClick = onBack,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Back")
                }
            }
        }
    }
}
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Navy = Color(0xFF101B2B)
private val Orange = Color(0xFFFF7A1A)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            PrivonDashboard()
        }
    }
}

@Composable
fun PrivonDashboard() {
    var mode by remember { mutableStateOf("Standard Mode") }

    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Orange,
            background = Navy,
            surface = Color(0xFF1B2A3D)
        )
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Navy
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp)
            ) {
                Text(
                    "PRIVON",
                    fontSize = 30.sp,
                    fontWeight = FontWeight.ExtraBold,
                    color = Orange
                )

                Text(
                    "PRIVACY • SECURITY • CONTROL",
                    color = Color.LightGray,
                    fontSize = 11.sp
                )

                HorizontalDivider()

                Text(
                    "Security Dashboard",
                    fontSize = 23.sp,
                    fontWeight = FontWeight.Bold
                )

                Text(
                    "Your personal Android protection center."
                )

                Card {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text("Operating Mode", fontWeight = FontWeight.Bold)

                        Text("Select your protection mode.")

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = mode == "Standard Mode",
                                onClick = { mode = "Standard Mode" },
                                label = { Text("Standard") }
                            )

                            FilterChip(
                                selected = mode == "Full Protection",
                                onClick = { mode = "Full Protection" },
                                label = { Text("Full Protection") }
                            )
                        }

                        Text("Selected: $mode", color = Orange)
                    }
                }

                Text(
                    "Protection Modules",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )

                val modules = listOf(
                    "App Lock",
                    "Website Protection",
                    "Adult Content Filter",
                    "Ad Blocker",
                    "Permission Inspector",
                    "Screen Privacy",
                    "Device Protection",
                    "Call Protection",
                    "SMS Link Safety"
                )

                modules.forEach { name ->
                    Card(
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(name, fontWeight = FontWeight.SemiBold)
                            Text("Planned", color = Orange, fontSize = 12.sp)
                        }
                    }
                }

                Text(
                    "PRIVON Phase 01 • Foundation",
                    color = Color.LightGray,
                    fontSize = 11.sp
                )
            }
        }
    }
}

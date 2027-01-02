package com.privon.security

import android.app.Activity
import android.app.role.RoleManager
import android.net.VpnService
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.rememberLauncherForActivityResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.content.ComponentName
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.viewinterop.AndroidView
import android.widget.ImageView

private val Navy = Color(0xFF101B2B)
private val Orange = Color(0xFFFF7A1A)

private data class InstalledApp(
    val name: String,
    val pkg: String,
    val icon: android.graphics.drawable.Drawable
)

class MainActivity : ComponentActivity() {
    private var appLockAccessibilityEnabled by mutableStateOf(false)

    private fun refreshAppLockAccessibilityStatus() {
        val manager = getSystemService(ACCESSIBILITY_SERVICE) as AccessibilityManager
        appLockAccessibilityEnabled =
            manager.getEnabledAccessibilityServiceList(
                android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            ).any {
                it.resolveInfo.serviceInfo.packageName == packageName &&
                    it.resolveInfo.serviceInfo.name == AppLockService::class.java.name
            }
    }

    override fun onResume() {
        super.onResume()
        refreshAppLockAccessibilityStatus()
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        ScreenProtectionStore.apply(window, this)
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 10)
        }
setContent { Dashboard() }
    }

    @Composable
    private fun Dashboard() {
        var apps by remember { mutableStateOf(emptyList<InstalledApp>()) }
        var query by remember { mutableStateOf("") }
        var refresh by remember { mutableIntStateOf(0) }
        var auto by remember { mutableStateOf(AppLockStore.autoLock(this)) }
        var screenProtection by remember { mutableStateOf(ScreenProtectionStore.isEnabled(this)) }
        var adProtection by remember { mutableStateOf(AdBlockStore.isEnabled(this)) }
        var pin by remember { mutableStateOf("") }
        var confirm by remember { mutableStateOf("") }
        var pinError by remember { mutableStateOf("") }
        var pinDialog by remember { mutableStateOf(!AppLockStore.hasPin(this)) }
        var changePinDialog by remember { mutableStateOf(false) }
        var currentPin by remember { mutableStateOf("") }
        var newPin by remember { mutableStateOf("") }
        var confirmNewPin by remember { mutableStateOf("") }
        var changePinError by remember { mutableStateOf("") }

        val vpnPermissionLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                val serviceIntent = Intent(this@MainActivity, AdBlockVpnService::class.java)
                    .setAction(AdBlockVpnService.ACTION_START)
                startForegroundService(serviceIntent)
                // Actual status arrives from VPN service broadcast.
            } else {
                AdBlockStore.setEnabled(this@MainActivity, false)
                adProtection = false
            }
        }
        DisposableEffect(Unit) {
            val statusReceiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    if (intent?.action == AdBlockVpnService.ACTION_STATUS) {
                        adProtection = intent.getBooleanExtra(
                            AdBlockVpnService.EXTRA_RUNNING,
                            false
                        )
                    }
                }
            }

            val filter = IntentFilter(AdBlockVpnService.ACTION_STATUS)

            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(
                    statusReceiver,
                    filter,
                    Context.RECEIVER_NOT_EXPORTED
                )
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(statusReceiver, filter)
            }

            startService(
                Intent(this@MainActivity, AdBlockVpnService::class.java)
                    .setAction(AdBlockVpnService.ACTION_QUERY)
            )

            onDispose {
                unregisterReceiver(statusReceiver)
            }
        }

        fun loadApps() {
            val pm = packageManager
            val list = pm.getInstalledApplications(0).mapNotNull { info ->
                val pkg = info.packageName
                if (pkg == packageName || pm.getLaunchIntentForPackage(pkg) == null) {
                    null
                } else {
                    InstalledApp(
                        pm.getApplicationLabel(info).toString(),
                        pkg,
                        pm.getApplicationIcon(info)
                    )
                }
            }.sortedBy { it.name.lowercase() }

            if (AppLockStore.hasPin(this@MainActivity) && !appLockAccessibilityEnabled) {
                AppLockStore.syncApps(this@MainActivity, list.map { it.pkg }.toSet())
            }
            apps = list
        }

        DisposableEffect(Unit) {
            val packageReceiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    when (intent?.action) {
                        Intent.ACTION_PACKAGE_ADDED,
                        Intent.ACTION_PACKAGE_REMOVED,
                        Intent.ACTION_PACKAGE_REPLACED -> {
                            val changedPackage = intent.data?.schemeSpecificPart
                            if (changedPackage != packageName) {
                                refresh++
                            }
                        }
                    }
                }
            }

            val packageFilter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }

            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(
                    packageReceiver,
                    packageFilter,
                    Context.RECEIVER_EXPORTED
                )
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(packageReceiver, packageFilter)
            }

            onDispose {
                unregisterReceiver(packageReceiver)
            }
        }
        LaunchedEffect(refresh) { loadApps() }

        MaterialTheme(colorScheme = darkColorScheme(primary = Orange, background = Navy)) {
            Surface(Modifier.fillMaxSize(), color = Navy) {
                Column(Modifier.fillMaxSize().padding(16.dp)) {
                    Text("PRIVON", color = Orange, fontSize = 30.sp,
                        fontWeight = FontWeight.ExtraBold)
                    Text("PRIVACY | SECURITY | CONTROL", color = Color.LightGray)
                    Spacer(Modifier.height(16.dp))
                    Text("App Lock Manager", color = Color.White,
                        fontSize = 23.sp, fontWeight = FontWeight.Bold)
                    Button(
    onClick = {
        startActivity(Intent(this@MainActivity, SecureBrowserActivity::class.java))
    },
    modifier = Modifier.fillMaxWidth()
) {
    Text("Open PRIVON Secure Browser")
}

Button(
    onClick = {
        startActivity(Intent(this@MainActivity, InstallReviewActivity::class.java))
    },
    modifier = Modifier.fillMaxWidth()
) {
    Text("Open Install Protection")
}

Button(
    onClick = {
        startActivity(Intent(this@MainActivity, SmsLinkSafetyActivity::class.java))
    },
    modifier = Modifier.fillMaxWidth()
) {
    Text("Open SMS Link Safety")
}
Button(
    onClick = { startActivity(Intent(this@MainActivity, FilterSettingsActivity::class.java)) },
    modifier = Modifier.fillMaxWidth()
) {
    Text("Call & Ad Filter Settings")
}
Button(
    onClick = {
        startActivity(Intent(this@MainActivity, ProtectionModeActivity::class.java))
    },
    modifier = Modifier.fillMaxWidth()
) {
    Text("Protection Mode Settings")
}
val callScreeningRoleManager = getSystemService(RoleManager::class.java)
val callScreeningAvailable = callScreeningRoleManager
    ?.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) == true
val callScreeningActive = callScreeningAvailable &&
    callScreeningRoleManager!!.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)

Text(
    if (!callScreeningAvailable) {
        "Call screening is not supported on this device."
    } else if (callScreeningActive) {
        "Incoming Call Filtering: Active"
    } else {
        "Incoming Call Filtering: Not active"
    },
    color = if (callScreeningActive) Orange else Color.LightGray,
    fontSize = 12.sp
)

Button(
    onClick = {
        if (callScreeningAvailable && !callScreeningActive) {
            startActivity(
                callScreeningRoleManager!!.createRequestRoleIntent(
                    RoleManager.ROLE_CALL_SCREENING
                )
            )
        }
    },
    enabled = callScreeningAvailable && !callScreeningActive,
    modifier = Modifier.fillMaxWidth()
) {
    Text(
        if (callScreeningActive) "Call Screening Active"
        else "Set PRIVON as Call Screening App"
    )
}

Card(Modifier.fillMaxWidth()) {
    Row(
        Modifier.fillMaxWidth().padding(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Button(
                onClick = {
                    startActivity(
                        Intent(
                            this@MainActivity,
                            UninstallProtectionActivity::class.java
                        )
                    )
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Open Uninstall Protection")
            }
            Text("Screen Recording Protection", fontWeight = FontWeight.Bold)
            Text(
                "Protect PRIVON screens from screenshots and recording.",
                fontSize = 11.sp,
                color = Color.LightGray
            )
        }
        Switch(
            checked = screenProtection,
            onCheckedChange = { enabled ->
                screenProtection = enabled
                ScreenProtectionStore.setEnabled(this@MainActivity, enabled)
                ScreenProtectionStore.apply(window, this@MainActivity)
            }
        )
    }
}
                    Card(Modifier.fillMaxWidth()) {
                        Row(
                            Modifier.fillMaxWidth().padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    "DNS-based Ad & Tracker Protection",
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    "Filters selected ad and tracker domains using a local VPN.",
                                    fontSize = 11.sp,
                                    color = Color.LightGray
                                )
                                Text(
                                    if (adProtection) "Enabled / starting" else "Disabled",
                                    fontSize = 11.sp,
                                    color = if (adProtection) Orange else Color.LightGray
                                )
                            }
                            Switch(
                                checked = adProtection,
                                onCheckedChange = { enabled ->
                                    if (enabled) {
                                        AdBlockStore.setEnabled(this@MainActivity, true)
                                        val prepareIntent = VpnService.prepare(this@MainActivity)
                                        if (prepareIntent == null) {
                                            startForegroundService(
                                                Intent(this@MainActivity, AdBlockVpnService::class.java)
                                                    .setAction(AdBlockVpnService.ACTION_START)
                                            )
                                            // Actual status arrives from VPN service broadcast.
                                        } else {
                                            vpnPermissionLauncher.launch(prepareIntent)
                                        }
                                    } else {
                                        AdBlockStore.setEnabled(this@MainActivity, false)
                                        startService(
                                            Intent(this@MainActivity, AdBlockVpnService::class.java)
                                                .setAction(AdBlockVpnService.ACTION_STOP)
                                        )
                                        adProtection = false
                                    }
                                }
                            )
                        }
                    }
Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text("App Lock Accessibility Service",
                                fontWeight = FontWeight.Bold)
                            Text(
                                if (appLockAccessibilityEnabled) "Status: ACTIVE" else "Status: NOT ACTIVE",
                                color = if (appLockAccessibilityEnabled) Color(0xFF4CAF50) else Color(0xFFE57373),
                                fontWeight = FontWeight.Bold
                            )
                            Text(if (!AppLockStore.hasPin(this@MainActivity)) "Create a PIN first to activate App Lock." else if (appLockAccessibilityEnabled) "App Lock is active while this service remains enabled." else "Enable PRIVON in Android Accessibility settings to enforce app locks.", fontSize = 12.sp)
                            Button(enabled = AppLockStore.hasPin(this@MainActivity), onClick = { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }) { Text("Enable App Lock Service") }

                    Button(onClick = {
                        currentPin = ""
                        newPin = ""
                        confirmNewPin = ""
                        changePinError = ""
                        changePinDialog = true
                    }) { Text("Change PIN") }

                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("Auto-lock newly detected apps", Modifier.weight(1f))
                                Switch(auto, {
                                    auto = it
                                    AppLockStore.setAutoLock(this@MainActivity, it)
                                })
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        query, { query = it },
                        Modifier.fillMaxWidth(),
                        label = { Text("Search installed apps") },
                        singleLine = true
                    )

                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("${apps.size} installed apps", color = Color.White)
                        TextButton(onClick = {
                            apps.forEach {
                                AppLockStore.setLocked(this@MainActivity, it.pkg, true)
                            }
                            refresh++
                        }) { Text("Lock All") }
                    }

                    LazyColumn(
                        Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(apps.filter {
                            it.name.contains(query, true) || it.pkg.contains(query, true)
                        }, key = { it.pkg }) { app ->
                            var locked by remember(app.pkg, refresh) {
                                mutableStateOf(AppLockStore.isLocked(this@MainActivity, app.pkg))
                            }

                            Card {
                                Row(
                                    Modifier.fillMaxWidth().padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    AndroidView(
                                        factory = { context ->
                                            ImageView(context).apply {
                                                scaleType = ImageView.ScaleType.FIT_CENTER
                                            }
                                        },
                                        update = { it.setImageDrawable(app.icon) },
                                        modifier = Modifier.size(38.dp)
                                    )
                                    Spacer(Modifier.width(10.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text(app.name, fontWeight = FontWeight.SemiBold)
                                        Text(app.pkg, fontSize = 9.sp, color = Color.Gray)
                                    }
                                    Switch(locked, {
                                        locked = it
                                        AppLockStore.setLocked(this@MainActivity, app.pkg, it)
                                    })
                                }
                            }
                        }
                    }
                }
            }
        }

        if (changePinDialog) {
            AlertDialog(
                onDismissRequest = { changePinDialog = false },
                title = { Text("Change PRIVON PIN") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            currentPin,
                            { currentPin = it.filter { d -> d in '0'..'9' }.take(6) },
                            label = { Text("Current PIN") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                        )
                        OutlinedTextField(
                            newPin,
                            { newPin = it.filter { d -> d in '0'..'9' }.take(6) },
                            label = { Text("New PIN (4-6 digits)") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                        )
                        OutlinedTextField(
                            confirmNewPin,
                            { confirmNewPin = it.filter { d -> d in '0'..'9' }.take(6) },
                            label = { Text("Confirm New PIN") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                        )
                        if (changePinError.isNotEmpty()) {
                            Text(changePinError, color = MaterialTheme.colorScheme.error)
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        when {
                            !AppLockStore.verify(this@MainActivity, currentPin) ->
                                changePinError = "Current PIN is incorrect or temporarily locked."
                            !AppLockStore.isValidPin(newPin) ->
                                changePinError = "New PIN must contain 4 to 6 digits."
                            newPin != confirmNewPin ->
                                changePinError = "New PIN entries do not match."
                            else -> {
                                AppLockStore.setPin(this@MainActivity, newPin)
                                changePinDialog = false
                            }
                        }
                    }) { Text("Update PIN") }
                },
                dismissButton = {
                    TextButton(onClick = { changePinDialog = false }) {
                        Text("Cancel")
                    }
                }
            )
        }

        if (pinDialog) {
            AlertDialog(
                onDismissRequest = {},
                title = { Text("Create PRIVON PIN") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Create a 4 to 6 digit PIN. App Lock will activate after you enable the Accessibility Service.")
                        if (pinError.isNotEmpty()) Text(pinError, color = MaterialTheme.colorScheme.error)
                        OutlinedTextField(
                            pin, { pin = it.filter { digit -> digit in '0'..'9' }.take(6); pinError = "" },
                            label = { Text("New PIN") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                        )
                        OutlinedTextField(
                            confirm, { confirm = it.filter { digit -> digit in '0'..'9' }.take(6); pinError = "" },
                            label = { Text("Confirm PIN") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        when {
                                !AppLockStore.isValidPin(pin) -> pinError = "PIN must contain 4 to 6 digits."
                                pin != confirm -> pinError = "PIN and confirmation do not match."
                                else -> { AppLockStore.setPin(this@MainActivity, pin); pinError = ""; pinDialog = false }
                            }
                    }) { Text("Save PIN") }
                }
            )
        }
    }
}

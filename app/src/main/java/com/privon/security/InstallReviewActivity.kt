package com.privon.security

import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import androidx.core.content.FileProvider
import java.security.MessageDigest
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File

private data class PermissionReview(
    val name: String,
    val explanation: String,
    val risk: String
)

class InstallReviewActivity : ComponentActivity() {

    private val navy = Color(0xFF101B2B)
    private val orange = Color(0xFFFF7A1A)

    private var reviewedApkFile: File? = null
    private var reviewedSha256: String? = null
    private var signerFingerprint by mutableStateOf("")
    private var inspectedPackage: String? = null
    private var pendingInstall = false

    private var appName by mutableStateOf("")
    private var packageNameValue by mutableStateOf("")
    private var permissions by mutableStateOf(emptyList<PermissionReview>())
    private var status by mutableStateOf("Select an APK file to inspect.")
    private var reviewed by mutableStateOf(false)

    private val picker = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) inspectApk(uri)
    }

    private val installResultLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        when (result.resultCode) {
            RESULT_OK -> status = "Android installer returned RESULT_OK. Verify the installed app in Android settings."
            RESULT_CANCELED -> status = "Installer activity was cancelled or returned no completed result."
            else -> status = "Installer returned result code: ${result.resultCode}"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)


        ScreenProtectionStore.apply(window, this)

        if (savedInstanceState != null) {
            appName = savedInstanceState.getString("review_app_name").orEmpty()
            packageNameValue = savedInstanceState.getString("review_package_name").orEmpty()
            signerFingerprint = savedInstanceState.getString("review_signer").orEmpty()
            status = savedInstanceState.getString("review_status")
                ?: "Select an APK file to inspect."

            val savedPath = savedInstanceState.getString("review_apk_path")
            val savedHash = savedInstanceState.getString("review_apk_hash")
            val restoredFile = savedPath?.let { File(it) }

            if (restoredFile != null && restoredFile.isFile &&
                !savedHash.isNullOrBlank() && sha256(restoredFile) == savedHash
            ) {
                reviewedApkFile = restoredFile
                reviewedSha256 = savedHash
                inspectedPackage = savedInstanceState.getString("review_package_name")
                reviewed = savedInstanceState.getBoolean("reviewed", false)
                pendingInstall = savedInstanceState.getBoolean("pending_install", false)
                val names = savedInstanceState.getStringArrayList("review_permission_names").orEmpty()
                val explanations = savedInstanceState.getStringArrayList("review_permission_explanations").orEmpty()
                val risks = savedInstanceState.getStringArrayList("review_permission_risks").orEmpty()

                permissions = if (names.size == explanations.size && names.size == risks.size) {
                    names.indices.map { index ->
                        PermissionReview(names[index], explanations[index], risks[index])
                    }
                } else {
                    emptyList()
                }
            } else {
                appName = ""
                packageNameValue = ""
                signerFingerprint = ""
                reviewedApkFile = null
                reviewedSha256 = null
                inspectedPackage = null
                reviewed = false
                pendingInstall = false
                permissions = emptyList()
                status = "Previous APK review expired. Please inspect the APK again."
            }
        }

        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = orange)) {
                Surface(Modifier.fillMaxSize(), color = navy) {
                    Column(
                        Modifier.fillMaxSize().padding(18.dp)
                    ) {
                        Text(
                            "PRIVON INSTALL GUARD",
                            color = orange,
                            fontSize = 24.sp
                        )

                        Spacer(Modifier.height(12.dp))

                        Text(
                            "Review APK permissions before installation.",
                            color = Color.White
                        )

                        Spacer(Modifier.height(16.dp))

                        Button(
                            onClick = {
                                picker.launch(arrayOf("application/vnd.android.package-archive"))
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Select APK File")
                        }

                        Spacer(Modifier.height(12.dp))

                        Text(status, color = Color.White)

                        if (reviewed) {
                            Spacer(Modifier.height(12.dp))

                            Text(
                                appName,
                                color = orange,
                                style = MaterialTheme.typography.titleLarge
                            )

                            Text(
                                packageNameValue,
                                color = Color.LightGray,
                                fontSize = 12.sp
                            )
                            Text(
                                "Signer SHA-256 (not publisher-verified): $signerFingerprint",
                                color = Color.LightGray,
                                fontSize = 10.sp
                            )

                            Spacer(Modifier.height(12.dp))

                            Text(
                                "Requested Android permissions",
                                color = Color.White,
                                style = MaterialTheme.typography.titleMedium
                            )

                            if (permissions.isEmpty()) {
                                Text(
                                    "No requested permissions were found.",
                                    color = Color.LightGray
                                )
                            }

                            LazyColumn(
                                Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                items(permissions) { permission ->
                                    Card {
                                        Column(Modifier.padding(12.dp)) {
                                            Text(
                                                permission.name,
                                                style = MaterialTheme.typography.titleSmall
                                            )
                                            Text(permission.explanation)
                                            Text(
                                                "Risk: ${permission.risk}",
                                                color = if (permission.risk == "High")
                                                    Color(0xFFD84343)
                                                else Color(0xFFB26A00)
                                            )
                                        }
                                    }
                                }
                            }

                            Text(
                                "Review the permissions carefully. PRIVON cannot guarantee that an APK is safe.",
                                color = Color.LightGray,
                                fontSize = 12.sp
                            )

                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        reviewedApkFile = null
                                        reviewedSha256 = null
                                        signerFingerprint = ""
                                        inspectedPackage = null
                                        reviewed = false
                                        permissions = emptyList()
                                        status = "Installation cancelled."
                                    },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Cancel")
                                }

                                Button(
                                    onClick = { requestInstallationConsent() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Agree & Install")
                                }
                            }
                        } else {
                            Spacer(Modifier.height(10.dp))
                            Text(
                                "PRIVON will inspect the APK manifest and show its declared permissions before opening Android's installer.",
                                color = Color.LightGray
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("review_app_name", appName)
        outState.putString("review_package_name", packageNameValue)
        outState.putString("review_signer", signerFingerprint)
        outState.putString("review_status", status)
        outState.putString("review_apk_path", reviewedApkFile?.absolutePath)
        outState.putString("review_apk_hash", reviewedSha256)
        outState.putBoolean("reviewed", reviewed)
        outState.putBoolean("pending_install", pendingInstall)
        outState.putStringArrayList("review_permission_names", ArrayList(permissions.map { it.name }))
        outState.putStringArrayList("review_permission_explanations", ArrayList(permissions.map { it.explanation }))
        outState.putStringArrayList("review_permission_risks", ArrayList(permissions.map { it.risk }))
        super.onSaveInstanceState(outState)
    }

    private fun inspectApk(uri: Uri) {
        appName = ""
        packageNameValue = ""
        signerFingerprint = ""
        reviewedApkFile = null
        reviewedSha256 = null
        inspectedPackage = null
        permissions = emptyList()
        reviewed = false
        pendingInstall = false

        try {
            status = "Inspecting APK..."

            val reviewDir = File(cacheDir, "apk_review")
            if (!reviewDir.exists() && !reviewDir.mkdirs()) {
                throw IllegalStateException("Cannot create APK review directory.")
            }
            val temp = File(reviewDir, "privon_review.apk")
            if (temp.exists()) temp.delete()
            contentResolver.openInputStream(uri)?.use { input ->
                temp.outputStream().use { output -> input.copyTo(output) }
            } ?: throw IllegalStateException("Cannot read selected APK.")

            val fileHash = sha256(temp)

            val info = if (android.os.Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageArchiveInfo(
                    temp.absolutePath,
                    android.content.pm.PackageManager.PackageInfoFlags.of(
                        (PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES).toLong()
                    )
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageArchiveInfo(
                    temp.absolutePath,
                    (PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES)
                )
            } ?: throw IllegalArgumentException("Invalid or unsupported APK file.")

            val signers = info.signingInfo?.apkContentsSigners
                ?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("APK signer information is unavailable.")

            signerFingerprint = signers.joinToString(" | ") { signer ->
                sha256(signer.toByteArray())
            }
            reviewedApkFile = temp
            reviewedSha256 = fileHash
            inspectedPackage = info.packageName
            packageNameValue = info.packageName
            appName = info.applicationInfo?.loadLabel(packageManager)?.toString()
                ?: info.packageName

            val requested = info.requestedPermissions?.toList().orEmpty()

            permissions = requested.map { permission ->
                val shortName = permission.substringAfterLast(".")
                val detail = explain(permission)

                PermissionReview(
                    name = shortName,
                    explanation = detail.first,
                    risk = detail.second
                )
            }

            status = "APK inspection completed. Review all listed permissions."
            reviewed = true

        } catch (e: Exception) {
            reviewed = false
            status = "Inspection failed: ${e.message ?: "Unknown APK error"}"
        }
    }

    private fun explain(permission: String): Pair<String, String> {
        val p = permission.uppercase()

        return when {
            "CAMERA" in p ->
                "Can access the device camera." to "High"

            "RECORD_AUDIO" in p ->
                "Can record audio using the microphone." to "High"

            "READ_CONTACTS" in p || "WRITE_CONTACTS" in p ->
                "Can read or modify contacts." to "High"

            "READ_SMS" in p || "SEND_SMS" in p ||
            "RECEIVE_SMS" in p || "RECEIVE_MMS" in p ||
            "RECEIVE_WAP_PUSH" in p ->
                "Can access or send SMS and messaging data." to "High"

            "ACCESS_FINE_LOCATION" in p ||
            "ACCESS_COARSE_LOCATION" in p ||
            "ACCESS_BACKGROUND_LOCATION" in p ->
                "Can access approximate, precise, or background location." to "High"

            "READ_CALL_LOG" in p || "WRITE_CALL_LOG" in p ||
            "PROCESS_OUTGOING_CALLS" in p ->
                "Can access call history or outgoing call information." to "High"

            "READ_PHONE_NUMBERS" in p || "READ_PHONE_STATE" in p ||
            "CALL_PHONE" in p || "ANSWER_PHONE_CALLS" in p ->
                "Can access phone information or perform call-related actions." to "High"

            "MANAGE_EXTERNAL_STORAGE" in p ||
            "READ_EXTERNAL_STORAGE" in p ||
            "WRITE_EXTERNAL_STORAGE" in p ->
                "Can access shared storage or files, subject to Android restrictions." to "High"

            "BIND_ACCESSIBILITY_SERVICE" in p ->
                "Declares an accessibility service that may access sensitive UI information if enabled." to "High"

            "REQUEST_INSTALL_PACKAGES" in p ||
            "DELETE_PACKAGES" in p ->
                "Can request installation or removal of application packages." to "High"

            "SYSTEM_ALERT_WINDOW" in p ->
                "Can request permission to display overlays over other apps." to "High"

            "RECEIVE_BOOT_COMPLETED" in p ->
                "Can request to start a component after device boot." to "Medium"

            "BIND_DEVICE_ADMIN" in p ||
            "BIND_VPN_SERVICE" in p ||
            "BIND_NOTIFICATION_LISTENER_SERVICE" in p ->
                "Declares a privileged Android service or device-management capability." to "High"

            "BODY_SENSORS" in p ||
            "ACTIVITY_RECOGNITION" in p ->
                "Can access body sensor or physical activity information." to "High"

            "BLUETOOTH_SCAN" in p ||
            "BLUETOOTH_CONNECT" in p ||
            "BLUETOOTH_ADVERTISE" in p ||
            "NEARBY_WIFI_DEVICES" in p ->
                "Can discover or communicate with nearby devices." to "Medium"

            "INTERNET" in p ->
                "Can access the internet and communicate with online services." to "Medium"

            "ACCESS_NETWORK_STATE" in p ||
            "ACCESS_WIFI_STATE" in p ->
                "Can inspect network or Wi-Fi connection status." to "Low"

            "POST_NOTIFICATIONS" in p ->
                "Can request permission to display notifications." to "Low"

            "VIBRATE" in p ||
            "WAKE_LOCK" in p ->
                "Can control vibration or keep the device awake." to "Low"

            else ->
                "Review this Android permission and the application's declared use." to "Review"
        }
    }
    private fun requestInstallationConsent() {
        val apk = reviewedApkFile
        if (apk == null || !apk.isFile || reviewedSha256 == null) {
            status = "APK review file is missing. Inspect the APK again."
            return
        }
        if (sha256(apk) != reviewedSha256) {
            status = "APK changed after review. Installation blocked; inspect it again."
            reviewed = false
            return
        }

        if (inspectedPackage.isNullOrBlank()) {
            status = "APK must be inspected first."
            return
        }

        if (android.os.Build.VERSION.SDK_INT >= 26 &&
            !packageManager.canRequestPackageInstalls()
        ) {
            pendingInstall = true
            status = "Allow PRIVON to request APK installations in Android settings."

            startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:$packageName")
                )
            )
            return
        }

        launchAndroidInstaller()
    }

    override fun onResume() {
        super.onResume()

        if (pendingInstall) {
            pendingInstall = false

            if (android.os.Build.VERSION.SDK_INT < 26 ||
                packageManager.canRequestPackageInstalls()
            ) {
                launchAndroidInstaller()
            } else {
                status = "Installation permission was not granted. No installation started."
            }
        }
    }

    private fun launchAndroidInstaller() {
        try {
            val apk = reviewedApkFile
                ?: throw IllegalStateException("Reviewed APK is unavailable.")
            val expectedHash = reviewedSha256
                ?: throw IllegalStateException("Reviewed APK hash is unavailable.")

            if (!apk.isFile || sha256(apk) != expectedHash) {
                reviewed = false
                throw SecurityException("APK changed after review. Installation blocked.")
            }

            val uri = FileProvider.getUriForFile(
                this,
                "$packageName.fileprovider",
                apk
            )

            val intent = Intent(Intent.ACTION_INSTALL_PACKAGE).apply {
                data = uri
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                putExtra(Intent.EXTRA_RETURN_RESULT, true)
            }
            installResultLauncher.launch(intent)
        } catch (e: Exception) {
            status = "Android installer could not be opened: ${e.message}"
        }
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") {
            "%02X".format(it.toInt() and 0xFF)
        }
    }

    private fun sha256(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
    }
}
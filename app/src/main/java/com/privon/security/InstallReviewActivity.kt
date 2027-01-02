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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)


        ScreenProtectionStore.apply(window, this)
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
                                "Signer SHA-256: $signerFingerprint",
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

    private fun inspectApk(uri: Uri) {
        try {
            status = "Inspecting APK..."
            reviewed = false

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
        return when {
            permission.contains("CAMERA") ->
                "Can access the device camera." to "High"

            permission.contains("RECORD_AUDIO") ->
                "Can record audio using the microphone." to "High"

            permission.contains("READ_CONTACTS") ||
            permission.contains("WRITE_CONTACTS") ->
                "Can read or modify contacts." to "High"

            permission.contains("READ_SMS") ||
            permission.contains("SEND_SMS") ||
            permission.contains("RECEIVE_SMS") ->
                "Can access or send SMS messages." to "High"

            permission.contains("ACCESS_FINE_LOCATION") ||
            permission.contains("ACCESS_COARSE_LOCATION") ->
                "Can access approximate or precise device location." to "High"

            permission.contains("READ_CALL_LOG") ||
            permission.contains("WRITE_CALL_LOG") ->
                "Can access call history." to "High"

            permission.contains("READ_PHONE_STATE") ->
                "Can access certain phone and device information." to "Medium"

            permission.contains("READ_EXTERNAL_STORAGE") ||
            permission.contains("WRITE_EXTERNAL_STORAGE") ||
            permission.contains("MANAGE_EXTERNAL_STORAGE") ->
                "Can access shared storage or files, subject to Android restrictions." to "High"

            permission.contains("INTERNET") ->
                "Can access the internet and communicate with online services." to "Medium"

            permission.contains("ACCESS_NETWORK_STATE") ->
                "Can inspect network connection status." to "Low"

            permission.contains("POST_NOTIFICATIONS") ->
                "Can request permission to display notifications." to "Low"

            permission.contains("BIND_ACCESSIBILITY_SERVICE") ->
                "Declares an accessibility service, which may access sensitive UI information if enabled by the user." to "High"

            permission.contains("REQUEST_INSTALL_PACKAGES") ->
                "Can request installation of other application packages." to "High"

            permission.contains("SYSTEM_ALERT_WINDOW") ->
                "Can request permission to display overlays over other apps." to "High"

            permission.contains("RECEIVE_BOOT_COMPLETED") ->
                "Can request to start a component after device boot." to "Medium"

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
            startActivity(intent)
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
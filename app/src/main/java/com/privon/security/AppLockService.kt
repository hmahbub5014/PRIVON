package com.privon.security

import android.accessibilityservice.AccessibilityService
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.os.Build
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.accessibility.AccessibilityEvent

class AppLockService : AccessibilityService() {

    companion object {
        private const val TAG = "PrivonAppLock"
    }

    private val handler = Handler(Looper.getMainLooper())

    private var packageReceiverRegistered = false

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            handler.postDelayed({ syncInstalledApps() }, 500)
        }
    }

    private fun syncInstalledApps() {
        try {
            val installed = packageManager.getInstalledApplications(0)
                .asSequence()
                .filter {
                    it.packageName != packageName &&
                    packageManager.getLaunchIntentForPackage(it.packageName) != null
                }
                .map { it.packageName }
                .toSet()

            AppLockStore.syncApps(this, installed)
        } catch (e: Exception) {
            Log.e(TAG, "Unable to sync installed apps", e)
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()

        if (packageReceiverRegistered) return

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }

        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(packageReceiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(packageReceiver, filter)
            }
            packageReceiverRegistered = true
            syncInstalledApps()
        } catch (e: Exception) {
            Log.e(TAG, "Unable to register package receiver", e)
        }
    }

    private var foregroundPackage: String? = null
    private var gatePackage: String? = null
    private var expiryRunnable: Runnable? = null

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return

        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) return
        if (!AppLockStore.hasPin(this)) return

        foregroundPackage = pkg

        if (!AppLockStore.isLocked(this, pkg)) {
            gatePackage = null
            cancelExpiryCheck()
            return
        }

        val remaining = AppLockStore.temporaryUnlockRemainingMs(pkg)
        if (remaining > 0L) {
            gatePackage = null
            scheduleExpiryCheck(pkg, remaining)
            return
        }

        cancelExpiryCheck()
        showLockGate(pkg)
    }

    private fun scheduleExpiryCheck(pkg: String, remainingMs: Long) {
        cancelExpiryCheck()

        val check = Runnable {
            expiryRunnable = null

            if (foregroundPackage != pkg) return@Runnable
            if (!AppLockStore.isLocked(this, pkg)) return@Runnable

            val remaining = AppLockStore.temporaryUnlockRemainingMs(pkg)
            if (remaining > 0L) {
                scheduleExpiryCheck(pkg, remaining)
            } else {
                showLockGate(pkg)
            }
        }

        expiryRunnable = check
        handler.postDelayed(check, remainingMs.coerceAtLeast(1L))
    }

    private fun cancelExpiryCheck() {
        expiryRunnable?.let(handler::removeCallbacks)
        expiryRunnable = null
    }

    private fun showLockGate(pkg: String) {
        if (gatePackage == pkg) return

        val intent = Intent(this, LockGateActivity::class.java).apply {
            putExtra(LockGateActivity.TARGET, pkg)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }

        try {
            gatePackage = pkg
            startActivity(intent)
        } catch (e: Exception) {
            gatePackage = null
            Log.e(TAG, "Unable to open lock screen for $pkg", e)
        }
    }

    override fun onInterrupt() {
        cancelExpiryCheck()
    }

    override fun onDestroy() {
        cancelExpiryCheck()
        if (packageReceiverRegistered) {
            try {
                unregisterReceiver(packageReceiver)
            } catch (e: Exception) {
                Log.e(TAG, "Unable to unregister package receiver", e)
            }
            packageReceiverRegistered = false
        }
        super.onDestroy()
    }
}

package com.privon.security

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityEvent

class AppLockService : AccessibilityService() {
    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return

        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) return
        if (!AppLockStore.isLocked(this, pkg)) return
        if (AppLockStore.isTemporarilyUnlocked(this, pkg)) return

        val intent = Intent(this, LockGateActivity::class.java).apply {
            putExtra(LockGateActivity.TARGET, pkg)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }

        try {
            startActivity(intent)
        } catch (_: Exception) {
            // Android manufacturers may restrict background activity launches.
        }
    }

    override fun onInterrupt() = Unit
}
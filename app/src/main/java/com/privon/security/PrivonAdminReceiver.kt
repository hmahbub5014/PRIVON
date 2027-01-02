package com.privon.security

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent

class PrivonAdminReceiver : DeviceAdminReceiver() {

    override fun onProfileProvisioningComplete(
        context: Context,
        intent: Intent
    ) {
        super.onProfileProvisioningComplete(context, intent)

        val policy = context.getSystemService(
            Context.DEVICE_POLICY_SERVICE
        ) as DevicePolicyManager

        if (!policy.isDeviceOwnerApp(context.packageName)) {
            return
        }

        val admin = ComponentName(context, PrivonAdminReceiver::class.java)

        try {
            policy.setUninstallBlocked(
                admin,
                context.packageName,
                true
            )

            if (!policy.isUninstallBlocked(admin, context.packageName)) {
                android.util.Log.e("PRIVON", "Uninstall protection was not confirmed after provisioning.")
            } else {
                android.util.Log.i("PRIVON", "Uninstall protection confirmed after provisioning.")
            }
        } catch (error: Exception) {
            android.util.Log.e(
                "PRIVON",
                "Could not enforce uninstall protection after provisioning.",
                error
            )
        }
    }
}
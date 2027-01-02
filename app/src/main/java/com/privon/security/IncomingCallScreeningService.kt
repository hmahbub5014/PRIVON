package com.privon.security

import android.telecom.Call
import android.telecom.CallScreeningService

class IncomingCallScreeningService : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        val prefs = getSharedPreferences("privon_calls", MODE_PRIVATE)
        val block = callDetails.callDirection == Call.Details.DIRECTION_INCOMING &&
            prefs.getBoolean("enabled", true) &&
            CallRule.shouldBlock(
                callDetails.handle?.schemeSpecificPart,
                prefs.getStringSet("exceptions", emptySet()).orEmpty()
            )
        if (block) prefs.edit().putInt("blocked", prefs.getInt("blocked", 0) + 1).apply()
        respondToCall(callDetails, CallResponse.Builder()
            .setDisallowCall(block).setRejectCall(block).build())
    }
}
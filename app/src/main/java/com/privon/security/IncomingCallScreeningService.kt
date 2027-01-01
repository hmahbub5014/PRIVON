package com.privon.security

import android.telecom.Call
import android.telecom.CallScreeningService

class IncomingCallScreeningService : CallScreeningService() {

    override fun onScreenCall(callDetails: Call.Details) {

        // Only screen incoming calls.
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(
                callDetails,
                CallResponse.Builder().build()
            )
            return
        }

        val number = callDetails.handle
            ?.schemeSpecificPart
            .orEmpty()

        val digitCount = number.count { it.isDigit() }

        // Block numbers containing fewer than 8 digits.
        val shouldBlock = digitCount < 8

        val response = if (shouldBlock) {
            CallResponse.Builder()
                .setDisallowCall(true)
                .setRejectCall(true)
                .setSkipCallLog(false)
                .setSkipNotification(false)
                .build()
        } else {
            CallResponse.Builder().build()
        }

        respondToCall(callDetails, response)
    }
}
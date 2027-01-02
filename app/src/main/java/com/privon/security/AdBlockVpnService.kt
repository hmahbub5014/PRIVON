package com.privon.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class AdBlockVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.privon.security.ADBLOCK_START"
        const val ACTION_STOP = "com.privon.security.ADBLOCK_STOP"
        const val ACTION_QUERY = "com.privon.security.ADBLOCK_QUERY"
        const val ACTION_STATUS = "com.privon.security.ADBLOCK_STATUS"
        const val EXTRA_RUNNING = "running"

        private const val TAG = "PRIVON_DNS"
        private const val CHANNEL_ID = "privon_dns_protection"
        private const val NOTIFICATION_ID = 6101
        private const val VPN_ADDRESS = "10.111.0.2"
        private const val DNS_ADDRESS = "10.111.0.1"
        private const val UPSTREAM_DNS = "1.1.1.1"
    }

    private var tunnel: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private val running = AtomicBoolean(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopProtection()
                return START_NOT_STICKY
            }
            ACTION_QUERY -> {
                broadcastStatus(running.get())
                if (!running.get()) {
                    AdBlockStore.setEnabled(this, false)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                if (!running.get()) {
                    try {
                        startProtection()
                    } catch (error: Exception) {
                        Log.e(TAG, "Unable to start protection", error)
                        AdBlockStore.setEnabled(this, false)
                        stopProtection()
                    }
                }
            }
            else -> return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    private fun startProtection() {
        if (!AdBlockStore.isEnabled(this)) {
            stopSelf()
            return
        }

        val builder = Builder()
            .setSession("PRIVON DNS Protection")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(DNS_ADDRESS)
            .addRoute(DNS_ADDRESS, 32)

        tunnel = builder.establish()
            ?: throw IllegalStateException("VPN permission was not granted")

        createNotificationChannel()
        val notification = buildNotification()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        running.set(true)
        broadcastStatus(true)

        worker = Thread(::processPackets, "PRIVON-DNS-Worker").apply {
            isDaemon = true
            start()
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "PRIVON DNS Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows when PRIVON DNS filtering is active."
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("PRIVON protection")
            .setContentText("DNS-based ad and tracker filtering is active")
            .setOngoing(true)
            .build()
    }

    private fun processPackets() {
        val descriptor = tunnel ?: return
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(32767)

        try {
            while (running.get()) {
                val length = input.read(buffer)
                if (length <= 0) continue

                val packet = buffer.copyOf(length)
                try {
                    val response = handleDnsPacket(packet)
                    if (response != null && running.get()) {
                        synchronized(output) {
                            output.write(response)
                            output.flush()
                        }
                    }
                } catch (error: Exception) {
                    Log.w(TAG, "DNS packet processing failed", error)
                }
            }
        } catch (error: Exception) {
            if (running.get()) Log.e(TAG, "VPN packet loop stopped", error)
        } finally {
            if (running.get()) {
                running.set(false)
                AdBlockStore.setEnabled(this, false)
                broadcastStatus(false)
                stopSelf()
            }
        }
    }

    private fun handleDnsPacket(packet: ByteArray): ByteArray? {
        if (packet.size < 28) return null
        if (((packet[0].toInt() ushr 4) and 0x0F) != 4) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 20) return null
        if ((packet[9].toInt() and 0xFF) != 17) return null

        val totalLength = readU16(packet, 2)
        if (totalLength < ipHeaderLength + 20 || totalLength > packet.size) return null

        // Fragmented packets are not processed by this DNS-only implementation.
        val fragmentField = readU16(packet, 6)
        if ((fragmentField and 0x3FFF) != 0) return null

        val sourcePort = readU16(packet, ipHeaderLength)
        val destinationPort = readU16(packet, ipHeaderLength + 2)
        val udpLength = readU16(packet, ipHeaderLength + 4)

        if (destinationPort != 53) return null
        if (udpLength < 20 || ipHeaderLength + udpLength > totalLength) return null

        val dnsOffset = ipHeaderLength + 8
        val query = packet.copyOfRange(dnsOffset, ipHeaderLength + udpLength)
        if (query.size < 12) return null

        // Ignore packets that are already DNS responses.
        if ((query[2].toInt() and 0x80) != 0) return null

        val host = readDnsQuestionHost(query) ?: return null

        val response = if (AdBlockStore.shouldBlock(this, host)) {
            blockedResponse(query)
        } else {
            forwardDns(query) ?: return null
        }

        if (response.size > 65000) return null

        return buildIpv4UdpResponse(
            packet,
            sourcePort,
            response
        )
    }

    private fun forwardDns(query: ByteArray): ByteArray? {
        var socket: DatagramSocket? = null

        return try {
            socket = DatagramSocket()
            if (!protect(socket)) {
                throw IllegalStateException("Could not protect upstream DNS socket")
            }

            socket.soTimeout = 4000
            val address = InetAddress.getByName(UPSTREAM_DNS)
            socket.send(DatagramPacket(query, query.size, address, 53))

            val buffer = ByteArray(4096)
            val reply = DatagramPacket(buffer, buffer.size)
            socket.receive(reply)

            if (reply.address != address || reply.port != 53) return null

            val result = buffer.copyOf(reply.length)
            if (result.size < 12) return null
            if (!result.copyOfRange(0, 2).contentEquals(query.copyOfRange(0, 2))) return null
            if ((result[2].toInt() and 0x80) == 0) return null

            result
        } catch (error: Exception) {
            Log.w(TAG, "Upstream DNS request failed", error)
            null
        } finally {
            socket?.close()
        }
    }

    private fun blockedResponse(query: ByteArray): ByteArray {
        val response = query.copyOf()

        // QR=1, preserve opcode, RD and reserved/AD/CD bits; return NXDOMAIN.
        response[2] = ((query[2].toInt() and 0x79) or 0x80).toByte()
        response[3] = ((query[3].toInt() and 0x30) or 0x83).toByte()

        for (index in 6..11) response[index] = 0
        return response
    }

    private fun readDnsQuestionHost(data: ByteArray): String? {
        if (data.size < 17 || readU16(data, 4) < 1) return null

        var position = 12
        val labels = mutableListOf<String>()

        while (position < data.size) {
            val size = data[position++].toInt() and 0xFF
            if (size == 0) break
            if ((size and 0xC0) != 0 || size > 63) return null
            if (position + size > data.size) return null

            val label = String(data, position, size, Charsets.US_ASCII)
            if (label.any { it.code < 33 || it.code > 126 }) return null
            labels.add(label)
            position += size
        }

        if (labels.isEmpty() || position + 4 > data.size) return null
        return labels.joinToString(".").lowercase()
    }

    private fun buildIpv4UdpResponse(
        request: ByteArray,
        sourcePort: Int,
        dns: ByteArray
    ): ByteArray {
        val udpLength = 8 + dns.size
        val totalLength = 20 + udpLength
        val result = ByteArray(totalLength)

        result[0] = 0x45
        writeU16(result, 2, totalLength)
        writeU16(result, 6, 0x4000)
        result[8] = 64
        result[9] = 17

        // Reverse the IPv4 source and destination addresses.
        System.arraycopy(request, 16, result, 12, 4)
        System.arraycopy(request, 12, result, 16, 4)
        writeU16(result, 10, checksum(result, 0, 20))

        writeU16(result, 20, 53)
        writeU16(result, 22, sourcePort)
        writeU16(result, 24, udpLength)
        System.arraycopy(dns, 0, result, 28, dns.size)

        // UDP checksum with IPv4 pseudo-header.
        val pseudo = ByteArray(12 + udpLength)
        System.arraycopy(result, 12, pseudo, 0, 8)
        pseudo[9] = 17
        writeU16(pseudo, 10, udpLength)
        System.arraycopy(result, 20, pseudo, 12, udpLength)

        var udpChecksum = checksum(pseudo, 0, pseudo.size)
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        writeU16(result, 26, udpChecksum)

        return result
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var index = offset

        while (index + 1 < offset + length) {
            sum += ((data[index].toInt() and 0xFF) shl 8) +
                (data[index + 1].toInt() and 0xFF)
            index += 2
        }

        if (index < offset + length) {
            sum += (data[index].toInt() and 0xFF) shl 8
        }

        while ((sum shr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }

        return sum.inv().toInt() and 0xFFFF
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or
            (data[offset + 1].toInt() and 0xFF)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value shr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun broadcastStatus(active: Boolean) {
        sendBroadcast(
            Intent(ACTION_STATUS)
                .setPackage(packageName)
                .putExtra(EXTRA_RUNNING, active)
        )
    }

    private fun stopProtection() {
        running.set(false)

        try {
            tunnel?.close()
        } catch (_: Exception) {
        }
        tunnel = null

        worker?.interrupt()
        worker = null

        broadcastStatus(false)

        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }

        stopSelf()
    }

    override fun onRevoke() {
        AdBlockStore.setEnabled(this, false)
        stopProtection()
        super.onRevoke()
    }

    override fun onDestroy() {
        running.set(false)
        try {
            tunnel?.close()
        } catch (_: Exception) {
        }
        tunnel = null
        worker?.interrupt()
        worker = null
        broadcastStatus(false)
        super.onDestroy()
    }
}
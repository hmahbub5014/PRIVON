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
        val parsed = DnsPacketCodec.parse(packet) ?: return null
        val response = if (AdBlockStore.shouldBlock(this, parsed.host)) {
            DnsPacketCodec.blockedResponse(parsed.query)
        } else {
            forwardDns(parsed.query) ?: return null
        }

        if (response.size > 65000) return null

        return DnsPacketCodec.buildIpv4UdpResponse(
            packet,
            parsed.sourcePort,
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
package com.privon.security

data class ParsedDnsQuery(
    val sourcePort: Int,
    val query: ByteArray,
    val host: String
)

object DnsPacketCodec {

    fun parse(packet: ByteArray): ParsedDnsQuery? {
        if (packet.size < 28) return null
        if (((packet[0].toInt() ushr 4) and 0x0F) != 4) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        if (ipHeaderLength != 20) return null
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 20) return null
        if ((packet[9].toInt() and 0xFF) != 17) return null

        val totalLength = readU16(packet, 2)
        if (totalLength < ipHeaderLength + 20 || totalLength > packet.size) return null

        val fragmentField = readU16(packet, 6)
        if ((fragmentField and 0x3FFF) != 0) return null

        val sourcePort = readU16(packet, ipHeaderLength)
        val destinationPort = readU16(packet, ipHeaderLength + 2)
        val udpLength = readU16(packet, ipHeaderLength + 4)

        if (destinationPort != 53) return null
        if (udpLength < 20 || ipHeaderLength + udpLength != totalLength) return null

        val query = packet.copyOfRange(
            ipHeaderLength + 8,
            ipHeaderLength + udpLength
        )

        if (query.size < 12) return null
        if ((query[2].toInt() and 0x80) != 0) return null

        val host = readQuestionHost(query) ?: return null
        return ParsedDnsQuery(sourcePort, query, host)
    }

    private fun readQuestionHost(data: ByteArray): String? {
        if (data.size < 17 || readU16(data, 4) < 1) return null

        var position = 12
        val labels = mutableListOf<String>()
        var rootTerminatorFound = false

        while (position < data.size) {
            val size = data[position++].toInt() and 0xFF
            if (size == 0) {
                rootTerminatorFound = true
                break
            }
            if ((size and 0xC0) != 0 || size > 63) return null
            if (position + size > data.size) return null

            val label = String(data, position, size, Charsets.US_ASCII)
            if (label.any { it.code < 33 || it.code > 126 }) return null

            labels.add(label)
            position += size
        }

        if (!rootTerminatorFound || labels.isEmpty() || position + 4 > data.size) return null
        if (labels.sumOf { it.length + 1 } + 1 > 255) return null

        return labels.joinToString(".").lowercase()
    }

    fun blockedResponse(query: ByteArray): ByteArray {
        require(query.size >= 12) { "DNS query header is incomplete" }

        val response = query.copyOf()
        response[2] = ((query[2].toInt() and 0x79) or 0x80).toByte()
        response[3] = ((query[3].toInt() and 0x30) or 0x83).toByte()

        for (index in 6..11) response[index] = 0
        return response
    }

    fun buildIpv4UdpResponse(
        request: ByteArray,
        sourcePort: Int,
        dns: ByteArray
    ): ByteArray {
        require(request.size >= 20) { "IPv4 request header is incomplete" }
        require(sourcePort in 0..65535)
        require(dns.size <= 65507)

        val udpLength = 8 + dns.size
        val totalLength = 20 + udpLength
        val result = ByteArray(totalLength)

        result[0] = 0x45
        writeU16(result, 2, totalLength)
        writeU16(result, 6, 0x4000)
        result[8] = 64
        result[9] = 17

        System.arraycopy(request, 16, result, 12, 4)
        System.arraycopy(request, 12, result, 16, 4)
        writeU16(result, 10, checksum(result, 0, 20))

        writeU16(result, 20, 53)
        writeU16(result, 22, sourcePort)
        writeU16(result, 24, udpLength)
        System.arraycopy(dns, 0, result, 28, dns.size)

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

    fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        require(offset >= 0 && length >= 0 && offset + length <= data.size)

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
}
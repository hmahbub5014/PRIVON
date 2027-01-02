package com.privon.security

import org.junit.Assert.*
import org.junit.Test

class DnsPacketCodecTest {

    private fun write16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value shr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun dnsQuery(host: String = "ads.example.com"): ByteArray {
        val labels = host.split(".").flatMap {
            listOf(it.length.toByte()) + it.toByteArray(Charsets.US_ASCII).toList()
        }.toByteArray()

        val question = labels + byteArrayOf(0, 0, 1, 0, 1)
        val dns = ByteArray(12 + question.size)
        dns[0] = 0x12
        dns[1] = 0x34
        dns[2] = 0x01
        dns[5] = 0x01
        System.arraycopy(question, 0, dns, 12, question.size)
        return dns
    }

    private fun ipv4Packet(
        dns: ByteArray = dnsQuery(),
        destinationPort: Int = 53
    ): ByteArray {
        val udpLength = 8 + dns.size
        val packet = ByteArray(20 + udpLength)
        packet[0] = 0x45
        write16(packet, 2, packet.size)
        packet[8] = 64
        packet[9] = 17

        packet[12] = 10
        packet[13] = 111
        packet[14] = 0
        packet[15] = 2

        packet[16] = 10
        packet[17] = 111
        packet[18] = 0
        packet[19] = 1

        write16(packet, 20, 53000)
        write16(packet, 22, destinationPort)
        write16(packet, 24, udpLength)
        System.arraycopy(dns, 0, packet, 28, dns.size)
        return packet
    }

    @Test
    fun parsesValidDnsQuery() {
        val parsed = DnsPacketCodec.parse(ipv4Packet())!!
        assertEquals(53000, parsed.sourcePort)
        assertEquals("ads.example.com", parsed.host)
        assertArrayEquals(dnsQuery(), parsed.query)
    }

    @Test
    fun rejectsNonDnsAndMalformedPackets() {
        assertNull(DnsPacketCodec.parse(byteArrayOf(1, 2, 3)))
        assertNull(DnsPacketCodec.parse(ipv4Packet(destinationPort = 5353)))

        val tcp = ipv4Packet()
        tcp[9] = 6
        assertNull(DnsPacketCodec.parse(tcp))

        val response = dnsQuery()
        response[2] = 0x81.toByte()
        assertNull(DnsPacketCodec.parse(ipv4Packet(response)))
    }

    @Test
    fun rejectsFragmentedPackets() {
        val packet = ipv4Packet()
        write16(packet, 6, 0x2000)
        assertNull(DnsPacketCodec.parse(packet))
    }

    @Test
    fun rejectsCompressedOrMalformedQuestionLabels() {
        val dns = dnsQuery()
        dns[12] = 0xC0.toByte()
        dns[13] = 0x0C
        assertNull(DnsPacketCodec.parse(ipv4Packet(dns)))
    }

    @Test
    fun blockedResponseReturnsNxdomainAndPreservesId() {
        val query = dnsQuery()
        val response = DnsPacketCodec.blockedResponse(query)

        assertEquals(query[0], response[0])
        assertEquals(query[1], response[1])
        assertTrue((response[2].toInt() and 0x80) != 0)
        assertEquals(3, response[3].toInt() and 0x0F)
        assertEquals(0, response[6].toInt())
        assertEquals(0, response[7].toInt())
    }

    @Test
    fun buildsIpv4UdpResponseWithReversedPortsAndValidIpChecksum() {
        val request = ipv4Packet()
        val dns = DnsPacketCodec.blockedResponse(dnsQuery())

        val response = DnsPacketCodec.buildIpv4UdpResponse(request, 53000, dns)

        assertEquals(53, ((response[20].toInt() and 0xFF) shl 8) or
            (response[21].toInt() and 0xFF))
        assertEquals(53000, ((response[22].toInt() and 0xFF) shl 8) or
            (response[23].toInt() and 0xFF))
        assertEquals(0, DnsPacketCodec.checksum(response, 0, 20))
        assertEquals(10, response[12].toInt() and 0xFF)
        assertEquals(1, response[15].toInt() and 0xFF)
        assertEquals(2, response[19].toInt() and 0xFF)
    }
    @Test
    fun rejectsUdpLengthThatDoesNotMatchIpv4Payload() {
        val packet = ipv4Packet() + byteArrayOf(0)
        write16(packet, 2, packet.size)
        assertNull(DnsPacketCodec.parse(packet))
    }

    @Test
    fun rejectsTruncatedDnsQuestion() {
        val dns = dnsQuery().copyOf(15)
        assertNull(DnsPacketCodec.parse(ipv4Packet(dns)))
    }

    @Test
    fun generatedUdpChecksumIsValid() {
        val request = ipv4Packet()
        val dns = DnsPacketCodec.blockedResponse(dnsQuery())
        val response = DnsPacketCodec.buildIpv4UdpResponse(request, 53000, dns)

        val udpLength = ((response[24].toInt() and 0xFF) shl 8) or
            (response[25].toInt() and 0xFF)

        val pseudo = ByteArray(12 + udpLength)
        System.arraycopy(response, 12, pseudo, 0, 8)
        pseudo[9] = 17
        pseudo[10] = (udpLength shr 8).toByte()
        pseudo[11] = udpLength.toByte()
        System.arraycopy(response, 20, pseudo, 12, udpLength)

        assertEquals(0, DnsPacketCodec.checksum(pseudo, 0, pseudo.size))
    }
    @Test
    fun rejectsIpv4Options() {
        val packet = ipv4Packet()
        packet[0] = 0x46
        assertNull(DnsPacketCodec.parse(packet))
    }
    @Test
    fun rejectsQuestionWithoutRootTerminator() {
        val dns = dnsQuery().copyOf(28)
        assertNull(DnsPacketCodec.parse(ipv4Packet(dns)))
    }

    @Test
    fun rejectsDnsNameLongerThan255WireBytes() {
        val host = listOf(63, 63, 63, 62).joinToString(".") {
            "a".repeat(it)
        }
        assertNull(DnsPacketCodec.parse(ipv4Packet(dnsQuery(host))))
    }
}
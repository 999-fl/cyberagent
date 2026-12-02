package com.cyberagent.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LocalIpv4SubnetTest {
    @Test
    fun discoversOnlyUsablePeersWithinSmallerSubnet() {
        val subnet = LocalIpv4Subnet.from(ip("10.0.0.77"), 26)

        assertEquals("10.0.0.64", subnet?.networkAddress)
        assertEquals(26, subnet?.prefixLength)
        val hosts = subnet?.discoveryHosts()
        assertEquals(61, hosts?.size)
        assertEquals("10.0.0.65", hosts?.first())
        assertEquals("10.0.0.126", hosts?.last())
        assertEquals(false, hosts?.contains("10.0.0.64"))
        assertEquals(false, hosts?.contains("10.0.0.127"))
        assertEquals(false, hosts?.contains("10.0.0.77"))
    }

    @Test
    fun discoversExpectedPeersOnStandard24Subnet() {
        val subnet = LocalIpv4Subnet.from(ip("192.168.1.20"), 24)

        assertEquals("192.168.1.0", subnet?.networkAddress)
        assertEquals(254L, subnet?.usableHostCount)
        val hosts = subnet?.discoveryHosts()
        assertEquals(253, hosts?.size)
        assertEquals("192.168.1.1", hosts?.first())
        assertEquals("192.168.1.254", hosts?.last())
        assertEquals(false, hosts?.contains("192.168.1.0"))
        assertEquals(false, hosts?.contains("192.168.1.255"))
        assertEquals(false, hosts?.contains("192.168.1.20"))
    }

    @Test
    fun discoversExpectedPeersOn25Subnet() {
        val subnet = LocalIpv4Subnet.from(ip("192.168.1.240"), 25)

        assertEquals("192.168.1.128", subnet?.networkAddress)
        assertEquals(126L, subnet?.usableHostCount)
        val hosts = subnet?.discoveryHosts()
        assertEquals(125, hosts?.size)
        assertEquals("192.168.1.129", hosts?.first())
        assertEquals("192.168.1.254", hosts?.last())
        assertEquals(false, hosts?.contains("192.168.1.128"))
        assertEquals(false, hosts?.contains("192.168.1.255"))
        assertEquals(false, hosts?.contains("192.168.1.240"))
    }

    @Test
    fun discoversOnlyOtherUsablePeerOn30Subnet() {
        val subnet = LocalIpv4Subnet.from(ip("10.1.2.10"), 30)

        assertEquals("10.1.2.8", subnet?.networkAddress)
        assertEquals(2L, subnet?.usableHostCount)
        assertEquals(listOf("10.1.2.9"), subnet?.discoveryHosts())
    }

    @Test
    fun rejectsSubnetsExceedingDiscoveryLimit() {
        val subnet = LocalIpv4Subnet.from(ip("192.168.1.20"), 23)

        assertNull(subnet?.discoveryHosts())
    }

    @Test
    fun rejectsInvalidPrefixLength() {
        assertNull(LocalIpv4Subnet.from(ip("192.168.1.20"), 33))
    }

    private fun ip(value: String): ByteArray =
        value.split(".").map { it.toInt().toByte() }.toByteArray()
}

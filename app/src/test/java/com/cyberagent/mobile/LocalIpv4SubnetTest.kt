package com.cyberagent.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LocalIpv4SubnetTest {
    @Test
    fun discoversOnlyUsablePeersWithinSmallerSubnet() {
        val subnet = LocalIpv4Subnet.from(ip("10.0.0.77"), ip("255.255.255.192"))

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
        val subnet = LocalIpv4Subnet.from(ip("192.168.1.20"), ip("255.255.255.0"))

        assertEquals("192.168.1.0", subnet?.networkAddress)
        val hosts = subnet?.discoveryHosts()
        assertEquals(253, hosts?.size)
        assertEquals("192.168.1.1", hosts?.first())
        assertEquals("192.168.1.254", hosts?.last())
        assertEquals(false, hosts?.contains("192.168.1.0"))
        assertEquals(false, hosts?.contains("192.168.1.255"))
        assertEquals(false, hosts?.contains("192.168.1.20"))
    }

    @Test
    fun rejectsSubnetsExceedingDiscoveryLimit() {
        val subnet = LocalIpv4Subnet.from(ip("192.168.1.20"), ip("255.255.254.0"))

        assertNull(subnet?.discoveryHosts())
    }

    @Test
    fun rejectsNonContiguousNetmask() {
        assertNull(LocalIpv4Subnet.from(ip("192.168.1.20"), ip("255.0.255.0")))
    }

    private fun ip(value: String): Int =
        value.split(".").foldIndexed(0) { index, result, octet ->
            result or (octet.toInt() shl (index * 8))
        }
}

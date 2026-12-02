package com.cyberagent.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BleDiscoveryResultsTest {
    @Test
    fun repeatedAdvertisementUpdatesSignalAndKeepsFirstObservation() {
        val first = BleDiscoveryResults.merge(emptyList(), "aa:bb:cc:dd:ee:ff", " Sensor ", -75, 100)
        val updated = BleDiscoveryResults.merge(first, "AA:BB:CC:DD:EE:FF", null, -61, 200)

        assertEquals(1, updated.size)
        assertEquals("AA:BB:CC:DD:EE:FF", updated.single().address)
        assertEquals("Sensor", updated.single().name)
        assertEquals(-61, updated.single().rssi)
        assertEquals(100L, updated.single().firstSeenAt)
        assertEquals(200L, updated.single().lastSeenAt)
    }

    @Test
    fun observationsAreSortedByLatestSeenTime() {
        val first = BleDiscoveryResults.merge(emptyList(), "00:11:22:33:44:55", null, -90, 100)
        val result = BleDiscoveryResults.merge(first, "AA:BB:CC:DD:EE:FF", "Beacon", -45, 200)

        assertEquals(listOf("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55"), result.map { it.address })
    }

    @Test
    fun invalidDeviceAddressIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            BleDiscoveryResults.merge(emptyList(), "not-an-address", "Unknown", -50, 100)
        }
    }

    @Test
    fun invalidSignalOrTimeIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            BleDiscoveryResults.merge(emptyList(), "AA:BB:CC:DD:EE:FF", null, 21, 100)
        }
        assertThrows(IllegalArgumentException::class.java) {
            BleDiscoveryResults.merge(emptyList(), "AA:BB:CC:DD:EE:FF", null, -50, -1)
        }
    }
}

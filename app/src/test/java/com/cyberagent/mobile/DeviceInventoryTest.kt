package com.cyberagent.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DeviceInventoryTest {
    @Test
    fun mergesObservationsWithoutLosingFirstSeenOrUnobservedDevices() {
        val existing = listOf(
            InventoryDevice(
                ipAddress = "192.168.1.10",
                subnetCidr = "192.168.1.0/24",
                macAddress = "AA:BB:CC:DD:EE:FF",
                macLastSeenAt = 140,
                openPorts = listOf(80, 443),
                firstSeenAt = 100,
                lastSeenAt = 150
            ),
            InventoryDevice(
                ipAddress = "192.168.1.11",
                subnetCidr = "192.168.1.0/24",
                macAddress = null,
                macLastSeenAt = null,
                openPorts = listOf(22),
                firstSeenAt = 110,
                lastSeenAt = 120
            )
        )

        val merged = DeviceInventory.merge(
            existing = existing,
            subnetCidr = "192.168.1.0/24",
            observations = listOf(
                SubnetHostObservation("192.168.1.10", listOf(22, 80, 22)),
                SubnetHostObservation("192.168.1.12", listOf(443), "aa-bb-cc-dd-ee-12")
            ),
            observedAt = 200
        )

        assertEquals(3, merged.size)
        assertEquals(listOf(22, 80), merged[0].openPorts)
        assertEquals("AA:BB:CC:DD:EE:FF", merged[0].macAddress)
        assertEquals(140L, merged[0].macLastSeenAt)
        assertEquals(100, merged[0].firstSeenAt)
        assertEquals(200, merged[0].lastSeenAt)
        assertEquals("192.168.1.11", merged[1].ipAddress)
        assertEquals("AA:BB:CC:DD:EE:12", merged[2].macAddress)
        assertEquals(200L, merged[2].macLastSeenAt)
        assertEquals(200, merged[2].firstSeenAt)
    }

    @Test
    fun roundTripsInventoryRecordsIncludingMissingMacAddresses() {
        val devices = listOf(
            InventoryDevice(
                ipAddress = "10.0.0.2",
                subnetCidr = "10.0.0.0/24",
                macAddress = null,
                macLastSeenAt = null,
                openPorts = listOf(22, 443),
                firstSeenAt = 123,
                lastSeenAt = 456
            )
        )

        assertEquals(devices, DeviceInventory.decode(DeviceInventory.encode(devices)))
    }

    @Test
    fun rejectsInvalidObservedAddressAndPort() {
        assertThrows(IllegalArgumentException::class.java) {
            DeviceInventory.merge(
                emptyList(),
                "10.0.0.0/24",
                listOf(SubnetHostObservation("not-an-ip", listOf(443))),
                100
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeviceInventory.merge(
                emptyList(),
                "10.0.0.0/24",
                listOf(SubnetHostObservation("10.0.0.2", listOf(70000))),
                100
            )
        }
    }

    @Test
    fun rejectsUnsupportedInventorySchema() {
        assertThrows(IllegalArgumentException::class.java) {
            DeviceInventory.decode("""{"schemaVersion":2,"devices":[]}""")
        }
    }
}

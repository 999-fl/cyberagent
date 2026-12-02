package com.cyberagent.mobile

import java.util.Locale

internal data class BleDeviceObservation(
    val address: String,
    val name: String?,
    val rssi: Int,
    val firstSeenAt: Long,
    val lastSeenAt: Long
)

internal object BleDiscoveryResults {
    private val addressPattern = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")

    fun merge(
        existing: List<BleDeviceObservation>,
        address: String,
        name: String?,
        rssi: Int,
        observedAt: Long
    ): List<BleDeviceObservation> {
        require(rssi in -127..20) { "Invalid BLE RSSI value." }
        require(observedAt >= 0) { "Invalid BLE observation time." }

        val normalizedAddress = address.trim().toUpperCase(Locale.ROOT)
        require(addressPattern.matches(normalizedAddress)) { "Invalid BLE device address." }
        val normalizedName = name?.trim()?.take(128)?.ifBlank { null }
        val previous = existing.firstOrNull { it.address == normalizedAddress }
        val updated = BleDeviceObservation(
            address = normalizedAddress,
            name = normalizedName ?: previous?.name,
            rssi = rssi,
            firstSeenAt = previous?.firstSeenAt ?: observedAt,
            lastSeenAt = maxOf(previous?.lastSeenAt ?: observedAt, observedAt)
        )
        return (existing.filterNot { it.address == normalizedAddress } + updated)
            .sortedByDescending { it.lastSeenAt }
    }
}

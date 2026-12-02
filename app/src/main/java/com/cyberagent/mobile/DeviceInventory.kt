package com.cyberagent.mobile

import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject

internal data class SubnetHostObservation(
    val ipAddress: String,
    val openPorts: List<Int>,
    val macAddress: String? = null
)

internal data class InventoryDevice(
    val ipAddress: String,
    val subnetCidr: String,
    val macAddress: String?,
    val macLastSeenAt: Long?,
    val openPorts: List<Int>,
    val firstSeenAt: Long,
    val lastSeenAt: Long
)

internal object DeviceInventory {
    private const val SCHEMA_VERSION = 1
    private val macPattern = Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$")

    fun merge(
        existing: List<InventoryDevice>,
        subnetCidr: String,
        observations: List<SubnetHostObservation>,
        observedAt: Long
    ): List<InventoryDevice> {
        require(subnetCidr.isNotBlank()) { "Subnet CIDR is required." }
        require(observedAt >= 0) { "Observation time must not be negative." }

        val devices = existing.associateBy { it.ipAddress }.toMutableMap()
        observations.forEach { observation ->
            require(isIpv4Address(observation.ipAddress)) { "Invalid IPv4 address: ${observation.ipAddress}" }
            require(observation.openPorts.all { it in 1..65535 }) { "Invalid TCP port in observation." }
            val mac = observation.macAddress?.trim()?.toUpperCase(Locale.ROOT)?.replace('-', ':')
            require(mac == null || macPattern.matches(mac)) { "Invalid MAC address: ${observation.macAddress}" }

            val previous = devices[observation.ipAddress]
            devices[observation.ipAddress] = InventoryDevice(
                ipAddress = observation.ipAddress,
                subnetCidr = subnetCidr,
                macAddress = mac ?: previous?.macAddress,
                macLastSeenAt = if (mac != null) observedAt else previous?.macLastSeenAt,
                openPorts = observation.openPorts.distinct().sorted(),
                firstSeenAt = previous?.firstSeenAt ?: observedAt,
                lastSeenAt = observedAt
            )
        }
        return devices.values.sortedBy { it.ipAddress }
    }

    fun encode(devices: List<InventoryDevice>): String = JSONObject()
        .put("schemaVersion", SCHEMA_VERSION)
        .put("devices", JSONArray().apply {
            devices.forEach { device ->
                put(JSONObject()
                    .put("ipAddress", device.ipAddress)
                    .put("subnetCidr", device.subnetCidr)
                    .put("macAddress", device.macAddress ?: JSONObject.NULL)
                    .put("macLastSeenAt", device.macLastSeenAt ?: JSONObject.NULL)
                    .put("openPorts", JSONArray(device.openPorts))
                    .put("firstSeenAt", device.firstSeenAt)
                    .put("lastSeenAt", device.lastSeenAt))
            }
        })
        .toString()

    fun decode(encoded: String): List<InventoryDevice> {
        val root = JSONObject(encoded)
        require(root.getInt("schemaVersion") == SCHEMA_VERSION) { "Unsupported device inventory format." }
        val devices = root.getJSONArray("devices")
        return (0 until devices.length()).map { index ->
            val item = devices.getJSONObject(index)
            val macValue = item.opt("macAddress")
            val mac = when (macValue) {
                null, JSONObject.NULL -> null
                is String -> macValue
                else -> throw IllegalArgumentException("Invalid stored MAC address.")
            }
            val macSeenValue = item.opt("macLastSeenAt")
            val macLastSeenAt = when (macSeenValue) {
                null, JSONObject.NULL -> null
                is Number -> macSeenValue.toLong()
                else -> throw IllegalArgumentException("Invalid stored MAC observation time.")
            }
            val ports = item.getJSONArray("openPorts")
            val device = InventoryDevice(
                ipAddress = item.getString("ipAddress"),
                subnetCidr = item.getString("subnetCidr"),
                macAddress = mac,
                macLastSeenAt = macLastSeenAt,
                openPorts = (0 until ports.length()).map { ports.getInt(it) },
                firstSeenAt = item.getLong("firstSeenAt"),
                lastSeenAt = item.getLong("lastSeenAt")
            )
            require(isIpv4Address(device.ipAddress)) { "Invalid stored IPv4 address." }
            require(device.subnetCidr.isNotBlank()) { "Stored subnet CIDR is empty." }
            require(device.openPorts.all { it in 1..65535 }) { "Invalid stored TCP port." }
            require(device.macAddress == null || macPattern.matches(device.macAddress)) { "Invalid stored MAC address." }
            require((device.macAddress == null) == (device.macLastSeenAt == null)) {
                "MAC address and observation time must be stored together."
            }
            require(device.macLastSeenAt == null || device.macLastSeenAt in device.firstSeenAt..device.lastSeenAt) {
                "Invalid stored MAC observation time."
            }
            require(device.firstSeenAt >= 0 && device.lastSeenAt >= device.firstSeenAt) {
                "Invalid stored observation timestamps."
            }
            device
        }
    }

    private fun isIpv4Address(address: String): Boolean {
        val octets = address.split(".")
        return octets.size == 4 && octets.all { octet ->
            val value = octet.toIntOrNull()
            value != null && value in 0..255 && octet == value.toString()
        }
    }
}

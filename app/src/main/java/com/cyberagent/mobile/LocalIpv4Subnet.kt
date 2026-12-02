package com.cyberagent.mobile

internal data class LocalIpv4Subnet private constructor(
    val networkAddress: String,
    val prefixLength: Int,
    private val network: Long,
    private val broadcast: Long,
    private val localAddress: Long
) {
    val usableHostCount: Long
        get() = broadcast - network - 1

    fun discoveryHosts(maxHosts: Int = 254): List<String>? {
        val hostCount = usableHostCount
        if (hostCount < 1) return emptyList()
        if (hostCount > maxHosts) return null

        return (network + 1 until broadcast)
            .filter { it != localAddress }
            .map(::formatAddress)
    }

    companion object {
        fun from(address: ByteArray, prefixLength: Int): LocalIpv4Subnet? {
            if (address.size != 4 || prefixLength !in 0..32) return null

            val ip = address.fold(0L) { result, octet ->
                (result shl 8) or (octet.toLong() and 0xffL)
            }
            val mask = if (prefixLength == 0) 0L
                else (0xffffffffL shl (32 - prefixLength)) and 0xffffffffL
            val hostMask = mask.inv() and 0xffffffffL
            val network = ip and mask
            val broadcast = network or hostMask
            return LocalIpv4Subnet(
                networkAddress = formatAddress(network),
                prefixLength = prefixLength,
                network = network,
                broadcast = broadcast,
                localAddress = ip
            )
        }

        private fun formatAddress(address: Long): String =
            "${(address ushr 24) and 0xff}.${(address ushr 16) and 0xff}.${(address ushr 8) and 0xff}.${address and 0xff}"
    }
}

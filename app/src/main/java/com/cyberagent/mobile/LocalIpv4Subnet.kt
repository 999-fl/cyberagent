package com.cyberagent.mobile

internal data class LocalIpv4Subnet private constructor(
    val networkAddress: String,
    val prefixLength: Int,
    private val network: Long,
    private val broadcast: Long,
    private val localAddress: Long
) {
    fun discoveryHosts(maxHosts: Int = 254): List<String>? {
        val hostCount = broadcast - network - 1
        if (hostCount < 1) return emptyList()
        if (hostCount > maxHosts) return null

        return (network + 1 until broadcast)
            .filter { it != localAddress }
            .map(::formatAddress)
    }

    companion object {
        fun from(address: Int, netmask: Int): LocalIpv4Subnet? {
            val ip = Integer.reverseBytes(address).toLong() and 0xffffffffL
            val mask = Integer.reverseBytes(netmask).toLong() and 0xffffffffL
            val hostMask = mask.inv() and 0xffffffffL
            if ((hostMask and (hostMask + 1)) != 0L) return null

            val prefixLength = java.lang.Long.bitCount(mask)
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

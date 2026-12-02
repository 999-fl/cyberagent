package com.cyberagent.mobile

import android.content.Context

internal class DeviceInventoryStore(context: Context) {
    private val preferences = context.applicationContext
        .getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    fun load(): List<InventoryDevice> {
        val encoded = preferences.getString(DEVICES_KEY, null) ?: return emptyList()
        return DeviceInventory.decode(encoded)
    }

    fun recordScan(
        subnetCidr: String,
        observations: List<SubnetHostObservation>,
        observedAt: Long = System.currentTimeMillis()
    ) {
        val updated = DeviceInventory.merge(load(), subnetCidr, observations, observedAt)
        preferences.edit().putString(DEVICES_KEY, DeviceInventory.encode(updated)).apply()
    }

    fun clear() {
        preferences.edit().remove(DEVICES_KEY).apply()
    }

    private companion object {
        const val PREFERENCES = "cyberagent_inventory"
        const val DEVICES_KEY = "devices"
    }
}

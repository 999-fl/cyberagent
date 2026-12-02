package com.cyberagent.mobile

import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper

internal fun requiredBlePermissions(): Array<String> =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
            android.Manifest.permission.BLUETOOTH_SCAN,
            android.Manifest.permission.BLUETOOTH_CONNECT
        )
    } else {
        arrayOf(android.Manifest.permission.ACCESS_FINE_LOCATION)
    }

internal class BleDiscoveryController(context: Context) {
    private val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
    private val handler = Handler(Looper.getMainLooper())
    private var scanner: BluetoothLeScanner? = null
    private var scanCallback: ScanCallback? = null
    private var onComplete: (() -> Unit)? = null
    private var onFailure: ((String) -> Unit)? = null

    private val timeout = Runnable {
        val stopError = stop()
        val complete = onComplete
        val fail = onFailure
        clearCallbacks()
        if (stopError == null) complete?.invoke() else fail?.invoke(stopError)
    }

    fun start(
        onObservation: (String, String?, Int, Long) -> Unit,
        onFailure: (String) -> Unit,
        onComplete: () -> Unit
    ) {
        check(scanCallback == null) { "A BLE scan is already running." }
        val bluetoothAdapter = adapter ?: throw IllegalStateException("This device has no Bluetooth adapter.")
        if (!bluetoothAdapter.isEnabled) throw IllegalStateException("Turn on Bluetooth to scan for BLE devices.")
        val activeScanner = bluetoothAdapter.bluetoothLeScanner
            ?: throw IllegalStateException("BLE scanning is unavailable on this device.")

        this.onFailure = onFailure
        this.onComplete = onComplete
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                handler.post {
                    if (scanCallback !== this) return@post
                    try {
                        val deviceName = result.scanRecord?.deviceName ?: result.device.name
                        onObservation(
                            result.device.address,
                            deviceName,
                            result.rssi,
                            System.currentTimeMillis()
                        )
                    } catch (e: SecurityException) {
                        fail("BLE permission was revoked during scanning: ${e.message ?: "access denied"}")
                    } catch (e: IllegalArgumentException) {
                        fail("Invalid BLE scan result: ${e.message ?: "invalid advertisement"}")
                    } catch (e: IllegalStateException) {
                        fail("BLE result processing failed: ${e.message ?: e.javaClass.simpleName}")
                    }
                }
            }

            override fun onBatchScanResults(results: MutableList<ScanResult>) {
                results.forEach { onScanResult(0, it) }
            }

            override fun onScanFailed(errorCode: Int) {
                handler.post { fail("BLE scan failed (error $errorCode).") }
            }
        }
        scanner = activeScanner
        scanCallback = callback
        try {
            activeScanner.startScan(
                null,
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build(),
                callback
            )
            handler.postDelayed(timeout, MAX_SCAN_DURATION_MS)
        } catch (e: SecurityException) {
            scanner = null
            scanCallback = null
            clearCallbacks()
            throw e
        } catch (e: IllegalArgumentException) {
            scanner = null
            scanCallback = null
            clearCallbacks()
            throw e
        }
    }

    fun stop(): String? {
        handler.removeCallbacks(timeout)
        val activeScanner = scanner
        val activeCallback = scanCallback
        scanner = null
        scanCallback = null
        if (activeScanner == null || activeCallback == null) return null
        return try {
            activeScanner.stopScan(activeCallback)
            null
        } catch (e: SecurityException) {
            "Could not stop BLE scanning because permission was revoked: ${e.message ?: "access denied"}"
        }
    }

    private fun fail(message: String) {
        val stopError = stop()
        val failure = onFailure
        clearCallbacks()
        failure?.invoke(if (stopError == null) message else "$message $stopError")
    }

    private fun clearCallbacks() {
        onComplete = null
        onFailure = null
    }

    companion object {
        const val MAX_SCAN_DURATION_MS = 10_000L
    }
}

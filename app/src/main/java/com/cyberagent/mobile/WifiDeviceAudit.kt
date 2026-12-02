package com.cyberagent.mobile

import android.content.Context
import android.net.wifi.WifiManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.HttpURLConnection
import java.util.concurrent.TimeUnit

data class WifiHost(
    val ip: String,
    val name: String,
    val mac: String,
    val openPorts: List<Int>,
    val fingerprint: String,
    val cameraLikely: Boolean,
    val notes: String,
    val deviceType: String = "Unknown",
    val services: List<String> = emptyList()
)

object WifiDeviceAudit {
    private val ports = listOf(21, 22, 23, 53, 80, 81, 135, 139, 443, 445, 515, 554, 631, 1900, 2869, 3389, 5000, 5001, 5357, 5431, 5900, 7000, 7001, 8000, 8008, 8009, 8080, 8081, 8443, 8554, 8888, 8899, 9000, 9100, 32400, 32469, 3689, 50000, 50001, 37777)

    suspend fun discover(context: Context): List<WifiHost> = withContext(Dispatchers.IO) {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: error("Wi-Fi service unavailable")
        @Suppress("DEPRECATION")
        val info = wifi.connectionInfo ?: error("Wi-Fi connection information unavailable")
        val ip = info.ipAddress
        if (ip == 0) error("No Wi-Fi IPv4 address. Connect to the target Wi-Fi network first.")
        val local = intToIp(ip)
        val dhcp = wifi.dhcpInfo
        val mask = if (dhcp.netmask != 0) dhcp.netmask else 0x00FFFFFF
        val network = ip and mask
        val broadcast = network or mask.inv()
        val count = (broadcast.toLong() - network.toLong() - 1).coerceAtLeast(0)
        if (count > 1022) error("Subnet is larger than /22. Narrow the network before scanning.")
        val arp = readArpTable()
        coroutineScope {
            val semaphore = Semaphore(32)
            (1L until count).map { offset -> intToIp((network.toLong() + offset).toInt()) }
                .filter { it != local }
                .map { hostIp ->
                    async(Dispatchers.IO) {
                        semaphore.withPermit { inspectHost(hostIp, arp[hostIp]) }
                    }
                }.awaitAll().filter { it.openPorts.isNotEmpty() || it.name != it.ip }
        }
    }

    suspend fun assess(host: WifiHost): String = withContext(Dispatchers.IO) {
        val out = StringBuilder("CAMERA / NETWORK EXPOSURE CHECK: ${host.ip}\n")
        out.append("Device identity: ${host.name}\n")
        out.append("MAC: ${host.mac.ifBlank { "not exposed by Android" }}\n")
        out.append("Fingerprint: ${host.fingerprint}\n")
        out.append("Reachable ports: ${host.openPorts.joinToString().ifBlank { "none" }}\n")
        out.append("Camera likelihood: ${if (host.cameraLikely) "CAMERA-LIKE DEVICE" else "NOT IDENTIFIED AS A CAMERA"}\n")
        out.append("SERVICE EXPOSURE REVIEW:\\n")
        val riskChecks = listOf(
            23 to "Telnet exposed: legacy cleartext remote administration; disable if not required.",
            21 to "FTP exposed: legacy file transfer may be unencrypted; prefer SFTP/FTPS.",
            445 to "SMB exposed: verify sharing permissions, patch level and firewall scope.",
            139 to "NetBIOS exposed: review legacy Windows file-sharing exposure.",
            3389 to "RDP exposed: restrict to trusted management hosts and require strong authentication.",
            5900 to "VNC exposed: verify encryption and authentication; restrict network access.",
            80 to "HTTP management interface: credentials/session data may lack transport encryption.",
            1900 to "UPnP/SSDP service indicator: review whether UPnP is needed and disable WAN exposure.",
            22 to "SSH exposed: verify key-based authentication and restrict source addresses.",
            631 to "IPP printing exposed: review printer access controls and firmware.",
            9100 to "Raw printer port exposed: restrict printing to trusted clients."
        )
        var anyRisk = false
        for ((port, message) in riskChecks) if (host.openPorts.contains(port)) {
            out.append("REVIEW: $message\\n")
            anyRisk = true
        }
        if (!anyRisk) out.append("No common high-risk service port identified by this limited scan.\\n")
        out.append("These are exposure indicators, not confirmed vulnerabilities. Service reachability alone does not prove exploitability.\\n")
        if (host.cameraLikely) {
            out.append("RTSP service: ")
            val rtspPort = host.openPorts.firstOrNull { it == 554 || it == 8554 }
            if (rtspPort != null) out.append(rtspOptions(host.ip, rtspPort)).append("\n")
            else out.append("no standard RTSP port confirmed\n")
            val web = host.openPorts.firstOrNull { it == 80 || it == 443 || it == 8080 || it == 8443 || it == 8000 }
            if (web != null) {
                val scheme = if (web == 443 || web == 8443) "https" else "http"
                val base = "$scheme://${host.ip}:$web"
                out.append("Web interface: ").append(inspectWeb("$base/")).append("\n")
                out.append(cameraInfoEndpointChecks(base)).append("\n")
            }
        }
        out.append("Assessment limits: port reachability and an RTSP OPTIONS response do not prove video access or a vulnerability. No credentials were guessed, no stream was opened, and no camera controls or configuration were changed.\n")
        out.toString()
    }

    private suspend fun inspectHost(ip: String, mac: String?): WifiHost {
        val open = ports.map { port ->
            asyncPort(ip, port)
        }.filterNotNull()
        if (open.isEmpty()) return WifiHost(ip, ip, mac.orEmpty(), emptyList(), "", false, "")
        val reverse = try {
            withContext(Dispatchers.IO) { InetAddress.getByName(ip).canonicalHostName }
                .takeIf { it.isNotBlank() && it != ip } ?: ""
        } catch (_: Exception) { "" }
        val webPort = open.firstOrNull { it == 80 || it == 443 || it == 8080 || it == 8443 || it == 8000 }
        val webInfo = if (webPort != null) {
            val scheme = if (webPort == 443 || webPort == 8443) "https" else "http"
            inspectWeb("$scheme://$ip:$webPort/")
        } else ""
        val combined = webInfo.lowercase()
        val camera = open.any { it == 554 || it == 8000 || it == 8554 || it == 8899 || it == 37777 } ||
            listOf("hikvision", "dahua", "axis", "ip camera", "network camera", "onvif", "reolink", "amcrest").any { combined.contains(it) }
        val vendor = when {
            combined.contains("hikvision") || open.contains(8000) -> "Possible Hikvision / camera service"
            combined.contains("dahua") || open.contains(37777) -> "Possible Dahua / camera service"
            combined.contains("axis") -> "Possible Axis camera"
            combined.contains("reolink") -> "Possible Reolink camera"
            open.contains(554) || open.contains(8554) -> "RTSP-capable device"
            open.contains(8899) -> "Possible ONVIF / camera service"
            else -> ""
        }
        val type = classifyDevice(combined, open)
        val serviceNames = identifyServices(open)
        val name = reverse.ifBlank { vendor.ifBlank { type } }.ifBlank { ip }
        WifiHost(ip, name, mac.orEmpty(), open, webInfo.take(700), camera, vendor, type, serviceNames)
    }

    private suspend fun asyncPort(ip: String, port: Int): Int? = withContext(Dispatchers.IO) {
        try {
            Socket().use { it.connect(InetSocketAddress(ip, port), 260) }
            port
        } catch (_: Exception) { null }
    }

    private fun inspectWeb(url: String): String {
        return try {
            val c = URL(url).openConnection() as HttpURLConnection
            c.connectTimeout = 1800
            c.readTimeout = 1800
            c.instanceFollowRedirects = false
            c.requestMethod = "GET"
            c.setRequestProperty("User-Agent", "CyberAgent-WiFi-Inventory/1.0")
            val status = c.responseCode
            val server = c.getHeaderField("Server").orEmpty()
            val auth = c.getHeaderField("WWW-Authenticate").orEmpty()
            val body = try {
                val stream = if (status >= 400) c.errorStream else c.inputStream
                stream?.bufferedReader()?.use { it.readText().take(12000) }.orEmpty()
            } catch (_: Exception) { "" }
            val title = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                .find(body)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.take(100)
                .orEmpty()
            c.disconnect()
            "HTTP $status; Server=${server.ifBlank { "not disclosed" }}; Title=${title.ifBlank { "not disclosed" }}; Auth challenge=${if (auth.isBlank()) "not observed" else auth.take(100)}"
        } catch (e: Exception) { "HTTP check inconclusive: ${e.javaClass.simpleName}" }
    }

    private fun cameraInfoEndpointChecks(base: String): String {
        val paths = listOf(
            "/ISAPI/System/deviceInfo" to "Hikvision device information",
            "/cgi-bin/magicBox.cgi?action=getSystemInfo" to "Dahua device information",
            "/onvif/device_service" to "ONVIF service"
        )
        val out = StringBuilder("Read-only camera endpoint checks:\\n")
        for ((path, label) in paths) {
            try {
                val c = URL(base + path).openConnection() as HttpURLConnection
                c.connectTimeout = 1800
                c.readTimeout = 1800
                c.instanceFollowRedirects = false
                c.requestMethod = "GET"
                c.setRequestProperty("User-Agent", "CyberAgent-Camera-Audit/1.0")
                val status = c.responseCode
                val auth = c.getHeaderField("WWW-Authenticate").orEmpty()
                val contentType = c.contentType.orEmpty()
                val body = try {
                    val stream = if (status >= 400) c.errorStream else c.inputStream
                    stream?.bufferedReader()?.use { it.readText().take(6000) }.orEmpty()
                } catch (_: Exception) { "" }
                val lower = body.lowercase()
                val deviceData = lower.contains("deviceinfo") || lower.contains("devicename") ||
                    lower.contains("serialnumber") || lower.contains("manufacturer") ||
                    lower.contains("modelname") || lower.contains("systeminfo")
                val verdict = when {
                    status == 200 && auth.isBlank() && deviceData -> "POTENTIAL UNAUTHENTICATED DEVICE-INFO EXPOSURE"
                    status == 401 || status == 403 || auth.isNotBlank() -> "AUTHENTICATION / ACCESS CONTROL PRESENT"
                    status == 404 -> "NOT EXPOSED AT THIS PATH"
                    status == 200 -> "HTTP 200; sensitive device data not confirmed"
                    else -> "HTTP $status; inconclusive"
                }
                out.append("$label | $path | $verdict | content-type=${contentType.ifBlank { "unknown" }}\\n")
                c.disconnect()
            } catch (e: Exception) {
                out.append("$label | $path | INCONCLUSIVE (${e.javaClass.simpleName})\\n")
            }
        }
        return out.toString()
    }

    private fun rtspOptions(ip: String, port: Int): String {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), 1800)
                socket.soTimeout = 1800
                socket.getOutputStream().write("OPTIONS rtsp://$ip:$port/ RTSP/1.0\\r\\nCSeq: 1\\r\\n\\r\\n".toByteArray())
                val response = socket.getInputStream().bufferedReader().readLine().orEmpty()
                if (response.startsWith("RTSP/")) "RTSP service responded: $response" else "port open; RTSP response not confirmed"
            }
        } catch (e: Exception) { "RTSP check inconclusive: ${e.javaClass.simpleName}" }
    }

    private fun readArpTable(): Map<String, String> = try {
        java.io.File("/proc/net/arp").readLines().drop(1).mapNotNull { line ->
            val f = line.trim().split(Regex("\\s+"))
            if (f.size >= 4 && f[3] != "00:00:00:00:00:00") f[0] to f[3] else null
        }.toMap()
    } catch (_: Exception) { emptyMap() }

    private fun classifyDevice(info: String, open: List<Int>): String = when {
        listOf("roku", "samsung tv", "lg webos", "bravia", "sony tv", "android tv", "google tv", "fire tv", "tizen", "webos").any { info.contains(it) } || open.any { it == 8008 || it == 8009 } -> "Smart TV / streaming device"
        listOf("synology", "qnap", "truenas", "freenas", "nas").any { info.contains(it) } || open.any { it == 5000 || it == 5001 || it == 32400 } -> "NAS / media server"
        open.any { it == 445 || it == 139 || it == 3389 || it == 135 } || info.contains("windows") -> "Windows PC / file-sharing host"
        open.any { it == 22 || it == 5900 } || info.contains("linux") -> "Linux / remote-admin host"
        open.any { it == 53 || it == 1900 || it == 2869 } -> "Router / network infrastructure candidate"
        open.any { it == 9100 || it == 631 || it == 515 } -> "Network printer"
        open.any { it == 554 || it == 8554 || it == 8899 || it == 37777 } -> "IP camera / NVR candidate"
        open.any { it == 80 || it == 443 || it == 8080 } -> "Web-managed device"
        else -> "Unknown network device"
    }

    private fun identifyServices(open: List<Int>): List<String> = buildList {
        val map = mapOf(21 to "FTP", 22 to "SSH", 23 to "Telnet", 53 to "DNS", 80 to "HTTP", 135 to "MS RPC", 139 to "NetBIOS", 443 to "HTTPS", 445 to "SMB", 554 to "RTSP", 631 to "IPP printing", 1900 to "UPnP/SSDP", 2869 to "UPnP device service", 3389 to "RDP", 5000 to "NAS/web service", 5001 to "NAS HTTPS", 5357 to "WSD", 5900 to "VNC", 8008 to "Cast / smart display", 8009 to "Google Cast", 8080 to "HTTP alternate", 8443 to "HTTPS alternate", 8554 to "RTSP alternate", 8899 to "ONVIF candidate", 9100 to "JetDirect printing", 32400 to "Plex Media Server", 32469 to "Plex DLNA", 3689 to "DAAP media sharing", 37777 to "Dahua service candidate")
        open.forEach { port -> map[port]?.let { add("$it ($port)") } }
    }

    private fun guessName(info: String, open: List<Int>): String = when {
        listOf("printer", "ipp", "hp laser", "epson").any { info.contains(it) } || open.contains(631) -> "Possible printer"
        info.contains("android") -> "Android device"
        info.contains("windows") -> "Windows device"
        open.contains(554) || open.contains(8554) -> "RTSP device"
        else -> "Unknown network device"
    }

    private fun intToIp(value: Int): String =
        "${value and 255}.${value ushr 8 and 255}.${value ushr 16 and 255}.${value ushr 24 and 255}"
}

@Composable
fun WifiDeviceAuditPanel(
    context: Context,
    busy: Boolean,
    setBusy: (Boolean) -> Unit,
    appendEvidence: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var hosts by remember { mutableStateOf(emptyList<WifiHost>()) }
    var output by remember { mutableStateOf("No device inventory run yet.") }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Card {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("WI-FI DEVICE INVENTORY", style = MaterialTheme.typography.titleMedium)
                Text("Discover devices on the connected Wi-Fi subnet. Names are inferred from reverse DNS, MAC neighbour entries, HTTP titles/headers and common service ports; inferred labels are not guaranteed identities.", style = MaterialTheme.typography.bodySmall)
                Button(enabled = !busy, onClick = {
                    setBusy(true)
                    scope.launch {
                        try {
                            hosts = WifiDeviceAudit.discover(context)
                            output = buildString {
                                append("WI-FI DEVICE INVENTORY\\n")
                                if (hosts.isEmpty()) append("No responsive devices found on the scanned ports. Android may restrict subnet visibility.\\n")
                                hosts.forEach { h ->
                                    append("${h.ip} | ${h.name} | ${h.deviceType} | MAC ${h.mac.ifBlank { "unknown" }} | services ${h.services.joinToString()} | ports ${h.openPorts.joinToString()}\\n")
                                }
                            }
                            appendEvidence(output)
                        } catch (e: Exception) {
                            output = "Discovery failed: ${e.message}"
                            appendEvidence(output)
                        } finally { setBusy(false) }
                    }
                }, modifier = Modifier.fillMaxWidth()) { Text("Discover Wi-Fi devices") }
                Text(output, style = MaterialTheme.typography.bodySmall)
            }
        }
        if (hosts.any { it.cameraLikely }) {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("CAMERA / IOT EXPOSURE REVIEW", style = MaterialTheme.typography.titleMedium)
                    Text("Select a detected camera-like device to check service exposure and whether an authentication challenge is presented. This does not access video streams.", style = MaterialTheme.typography.bodySmall)
                    hosts.filter { it.cameraLikely }.forEach { host ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("${host.name} — ${host.ip}", style = MaterialTheme.typography.titleSmall)
                            Text("Ports: ${host.openPorts.joinToString()}", style = MaterialTheme.typography.bodySmall)
                            OutlinedButton(enabled = !busy, onClick = {
                                setBusy(true)
                                scope.launch {
                                    try {
                                        val result = WifiDeviceAudit.assess(host)
                                        output = result
                                        appendEvidence(result)
                                    } catch (e: Exception) {
                                        output = "Camera assessment failed: ${e.message}"
                                        appendEvidence(output)
                                    } finally { setBusy(false) }
                                }
                            }, modifier = Modifier.fillMaxWidth()) { Text("Check exposure at ${host.ip}") }
                        }
                    }
                }
            }
        }
    }
}

package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/** Non-destructive exposure assessment for CVE-2026-125812. */
object WpRocketCve2026125812 {
 suspend fun run(target:String):String=withContext(Dispatchers.IO) {
  val base=try {
   val raw=if(target.startsWith("http://")||target.startsWith("https://")) target else "https://$target"
   val parsed=URL(raw)
   require(parsed.protocol=="http"||parsed.protocol=="https")
   URL(parsed.protocol,parsed.host,parsed.port,"/").toString().trimEnd('/')
  } catch(e:Exception) { return@withContext "Invalid target URL." }
  val report=StringBuilder("CVE-2026-125812 // WP ROCKET ASSESSMENT\nTarget: $base\nAffected: WP Rocket versions before 3.24.2\n")
  var version:String?=null
  val paths=listOf("/wp-content/plugins/wp-rocket/readme.txt","/")
  for(path in paths) {
   var connection:HttpURLConnection?=null
   try {
    connection=URL(base+path).openConnection() as HttpURLConnection
    connection.requestMethod="GET"
    connection.connectTimeout=6000
    connection.readTimeout=6000
    connection.instanceFollowRedirects=false
    connection.setRequestProperty("User-Agent","CyberAgent-CVE-Assessment/1.0")
    val status=connection.responseCode
    val stream=if(status>=400) connection.errorStream else connection.inputStream
    val body=try { stream?.bufferedReader()?.use { it.readText().take(24000) }.orEmpty() } catch(_:Exception) { "" }
    report.append("\nGET $path -> HTTP $status\n")
    if(path.endsWith("readme.txt")&&status in 200..299) {
     val match=Regex("(?im)^Stable tag:\\s*([0-9]+(?:\\.[0-9]+){1,3})").find(body)
     version=match?.groupValues?.get(1)
    }
    if(path=="/") {
     val mentions=Regex("(?i)wp-rocket(?:/|[-.]|\\s)").containsMatchIn(body)
     report.append("Homepage WP Rocket asset/content indicator: $mentions\n")
    }
   } catch(e:Exception) {
    report.append("Request error: \${e.javaClass.simpleName}\n")
   } finally { connection?.disconnect() }
  }
  if(version!=null) {
   report.append("\nDetected WP Rocket readme version: $version\n")
   val parts=version!!.split(".").map { it.toIntOrNull() ?: 0 }
   val fixed=listOf(3,24,2)
   val cmp=(0 until maxOf(parts.size,fixed.size)).firstNotNullOfOrNull { i ->
    val a=parts.getOrElse(i){0}; val b=fixed.getOrElse(i){0}
    if(a==b) null else a.compareTo(b)
   } ?: 0
   report.append(if(cmp<0) "VERSION INDICATOR: affected version range (< 3.24.2)\n" else "VERSION INDICATOR: fixed version range (>= 3.24.2)\n")
  } else {
   report.append("\nVERSION: INCONCLUSIVE — plugin readme unavailable or version not disclosed. A 403/404 does not prove the plugin is absent.\n")
  }
  report.append("\nPREREQUISITES: Public responses cannot confirm whether LazyLoad for CSS background images or Self-host Google Fonts is enabled. Review those settings through the authorised WordPress admin or host configuration.\n")
  report.append("VERDICT: ").append(if(version==null) "INCONCLUSIVE" else {
   val p=version!!.split(".").map { it.toIntOrNull() ?: 0 }
   val f=listOf(3,24,2)
   val older=(0 until maxOf(p.size,f.size)).firstNotNullOfOrNull { i -> val a=p.getOrElse(i){0};val b=f.getOrElse(i){0};if(a==b)null else a<b } ?: false
   if(older) "AFFECTED VERSION INDICATOR — confirm feature prerequisites" else "NO AFFECTED VERSION INDICATOR"
  }).append("\n")
  report.append("No exploit payloads or code execution were performed.").toString()
 }
}

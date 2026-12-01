package com.cyberagent.mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
/** User-defined, bounded HTTP marker check. */
object CustomCveProbe {
 suspend fun run(target:String,path:String,marker:String,headerName:String,headerValue:String):String = withContext(Dispatchers.IO) {
  if(target.isBlank()) return@withContext "Probe not run: target is empty."
  if(path.isBlank() || !path.startsWith("/") || path.startsWith("//") || path.contains("://") || path.contains(Regex("[\\r\\n]")))
   return@withContext "Probe not run: path must be a safe relative path beginning with /."
  val base=try { val raw=if(target.startsWith("http://")||target.startsWith("https://")) target else "https://$target"; URL(raw).let { URL(it.protocol,it.host,it.port.takeIf{p->p!=-1}?:-1,"/").toString().trimEnd('/') } } catch(e:Exception) { return@withContext "Probe not run: invalid target." }
  if(headerName.contains(Regex("[\\r\\n:]"))||headerValue.contains(Regex("[\\r\\n]"))) return@withContext "Probe not run: invalid header."
  var c:HttpURLConnection?=null
  try {
   c=URL(base+path).openConnection() as HttpURLConnection
   c.connectTimeout=5000;c.readTimeout=5000;c.instanceFollowRedirects=false;c.requestMethod="GET";c.setRequestProperty("User-Agent","CyberAgent-CustomProbe/1.0")
   if(headerName.isNotBlank()) c.setRequestProperty(headerName,headerValue)
   val status=c.responseCode;val headers=c.headerFields.filterKeys{it!=null}.entries.joinToString("\n"){ "${it.key}: ${it.value.joinToString()}" }
   val body=try { val stream=if(status>=400)c.errorStream else c.inputStream;stream?.bufferedReader()?.use{it.readText().take(64000)}?: "" }catch(_:Exception){""}
   val found=marker.isNotBlank()&&body.contains(marker,true)
   "CUSTOM CVE VALIDATION PROBE\nTarget: $base\nPath: $path\nHTTP status: $status\nMarker configured: ${marker.isNotBlank()}\nMarker matched: $found\nVerdict: ${if(found) "MATCHED RESPONSE MARKER (review; not proof of exploitability)" else "NO MATCH / INCONCLUSIVE"}\nResponse headers:\n$headers\nResponse excerpt:\n${body.take(3000)}\nMethod: single GET; redirects not followed; no exploit payload or state-changing request executed."
  }catch(e:Exception){"Custom probe inconclusive: ${e.javaClass.simpleName}: ${e.message}"}finally{c?.disconnect()}
 }
}

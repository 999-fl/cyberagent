package com.cyberagent.mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Declarative read-only CVE verification modules. */
object CustomCveModuleEngine {
 suspend fun run(target:String,title:String,definition:String):String=withContext(Dispatchers.IO) {
  val checks=try {
   val a=JSONObject(definition).getJSONArray("checks")
   require(a.length() in 1..20)
   (0 until a.length()).map { i ->
    val o=a.getJSONObject(i); val path=o.getString("path")
    require(path.startsWith("/")&&!path.startsWith("//")&&!path.contains("://")&&!path.contains(Regex("[\\r\\n]")))
    val h=o.optString("header"); val hv=o.optString("headerValue")
    require(!h.contains(Regex("[\\r\\n:]"))&&!hv.contains(Regex("[\\r\\n]")))
    Triple(o,h,hv)
   }
  }catch(e:Exception){return@withContext "Module definition error: ${e.message}"}
  val base=try { val raw=if(target.startsWith("http://")||target.startsWith("https://"))target else "https://$target";URL(raw).let{URL(it.protocol,it.host,it.port.takeIf{p->p!=-1}?:-1,"/").toString().trimEnd('/')} }catch(e:Exception){return@withContext "Invalid target URL."}
  val report=StringBuilder("CUSTOM MODULE: $title\nTarget: $base\nChecks: ${checks.size}\n")
  checks.forEachIndexed { n,t ->
   val o=t.first;var c:HttpURLConnection?=null
   try {
    c=URL(base+o.getString("path")).openConnection() as HttpURLConnection;c.connectTimeout=5000;c.readTimeout=5000;c.instanceFollowRedirects=false;c.requestMethod="GET";c.setRequestProperty("User-Agent","CyberAgent-CustomModule/1.0")
    if(t.second.isNotBlank())c.setRequestProperty(t.second,t.third)
    val status=c.responseCode;val stream=if(status>=400)c.errorStream else c.inputStream
    val body=try{stream?.bufferedReader()?.use{it.readText().take(32000)}?: ""}catch(_:Exception){""}
    val marker=o.optString("marker");val match=marker.isNotBlank()&&body.contains(marker,true);val expected=o.optInt("expectedStatus",-1)
    val statusOk=expected<0||status==expected\n    val markerOk=marker.isBlank()||match\n    val configured=marker.isNotBlank()||expected>=0\n    val verdict=if(statusOk&&markerOk&&configured) "MATCH: configured response conditions satisfied (manual validation required)" else if(!statusOk||!markerOk) "NOT MATCHED: configured conditions failed" else "INCONCLUSIVE: no response condition configured"\n    report.append("\\nCheck ${n+1}: ${o.getString("path")}\\nHTTP: $status\\nExpected status: ${if(expected<0)"any" else expected} (match: $statusOk)\\nMarker: ${if(marker.isBlank())"not configured" else if(match)"matched" else "not matched"}\\nExcerpt: ${body.take(1000)}\\nVerdict: $verdict\\n")
   }catch(e:Exception){report.append("\nCheck ${n+1} error: ${e.javaClass.simpleName}: ${e.message}\n")}finally{c?.disconnect()}
  }
  report.append("\nGET-only, redirects disabled. A matched condition is not proof of exploitability.");report.toString()
 }
}
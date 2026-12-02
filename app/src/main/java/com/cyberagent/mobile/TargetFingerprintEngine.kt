package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import java.util.concurrent.TimeUnit

/** Lightweight technology fingerprinting from publicly observable HTTP responses. */
object TargetFingerprintEngine {
 private val client=OkHttpClient.Builder().connectTimeout(5,TimeUnit.SECONDS).readTimeout(5,TimeUnit.SECONDS).followRedirects(false).build()
 suspend fun run(target:String):String=withContext(Dispatchers.IO) {
  val raw=target.trim().let { if(it.startsWith("http://")||it.startsWith("https://")) it else "https://$it" }
  val url=try { raw.toHttpUrl() } catch(e:Exception){return@withContext "Invalid URL/hostname."}
  val base=url.newBuilder().encodedPath("/").query(null).fragment(null).build()
  val paths=listOf("/","/robots.txt","/readme.html","/wp-json/")
  val out=StringBuilder("TARGET FINGERPRINT\nBase: $base\n")
  val signals=linkedSetOf<String>()
  for(path in paths) {
   try {
    val req=Request.Builder().url(base.newBuilder().encodedPath(path).build()).header("User-Agent","CyberAgent-Fingerprint/1.0").build()
    client.newCall(req).execute().use { r ->
     val body=r.body?.string().orEmpty().take(12000)
     out.append("\n[$path] HTTP ${r.code}\n")
     val server=r.header("Server");val powered=r.header("X-Powered-By")
     if(!server.isNullOrBlank()){out.append("Server: $server\n");signals.add("Server header: $server")}
     if(!powered.isNullOrBlank()){out.append("X-Powered-By: $powered\n");signals.add("Technology: $powered")}
     val headers=r.headers
     if(headers["X-Generator"]!=null)signals.add("Generator: ${headers["X-Generator"]}")
     if(body.contains("WordPress",true)||path=="/wp-json/"&&r.code==200)signals.add("WordPress indicator")
     Regex("(?i)content=.{0,20}generator.{0,20}wordpress[^>]*").find(body)?.value?.let{signals.add("Generator tag: $it")}
     Regex("(?i)Drupal\\s*[0-9.]+").find(body)?.value?.let{signals.add(it)}
     Regex("(?i)Joomla!?\\s*[0-9.]+").find(body)?.value?.let{signals.add(it)}
     Regex("(?i)nginx/[0-9.]+|Apache/[0-9.]+|PHP/[0-9.]+|ASP\\.NET").findAll(body).forEach{signals.add(it.value)}
     out.append("Content-Type: ${r.header("Content-Type") ?: "unknown"}\n")
    }
   }catch(e:Exception){out.append("Request error: ${e.javaClass.simpleName}\n")}
  }
  out.append("\nSIGNALS\n");if(signals.isEmpty())out.append("No clear technology/version signals found.\n") else signals.forEach{out.append("- $it\n")}
  out.append("\nFingerprinting is heuristic: headers and exposed files may be masked, changed or misleading. No vulnerability verdict is inferred.").toString()
 }
}

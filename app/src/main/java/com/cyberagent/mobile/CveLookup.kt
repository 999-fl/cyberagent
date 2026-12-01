package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

object CveLookup {
 private val client=OkHttpClient.Builder().connectTimeout(12,TimeUnit.SECONDS).readTimeout(20,TimeUnit.SECONDS).build()
 suspend fun lookup(raw:String):String=withContext(Dispatchers.IO) {
  val id=raw.trim().uppercase()
  if(!Regex("CVE-\\d{4}-\\d{4,}").matches(id)) return@withContext "Invalid CVE identifier."
  try {
   val req=Request.Builder().url("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$id").header("User-Agent","CyberAgent Android Security Assessment").build()
   client.newCall(req).execute().use { response ->
    val body=response.body?.string().orEmpty()
    if(!response.isSuccessful) return@withContext "NVD lookup HTTP ${response.code}: ${body.take(500)}"
    val root=JSONObject(body); val items=root.optJSONArray("vulnerabilities")
    if(items==null||items.length()==0) return@withContext "NVD returned no record for $id."
    val cve=items.getJSONObject(0).getJSONObject("cve")
    val descs=cve.optJSONArray("descriptions"); var description=""
    if(descs!=null) for(i in 0 until descs.length()) { val d=descs.getJSONObject(i); if(d.optString("lang")=="en") {description=d.optString("value");break} }
    val metrics=cve.optJSONObject("metrics"); var score="Not supplied"
    if(metrics!=null) {
      val keys=listOf("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2")
      for(k in keys) { val a=metrics.optJSONArray(k); if(a!=null&&a.length()>0) { val m=a.getJSONObject(0).optJSONObject("cvssData"); if(m!=null) {score=m.optString("baseScore","Not supplied")+" / "+m.optString("baseSeverity","");break} } }
    }
    val refs=cve.optJSONArray("references"); val urls=mutableListOf<String>()
    if(refs!=null) for(i in 0 until refs.length()) { val u=refs.getJSONObject(i).optString("url"); if(u.isNotBlank()&&urls.size<8) urls.add(u) }
    buildString {
      appendLine("NVD ADVISORY LOOKUP: $id");appendLine("CVSS: $score");appendLine("Description: ${description.ifBlank{"No English description"}}")
      appendLine("References:"); urls.forEach{appendLine("- $it")}
      appendLine("Source: NIST National Vulnerability Database API")
      appendLine("Advisory data is enrichment only; confirm product, version, configuration and exposure before classifying a target as vulnerable.")
    }
   }
  } catch(e:Exception) { "NVD lookup error: ${e.message ?: e.javaClass.simpleName}" }
 }
}

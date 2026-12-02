package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

data class CveCandidate(
 val id:String,
 val description:String,
 val score:Double,
 val severity:String,
 val published:String,
 val matchReason:String
)

object CveCorrelationEngine {
 private val client=OkHttpClient.Builder().connectTimeout(12,TimeUnit.SECONDS).readTimeout(20,TimeUnit.SECONDS).build()

 suspend fun discover(fingerprint:String,summary:String):List<CveCandidate> = withContext(Dispatchers.IO) {
  val combined=(fingerprint+"\n"+summary).take(12000)
  val terms=linkedSetOf<String>()
  val rules=listOf(
   Regex("(?i)WP Rocket|wp-rocket") to "WP Rocket",
   Regex("(?i)WordPress|wp-json|wp-content") to "WordPress",
   Regex("(?i)Drupal") to "Drupal",
   Regex("(?i)Joomla") to "Joomla",
   Regex("(?i)Apache") to "Apache HTTP Server",
   Regex("(?i)nginx") to "nginx",
   Regex("(?i)OpenSSL") to "OpenSSL",
   Regex("(?i)PHP") to "PHP"
  )
  rules.forEach { (pattern,term) -> if(pattern.containsMatchIn(combined)) terms.add(term) }
  if(terms.isEmpty()) return@withContext emptyList()
  val candidates=linkedMapOf<String,CveCandidate>()
  for(term in terms.take(5)) {
   try {
    val encoded=URLEncoder.encode(term,"UTF-8")
    val url="https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$encoded&resultsPerPage=30"
    val request=Request.Builder().url(url).header("User-Agent","CyberAgent-CVE-Correlation/1.0").build()
    client.newCall(request).execute().use { response ->
     if(!response.isSuccessful) return@use
     val rows=JSONObject(response.body?.string().orEmpty()).optJSONArray("vulnerabilities") ?: return@use
     for(i in 0 until rows.length()) {
      val cve=rows.getJSONObject(i).getJSONObject("cve")
      val id=cve.optString("id")
      if(!id.startsWith("CVE-")) continue
      val descriptions=cve.optJSONArray("descriptions")
      var description=""
      if(descriptions!=null) for(j in 0 until descriptions.length()) {
       val d=descriptions.getJSONObject(j)
       if(d.optString("lang")=="en") { description=d.optString("value");break }
      }
      if(description.isBlank()) continue
      val metrics=cve.optJSONObject("metrics")
      var score=0.0
      var severity="UNKNOWN"
      if(metrics!=null) for(key in listOf("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2")) {
       val arr=metrics.optJSONArray(key)
       if(arr!=null&&arr.length()>0) {
        val data=arr.getJSONObject(0).optJSONObject("cvssData")
        if(data!=null) { score=data.optDouble("baseScore",0.0);severity=data.optString("baseSeverity","UNKNOWN");break }
       }
      }
      val desc=description.lowercase()
      val productHit=when(term) {
       "WP Rocket" -> desc.contains("wp rocket")
       "WordPress" -> desc.contains("wordpress")||desc.contains("plugin")
       else -> desc.contains(term.lowercase())
      }
      if(!productHit) continue
      val reason="Product keyword: $term; description matches product"
      val candidate=CveCandidate(id,description,score,severity,cve.optString("published"),reason)
      val old=candidates[id]
      if(old==null||candidate.score>old.score) candidates[id]=candidate
     }
    }
   } catch(_:Exception) { }
  }
  candidates.values.sortedWith(compareByDescending<CveCandidate>{it.score}.thenByDescending{it.published}).take(20)
 }

 fun selectBest(candidates:List<CveCandidate>,fingerprint:String):CveCandidate? {
  if(candidates.isEmpty()) return null
  val f=fingerprint.lowercase()
  return candidates.maxByOrNull { c ->
   var points=c.score*2
   val d=c.description.lowercase()
   if(f.contains("wp rocket")&&d.contains("wp rocket")) points+=100
   if(f.contains("wordpress")&&d.contains("wordpress")) points+=25
   if(d.contains("before")||d.contains("prior to")||d.contains("versions")) points+=3
   points
  }
 }
}

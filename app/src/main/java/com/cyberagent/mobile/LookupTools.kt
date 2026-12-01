package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.InetAddress
import java.util.concurrent.TimeUnit

object LookupTools {
 private val client=OkHttpClient.Builder().connectTimeout(10,TimeUnit.SECONDS).readTimeout(15,TimeUnit.SECONDS).build()

 private fun dns(domain:String,type:String):String {
  val req=Request.Builder().url("https://dns.google/resolve?name="+java.net.URLEncoder.encode(domain,"UTF-8")+"&type="+type).build()
  return client.newCall(req).execute().use { r ->
   if(!r.isSuccessful) return "HTTP ${r.code}"
   val j=JSONObject(r.body?.string().orEmpty())
   val answers=j.optJSONArray("Answer")
   if(answers==null || answers.length()==0) "(no ${type} records reported)"
   else (0 until answers.length()).map { answers.getJSONObject(it).optString("data") }.distinct().joinToString("\n")
  }
 }

 suspend fun ip(raw:String):String=withContext(Dispatchers.IO){
  val value=raw.trim()
  if(!value.matches(Regex("(?i)^[0-9a-f:.]+$"))||value.isBlank()) return@withContext "Invalid IP address."
  try {
   val addr=InetAddress.getByName(value)
   if(addr.hostAddress.isNullOrBlank()) return@withContext "Invalid IP address."
   if(addr.isSiteLocalAddress||addr.isLoopbackAddress||addr.isLinkLocalAddress||addr.isMulticastAddress) return@withContext "Private/local IP. Public enrichment skipped. Use local-network tools for your own network."
   val reverse=try { addr.canonicalHostName.takeIf{it!=addr.hostAddress} ?: "(no PTR name reported)" } catch(_:Exception){"(PTR unavailable)"}
   val req=Request.Builder().url("https://rdap.org/ip/"+value).header("Accept","application/rdap+json").build()
   val rdap=try { client.newCall(req).execute().use { r -> if(r.isSuccessful) JSONObject(r.body?.string().orEmpty()) else JSONObject() } } catch(_:Exception){ JSONObject() }
   val name=rdap.optString("name","(not reported)")
   val handle=rdap.optString("handle","(not reported)")
   val start=rdap.optString("startAddress","(not reported)")
   val end=rdap.optString("endAddress","(not reported)")
   val country=rdap.optString("country","(not reported)")
   val entities=rdap.optJSONArray("entities")
   val roles=if(entities!=null) (0 until entities.length()).mapNotNull{ entities.optJSONObject(it)?.optJSONArray("roles")?.let{roles-> (0 until roles.length()).map{idx->roles.optString(idx)}.joinToString()} }.distinct().joinToString("; ") else "(not reported)"
   buildString {
    appendLine("IP ENRICHMENT")
    appendLine("IP: ${addr.hostAddress}")
    appendLine("Reverse DNS: $reverse")
    appendLine("RDAP network name: $name")
    appendLine("RDAP handle: $handle")
    appendLine("Range: $start - $end")
    appendLine("Country (registry): $country")
    appendLine("Registry entity roles: $roles")
    appendLine("RDAP source: https://rdap.org/ip/$value")
    appendLine("Registry and reverse-DNS data describe network infrastructure; geolocation is approximate and not a device/person location.")
   }
  } catch(e:Exception) { "IP lookup error: ${e.message}" }
 }

 suspend fun email(raw:String):String=withContext(Dispatchers.IO){
  val e=raw.trim()
  if(!e.matches(Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))) return@withContext "Invalid email format."
  val domain=e.substringAfter('@').lowercase()
  try {
   val a=dns(domain,"A")
   val aaaa=dns(domain,"AAAA")
   val mx=dns(domain,"MX")
   val txt=dns(domain,"TXT")
   buildString {
    appendLine("EMAIL DOMAIN ENRICHMENT")
    appendLine("Input format: valid")
    appendLine("Domain: $domain")
    appendLine("A records:\\n$a")
    appendLine("AAAA records:\\n$aaaa")
    appendLine("MX records:\\n$mx")
    appendLine("TXT records (may include SPF/verification):\\n$txt")
    appendLine("This checks public domain DNS only; it does not verify mailbox existence or identify the owner.")
   }
  } catch(e:Exception){ "Email domain check failed: ${e.message}. Mailbox existence is not established." }
 }

 suspend fun mac(raw:String):String=withContext(Dispatchers.IO){
  val mac=raw.trim().uppercase().replace('-',':')
  if(!mac.matches(Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$"))) return@withContext "Invalid MAC address. Expected AA:BB:CC:DD:EE:FF."
  try {
   val req=Request.Builder().url("https://api.macvendors.com/$mac").build()
   client.newCall(req).execute().use{r-> val body=r.body?.string().orEmpty(); if(r.isSuccessful) "MAC OUI vendor: $body\\nMAC: $mac\\nVendor lookup is not a location lookup; randomized MACs and shared prefixes can make results misleading." else "Vendor lookup HTTP ${r.code}: ${body.take(250)}"}
  }catch(e:Exception){"MAC vendor lookup failed: ${e.message}"}
 }

 fun phone(raw:String):String {
  val value=raw.trim()
  val digits=value.replace(Regex("[^0-9+]"),"")
  if(digits.length<7||digits.length>16||digits.count{it=='+'}>1||digits.indexOf('+')>0) return "Phone format check: invalid or incomplete. Enter international format, e.g. +447700900123."
  return "Phone format check\\nInput: $value\\nNormalized characters: $digits\\nFormat appears plausible. Carrier/line metadata requires a specialist service and is not subscriber identity or location; this check does not verify ownership."
 }
}

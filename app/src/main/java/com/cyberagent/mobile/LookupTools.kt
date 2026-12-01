package com.cyberagent.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.TimeUnit

object LookupTools {
 private val client=OkHttpClient.Builder().connectTimeout(10,TimeUnit.SECONDS).readTimeout(15,TimeUnit.SECONDS).build()
 suspend fun ip(raw:String):String=withContext(Dispatchers.IO){
  val value=raw.trim()
  if(!value.matches(Regex("(?i)^[0-9a-f:.]+$"))||value.isBlank()) return@withContext "Invalid IP address."
  try {
   val addr=InetAddress.getByName(value)
   if(addr.isSiteLocalAddress||addr.isLoopbackAddress||addr.isLinkLocalAddress||addr.isMulticastAddress) return@withContext "Private/local IP. Public geolocation lookup is not applicable; local details depend on your network."
   val req=Request.Builder().url("http://ip-api.com/json/"+value+"?fields=status,message,query,country,regionName,city,zip,lat,lon,timezone,isp,org,as").build()
   client.newCall(req).execute().use { r ->
    val body=r.body?.string().orEmpty()
    if(!r.isSuccessful) return@withContext "Lookup HTTP ${r.code}"
    val j=JSONObject(body); if(j.optString("status")!="success") return@withContext "Lookup failed: "+j.optString("message")
    buildString { appendLine("IP ENRICHMENT"); listOf("query","country","regionName","city","zip","lat","lon","timezone","isp","org","as").forEach{ appendLine("$it: "+j.optString(it,"(unknown)")) }; appendLine("Approximate public-IP location; not a street address or precise device location.") }
   }
  } catch(e:Exception) { "IP lookup error: ${e.message}" }
 }
 suspend fun email(raw:String):String=withContext(Dispatchers.IO){
  val e=raw.trim()
  if(!e.matches(Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))) return@withContext "Invalid email format."
  val domain=e.substringAfter('@').lowercase()
  try {
   val addresses=InetAddress.getAllByName(domain).map{it.hostAddress}.distinct()
   val mx=try { InetAddress.getAllByName("mail.$domain").map{it.hostAddress}.distinct() } catch(_:Exception){emptyList()}
   "EMAIL DOMAIN CHECK\nEmail format: valid\nDomain: $domain\nDomain DNS addresses: ${addresses.joinToString()}\nCommon mail-host lookup: ${mx.joinToString().ifBlank{"not found (not definitive)"}}\nThis does not verify mailbox existence or identify the owner."
  } catch(e:Exception){ "Email domain check: DNS lookup failed for $domain (${e.message}). This does not establish whether the mailbox exists." }
 }
 suspend fun mac(raw:String):String=withContext(Dispatchers.IO){
  val mac=raw.trim().uppercase().replace('-',':')
  if(!mac.matches(Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$"))) return@withContext "Invalid MAC address. Expected AA:BB:CC:DD:EE:FF."
  val oui=mac.take(8).replace(":","")
  try {
   val req=Request.Builder().url("https://api.macvendors.com/$mac").build()
   client.newCall(req).execute().use{r-> val body=r.body?.string().orEmpty(); if(r.isSuccessful) "MAC OUI vendor: $body\nMAC: $mac\nVendor lookup is not a location lookup; randomized MACs and shared prefixes can make results misleading." else "Vendor lookup HTTP ${r.code}: ${body.take(250)}"}
  }catch(e:Exception){"MAC vendor lookup failed: ${e.message}"}
 }
 fun phone(raw:String):String {
  val value=raw.trim()
  val digits=value.replace(Regex("[^0-9+]"),"")
  if(digits.length<7||digits.length>16||digits.count{it=='+'}>1||digits.indexOf('+')>0) return "Phone format check: invalid or incomplete. Enter international format, e.g. +447700900123."
  return "Phone format check\nInput: $value\nNormalized characters: $digits\nFormat appears plausible, but without a licensed phone-number metadata service this app cannot reliably determine carrier, line type, subscriber identity, or current location. Avoid reverse-lookup databases that expose private subscriber data."
 }
}

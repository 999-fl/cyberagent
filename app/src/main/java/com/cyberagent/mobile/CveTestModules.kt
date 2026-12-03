package com.cyberagent.mobile

/** Registry of evidence-oriented, low-impact verification modules. */
data class CveVerificationModule(val id:String,val name:String,val category:String,val description:String)

object CveTestModules {
 val modules=listOf(
  CveVerificationModule("http-exposure","HTTP exposure verification","HTTP / configuration","Checks common web exposure paths and response markers using GET requests."),
  CveVerificationModule("endpoint-discovery","Web endpoint discovery","Discovery","Enumerates common metadata and API paths; discovery alone is not a vulnerability verdict."),
  CveVerificationModule("php-wordpress","PHP / WordPress exposure checks","Web application","Checks common PHP and WordPress exposure indicators using GET requests."),
  CveVerificationModule("tls-review","TLS certificate and protocol review","Transport security","Inspects negotiated TLS protocol, certificate dates, identity and fingerprint."),
  CveVerificationModule("web-review","HTTP security configuration review","Web configuration","Reviews response headers, cookies, redirects, forms and content metadata."),
  CveVerificationModule("dns-review","DNS resolution review","Network","Resolves target host and reports returned address records."),
  CveVerificationModule("tcp-common","Common service reachability","Network","Checks reachability of a small predefined set of TCP service ports."),
  CveVerificationModule("wp-rocket-cve-2026-125812","CVE-2026-125812 // WP Rocket","WordPress plugin","Checks publicly exposed WP Rocket version indicators against fixed version 3.24.2; feature prerequisites require authenticated configuration review.")
 )
 suspend fun run(id:String,target:String):String {
  if(target.isBlank()) return "Module not run: target is empty."
  return when(id) {
   "http-exposure" -> NetTools.validateHttp(target)
   "endpoint-discovery" -> NetTools.endpointDiscovery(target)
   "php-wordpress" -> NetTools.activePhpValidation(target)
   "tls-review" -> NetTools.tls(target)
   "web-review" -> NetTools.http(target)
   "dns-review" -> NetTools.dns(target)
   "tcp-common" -> NetTools.scan(target)
   "wp-rocket-cve-2026-125812" -> WpRocketCve2026125812.run(target)
   else -> "Module not run: unknown module ID."
  }
 }
}

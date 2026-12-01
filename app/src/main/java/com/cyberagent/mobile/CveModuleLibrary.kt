package com.cyberagent.mobile

/** Curated reusable verification templates; indicators require manual confirmation. */
object CveModuleLibrary {
 data class Entry(val id:String,val title:String,val description:String,val json:String)
 val entries=listOf(
  Entry("git-config-exposure","Git metadata exposure","Checks whether common .git metadata paths disclose content.", """{"checks":[{"path":"/.git/HEAD","marker":"ref:","expectedStatus":200},{"path":"/.git/config","marker":"[core]","expectedStatus":200}]}"""),
  Entry("wp-readme","WordPress readme exposure","Checks WordPress readme indicator.", """{"checks":[{"path":"/readme.html","marker":"WordPress"},{"path":"/wp-includes/version.php","marker":"wp_version"}]}"""),
  Entry("phpinfo","PHP information disclosure","Checks phpinfo paths for a characteristic response marker.", """{"checks":[{"path":"/phpinfo.php","marker":"PHP Version"},{"path":"/info.php","marker":"PHP Version"}]}"""),
  Entry("security-headers","Security header baseline","Checks the home-page response for a header marker; customize for target.", """{"checks":[{"path":"/","marker":"Strict-Transport-Security"}]}"""),
  Entry("custom","Blank custom module","Start with a single path and customize the checks.", """{"checks":[{"path":"/","marker":""}]}""")
 )
 fun byId(id:String)=entries.firstOrNull{it.id==id}
}

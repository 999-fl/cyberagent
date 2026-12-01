package com.cyberagent.mobile

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
fun CVESandbox(target:String,setTarget:(String)->Unit,busy:Boolean,setBusy:(Boolean)->Unit,appendEvidence:(String)->Unit,openEvidence:()->Unit) {
 val scope=rememberCoroutineScope()
 var cveId by remember { mutableStateOf("") }
 var selected by remember { mutableStateOf(CveTestModules.modules.map { it.id }.toSet()) }
 var output by remember { mutableStateOf("Sandbox output will appear here.") }\n var customPath by remember { mutableStateOf("/") }\n var customMarker by remember { mutableStateOf("") }\n var customHeader by remember { mutableStateOf("") }\n var customHeaderValue by remember { mutableStateOf("") }
 Column(verticalArrangement=Arrangement.spacedBy(12.dp)) {
  Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(10.dp)) {
   Text("CVE // TEST SANDBOX",style=MaterialTheme.typography.titleLarge)
   Text("Dedicated assessment workspace. Select checks, execute low-impact verification, review each result and export the report to Evidence.",style=MaterialTheme.typography.bodySmall)
   OutlinedTextField(target,setTarget,label={Text("In-scope target")},singleLine=true,modifier=Modifier.fillMaxWidth())
   OutlinedTextField(cveId,{cveId=it.uppercase().take(32)},label={Text("CVE ID (optional)")},placeholder={Text("CVE-YYYY-NNNN")},singleLine=true,modifier=Modifier.fillMaxWidth())
   Text("TEST MODULES",style=MaterialTheme.typography.labelLarge)
   CveTestModules.modules.forEach { m ->
    Row(verticalAlignment=androidx.compose.ui.Alignment.CenterVertically) {
     Checkbox(checked=m.id in selected,onCheckedChange={ checked -> selected=if(checked) selected+m.id else selected-m.id })
     Column(Modifier.weight(1f)) { Text(m.name,style=MaterialTheme.typography.titleSmall); Text(m.description,style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant) }
    }
   }
   Row(horizontalArrangement=Arrangement.spacedBy(8.dp),modifier=Modifier.fillMaxWidth()) {
    Button(enabled=!busy&&target.isNotBlank()&&selected.isNotEmpty(),onClick={
     setBusy(true);output="Running selected checks…"
     scope.launch {
      val report=StringBuilder("CVE SANDBOX REPORT\nTarget: "+target+"\nModules: "+selected.size+"\n")
      try {
       CveTestModules.modules.filter{it.id in selected}.forEach { module ->
        report.append("\n\n=== ").append(module.name).append(" ===\n")
        output=report.toString()+"\nRunning: "+module.name
        try { report.append(CveTestModules.run(module.id,target)) } catch(e:Exception){ report.append("Module error: ").append(e.message) }
       }
       if(cveId.matches(Regex("(?i)CVE-\\d{4}-\\d{4,}"))) {
        report.append("\n\n=== ADVISORY LOOKUP ===\n")
        try { report.append(CveLookup.lookup(cveId)) } catch(e:Exception){report.append("Lookup error: ").append(e.message)}
       }
      } finally {
       report.append("\n\nEND REPORT")
       output=report.toString(); appendEvidence(output); setBusy(false)
      }
     }
    },modifier=Modifier.weight(1f)){Text(if(busy)"Running…" else "Run selected suite")}
    OutlinedButton(enabled=!busy&&cveId.matches(Regex("(?i)CVE-\\d{4}-\\d{4,}")),onClick={
     setBusy(true);scope.launch { try { output=CveLookup.lookup(cveId);appendEvidence(output) } catch(e:Exception){output="CVE lookup failed: "+e.message} finally{setBusy(false)} }
    },modifier=Modifier.weight(1f)){Text("Lookup CVE")}
   }
  } }
  Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
   Text("SANDBOX OUTPUT",style=MaterialTheme.typography.labelLarge)
   Text(output,style=MaterialTheme.typography.bodySmall)
   Button(enabled=output!="Sandbox output will appear here."&&!busy,onClick={appendEvidence(output);openEvidence()},modifier=Modifier.fillMaxWidth()){Text("Save / view Evidence")}
  } }
  Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
   Text("BOUNDARY & LIMITATIONS",style=MaterialTheme.typography.labelLarge)
   Text("This is an app-level assessment workspace, not an OS-level isolation sandbox. Checks currently use the existing low-impact verification modules; it does not execute exploit payloads, destructive actions, or establish remote shells. Findings are evidence-based and should be validated against engagement scope.",style=MaterialTheme.typography.bodySmall)
  } }
 }
}

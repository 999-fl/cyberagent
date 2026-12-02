package com.cyberagent.mobile

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
fun CVESandbox(target:String,setTarget:(String)->Unit,assessmentSummary:String,busy:Boolean,setBusy:(Boolean)->Unit,appendEvidence:(String)->Unit,openEvidence:()->Unit) {
 val scope=rememberCoroutineScope()
 var cveId by remember { mutableStateOf("") }
 var fingerprint by remember { mutableStateOf("") }
 var candidates by remember { mutableStateOf(emptyList<CveCandidate>()) }
 var selectedCandidate by remember { mutableStateOf<CveCandidate?>(null) }
 var selected by remember { mutableStateOf(CveTestModules.modules.map { it.id }.toSet()) }
 var output by remember { mutableStateOf("Sandbox output will appear here.") }
 var importedModuleId by remember { mutableStateOf("") }
 var moduleTitle by remember { mutableStateOf("Custom CVE validation") }
 var moduleJson by remember { mutableStateOf("""{"checks":[{"path":"/","marker":""}]}""") }
 Column(verticalArrangement=Arrangement.spacedBy(12.dp)) {
  Card(shape=RoundedCornerShape(20.dp)){Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(10.dp)){
   Text("CVE // TEST SANDBOX",style=MaterialTheme.typography.titleLarge)
   Text("Select built-in checks or define custom read-only CVE verification.",style=MaterialTheme.typography.bodySmall)
   OutlinedTextField(target,setTarget,label={Text("In-scope target")},singleLine=true,modifier=Modifier.fillMaxWidth())
   Button(enabled=!busy&&target.isNotBlank(),onClick={setBusy(true);scope.launch{try{fingerprint=TargetFingerprintEngine.run(target);output=fingerprint;appendEvidence(fingerprint)}finally{setBusy(false)}}},modifier=Modifier.fillMaxWidth()){Text("Fingerprint target")}
   Button(enabled=!busy&&target.isNotBlank(),onClick={setBusy(true);scope.launch{try{
    if(fingerprint.isBlank()) fingerprint=TargetFingerprintEngine.run(target)
    val findings=fingerprint+"\n"+assessmentSummary
    candidates=CveCorrelationEngine.discover(findings,assessmentSummary)
    selectedCandidate=CveCorrelationEngine.selectBest(candidates,findings)
    output=if(selectedCandidate==null) "No product-matched CVEs found. Improve fingerprinting or supply more assessment detail." else "BEST MATCH: ${selectedCandidate!!.id}\nCVSS: ${selectedCandidate!!.score} ${selectedCandidate!!.severity}\n${selectedCandidate!!.description}\nMatch: ${selectedCandidate!!.matchReason}\n\nReview applicability before testing."
    appendEvidence(output)
   }finally{setBusy(false)}}},modifier=Modifier.fillMaxWidth()){Text("Auto-find & select CVE")}
   selectedCandidate?.let { c -> Card { Column(Modifier.padding(12.dp)) {
    Text("AUTO-SELECTED: ${c.id}",style=MaterialTheme.typography.titleMedium)
    Text("CVSS ${c.score} • ${c.severity}")
    Text(c.description,style=MaterialTheme.typography.bodySmall)
    Text("Match: ${c.matchReason}",style=MaterialTheme.typography.bodySmall)
    Button(enabled=!busy&&target.isNotBlank()&&c.id=="CVE-2026-125812",onClick={setBusy(true);scope.launch{try{output=WpRocketCve2026125812.run(target);appendEvidence(output)}finally{setBusy(false)}}}){Text("Run matching CVE assessment")}
   } } }
   candidates.drop(1).take(9).forEach { c -> Text("${c.id} • CVSS ${c.score} • ${c.severity}",style=MaterialTheme.typography.bodySmall) }
   OutlinedTextField(cveId,{cveId=it.uppercase().take(32)},label={Text("CVE ID (optional)")},singleLine=true,modifier=Modifier.fillMaxWidth())
   Row(horizontalArrangement=Arrangement.spacedBy(8.dp),modifier=Modifier.fillMaxWidth()) {
    OutlinedButton(enabled=!busy&&cveId.equals("CVE-2026-125812",true),onClick={
     importedModuleId="wp-rocket-cve-2026-125812"
     selected=selected+"wp-rocket-cve-2026-125812"
     moduleTitle="CVE-2026-125812 // WP Rocket"
     moduleJson="""{"cve":"CVE-2026-125812","product":"WP Rocket","affected":"< 3.24.2","checks":["public plugin readme version","public homepage asset indicators"]}"""
     output="Imported CVE-2026-125812. WP Rocket assessment module loaded. Select the authorised target, then run the imported CVE check."
    },modifier=Modifier.weight(1f)){Text("Import CVE")}
    Button(enabled=!busy&&target.isNotBlank()&&importedModuleId.isNotBlank(),onClick={
     setBusy(true);scope.launch{try{output=CveTestModules.run(importedModuleId,target);appendEvidence(output)}finally{setBusy(false)}}
    },modifier=Modifier.weight(1f)){Text("Run imported CVE")}
   }
   CveTestModules.modules.forEach{m->Row(verticalAlignment=androidx.compose.ui.Alignment.CenterVertically){Checkbox(m.id in selected,{v->selected=if(v)selected+m.id else selected-m.id});Column(Modifier.weight(1f)){Text(m.name);Text(m.description,style=MaterialTheme.typography.bodySmall)}}}
   Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){Button(enabled=!busy&&target.isNotBlank()&&selected.isNotEmpty(),onClick={setBusy(true);scope.launch{val r=StringBuilder("CVE REPORT\nTarget: $target\n");try{CveTestModules.modules.filter{it.id in selected}.forEach{m->r.append("\n=== ${m.name} ===\n");try{r.append(CveTestModules.run(m.id,target))}catch(e:Exception){r.append(e.message)}};if(cveId.matches(Regex("(?i)CVE-\\d{4}-\\d{4,}")))r.append("\n\n").append(CveLookup.lookup(cveId))}finally{output=r.toString();appendEvidence(output);setBusy(false)}}},modifier=Modifier.weight(1f)){Text("Run suite")}
    OutlinedButton(enabled=!busy&&cveId.matches(Regex("(?i)CVE-\\d{4}-\\d{4,}")),onClick={setBusy(true);scope.launch{try{output=CveLookup.lookup(cveId);appendEvidence(output)}finally{setBusy(false)}}}){Text("Lookup CVE")}}
  }}
  Card(shape=RoundedCornerShape(20.dp)){Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
   Text("CUSTOM MODULE BUILDER",style=MaterialTheme.typography.titleMedium)
   Text("JSON definition: checks with path, optional marker, expectedStatus, header and headerValue. Up to 20 read-only GET checks.",style=MaterialTheme.typography.bodySmall)
   Text("MODULE LIBRARY",style=MaterialTheme.typography.labelLarge)
   CveModuleLibrary.entries.forEach { entry ->
    OutlinedButton(onClick={moduleTitle=entry.title;moduleJson=entry.json},modifier=Modifier.fillMaxWidth()) {
     Column { Text(entry.title);Text(entry.description,style=MaterialTheme.typography.bodySmall) }
    }
   }
   OutlinedTextField(moduleTitle,{moduleTitle=it},label={Text("Module name")},modifier=Modifier.fillMaxWidth())
   OutlinedTextField(moduleJson,{moduleJson=it},label={Text("JSON module")},modifier=Modifier.fillMaxWidth(),minLines=5)
   Button(enabled=!busy&&target.isNotBlank(),onClick={setBusy(true);scope.launch{try{output=CustomCveModuleEngine.run(target,moduleTitle,moduleJson);appendEvidence(output)}finally{setBusy(false)}}},modifier=Modifier.fillMaxWidth()){Text("Run custom module")}
  }}
  Card(shape=RoundedCornerShape(20.dp)){Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){Text("OUTPUT");Text(output,style=MaterialTheme.typography.bodySmall);Button(enabled=!busy&&output!="Sandbox output will appear here.",onClick={appendEvidence(output);openEvidence()}){Text("Save / view evidence")}}}
 }
}
package com.cyberagent.mobile

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
fun TargetAccessAssessment(target: String, busy: Boolean, setBusy: (Boolean)->Unit, onEvidence: (String)->Unit) {
    val scope=rememberCoroutineScope()
    var notes by remember { mutableStateOf("") }
    Column(verticalArrangement=Arrangement.spacedBy(12.dp)) {
        Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            Text("TARGET ACCESS ASSESSMENT",style=MaterialTheme.typography.titleLarge)
            Text("Assess the selected host for exposed services and evidence-backed security weaknesses. This workflow does not attempt to gain a shell or bypass authentication.",style=MaterialTheme.typography.bodySmall)
            Text("Target: "+target.ifBlank{"Set a target on Overview"},style=MaterialTheme.typography.bodyMedium)
            OutlinedTextField(notes,{notes=it},label={Text("Scope notes / allowed test conditions")},modifier=Modifier.fillMaxWidth(),minLines=2)
            Button(enabled=!busy && target.isNotBlank(),onClick={
                setBusy(true)
                scope.launch {
                    val report=StringBuilder("=== TARGET ACCESS ASSESSMENT ===\nTarget: $target\nScope notes: $notes\n")
                    val stages=listOf<Pair<String,suspend ()->String>>(
                        "DNS" to { NetTools.dns(target) },
                        "TCP services" to { NetTools.scan(target) },
                        "HTTP inspection" to { NetTools.http(target) },
                        "TLS inspection" to { NetTools.tls(target) },
                        "Endpoint discovery" to { NetTools.endpointDiscovery(target) },
                        "HTTP validation" to { NetTools.validateHttp(target) }
                    )
                    for((label,run) in stages) {
                        report.append("\n\n--- ").append(label).append(" ---\n")
                        try { report.append(run()) } catch(e:Exception) { report.append("Stage error: ").append(e.message ?: "unknown") }
                    }
                    report.append("\n\n=== END ===")
                    onEvidence(report.toString())
                    setBusy(false)
                }
            },modifier=Modifier.fillMaxWidth()){Text(if(busy) "Assessment running…" else "Run assessment workflow")}
        } }
        Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
            Text("VALIDATION WORKFLOW",style=MaterialTheme.typography.titleMedium)
            Text("1. Confirm target scope and permission.\n2. Identify exposed services and versions.\n3. Correlate exact versions/configurations with advisories.\n4. Validate using non-destructive checks or isolated PoCs.\n5. Record access impact only where independently verified.\n6. Review findings and remediation.",style=MaterialTheme.typography.bodyMedium)
            Text("This module records discovery and non-destructive validation output. Exploit payload execution and automated shell acquisition are intentionally not included.",style=MaterialTheme.typography.bodySmall)
        } }
    }
}

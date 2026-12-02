package com.cyberagent.mobile

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.documentfile.provider.DocumentFile

@Composable
fun SessionWorkspace(onEvidence: (String) -> Unit) {
    val context = LocalContext.current
    val inventoryStore = remember(context) { DeviceInventoryStore(context) }
    var inventory by remember { mutableStateOf(emptyList<InventoryDevice>()) }
    var inventoryError by remember { mutableStateOf("") }
    var rootUri by remember { mutableStateOf<Uri?>(null) }
    var currentUri by remember { mutableStateOf<Uri?>(null) }
    var preview by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("") }
    fun refreshInventory() {
        try {
            inventory = inventoryStore.load()
            inventoryError = ""
        } catch (e: Exception) {
            inventoryError = "Inventory load failed: ${e.message ?: e.javaClass.simpleName}"
        }
    }
    LaunchedEffect(inventoryStore) { refreshInventory() }
    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            try { context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION) } catch (_: Exception) {}
            rootUri = uri; currentUri = uri; preview = ""
            onEvidence("Session workspace: user-selected folder opened.")
        }
    }
    val dir = currentUri?.let { DocumentFile.fromTreeUri(context, it) }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(shape=RoundedCornerShape(20.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement=Arrangement.spacedBy(8.dp)) {
                Text("DEVICE INVENTORY", style=MaterialTheme.typography.titleMedium)
                Text(
                    "Persisted observations from local subnet discovery. Device type, hostname, and manufacturer are not inferred.",
                    style=MaterialTheme.typography.bodySmall
                )
                Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick={refreshInventory()}, modifier=Modifier.weight(1f)) { Text("Refresh") }
                    OutlinedButton(
                        onClick={
                            try {
                                inventoryStore.clear()
                                inventory = emptyList()
                                inventoryError = ""
                                onEvidence("Local device inventory cleared.")
                            } catch (e: Exception) {
                                inventoryError = "Inventory clear failed: ${e.message ?: e.javaClass.simpleName}"
                            }
                        },
                        enabled=inventory.isNotEmpty() || inventoryError.isNotBlank(),
                        modifier=Modifier.weight(1f)
                    ) { Text("Clear inventory") }
                }
                if(inventoryError.isNotBlank()) Text(inventoryError, color=MaterialTheme.colorScheme.error)
                if(inventory.isEmpty()) {
                    Text("No responsive hosts recorded. Run Discover hosts from the Network tab.", style=MaterialTheme.typography.bodySmall)
                } else {
                    Text("${inventory.size} recorded device(s)", style=MaterialTheme.typography.labelMedium)
                    LazyColumn(modifier=Modifier.heightIn(max=320.dp), verticalArrangement=Arrangement.spacedBy(6.dp)) {
                        items(inventory, key={it.ipAddress}) { device ->
                            Card(shape=RoundedCornerShape(14.dp), colors=CardDefaults.cardColors(containerColor=MaterialTheme.colorScheme.background)) {
                                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement=Arrangement.spacedBy(4.dp)) {
                                    Text(device.ipAddress, style=MaterialTheme.typography.titleSmall)
                                    Text("Subnet: ${device.subnetCidr}", style=MaterialTheme.typography.bodySmall)
                                    val macText = when {
                                        device.macAddress == null -> "MAC: unavailable from Android neighbor data"
                                        device.macLastSeenAt == null -> "MAC: ${device.macAddress} (observation time unavailable)"
                                        else -> {
                                            val observed = java.text.DateFormat.getDateTimeInstance()
                                                .format(java.util.Date(device.macLastSeenAt))
                                            "MAC: ${device.macAddress} (last observed $observed)"
                                        }
                                    }
                                    Text(macText, style=MaterialTheme.typography.bodySmall)
                                    Text("Reachable TCP ports: ${device.openPorts.joinToString()}", style=MaterialTheme.typography.bodySmall)
                                    Text("Hostname / type / manufacturer: not identified", style=MaterialTheme.typography.bodySmall)
                                    Text(
                                        "IP first observed: ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(device.firstSeenAt))}\n" +
                                            "IP last observed: ${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(device.lastSeenAt))}",
                                        style=MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp), verticalArrangement=Arrangement.spacedBy(8.dp)) {
            Text("LOCAL FILE WORKSPACE", style=MaterialTheme.typography.titleMedium)
            Text("Browse a folder you select using Android's document picker. Access is limited to granted folder permissions.", style=MaterialTheme.typography.bodySmall)
            Button(onClick={folderPicker.launch(rootUri)}, modifier=Modifier.fillMaxWidth()) { Text(if(rootUri==null) "Select folder" else "Change folder") }
            if(rootUri!=null) {
                Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick={currentUri=rootUri;preview=""}, modifier=Modifier.weight(1f)) { Text("Root") }
                    OutlinedButton(onClick={currentUri=dir?.parentFile?.uri ?: rootUri;preview=""}, modifier=Modifier.weight(1f)) { Text("Up") }
                }
            }
        } }
        if(dir!=null) {
            Text(dir.name ?: "Folder", style=MaterialTheme.typography.titleSmall)
            LazyColumn(modifier=Modifier.heightIn(max=340.dp), verticalArrangement=Arrangement.spacedBy(6.dp)) {
                items(dir.listFiles().sortedWith(compareBy<DocumentFile> { !it.isDirectory }.thenBy { it.name?.lowercase() ?: "" })) { file ->
                    Card(modifier=Modifier.fillMaxWidth(), shape=RoundedCornerShape(14.dp)) {
                        Row(Modifier.padding(12.dp), horizontalArrangement=Arrangement.spacedBy(10.dp)) {
                            Column(Modifier.weight(1f)) {
                                Text((if(file.isDirectory) "Folder: " else "File: ")+(file.name ?: "(unnamed)"))
                                Text(if(file.isDirectory) "Folder" else file.length().toString()+" bytes", style=MaterialTheme.typography.bodySmall)
                            }
                            TextButton(onClick={
                                if(file.isDirectory) { currentUri=file.uri;preview="" }
                                else {
                                    try {
                                        val mime=context.contentResolver.getType(file.uri) ?: "text/plain"
                                        if(mime.startsWith("text/") || mime=="application/json" || mime=="application/xml") {
                                            preview=context.contentResolver.openInputStream(file.uri)?.bufferedReader()?.use { it.readText().take(120000) } ?: "Unable to read file"
                                        } else preview="Preview is limited to text-like files. MIME type: "+mime
                                        onEvidence("Opened local file: "+file.name)
                                    } catch(e:Exception) { preview="Read failed: "+e.message }
                                }
                            }) { Text(if(file.isDirectory) "Open" else "Preview") }
                        }
                    }
                }
            }
        }
        if(preview.isNotBlank()) Card(shape=RoundedCornerShape(18.dp)) { Column(Modifier.padding(12.dp)) {
            Text("FILE PREVIEW", style=MaterialTheme.typography.labelLarge)
            Text(preview, style=MaterialTheme.typography.bodySmall)
            TextButton(onClick={preview=""}) { Text("Close") }
        } }
        Card(shape=RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp), verticalArrangement=Arrangement.spacedBy(8.dp)) {
            Text("TERMUX", style=MaterialTheme.typography.titleMedium)
            Text("Open Termux for local shell access. Commands are run directly in Termux, not silently executed by CyberAgent.", style=MaterialTheme.typography.bodySmall)
            OutlinedTextField(command, {command=it}, label={Text("Command / note")}, modifier=Modifier.fillMaxWidth(), minLines=2)
            OutlinedButton(onClick={
                if(command.isNotBlank()) {
                    val clip=context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                    clip.setPrimaryClip(android.content.ClipData.newPlainText("Terminal command",command))
                    onEvidence("Copied command text to clipboard (not executed): "+command)
                }
            }, enabled=command.isNotBlank(), modifier=Modifier.fillMaxWidth()) { Text("Copy command") }
            Button(onClick={
                val launch=context.packageManager.getLaunchIntentForPackage("com.termux")
                if(launch!=null) context.startActivity(launch) else onEvidence("Termux not installed. Install Termux from its official source.")
            }, modifier=Modifier.fillMaxWidth()) { Text("Launch Termux") }
        } }
        Text("Remote SSH sessions are not implemented in this initial workspace; this PR adds Android folder access and Termux hand-off first.", style=MaterialTheme.typography.bodySmall)
    }
}

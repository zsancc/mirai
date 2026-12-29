package io.github.zsancc.mirai.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.zsancc.mirai.MiraiRuntime
import io.github.zsancc.mirai.NodeProfile
import kotlinx.coroutines.launch

@Composable
fun NodeEditorDialog(
    initialNode: NodeProfile?,
    onDismiss: () -> Unit,
) {
    val pal = LocalMiraiPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    val isEditing = initialNode != null && initialNode.id.isNotBlank()
    val isCustomYaml = initialNode != null && initialNode.rawProxyYaml.isNotBlank()
    var tab by remember(initialNode) { mutableIntStateOf(if (isEditing) 1 else 0) }

    var importText by remember { mutableStateOf("") }
    var name by remember(initialNode) { mutableStateOf(initialNode?.name ?: "") }
    var server by remember(initialNode) { mutableStateOf(initialNode?.server ?: "") }
    var portText by remember(initialNode) { mutableStateOf((initialNode?.port ?: 8443).toString()) }
    var transport by remember(initialNode) { mutableStateOf(initialNode?.transport?.ifBlank { "auto" } ?: "auto") }
    var userId by remember(initialNode) { mutableStateOf(initialNode?.userId ?: "") }
    var psk by remember(initialNode) { mutableStateOf(initialNode?.psk ?: "") }
    var publicKey by remember(initialNode) { mutableStateOf(initialNode?.publicKey ?: "") }
    var udpPorts by remember(initialNode) { mutableStateOf(initialNode?.udpPorts ?: "") }
    var cipher by remember(initialNode) { mutableStateOf(initialNode?.cipher?.ifBlank { "aes-256-gcm" } ?: "aes-256-gcm") }
    var obfsSeed by remember(initialNode) { mutableStateOf(initialNode?.obfsSeed ?: "") }
    var udpCc by remember(initialNode) { mutableStateOf(initialNode?.udpCc?.ifBlank { "mirai" } ?: "mirai") }
    var rawYaml by remember(initialNode) { mutableStateOf(initialNode?.rawProxyYaml ?: "") }

    var submitting by remember { mutableStateOf(false) }
    var errText by remember { mutableStateOf("") }

    fun submit() {
        errText = ""
        submitting = true
        scope.launch {
            if (tab == 0 && !isEditing) {
                val raw = importText.trim()
                if (raw.isEmpty()) {
                    errText = "请粘贴 mirai:// 链接、Base64 订阅或 Mihomo YAML"
                    submitting = false
                    return@launch
                }
                runCatching { MiraiRuntime.core(ctx).importNodes(raw) }
                    .onSuccess { (nextState, count) ->
                        MiraiRuntime.updateState(nextState)
                        MiraiRuntime.showToast("已成功导入 $count 个节点")
                        onDismiss()
                    }
                    .onFailure { err ->
                        errText = err.message ?: "导入失败"
                    }
                submitting = false
                return@launch
            }

            val profile = if (isCustomYaml) {
                NodeProfile(
                    id = initialNode?.id ?: "",
                    name = name.trim(),
                    type = initialNode?.type ?: "custom",
                    rawProxyYaml = rawYaml.trim(),
                )
            } else {
                val port = portText.trim().toIntOrNull()
                if (server.trim().isEmpty() || port == null || port !in 1..65535) {
                    errText = "请填写有效的服务器地址和端口 (1~65535)"
                    submitting = false
                    return@launch
                }
                NodeProfile(
                    id = initialNode?.id ?: "",
                    name = name.trim().ifEmpty { "$server:$port" },
                    type = "mirai",
                    server = server.trim(),
                    port = port,
                    udpPorts = udpPorts.trim(),
                    transport = transport,
                    publicKey = publicKey.trim(),
                    userId = userId.trim(),
                    psk = psk.trim(),
                    cipher = cipher,
                    obfsSeed = obfsSeed.trim(),
                    udpCc = udpCc,
                )
            }

            runCatching { MiraiRuntime.core(ctx).saveNode(profile) }
                .onSuccess { nextState ->
                    MiraiRuntime.updateState(nextState)
                    MiraiRuntime.showToast(if (isEditing) "节点已保存" else "节点已添加")
                    onDismiss()
                }
                .onFailure { err ->
                    errText = err.message ?: "保存节点失败"
                }
            submitting = false
        }
    }

    AlertDialog(
        onDismissRequest = { if (!submitting) onDismiss() },
        containerColor = pal.cardBg,
        titleContentColor = pal.textPrimary,
        textContentColor = pal.textSecondary,
        title = {
            Text(
                if (isEditing) "编辑节点" else "添加 / 导入节点",
                fontWeight = FontWeight.Bold,
                fontSize = 17.sp,
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 460.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (!isEditing) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        listOf(0 to "链接 / YAML 导入", 1 to "手动填写 Mirai").forEach { (idx, lbl) ->
                            val selected = tab == idx
                            Surface(
                                onClick = {
                                    tab = idx
                                    errText = ""
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) pal.accentSoft else pal.inputBg,
                                border = BorderStroke(1.dp, if (selected) pal.accent else pal.cardBorder),
                            ) {
                                Text(
                                    lbl,
                                    fontSize = 12.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (selected) pal.accent else pal.textSecondary,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
                                )
                            }
                        }
                    }
                }

                if (tab == 0 && !isEditing) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "支持 mirai://（多行）、Base64 订阅或 Mihomo YAML",
                            fontSize = 11.sp,
                            color = pal.textMuted,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(
                            onClick = {
                                clipboard.getText()?.text?.trim()?.let {
                                    if (it.isNotEmpty()) importText = it
                                }
                            },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp),
                        ) {
                            Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = pal.accent, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("粘贴", fontSize = 12.sp, color = pal.accent)
                        }
                    }
                    OutlinedTextField(
                        value = importText,
                        onValueChange = { importText = it },
                        placeholder = {
                            Text(
                                "mirai://<user>:<psk>@example.com:8443?pk=<64位公钥>&transport=auto#节点名",
                                fontSize = 11.sp,
                                color = pal.textMuted,
                            )
                        },
                        minLines = 5,
                        maxLines = 9,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        textStyle = androidx.compose.ui.text.TextStyle(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            color = pal.textPrimary,
                        ),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = pal.inputBg,
                            unfocusedContainerColor = pal.inputBg,
                            focusedBorderColor = pal.accent,
                            unfocusedBorderColor = pal.cardBorder,
                        ),
                    )
                } else if (isCustomYaml) {
                    NodeField(label = "节点名称", value = name, onValueChange = { name = it }, placeholder = "自定义节点")
                    NodeField(
                        label = "Mihomo 出站 YAML",
                        value = rawYaml,
                        onValueChange = { rawYaml = it },
                        placeholder = "name: node\ntype: vless\n...",
                        singleLine = false,
                        minLines = 6,
                        monospace = true,
                    )
                } else {
                    NodeField(label = "节点备注名", value = name, onValueChange = { name = it }, placeholder = "例如 Tokyo-01")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BoxField(modifier = Modifier.weight(2f)) {
                            NodeField(label = "服务器地址", value = server, onValueChange = { server = it }, placeholder = "example.com", monospace = true)
                        }
                        BoxField(modifier = Modifier.weight(1f)) {
                            NodeField(
                                label = "端口",
                                value = portText,
                                onValueChange = { portText = it.filter { c -> c.isDigit() } },
                                placeholder = "8443",
                                keyboardType = KeyboardType.Number,
                                monospace = true,
                            )
                        }
                    }

                    Text("传输模式", fontSize = 11.sp, color = pal.textSecondary, fontWeight = FontWeight.Medium)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("auto" to "自动 (UDP优先)", "udp" to "仅 UDP", "tcp" to "仅 TCP").forEach { (id, lbl) ->
                            val active = transport == id
                            Surface(
                                onClick = { transport = id },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(10.dp),
                                color = if (active) pal.accentSoft else pal.inputBg,
                                border = BorderStroke(1.dp, if (active) pal.accent else pal.cardBorder),
                            ) {
                                Text(
                                    lbl,
                                    fontSize = 11.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (active) pal.accent else pal.textSecondary,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 8.dp),
                                )
                            }
                        }
                    }

                    NodeField(label = "用户 ID (user_id)", value = userId, onValueChange = { userId = it }, placeholder = "alice", monospace = true)
                    NodeField(label = "用户密钥 (PSK, 64位Hex)", value = psk, onValueChange = { psk = it }, placeholder = "64 位十六进制密钥", monospace = true)
                    NodeField(label = "服务端公钥 (public_key, 64位Hex)", value = publicKey, onValueChange = { publicKey = it }, placeholder = "64 位 X25519 公钥", monospace = true)
                    NodeField(label = "UDP 多端口跳跃（可选，如 40000-40100）", value = udpPorts, onValueChange = { udpPorts = it }, placeholder = "留空则单端口", monospace = true)

                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("aes-256-gcm" to "AES-256-GCM", "chacha20-poly1305" to "ChaCha20").forEach { (id, lbl) ->
                            val active = cipher == id
                            Surface(
                                onClick = { cipher = id },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(10.dp),
                                color = if (active) pal.accentSoft else pal.inputBg,
                                border = BorderStroke(1.dp, if (active) pal.accent else pal.cardBorder),
                            ) {
                                Text(
                                    lbl,
                                    fontSize = 11.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (active) pal.accent else pal.textSecondary,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp),
                                )
                            }
                        }
                    }

                    NodeField(label = "自定义混淆种子（可选）", value = obfsSeed, onValueChange = { obfsSeed = it }, placeholder = "默认留空", monospace = true)
                }

                if (errText.isNotBlank()) {
                    Surface(shape = RoundedCornerShape(12.dp), color = pal.dangerSoft) {
                        Text(
                            errText,
                            fontSize = 12.sp,
                            color = pal.danger,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(10.dp),
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { submit() }, enabled = !submitting) {
                if (submitting) {
                    CircularProgressIndicator(color = pal.accent, strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                } else {
                    Text(
                        if (tab == 0 && !isEditing) "导入" else "保存",
                        color = pal.accent,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = { if (!submitting) onDismiss() }) {
                Text("取消", color = pal.textSecondary)
            }
        },
    )
}

@Composable
private fun BoxField(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Column(modifier = modifier) { content() }
}

@Composable
private fun NodeField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    singleLine: Boolean = true,
    minLines: Int = 1,
    keyboardType: KeyboardType = KeyboardType.Text,
    monospace: Boolean = false,
) {
    val pal = LocalMiraiPalette.current
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 11.sp) },
        placeholder = { Text(placeholder, fontSize = 11.sp, color = pal.textMuted) },
        singleLine = singleLine,
        minLines = minLines,
        maxLines = if (singleLine) 1 else 8,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        textStyle = androidx.compose.ui.text.TextStyle(
            fontSize = 12.sp,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            color = pal.textPrimary,
        ),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = pal.inputBg,
            unfocusedContainerColor = pal.inputBg,
            focusedBorderColor = pal.accent,
            unfocusedBorderColor = pal.cardBorder,
        ),
    )
}

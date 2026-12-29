package io.github.zsancc.mirai.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.zsancc.mirai.LogSnapshot
import io.github.zsancc.mirai.MiraiRuntime
import io.github.zsancc.mirai.formatBytes
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun LogsTab() {
    val pal = LocalMiraiPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    var level by remember { mutableStateOf("") }
    var keyword by remember { mutableStateOf("") }
    var autoFollow by remember { mutableStateOf(true) }
    var logSnap by remember { mutableStateOf(LogSnapshot()) }
    val scrollState = rememberScrollState()

    LaunchedEffect(level, keyword) {
        while (true) {
            runCatching { MiraiRuntime.core(ctx).readLogs(level, keyword) }
                .onSuccess { next ->
                    val changed = next.content != logSnap.content
                    logSnap = next
                    if (changed && autoFollow) {
                        scrollState.scrollTo(scrollState.maxValue)
                    }
                }
            delay(1_200L)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text("核心运行日志", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                Text(
                    "命中 ${logSnap.matchLines}/${logSnap.totalLines} 行 · ${formatBytes(logSnap.totalBytes)}",
                    fontSize = 11.sp,
                    color = pal.textMuted,
                )
            }
            Row {
                IconButton(
                    onClick = {
                        if (logSnap.content.isNotEmpty()) {
                            clipboard.setText(AnnotatedString(logSnap.content))
                            MiraiRuntime.showToast("日志已复制到剪贴板")
                        }
                    },
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = "复制日志", tint = pal.textSecondary)
                }
                IconButton(
                    onClick = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).clearLogs() }
                                .onSuccess {
                                    logSnap = LogSnapshot()
                                    MiraiRuntime.showToast("已清空运行日志")
                                }
                        }
                    },
                ) {
                    Icon(Icons.Rounded.DeleteSweep, contentDescription = "清空日志", tint = pal.textSecondary)
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            listOf("" to "全部", "info" to "INFO", "warn" to "WARN", "error" to "ERROR").forEach { (id, label) ->
                val selected = level == id
                Surface(
                    onClick = { level = id },
                    shape = RoundedCornerShape(99.dp),
                    color = if (selected) pal.accent else pal.cardBg,
                    border = BorderStroke(1.dp, if (selected) pal.accent else pal.cardBorder),
                ) {
                    Text(
                        label,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (selected) Color.White else pal.textSecondary,
                        modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                    )
                }
            }
            Spacer(Modifier.weight(1f))
            Surface(
                onClick = { autoFollow = !autoFollow },
                shape = RoundedCornerShape(99.dp),
                color = if (autoFollow) pal.accentSoft else pal.cardBg,
                border = BorderStroke(1.dp, if (autoFollow) pal.accent else pal.cardBorder),
            ) {
                Text(
                    if (autoFollow) "跟随末尾" else "暂停滚动",
                    fontSize = 11.sp,
                    color = if (autoFollow) pal.accent else pal.textMuted,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                )
            }
        }

        OutlinedTextField(
            value = keyword,
            onValueChange = { keyword = it },
            placeholder = { Text("搜索关键词（支持空格多词筛选）", fontSize = 12.sp, color = pal.textMuted) },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = pal.textMuted, modifier = Modifier.size(18.dp)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = pal.cardBg,
                unfocusedContainerColor = pal.cardBg,
                focusedBorderColor = pal.accent,
                unfocusedBorderColor = pal.cardBorder,
            ),
        )

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(Color(0xFF0B1120))
                .padding(12.dp),
        ) {
            if (logSnap.content.isBlank()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text("暂无匹配的运行日志", fontSize = 12.sp, color = Color(0xFF64748B))
                }
            } else {
                SelectionContainer {
                    Text(
                        text = logSnap.content,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = Color(0xFFE2E8F0),
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(scrollState),
                    )
                }
            }
        }
    }
}

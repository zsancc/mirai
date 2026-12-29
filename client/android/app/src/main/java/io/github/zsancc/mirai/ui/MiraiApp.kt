package io.github.zsancc.mirai.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.zsancc.mirai.CoreState
import io.github.zsancc.mirai.MiraiRuntime
import io.github.zsancc.mirai.NodeProfile
import io.github.zsancc.mirai.NodeStatus
import io.github.zsancc.mirai.formatBytes
import io.github.zsancc.mirai.formatRate
import kotlinx.coroutines.launch

@Composable
fun MiraiAppRoot(
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onRequestVpnRestart: () -> Unit,
    onInstallApk: (String) -> Unit,
    onPaletteChanged: (MiraiPalette) -> Unit,
) {
    val state by MiraiRuntime.state.collectAsState()
    val toastMsg by MiraiRuntime.toast.collectAsState()
    var previewThemeId by remember { mutableStateOf<String?>(null) }
    val activePalette = resolveMiraiPalette(previewThemeId ?: state.snapshot.prefs.theme)

    LaunchedEffect(activePalette.id) {
        onPaletteChanged(activePalette)
    }

    MiraiTheme(palette = activePalette) {
        val snackbarHostState = remember { SnackbarHostState() }
        LaunchedEffect(toastMsg) {
            val msg = toastMsg
            if (!msg.isNullOrEmpty()) {
                MiraiRuntime.consumeToast()
                snackbarHostState.showSnackbar(msg)
            }
        }

        val bgBrush = Brush.verticalGradient(listOf(activePalette.canvasTop, activePalette.canvasBottom))
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(bgBrush),
        ) {
            when {
                state.starting && !state.ready -> BootingView(error = state.bootError)
                !state.ready && state.bootError.isNotEmpty() -> BootingView(error = state.bootError)
                else -> MainScreen(
                    state = state,
                    snackbarHostState = snackbarHostState,
                    onRequestConnect = onRequestConnect,
                    onRequestDisconnect = onRequestDisconnect,
                    onRequestVpnRestart = onRequestVpnRestart,
                    onInstallApk = onInstallApk,
                    onPreviewTheme = { previewThemeId = it },
                )
            }
        }
    }
}

@Composable
private fun BootingView(error: String) {
    val pal = LocalMiraiPalette.current
    val ctx = LocalContext.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(28.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = pal.cardBg,
            border = BorderStroke(1.dp, pal.cardBorder),
            shadowElevation = 2.dp,
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 28.dp, vertical = 32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(64.dp)
                        .clip(RoundedCornerShape(20.dp))
                        .background(Brush.linearGradient(listOf(pal.heroConnectedStart, pal.heroConnectedEnd))),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("M", fontSize = 32.sp, fontWeight = FontWeight.ExtraBold, color = Color.White)
                }
                Spacer(Modifier.height(18.dp))
                Text("Mirai", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                Spacer(Modifier.height(8.dp))
                if (error.isEmpty()) {
                    Text("正在启动内置 Mihomo + Mirai 核心...", fontSize = 13.sp, color = pal.textSecondary)
                    Spacer(Modifier.height(20.dp))
                    CircularProgressIndicator(color = pal.accent, strokeWidth = 3.dp, modifier = Modifier.size(28.dp))
                } else {
                    Text(error, fontSize = 13.sp, color = pal.danger)
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = { MiraiRuntime.retryBoot(ctx) },
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                    ) {
                        Text("重新启动核心", color = Color.White)
                    }
                }
            }
        }
    }
}

@Composable
private fun MainScreen(
    state: CoreState,
    snackbarHostState: SnackbarHostState,
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onRequestVpnRestart: () -> Unit,
    onInstallApk: (String) -> Unit,
    onPreviewTheme: (String?) -> Unit,
) {
    val pal = LocalMiraiPalette.current
    var selectedTab by remember { mutableIntStateOf(0) }

    Scaffold(
        containerColor = Color.Transparent,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            Surface(
                color = pal.navBg,
                border = BorderStroke(1.dp, pal.cardBorder.copy(alpha = 0.7f)),
                shadowElevation = 6.dp,
            ) {
                NavigationBar(
                    containerColor = Color.Transparent,
                    tonalElevation = 0.dp,
                ) {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = {
                            onPreviewTheme(null)
                            selectedTab = 0
                        },
                        icon = { Icon(Icons.Rounded.Home, contentDescription = "首页") },
                        label = { Text("首页", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Rounded.Settings, contentDescription = "设置") },
                        label = { Text("设置", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = {
                            onPreviewTheme(null)
                            selectedTab = 2
                        },
                        icon = { Icon(Icons.Rounded.Terminal, contentDescription = "日志") },
                        label = { Text("日志", fontSize = 12.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = pal.accent,
                            selectedTextColor = pal.accent,
                            indicatorColor = pal.accentSoft,
                            unselectedIconColor = pal.textMuted,
                            unselectedTextColor = pal.textMuted,
                        ),
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (selectedTab) {
                0 -> DashboardTab(
                    state = state,
                    onRequestConnect = onRequestConnect,
                    onRequestDisconnect = onRequestDisconnect,
                    onInstallApk = onInstallApk,
                )
                1 -> SettingsTab(
                    state = state,
                    onPreviewTheme = onPreviewTheme,
                    onRequestVpnRestart = onRequestVpnRestart,
                )
                else -> LogsTab()
            }
        }
    }
}

@Composable
private fun DashboardTab(
    state: CoreState,
    onRequestConnect: () -> Unit,
    onRequestDisconnect: () -> Unit,
    onInstallApk: (String) -> Unit,
) {
    val pal = LocalMiraiPalette.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val snap = state.snapshot

    var showNodeDialog by remember { mutableStateOf(false) }
    var editingNode by remember { mutableStateOf<NodeProfile?>(null) }
    var deletingNode by remember { mutableStateOf<NodeStatus?>(null) }

    if (showNodeDialog) {
        NodeEditorDialog(
            initialNode = editingNode,
            onDismiss = {
                showNodeDialog = false
                editingNode = null
            },
        )
    }

    deletingNode?.let { target ->
        AlertDialog(
            onDismissRequest = { deletingNode = null },
            containerColor = pal.cardBg,
            titleContentColor = pal.textPrimary,
            textContentColor = pal.textSecondary,
            title = { Text("删除节点", fontWeight = FontWeight.Bold) },
            text = { Text("确定要删除节点「${target.name}」吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        deletingNode = null
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).deleteNode(target.id.ifBlank { target.name }) }
                                .onSuccess {
                                    MiraiRuntime.updateState(it)
                                    MiraiRuntime.showToast("已删除节点 ${target.name}")
                                }
                                .onFailure { MiraiRuntime.showToast(it.message ?: "删除失败") }
                        }
                    },
                ) {
                    Text("确认删除", color = pal.danger, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingNode = null }) {
                    Text("取消", color = pal.textSecondary)
                }
            },
        )
    }

    val heroStart by animateColorAsState(
        targetValue = when {
            snap.connecting -> pal.heroConnectingStart
            snap.connected -> pal.heroConnectedStart
            else -> pal.heroIdleStart
        },
        animationSpec = tween(420),
        label = "heroStart",
    )
    val heroEnd by animateColorAsState(
        targetValue = when {
            snap.connecting -> pal.heroConnectingEnd
            snap.connected -> pal.heroConnectedEnd
            else -> pal.heroIdleEnd
        },
        animationSpec = tween(420),
        label = "heroEnd",
    )

    val pulse = rememberInfiniteTransition(label = "orbPulse")
    val haloScale by pulse.animateFloat(
        initialValue = 1.0f,
        targetValue = if (snap.connected || snap.connecting) 1.14f else 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "haloScale",
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // 顶部品牌与快捷添加栏
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(Brush.linearGradient(listOf(pal.heroConnectedStart, pal.heroConnectedEnd))),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("M", fontSize = 20.sp, fontWeight = FontWeight.ExtraBold, color = Color.White)
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Mirai", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                            Spacer(Modifier.width(6.dp))
                            Surface(
                                shape = RoundedCornerShape(99.dp),
                                color = pal.accentSoft,
                            ) {
                                Text(
                                    "v${state.clientVersion}",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    color = pal.accent,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                        }
                        Text(
                            "开源双栈加密代理 · 本地自管理",
                            fontSize = 11.sp,
                            color = pal.textMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Surface(
                    onClick = {
                        editingNode = null
                        showNodeDialog = true
                    },
                    shape = RoundedCornerShape(99.dp),
                    color = pal.accentSoft,
                    border = BorderStroke(1.dp, pal.accent.copy(alpha = 0.35f)),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = "添加节点", tint = pal.accent, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("添加", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = pal.accent)
                    }
                }
            }
        }

        // GitHub Release APK 自动更新横幅
        if (snap.clientUpdateVer.isNotBlank() && snap.clientUpdateState.isNotBlank()) {
            item {
                UpdateBannerCard(
                    state = state,
                    onInstallApk = onInstallApk,
                    onRetry = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).retryUpdate() }
                                .onSuccess { MiraiRuntime.updateState(it) }
                        }
                    },
                )
            }
        }

        // 主控 Hero 连接大卡片
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(26.dp))
                    .background(Brush.linearGradient(listOf(heroStart, heroEnd)))
                    .padding(20.dp),
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Surface(
                                shape = RoundedCornerShape(99.dp),
                                color = Color.White.copy(alpha = 0.16f),
                            ) {
                                Text(
                                    text = when {
                                        snap.connecting -> "TUN 隧道启动中"
                                        snap.connected -> "TUN 隧道加密保护中"
                                        snap.nodes.isEmpty() -> "请先导入或添加节点"
                                        else -> "点击右侧按钮一键连接"
                                    },
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = Color.White,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                )
                            }
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = when {
                                    snap.connecting -> "正在连接..."
                                    snap.connected -> "已连接"
                                    else -> "未连接"
                                },
                                fontSize = 28.sp,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = snap.busyText.ifBlank {
                                    snap.selectedNode.ifBlank { "未选择节点" }
                                },
                                fontSize = 13.sp,
                                color = Color.White.copy(alpha = 0.88f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }

                        Spacer(Modifier.width(12.dp))

                        Box(contentAlignment = Alignment.Center) {
                            if (snap.connected || snap.connecting) {
                                Box(
                                    modifier = Modifier
                                        .size(76.dp)
                                        .scale(haloScale)
                                        .clip(CircleShape)
                                        .background(Color.White.copy(alpha = 0.18f)),
                                )
                            }
                            Surface(
                                onClick = {
                                    if (snap.connected || snap.connecting) {
                                        onRequestDisconnect()
                                    } else if (snap.nodes.isEmpty()) {
                                        editingNode = null
                                        showNodeDialog = true
                                    } else {
                                        onRequestConnect()
                                    }
                                },
                                shape = CircleShape,
                                color = Color.White,
                                shadowElevation = 6.dp,
                                modifier = Modifier.size(68.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    if (snap.connecting) {
                                        CircularProgressIndicator(
                                            color = heroStart,
                                            strokeWidth = 3.dp,
                                            modifier = Modifier.size(28.dp),
                                        )
                                    } else {
                                        Icon(
                                            Icons.Rounded.PowerSettingsNew,
                                            contentDescription = if (snap.connected) "断开连接" else "开启连接",
                                            tint = if (snap.connected) pal.danger else pal.accent,
                                            modifier = Modifier.size(32.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(18.dp))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color.Black.copy(alpha = 0.18f))
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        val isGlobal = snap.mode == "global"
                        ModeSegmentPill(
                            label = "绕过大陆",
                            icon = Icons.Rounded.Tune,
                            selected = !isGlobal,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (isGlobal) {
                                    scope.launch {
                                        runCatching { MiraiRuntime.core(ctx).setMode("rule") }
                                            .onSuccess { MiraiRuntime.updateState(it) }
                                            .onFailure { MiraiRuntime.showToast(it.message ?: "切换模式失败") }
                                    }
                                }
                            },
                        )
                        ModeSegmentPill(
                            label = "全局代理",
                            icon = Icons.Rounded.Public,
                            selected = isGlobal,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (!isGlobal) {
                                    scope.launch {
                                        runCatching { MiraiRuntime.core(ctx).setMode("global") }
                                            .onSuccess { MiraiRuntime.updateState(it) }
                                            .onFailure { MiraiRuntime.showToast(it.message ?: "切换模式失败") }
                                    }
                                }
                            },
                        )
                    }
                }
            }
        }

        // 错误或状态提示条
        if (snap.errorText.isNotBlank() || snap.noticeText.isNotBlank()) {
            item {
                val isErr = snap.errorText.isNotBlank()
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = if (isErr) pal.dangerSoft else pal.warnSoft,
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = if (isErr) pal.danger else pal.warn,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isErr) snap.errorText else snap.noticeText,
                            fontSize = 12.sp,
                            color = if (isErr) pal.danger else pal.warn,
                        )
                    }
                }
            }
        }

        // 双列 Bento 遥测仪表卡（实时速率 + 网络与官方 Geo 状态）
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("实时速率", fontSize = 11.sp, color = pal.textMuted, fontWeight = FontWeight.Medium)
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.ArrowDownward, contentDescription = null, tint = pal.accent, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(
                                formatRate(snap.downRate),
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textPrimary,
                                maxLines = 1,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.ArrowUpward, contentDescription = null, tint = pal.textMuted, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(
                                formatRate(snap.upRate),
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                color = pal.textSecondary,
                                maxLines = 1,
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "累计 ${formatBytes(snap.upTotal + snap.downTotal)}",
                            fontSize = 11.sp,
                            color = pal.textMuted,
                        )
                    }
                }

                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("网络与规则", fontSize = 11.sp, color = pal.textMuted, fontWeight = FontWeight.Medium)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "MTU ${state.effectiveTunMtu}",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = pal.textPrimary,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "混合端口 :${if (snap.activeMixedPort > 0) snap.activeMixedPort else snap.prefs.mixedPort}",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = pal.textSecondary,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            when {
                                snap.updatingGeo -> "正在拉取官方 Geo..."
                                snap.geoReady -> "官方 Geo 规则已就绪"
                                else -> "首次连接自动补拉 Geo"
                            },
                            fontSize = 11.sp,
                            color = if (snap.geoReady) pal.ok else pal.warn,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        // 节点区标题 + 一键全测速
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("代理节点", fontSize = 16.sp, fontWeight = FontWeight.Bold, color = pal.textPrimary)
                    Spacer(Modifier.width(8.dp))
                    Surface(shape = RoundedCornerShape(99.dp), color = pal.accentSoft) {
                        Text(
                            "${snap.nodes.size}",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = pal.accent,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                    }
                }

                if (snap.nodes.isNotEmpty()) {
                    Surface(
                        onClick = {
                            if (!snap.testingDelays) {
                                scope.launch {
                                    runCatching { MiraiRuntime.core(ctx).testDelayAll() }
                                        .onSuccess { MiraiRuntime.updateState(it) }
                                        .onFailure { MiraiRuntime.showToast(it.message ?: "测速失败") }
                                }
                            }
                        },
                        shape = RoundedCornerShape(99.dp),
                        color = pal.cardBg,
                        border = BorderStroke(1.dp, pal.cardBorder),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (snap.testingDelays) {
                                CircularProgressIndicator(color = pal.accent, strokeWidth = 2.dp, modifier = Modifier.size(14.dp))
                            } else {
                                Icon(Icons.Rounded.Speed, contentDescription = null, tint = pal.accent, modifier = Modifier.size(15.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(if (snap.testingDelays) "测速中..." else "全部测速", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = pal.textPrimary)
                        }
                    }
                }
            }
        }

        if (snap.nodes.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = pal.cardBg,
                    border = BorderStroke(1.dp, pal.cardBorder),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text("尚未配置任何代理节点", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = pal.textPrimary)
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "支持粘贴服务端生成的 mirai:// 链接、Base64 订阅或手动填写节点参数",
                            fontSize = 12.sp,
                            color = pal.textMuted,
                        )
                        Spacer(Modifier.height(14.dp))
                        Button(
                            onClick = {
                                editingNode = null
                                showNodeDialog = true
                            },
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("导入 mirai:// 或手动添加", color = Color.White, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        } else {
            itemsIndexed(snap.nodes, key = { idx, node -> "${idx}_${node.id.ifBlank { node.name }}" }) { _, node ->
                NodeItemCard(
                    node = node,
                    onSelect = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).selectNode(node.name) }
                                .onSuccess {
                                    MiraiRuntime.updateState(it)
                                    MiraiRuntime.showToast("已切换至 ${node.name}")
                                }
                                .onFailure { MiraiRuntime.showToast(it.message ?: "切换节点失败") }
                        }
                    },
                    onTestDelay = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).testDelayOne(node.name) }
                                .onSuccess { MiraiRuntime.updateState(it) }
                                .onFailure { MiraiRuntime.showToast(it.message ?: "单节点测速失败") }
                        }
                    },
                    onEdit = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).listNodeProfiles() }
                                .onSuccess { list ->
                                    val found = list.firstOrNull {
                                        (node.id.isNotBlank() && it.id == node.id) || it.name == node.name
                                    }
                                    if (found != null) {
                                        editingNode = found
                                        showNodeDialog = true
                                    } else {
                                        MiraiRuntime.showToast("未找到该节点详情")
                                    }
                                }
                                .onFailure { MiraiRuntime.showToast(it.message ?: "读取节点配置失败") }
                        }
                    },
                    onCopyLink = {
                        scope.launch {
                            runCatching { MiraiRuntime.core(ctx).exportNodeLink(node.id.ifBlank { node.name }) }
                                .onSuccess { link ->
                                    clipboard.setText(AnnotatedString(link))
                                    MiraiRuntime.showToast("已复制 ${node.name} 的 mirai:// 链接")
                                }
                                .onFailure { MiraiRuntime.showToast(it.message ?: "该节点不支持导出 mirai:// 链接") }
                        }
                    },
                    onDelete = { deletingNode = node },
                )
            }
        }

        item { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun ModeSegmentPill(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(38.dp),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) Color.White else Color.Transparent,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (selected) Color(0xFF0F172A) else Color.White.copy(alpha = 0.85f),
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                label,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = if (selected) Color(0xFF0F172A) else Color.White.copy(alpha = 0.90f),
            )
        }
    }
}

@Composable
private fun NodeItemCard(
    node: NodeStatus,
    onSelect: () -> Unit,
    onTestDelay: () -> Unit,
    onEdit: () -> Unit,
    onCopyLink: () -> Unit,
    onDelete: () -> Unit,
) {
    val pal = LocalMiraiPalette.current
    val borderColor = if (node.selected) pal.accent else pal.cardBorder
    val bgColor = if (node.selected) pal.cardElevated else pal.cardBg
    var menuExpanded by remember { mutableStateOf(false) }

    Surface(
        onClick = onSelect,
        shape = RoundedCornerShape(18.dp),
        color = bgColor,
        border = BorderStroke(if (node.selected) 1.5.dp else 1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 14.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (node.selected) {
                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = pal.accent, modifier = Modifier.size(20.dp))
            } else {
                Box(
                    modifier = Modifier
                        .size(20.dp)
                        .border(1.5.dp, pal.textMuted.copy(alpha = 0.45f), CircleShape),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = node.name,
                    fontSize = 14.sp,
                    fontWeight = if (node.selected) FontWeight.SemiBold else FontWeight.Medium,
                    color = pal.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val meta = buildString {
                    if (node.endpointSummary.isNotBlank()) append(node.endpointSummary)
                    val nodeBytes = node.upBytes + node.downBytes
                    if (nodeBytes > 0L) {
                        if (isNotEmpty()) append(" · ")
                        append("↑${formatBytes(node.upBytes)} ↓${formatBytes(node.downBytes)}")
                    }
                }
                if (meta.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = meta,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = pal.textMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Spacer(Modifier.width(6.dp))

            val (pillText, pillFg, pillBg) = when {
                node.testing -> Triple("...", pal.accent, pal.accentSoft)
                node.delayMs < 0L -> Triple("超时", pal.danger, pal.dangerSoft)
                node.delayMs == 0L -> Triple("测速", pal.textMuted, pal.inputBg)
                node.delayMs < 130L -> Triple("${node.delayMs} ms", pal.ok, pal.okSoft)
                node.delayMs < 280L -> Triple("${node.delayMs} ms", pal.warn, pal.warnSoft)
                else -> Triple("${node.delayMs} ms", pal.danger, pal.dangerSoft)
            }
            Surface(
                onClick = onTestDelay,
                shape = RoundedCornerShape(99.dp),
                color = pillBg,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (node.testing) {
                        CircularProgressIndicator(color = pillFg, strokeWidth = 1.8.dp, modifier = Modifier.size(12.dp))
                    } else {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = pillFg, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(2.dp))
                        Text(pillText, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = pillFg)
                    }
                }
            }

            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(34.dp),
                ) {
                    Icon(Icons.Rounded.MoreVert, contentDescription = "节点操作", tint = pal.textMuted, modifier = Modifier.size(18.dp))
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text("编辑节点") },
                        leadingIcon = { Icon(Icons.Rounded.Edit, contentDescription = null, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            menuExpanded = false
                            onEdit()
                        },
                    )
                    if (node.type.equals("mirai", ignoreCase = true)) {
                        DropdownMenuItem(
                            text = { Text("复制 mirai:// 链接") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            onClick = {
                                menuExpanded = false
                                onCopyLink()
                            },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text("删除节点", color = pal.danger) },
                        leadingIcon = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = pal.danger, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            menuExpanded = false
                            onDelete()
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun UpdateBannerCard(
    state: CoreState,
    onInstallApk: (String) -> Unit,
    onRetry: () -> Unit,
) {
    val pal = LocalMiraiPalette.current
    val snap = state.snapshot
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = pal.cardBg,
        border = BorderStroke(1.2.dp, pal.accent.copy(alpha = 0.55f)),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = pal.accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = when (snap.clientUpdateState) {
                        "downloading" -> "正在从 GitHub 下载新版 ${snap.clientUpdateVer} (${snap.clientUpdatePercent}%)"
                        "ready" -> "新版本 ${snap.clientUpdateVer} 已通过 SHA-256 校验就绪"
                        "error" -> "新版本 ${snap.clientUpdateVer} 下载失败"
                        else -> "GitHub 发现新版本 ${snap.clientUpdateVer}"
                    },
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = pal.textPrimary,
                    modifier = Modifier.weight(1f),
                )
            }
            if (snap.clientUpdateNotes.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(snap.clientUpdateNotes, fontSize = 12.sp, color = pal.textSecondary, maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
            if (snap.clientUpdateState == "downloading") {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { (snap.clientUpdatePercent / 100f).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(99.dp)),
                    color = pal.accent,
                    trackColor = pal.accentSoft,
                )
            } else if (snap.clientUpdateState == "ready" && state.stagedApkPath.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onInstallApk(state.stagedApkPath) },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = pal.accent),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                ) {
                    Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("立即安装升级", fontSize = 13.sp, color = Color.White, fontWeight = FontWeight.SemiBold)
                }
            } else if (snap.clientUpdateState == "error") {
                Spacer(Modifier.height(6.dp))
                if (snap.clientUpdateError.isNotBlank()) {
                    Text(snap.clientUpdateError, fontSize = 11.sp, color = pal.danger)
                }
                TextButton(onClick = onRetry) {
                    Text("重试下载", color = pal.accent)
                }
            }
        }
    }
}

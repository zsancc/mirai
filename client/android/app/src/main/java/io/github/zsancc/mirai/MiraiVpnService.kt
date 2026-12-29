package io.github.zsancc.mirai

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class MiraiVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "io.github.zsancc.mirai.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "io.github.zsancc.mirai.ACTION_DISCONNECT"
        const val ACTION_RESTART = "io.github.zsancc.mirai.ACTION_RESTART"
        private const val CHANNEL_ID = "mirai_vpn_channel"
        private const val NOTIF_ID = 1007
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private var tunPfd: ParcelFileDescriptor? = null
    private var notifJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        MiraiRuntime.init(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                serviceScope.launch {
                    opMutex.withLock { stopTunnelInternal() }
                }
            }
            ACTION_RESTART -> {
                startForeground(NOTIF_ID, buildNotification("正在应用新网络参数...", "", false))
                serviceScope.launch {
                    opMutex.withLock {
                        teardownTunnelOnly()
                        startTunnelInternal()
                    }
                }
            }
            else -> {
                startForeground(NOTIF_ID, buildNotification("正在建立 Mirai 隧道...", "", false))
                serviceScope.launch {
                    opMutex.withLock { startTunnelInternal() }
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        serviceScope.launch {
            opMutex.withLock { stopTunnelInternal() }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkMonitor()
        notifJob?.cancel()
        closeTunPfd()
        serviceScope.cancel()
        MiraiRuntime.setVpnActive(false)
        super.onDestroy()
    }

    private suspend fun startTunnelInternal() {
        val core = MiraiRuntime.core(this)
        MiraiRuntime.setVpnActive(true)
        try {
            updateNotification("正在检查节点配置与官方 Geo 规则...", "", false)
            val preState = core.prepareConnect()
            MiraiRuntime.updateState(preState)

            val mtu = preState.effectiveTunMtu.coerceIn(1280, 1500)
            updateNotification("正在建立系统 TUN 网卡 (MTU $mtu)...", "", false)

            closeTunPfd()
            val routePlan = VpnRoutePlanner.plan(preState.effectiveTunBypassCidrs)
            val builder = Builder()
                .setSession("Mirai")
                .setMtu(mtu)
                .addAddress("172.19.0.1", 30)
                .addDnsServer("172.19.0.2")
                .addAddress("fdfe:dcba:9876::1", 126)

            for (r in routePlan.ipv4Routes) {
                runCatching { builder.addRoute(r.address, r.prefixLength) }
            }
            for (r in routePlan.ipv6Routes) {
                runCatching { builder.addRoute(r.address, r.prefixLength) }
            }

            // 防回环：排除本 App（包含同 UID 的 libmiraicore.so 与内嵌 Mihomo 子进程）
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in preState.snapshot.prefs.bypassApps) {
                val cleanPkg = pkg.trim()
                if (cleanPkg.isNotEmpty() && cleanPkg != packageName) {
                    runCatching { builder.addDisallowedApplication(cleanPkg) }
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val pfd = builder.establish()
                ?: error("系统未授予 VPN 连接权限或创建 TUN 接口失败")
            tunPfd = pfd

            core.sendTunFd(pfd)
            val connectedState = core.connectWithTun(mtu)
            MiraiRuntime.updateState(connectedState)

            registerNetworkMonitor()
            startNotificationTicker()
        } catch (e: Throwable) {
            closeTunPfd()
            runCatching { core.disconnect() }
            runCatching { MiraiRuntime.updateState(core.status()) }
            MiraiRuntime.showToast(e.message ?: "建立连接失败")
            MiraiRuntime.setVpnActive(false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private suspend fun teardownTunnelOnly() {
        unregisterNetworkMonitor()
        notifJob?.cancel()
        notifJob = null
        val core = MiraiRuntime.core(this)
        runCatching { core.disconnect() }
        closeTunPfd()
    }

    private suspend fun stopTunnelInternal() {
        teardownTunnelOnly()
        val core = MiraiRuntime.core(this)
        runCatching { MiraiRuntime.updateState(core.status()) }
        MiraiRuntime.setVpnActive(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTunPfd() {
        val p = tunPfd
        tunPfd = null
        if (p != null) {
            runCatching { p.close() }
        }
    }

    private fun startNotificationTicker() {
        notifJob?.cancel()
        notifJob = serviceScope.launch {
            while (isActive) {
                val st = MiraiRuntime.state.value.snapshot
                if (!st.connected && !st.connecting) {
                    opMutex.withLock {
                        if (tunPfd != null) {
                            closeTunPfd()
                            unregisterNetworkMonitor()
                            MiraiRuntime.setVpnActive(false)
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        }
                    }
                    break
                }
                val modeLabel = if (st.mode == "global") "全局代理" else "绕过大陆"
                val nodeLabel = st.selectedNode.ifEmpty { "自动选择" }
                val title = "Mirai · $modeLabel · $nodeLabel"
                val sub = "↑ ${formatRate(st.upRate)}   ↓ ${formatRate(st.downRate)}"
                updateNotification(title, sub, true)
                delay(1_500L)
            }
        }
    }

    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        var lastNetId: Long = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    runCatching { setUnderlyingNetworks(arrayOf(network)) }
                }
                val netId = network.networkHandle
                if (lastNetId != -1L && lastNetId != netId) {
                    val dns = cm.getLinkProperties(network)?.dnsServers
                        ?.mapNotNull { it.hostAddress?.trim() }
                        ?.filter { it.isNotEmpty() }
                        .orEmpty()
                    serviceScope.launch {
                        MiraiRuntime.core(this@MiraiVpnService).notifyNetworkChanged(dns)
                    }
                }
                lastNetId = netId
            }

            override fun onLost(network: Network) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    runCatching { setUnderlyingNetworks(null) }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(CHANNEL_ID, "Mirai 隧道服务", NotificationManager.IMPORTANCE_LOW).apply {
                description = "显示 Mirai 当前连接节点与实时速率"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun updateNotification(title: String, content: String, showDisconnect: Boolean) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(title, content, showDisconnect))
    }

    private fun buildNotification(title: String, content: String, showDisconnect: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        builder
            .setSmallIcon(R.drawable.ic_mirai_stat)
            .setContentTitle(title)
            .setContentText(content.ifEmpty { "点击打开主界面" })
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)

        if (showDisconnect) {
            val stopIntent = PendingIntent.getService(
                this,
                1,
                Intent(this, MiraiVpnService::class.java).apply { action = ACTION_DISCONNECT },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(
                Notification.Action.Builder(null, "断开连接", stopIntent).build(),
            )
        }
        return builder.build()
    }
}

package io.github.zsancc.mirai

import android.content.Context
import android.content.Intent
import android.os.Build
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * 全局单例协调器：在 Activity、VpnService 与系统快捷开关磁贴之间共享 CoreClient 与实时状态流。
 */
object MiraiRuntime {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var coreClient: CoreClient? = null

    @Volatile
    private var uiVisible: Boolean = false

    @Volatile
    private var vpnActive: Boolean = false

    private var pollJob: Job? = null

    private val _state = MutableStateFlow(CoreState())
    val state: StateFlow<CoreState> = _state.asStateFlow()

    private val _toast = MutableStateFlow<String?>(null)
    val toast: StateFlow<String?> = _toast.asStateFlow()

    fun init(context: Context): CoreClient {
        synchronized(lock) {
            val existing = coreClient
            if (existing != null) return existing
            val appCtx = context.applicationContext
            appContext = appCtx
            installCrashRecorder(appCtx)
            val client = CoreClient(appCtx)
            coreClient = client
            startBoot(client)
            return client
        }
    }

    private fun installCrashRecorder(appCtx: Context) {
        val prev = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val logDir = File(appCtx.filesDir, "mirai/logs").apply { mkdirs() }
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val text = "[${System.currentTimeMillis()}] FATAL on ${thread.name}\n$sw\n"
                File(logDir, "android-crash.log").writeText(text, Charsets.UTF_8)
                File(logDir, "mihomo.log").appendText("level=error msg=\"android-ui-crash: ${throwable.javaClass.simpleName}: ${throwable.message}\"\n")
            }
            prev?.uncaughtException(thread, throwable)
        }
    }

    fun core(context: Context): CoreClient = coreClient ?: init(context)

    fun showToast(msg: String) {
        _toast.value = msg
    }

    fun consumeToast() {
        _toast.value = null
    }

    fun updateState(next: CoreState) {
        _state.value = next
        vpnActive = next.snapshot.connected || next.snapshot.connecting
        appContext?.let { MiraiQuickTileService.requestRefresh(it) }
    }

    fun markBootError(msg: String) {
        _state.value = _state.value.copy(starting = false, bootError = msg)
    }

    fun setUiVisible(visible: Boolean) {
        uiVisible = visible
        if (visible) {
            ensurePolling()
        }
    }

    fun setVpnActive(active: Boolean) {
        vpnActive = active
        if (active) {
            ensurePolling()
        }
        appContext?.let { MiraiQuickTileService.requestRefresh(it) }
    }

    private fun startBoot(client: CoreClient) {
        scope.launch {
            runCatching {
                client.ensureStarted()
                client.status()
            }.onSuccess { st ->
                updateState(st)
                ensurePolling()
            }.onFailure { err ->
                markBootError(err.message ?: "启动核心引擎失败")
            }
        }
    }

    fun retryBoot(context: Context) {
        val client = core(context)
        _state.value = _state.value.copy(starting = true, bootError = "")
        startBoot(client)
    }

    fun refreshNow(context: Context) {
        val client = core(context)
        scope.launch {
            runCatching { client.status() }.onSuccess { updateState(it) }
        }
    }

    private fun ensurePolling() {
        synchronized(lock) {
            if (pollJob?.isActive == true) return
            pollJob = scope.launch {
                while (isActive) {
                    val c = coreClient
                    if (c != null && (uiVisible || vpnActive)) {
                        runCatching { c.status() }.onSuccess { updateState(it) }
                        delay(1_000L)
                    } else {
                        delay(3_000L)
                    }
                }
            }
        }
    }

    fun startVpnConnect(context: Context) {
        val intent = Intent(context, MiraiVpnService::class.java).apply {
            action = MiraiVpnService.ACTION_CONNECT
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun startVpnDisconnect(context: Context) {
        val intent = Intent(context, MiraiVpnService::class.java).apply {
            action = MiraiVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }

    fun startVpnRestart(context: Context) {
        val intent = Intent(context, MiraiVpnService::class.java).apply {
            action = MiraiVpnService.ACTION_RESTART
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }
}

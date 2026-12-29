package io.github.zsancc.mirai

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.SecureRandom

/**
 * 管理内嵌于 nativeLibraryDir/libmiraicore.so 的 Go + Mihomo + Mirai 守护进程，提供本地认证 RPC 与 SCM_RIGHTS TUN FD 交接。
 */
class CoreClient(private val appContext: Context) {
    private val lock = Any()
    private var process: Process? = null
    private var baseUrl: String = ""
    private var tunSockPath: String = ""
    private var rpcSecret: String = ""

    private fun generateSecret(): String {
        val bytes = ByteArray(20)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun activeSystemDnsServers(): List<String> {
        return runCatching {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val net = cm.activeNetwork ?: return emptyList()
            val lp = cm.getLinkProperties(net) ?: return emptyList()
            lp.dnsServers.mapNotNull { it.hostAddress?.trim() }.filter { it.isNotEmpty() }
        }.getOrDefault(emptyList())
    }

    fun ensureStarted() {
        synchronized(lock) {
            val existing = process
            if (existing != null && existing.isAlive && baseUrl.isNotEmpty()) {
                return
            }
            stopLocked()

            val coreBin = File(appContext.applicationInfo.nativeLibraryDir, "libmiraicore.so")
            check(coreBin.isFile) { "未找到核心组件 (${coreBin.absolutePath})，请重新安装对应架构的 APK" }
            if (!coreBin.canExecute()) {
                coreBin.setExecutable(true, true)
            }

            val dataDir = File(appContext.filesDir, "mirai").apply { mkdirs() }
            val sockFile = File(dataDir, "tun_fd.sock")
            val secret = generateSecret()
            val dnsList = activeSystemDnsServers().joinToString(",")

            val cmd = mutableListOf(
                coreBin.absolutePath,
                "--data-dir", dataDir.absolutePath,
                "--listen", "127.0.0.1:0",
                "--secret", secret,
                "--tun-sock", sockFile.absolutePath,
            )
            if (dnsList.isNotEmpty()) {
                cmd.add("--dns")
                cmd.add(dnsList)
            }

            val pb = ProcessBuilder(cmd)
            pb.directory(dataDir)
            pb.redirectErrorStream(true)
            pb.environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"

            val proc = pb.start()
            val reader = BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8))
            var readyLine: String? = null
            val startupLogs = StringBuilder()

            val deadline = System.currentTimeMillis() + 8_000L
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) break
                val line = reader.readLine() ?: break
                if (line.startsWith("READY ")) {
                    readyLine = line.removePrefix("READY ").trim()
                    break
                }
                if (startupLogs.length < 2048) {
                    startupLogs.append(line).append('\n')
                }
            }

            if (readyLine == null) {
                proc.destroyForcibly()
                error("核心服务启动失败：${startupLogs.toString().trim().ifEmpty { "进程提前退出" }}")
            }

            val meta = JSONObject(readyLine)
            val addr = meta.getString("addr")
            val sock = meta.optString("sock", sockFile.absolutePath)

            Thread({
                runCatching {
                    while (reader.readLine() != null) {
                        // drain stdout/stderr
                    }
                }
            }, "mirai-core-stdout").apply {
                isDaemon = true
                start()
            }

            process = proc
            baseUrl = "http://$addr"
            tunSockPath = sock
            rpcSecret = secret
        }
    }

    fun sendTunFd(pfd: ParcelFileDescriptor) {
        ensureStarted()
        val sockPath = synchronized(lock) { tunSockPath }
        val localSocket = LocalSocket()
        try {
            localSocket.connect(LocalSocketAddress(sockPath, LocalSocketAddress.Namespace.FILESYSTEM))
            localSocket.soTimeout = 5_000
            localSocket.setFileDescriptorsForSend(arrayOf(pfd.fileDescriptor))
            localSocket.outputStream.write(byteArrayOf('F'.code.toByte(), 'D'.code.toByte()))
            localSocket.outputStream.flush()
            val reply = BufferedReader(InputStreamReader(localSocket.inputStream)).readLine().orEmpty()
            check(reply == "OK") { "核心未成功接收 TUN 句柄: $reply" }
        } finally {
            runCatching { localSocket.close() }
        }
    }

    private fun requestRaw(method: String, path: String, body: JSONObject? = null, readTimeoutMs: Int = 30_000): JSONObject {
        ensureStarted()
        val (urlBase, token) = synchronized(lock) { baseUrl to rpcSecret }
        val conn = (URL(urlBase + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5_000
            readTimeout = readTimeoutMs
            setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { os ->
                    os.write(body.toString().toByteArray(Charsets.UTF_8))
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrNull() ?: JSONObject()
            if (code !in 200..299 || !json.optBoolean("ok", true)) {
                val errMsg = json.optString("error", "").ifEmpty { "核心接口返回 HTTP $code" }
                throw IllegalStateException(errMsg)
            }
            return json
        } finally {
            conn.disconnect()
        }
    }

    suspend fun status(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("GET", "/api/status", readTimeoutMs = 8_000))
    }

    suspend fun listNodeProfiles(): List<NodeProfile> = withContext(Dispatchers.IO) {
        CoreJsonParser.parseNodeProfiles(requestRaw("GET", "/api/nodes", readTimeoutMs = 10_000))
    }

    suspend fun importNodes(text: String): Pair<CoreState, Int> = withContext(Dispatchers.IO) {
        val resp = requestRaw("POST", "/api/nodes/import", JSONObject().put("text", text), readTimeoutMs = 20_000)
        CoreJsonParser.parseCoreState(resp) to resp.optInt("importedCount", 0)
    }

    suspend fun saveNode(profile: NodeProfile): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/nodes/save", profile.toJson(), readTimeoutMs = 20_000))
    }

    suspend fun deleteNode(idOrName: String): CoreState = withContext(Dispatchers.IO) {
        val payload = JSONObject().put("id", idOrName)
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/nodes/delete", payload, readTimeoutMs = 15_000))
    }

    suspend fun exportNodeLink(idOrName: String): String = withContext(Dispatchers.IO) {
        val q = URLEncoder.encode(idOrName, "UTF-8")
        requestRaw("GET", "/api/nodes/export?id=$q", readTimeoutMs = 10_000).optString("link", "")
    }

    suspend fun prepareConnect(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/prepare-connect", JSONObject(), readTimeoutMs = 35_000))
    }

    suspend fun connectWithTun(mtu: Int): CoreState = withContext(Dispatchers.IO) {
        val payload = JSONObject().put("mtu", mtu)
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/connect", payload, readTimeoutMs = 90_000))
    }

    suspend fun disconnect(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/disconnect", JSONObject(), readTimeoutMs = 15_000))
    }

    suspend fun selectNode(name: String): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/select-node", JSONObject().put("name", name), readTimeoutMs = 15_000))
    }

    suspend fun setMode(mode: String): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/mode", JSONObject().put("mode", mode), readTimeoutMs = 15_000))
    }

    suspend fun testDelayOne(name: String): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/delay/one", JSONObject().put("name", name), readTimeoutMs = 20_000))
    }

    suspend fun testDelayAll(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/delay/all", JSONObject(), readTimeoutMs = 30_000))
    }

    suspend fun savePrefs(prefs: LocalPreferences): Pair<CoreState, Boolean> = withContext(Dispatchers.IO) {
        val payload = JSONObject().put("prefs", prefs.toJson())
        val resp = requestRaw("POST", "/api/prefs", payload, readTimeoutMs = 20_000)
        CoreJsonParser.parseCoreState(resp) to resp.optBoolean("needsVpnRestart", false)
    }

    suspend fun updateGeoRules(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/geo/update", JSONObject(), readTimeoutMs = 240_000))
    }

    suspend fun checkForUpdates(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/update/check", JSONObject(), readTimeoutMs = 35_000))
    }

    suspend fun retryUpdate(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/retry-update", JSONObject(), readTimeoutMs = 15_000))
    }

    suspend fun resetStats(): CoreState = withContext(Dispatchers.IO) {
        CoreJsonParser.parseCoreState(requestRaw("POST", "/api/reset-stats", JSONObject(), readTimeoutMs = 10_000))
    }

    suspend fun notifyNetworkChanged(dnsServers: List<String>) = withContext(Dispatchers.IO) {
        runCatching {
            val payload = JSONObject().put("dnsServers", JSONArray(dnsServers))
            requestRaw("POST", "/api/network-changed", payload, readTimeoutMs = 5_000)
        }
    }

    suspend fun readLogs(level: String, keyword: String): LogSnapshot = withContext(Dispatchers.IO) {
        val q = "level=${URLEncoder.encode(level, "UTF-8")}&q=${URLEncoder.encode(keyword, "UTF-8")}"
        CoreJsonParser.parseLogs(requestRaw("GET", "/api/logs?$q", readTimeoutMs = 10_000))
    }

    suspend fun clearLogs() = withContext(Dispatchers.IO) {
        requestRaw("POST", "/api/logs/clear", JSONObject(), readTimeoutMs = 8_000)
    }

    fun shutdown() {
        synchronized(lock) {
            runCatching { requestRaw("POST", "/api/shutdown", JSONObject(), readTimeoutMs = 2_000) }
            stopLocked()
        }
    }

    private fun stopLocked() {
        val p = process
        process = null
        baseUrl = ""
        tunSockPath = ""
        rpcSecret = ""
        if (p != null) {
            runCatching { p.destroy() }
            runCatching { p.destroyForcibly() }
        }
    }
}

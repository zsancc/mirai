package io.github.zsancc.mirai

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

data class NodeStatus(
    val id: String = "",
    val name: String,
    val type: String = "mirai",
    val endpointSummary: String = "",
    val transport: String = "auto",
    val delayMs: Long = 0,
    val testing: Boolean = false,
    val upBytes: Long = 0,
    val downBytes: Long = 0,
    val selected: Boolean = false,
)

data class NodeProfile(
    val id: String = "",
    val name: String = "",
    val type: String = "mirai",
    val server: String = "",
    val port: Int = 8443,
    val udpPort: Int = 0,
    val udpPorts: String = "",
    val transport: String = "auto",
    val publicKey: String = "",
    val userId: String = "",
    val psk: String = "",
    val cipher: String = "aes-256-gcm",
    val obfsSeed: String = "",
    val udpCc: String = "mirai",
    val udpUpMbps: Int = 0,
    val udpDownMbps: Int = 0,
    val udpMtu: Int = 0,
    val disable0Rtt: Boolean = false,
    val rawProxyYaml: String = "",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        if (id.isNotBlank()) put("id", id)
        put("name", name.trim())
        put("type", type.ifBlank { "mirai" })
        put("server", server.trim())
        put("port", port)
        if (udpPort > 0) put("udpPort", udpPort)
        if (udpPorts.isNotBlank()) put("udpPorts", udpPorts.trim())
        put("transport", transport.ifBlank { "auto" })
        put("publicKey", publicKey.trim())
        put("userId", userId.trim())
        put("psk", psk.trim())
        put("cipher", cipher.ifBlank { "aes-256-gcm" })
        if (obfsSeed.isNotBlank()) put("obfsSeed", obfsSeed.trim())
        put("udpCc", udpCc.ifBlank { "mirai" })
        if (udpUpMbps > 0) put("udpUpMbps", udpUpMbps)
        if (udpDownMbps > 0) put("udpDownMbps", udpDownMbps)
        if (udpMtu > 0) put("udpMtu", udpMtu)
        if (disable0Rtt) put("disable0Rtt", true)
        if (rawProxyYaml.isNotBlank()) put("rawProxyYaml", rawProxyYaml)
    }
}

data class LocalPreferences(
    val mode: String = "rule",
    val selectedNode: String = "",
    val mixedPort: Int = 17890,
    val allowLan: Boolean = false,
    val tunStack: String = "",
    val tunMtu: Int = 0,
    val dnsMode: String = "",
    val disableQuic: Boolean = false,
    val realIpDomains: List<String> = emptyList(),
    val proxyDomains: List<String> = emptyList(),
    val directDomains: List<String> = emptyList(),
    val bypassCidrs: List<String> = emptyList(),
    val directProcesses: List<String> = emptyList(),
    val bypassApps: List<String> = emptyList(),
    val customYamlOverride: String = "",
    val autoConnect: Boolean = false,
    val autoCheckUpdate: Boolean = true,
    val theme: String = "emerald",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("mode", if (mode == "global") "global" else "rule")
        put("selectedNode", selectedNode)
        put("mixedPort", mixedPort)
        put("allowLan", allowLan)
        put("tunStack", tunStack)
        put("tunMtu", tunMtu)
        put("dnsMode", dnsMode)
        put("disableQuic", disableQuic)
        put("realIpDomains", JSONArray(realIpDomains))
        put("proxyDomains", JSONArray(proxyDomains))
        put("directDomains", JSONArray(directDomains))
        put("bypassCidrs", JSONArray(bypassCidrs))
        put("directProcesses", JSONArray(directProcesses))
        put("bypassApps", JSONArray(bypassApps))
        put("customYamlOverride", customYamlOverride)
        put("autoConnect", autoConnect)
        put("autoCheckUpdate", autoCheckUpdate)
        put("theme", theme)
    }
}

data class StatusSnapshot(
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val testingDelays: Boolean = false,
    val updatingGeo: Boolean = false,
    val checkingUpdate: Boolean = false,
    val busyText: String = "",
    val errorText: String = "",
    val noticeText: String = "",
    val mode: String = "rule",
    val selectedNode: String = "",
    val nodes: List<NodeStatus> = emptyList(),
    val upTotal: Long = 0,
    val downTotal: Long = 0,
    val upRate: Long = 0,
    val downRate: Long = 0,
    val coreVersion: String = "",
    val coreReady: Boolean = true,
    val geoReady: Boolean = false,
    val geoUpdatedAt: Long = 0,
    val geoDegraded: Boolean = false,
    val activeMixedPort: Int = 17890,
    val tunEnabled: Boolean = false,
    val clientUpdateVer: String = "",
    val clientUpdateNotes: String = "",
    val clientUpdateUrl: String = "",
    val clientUpdateState: String = "",
    val clientUpdatePercent: Int = 0,
    val clientUpdateError: String = "",
    val prefs: LocalPreferences = LocalPreferences(),
)

data class CoreState(
    val ready: Boolean = false,
    val starting: Boolean = true,
    val bootError: String = "",
    val clientVersion: String = BuildConfig.VERSION_NAME,
    val effectiveTunMtu: Int = 1360,
    val effectiveTunBypassCidrs: List<String> = emptyList(),
    val stagedApkPath: String = "",
    val snapshot: StatusSnapshot = StatusSnapshot(),
)

data class LogSnapshot(
    val totalBytes: Long = 0,
    val truncated: Boolean = false,
    val totalLines: Int = 0,
    val matchLines: Int = 0,
    val content: String = "",
)

object CoreJsonParser {
    private fun JSONObject.optCleanString(key: String, fallback: String = ""): String {
        if (!has(key) || isNull(key)) return fallback
        return optString(key, fallback)
    }

    private fun jsonArrayToStrings(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            if (arr.isNull(i)) continue
            val s = arr.optString(i, "").trim()
            if (s.isNotEmpty()) out.add(s)
        }
        return out
    }

    fun parseNodeProfiles(root: JSONObject): List<NodeProfile> {
        val arr = root.optJSONArray("nodes") ?: return emptyList()
        val out = ArrayList<NodeProfile>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(
                NodeProfile(
                    id = o.optCleanString("id"),
                    name = o.optCleanString("name"),
                    type = o.optCleanString("type", "mirai").ifEmpty { "mirai" },
                    server = o.optCleanString("server"),
                    port = o.optInt("port", 8443),
                    udpPort = o.optInt("udpPort", 0),
                    udpPorts = o.optCleanString("udpPorts"),
                    transport = o.optCleanString("transport", "auto").ifEmpty { "auto" },
                    publicKey = o.optCleanString("publicKey"),
                    userId = o.optCleanString("userId"),
                    psk = o.optCleanString("psk"),
                    cipher = o.optCleanString("cipher", "aes-256-gcm").ifEmpty { "aes-256-gcm" },
                    obfsSeed = o.optCleanString("obfsSeed"),
                    udpCc = o.optCleanString("udpCc", "mirai").ifEmpty { "mirai" },
                    udpUpMbps = o.optInt("udpUpMbps", 0),
                    udpDownMbps = o.optInt("udpDownMbps", 0),
                    udpMtu = o.optInt("udpMtu", 0),
                    disable0Rtt = o.optBoolean("disable0Rtt", false),
                    rawProxyYaml = o.optCleanString("rawProxyYaml"),
                ),
            )
        }
        return out
    }

    fun parseCoreState(root: JSONObject): CoreState {
        val snapObj = root.optJSONObject("snapshot") ?: JSONObject()
        val nodesArr = snapObj.optJSONArray("nodes")
        val nodes = mutableListOf<NodeStatus>()
        if (nodesArr != null) {
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.optJSONObject(i) ?: continue
                val name = n.optCleanString("name")
                if (name.isEmpty()) continue
                nodes.add(
                    NodeStatus(
                        id = n.optCleanString("id"),
                        name = name,
                        type = n.optCleanString("type", "mirai").ifEmpty { "mirai" },
                        endpointSummary = n.optCleanString("endpointSummary"),
                        transport = n.optCleanString("transport", "auto"),
                        delayMs = n.optLong("delayMs", 0L),
                        testing = n.optBoolean("testing", false),
                        upBytes = n.optLong("upBytes", 0L),
                        downBytes = n.optLong("downBytes", 0L),
                        selected = n.optBoolean("selected", false),
                    ),
                )
            }
        }

        val pObj = snapObj.optJSONObject("prefs") ?: JSONObject()
        val prefs = LocalPreferences(
            mode = pObj.optCleanString("mode", "rule").ifEmpty { "rule" },
            selectedNode = pObj.optCleanString("selectedNode"),
            mixedPort = pObj.optInt("mixedPort", 17890).let { if (it in 1..65535) it else 17890 },
            allowLan = pObj.optBoolean("allowLan", false),
            tunStack = pObj.optCleanString("tunStack"),
            tunMtu = pObj.optInt("tunMtu", 0),
            dnsMode = pObj.optCleanString("dnsMode"),
            disableQuic = pObj.optBoolean("disableQuic", false),
            realIpDomains = jsonArrayToStrings(pObj.optJSONArray("realIpDomains")),
            proxyDomains = jsonArrayToStrings(pObj.optJSONArray("proxyDomains")),
            directDomains = jsonArrayToStrings(pObj.optJSONArray("directDomains")),
            bypassCidrs = jsonArrayToStrings(pObj.optJSONArray("bypassCidrs")),
            directProcesses = jsonArrayToStrings(pObj.optJSONArray("directProcesses")),
            bypassApps = jsonArrayToStrings(pObj.optJSONArray("bypassApps")),
            customYamlOverride = pObj.optCleanString("customYamlOverride"),
            autoConnect = pObj.optBoolean("autoConnect", false),
            autoCheckUpdate = if (pObj.has("autoCheckUpdate") && !pObj.isNull("autoCheckUpdate")) {
                pObj.optBoolean("autoCheckUpdate", true)
            } else true,
            theme = pObj.optCleanString("theme", "emerald").ifEmpty { "emerald" },
        )

        val snap = StatusSnapshot(
            connected = snapObj.optBoolean("connected", false),
            connecting = snapObj.optBoolean("connecting", false),
            testingDelays = snapObj.optBoolean("testingDelays", false),
            updatingGeo = snapObj.optBoolean("updatingGeo", false),
            checkingUpdate = snapObj.optBoolean("checkingUpdate", false),
            busyText = snapObj.optCleanString("busyText"),
            errorText = snapObj.optCleanString("errorText"),
            noticeText = snapObj.optCleanString("noticeText"),
            mode = snapObj.optCleanString("mode", "rule").ifEmpty { "rule" },
            selectedNode = snapObj.optCleanString("selectedNode"),
            nodes = nodes,
            upTotal = snapObj.optLong("upTotal", 0L),
            downTotal = snapObj.optLong("downTotal", 0L),
            upRate = snapObj.optLong("upRate", 0L),
            downRate = snapObj.optLong("downRate", 0L),
            coreVersion = snapObj.optCleanString("coreVersion"),
            coreReady = snapObj.optBoolean("coreReady", true),
            geoReady = snapObj.optBoolean("geoReady", false),
            geoUpdatedAt = snapObj.optLong("geoUpdatedAt", 0L),
            geoDegraded = snapObj.optBoolean("geoDegraded", false),
            activeMixedPort = snapObj.optInt("activeMixedPort", 17890),
            tunEnabled = snapObj.optBoolean("tunEnabled", false),
            clientUpdateVer = snapObj.optCleanString("clientUpdateVer"),
            clientUpdateNotes = snapObj.optCleanString("clientUpdateNotes"),
            clientUpdateUrl = snapObj.optCleanString("clientUpdateUrl"),
            clientUpdateState = snapObj.optCleanString("clientUpdateState"),
            clientUpdatePercent = snapObj.optInt("clientUpdatePercent", 0),
            clientUpdateError = snapObj.optCleanString("clientUpdateError"),
            prefs = prefs,
        )

        return CoreState(
            ready = true,
            starting = false,
            bootError = "",
            clientVersion = root.optCleanString("clientVersion", BuildConfig.VERSION_NAME),
            effectiveTunMtu = root.optInt("effectiveTunMtu", 1360).let { if (it in 1280..1500) it else 1360 },
            effectiveTunBypassCidrs = jsonArrayToStrings(root.optJSONArray("effectiveTunBypassCidrs")),
            stagedApkPath = root.optCleanString("stagedApkPath"),
            snapshot = snap,
        )
    }

    fun parseLogs(root: JSONObject): LogSnapshot = LogSnapshot(
        totalBytes = root.optLong("totalBytes", 0L),
        truncated = root.optBoolean("truncated", false),
        totalLines = root.optInt("totalLines", 0),
        matchLines = root.optInt("matchLines", 0),
        content = root.optCleanString("content"),
    )
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = bytes.toDouble()
    var idx = 0
    while (v >= 1024.0 && idx < units.lastIndex) {
        v /= 1024.0
        idx++
    }
    return if (idx == 0) "$bytes B" else String.format(Locale.US, "%.1f %s", v, units[idx])
}

fun formatRate(bytesPerSec: Long): String = "${formatBytes(bytesPerSec)}/s"

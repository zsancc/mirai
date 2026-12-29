package io.github.zsancc.mirai

import io.github.zsancc.mirai.ui.resolveMiraiPalette
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreModelsTest {
    @Test
    fun parseCoreStateMatchesExactGoJsonSerializationContract() {
        val root = JSONObject().apply {
            put("ok", true)
            put("clientVersion", "1.0.6")
            put("effectiveTunMtu", 1360)
            put("effectiveTunBypassCidrs", JSONArray(listOf("100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24")))
            put("stagedApkPath", "/data/user/0/io.github.zsancc.mirai/files/mirai/updates/mirai-android-arm64.apk")
            put("snapshot", JSONObject().apply {
                put("connected", true)
                put("mode", "global")
                put("selectedNode", "Tokyo-01")
                put("upRate", 2048L)
                put("downRate", 1048576L)
                put("geoReady", true)
                put("activeMixedPort", 17890)
                put("errorText", JSONObject.NULL)
                put("nodes", JSONArray().apply {
                    put(JSONObject().apply {
                        put("id", "n1")
                        put("name", "Tokyo-01")
                        put("type", "mirai")
                        put("endpointSummary", "198.51.100.10:8443 · auto")
                        put("transport", "auto")
                        put("delayMs", 58L)
                        put("testing", false)
                        put("upBytes", 1024L)
                        put("downBytes", 4096L)
                        put("selected", true)
                    })
                    put(JSONObject().apply {
                        put("id", "n2")
                        put("name", "SG-02")
                        put("type", "mirai")
                        put("endpointSummary", "203.0.113.20:8443 · udp")
                        put("transport", "udp")
                        put("delayMs", 162L)
                        put("testing", false)
                        put("upBytes", 0L)
                        put("downBytes", 0L)
                        put("selected", false)
                    })
                })
                put("prefs", JSONObject().apply {
                    put("mode", "global")
                    put("mixedPort", 17890)
                    put("allowLan", true)
                    put("tunMtu", 1360)
                    put("disableQuic", true)
                    put("autoCheckUpdate", false)
                    put("bypassCidrs", JSONArray(listOf("203.0.113.10/32")))
                    put("bypassApps", JSONArray(listOf("com.example.backup", "com.example.chat")))
                    put("theme", "midnight")
                })
            })
        }

        val st = CoreJsonParser.parseCoreState(root)
        assertTrue(st.ready)
        assertEquals("1.0.6", st.clientVersion)
        assertEquals(1360, st.effectiveTunMtu)
        assertEquals(listOf("100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24"), st.effectiveTunBypassCidrs)
        assertTrue(st.snapshot.connected)
        assertTrue(st.snapshot.geoReady)
        assertEquals("global", st.snapshot.mode)
        assertEquals("", st.snapshot.errorText)
        assertEquals(2, st.snapshot.nodes.size)
        assertEquals("Tokyo-01", st.snapshot.nodes[0].name)
        assertEquals(58L, st.snapshot.nodes[0].delayMs)
        assertTrue(st.snapshot.nodes[0].selected)
        assertEquals("SG-02", st.snapshot.nodes[1].name)
        assertEquals(162L, st.snapshot.nodes[1].delayMs)
        assertFalse(st.snapshot.nodes[1].selected)

        assertEquals("midnight", st.snapshot.prefs.theme)
        assertTrue(st.snapshot.prefs.disableQuic)
        assertFalse(st.snapshot.prefs.autoCheckUpdate)
        assertEquals(listOf("203.0.113.10/32"), st.snapshot.prefs.bypassCidrs)
        assertEquals(listOf("com.example.backup", "com.example.chat"), st.snapshot.prefs.bypassApps)
        val roundTrip = st.snapshot.prefs.toJson()
        assertEquals(2, roundTrip.getJSONArray("bypassApps").length())
        assertEquals("com.example.backup", roundTrip.getJSONArray("bypassApps").getString(0))
    }

    @Test
    fun nodeProfileRoundTripAndThemesWork() {
        val prof = NodeProfile(
            id = "abc123",
            name = "Tokyo-01",
            server = "198.51.100.10",
            port = 8443,
            udpPorts = "40000-40100",
            transport = "auto",
            publicKey = "a".repeat(64),
            userId = "alice",
            psk = "b".repeat(64),
        )
        val parsed = CoreJsonParser.parseNodeProfiles(JSONObject().put("nodes", JSONArray().put(prof.toJson())))
        assertEquals(1, parsed.size)
        assertEquals("Tokyo-01", parsed[0].name)
        assertEquals("40000-40100", parsed[0].udpPorts)

        assertEquals("0 B", formatBytes(0))
        assertEquals("1.0 KB/s", formatRate(1024))
        assertEquals("1.5 MB", formatBytes((1.5 * 1024 * 1024).toLong()))

        val dark = resolveMiraiPalette("midnight")
        assertTrue(dark.isDark)
        assertTrue(resolveMiraiPalette("obsidian").isDark)
        val fallback = resolveMiraiPalette("unknown-id")
        assertEquals("emerald", fallback.id)
        assertFalse(fallback.isDark)
    }
}

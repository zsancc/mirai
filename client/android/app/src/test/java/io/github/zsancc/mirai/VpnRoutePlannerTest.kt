package io.github.zsancc.mirai

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnRoutePlannerTest {
    @Test
    fun defaultPrivateAndEasyTierRangesExcludedWhileDnsAndFakeIpProtected() {
        val plan = VpnRoutePlanner.plan(emptyList())

        for (excluded in listOf(
            "127.0.0.1",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.19.0.10",
            "172.31.255.254",
            "192.168.1.1",
            "192.168.50.88",
            "169.254.1.1",
            "100.64.0.1",
            "100.88.88.1",
            "100.127.255.254",
            "224.0.0.251",
            "255.255.255.255",
        )) {
            assertFalse("LAN/CGNAT $excluded must bypass VPN", VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, excluded))
        }

        for (included in listOf(
            "172.19.0.2",
            "198.18.0.1",
            "198.18.0.212",
            "198.19.255.254",
            "1.1.1.1",
            "8.8.8.8",
            "198.51.100.42",
            "142.250.82.127",
        )) {
            assertTrue("DNS/FakeIP/Public $included must stay in VPN", VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, included))
        }
    }

    @Test
    fun customBypassCidrsExcludedPreciselyAndDangerousInputsIgnored() {
        val plan = VpnRoutePlanner.plan(
            listOf(
                "203.0.113.10",
                "198.51.100.42/24",
                "0.0.0.0/0",
                "198.18.0.0/16",
                "198.18.0.212/32",
                "::/0",
                "240e:1234::/32",
            ),
        )

        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.10"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.42"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.100.254"))

        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.9"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "203.0.113.11"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.99.255"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.51.101.1"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "172.19.0.2"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "198.18.0.212"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv4(plan.ipv4Routes, "8.8.8.8"))

        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fe80::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fc00::1"))
        assertFalse(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "240e:1234::abcd"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fdfe:dcba:9876::1"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "fdfe:dcba:9876::2"))
        assertTrue(VpnRoutePlanner.matchesAnyIpv6(plan.ipv6Routes, "2001:4860:4860::8888"))
    }
}

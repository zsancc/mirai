package io.github.zsancc.mirai

import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class CidrRoute(
    val address: String,
    val prefixLength: Int,
) {
    override fun toString(): String = "$address/$prefixLength"
}

data class VpnRoutePlan(
    val ipv4Routes: List<CidrRoute>,
    val ipv6Routes: List<CidrRoute>,
)

/**
 * 纯 Kotlin 跨版本 Android VpnService 路由排除规划器（兼容 Android 8~16）。
 *
 * 从全网段 (0.0.0.0/0, ::/0) 中精确扣除内置局域网/CGNAT (含 EasyTier/Tailscale 100.64.0.0/10)
 * 以及本地配置的 BypassCIDRs，同时强制保留 Mirai TUN DNS (172.19.0.2/32) 与 Fake-IP 段 (198.18.0.0/15)
 * 始终命中 TUN。
 */
object VpnRoutePlanner {
    private const val IPV4_MAX: Long = 0xFFFF_FFFFL
    private val IPV6_MAX: BigInteger = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)

    private const val FAKE_IP_START: Long = 0xC612_0000L
    private const val FAKE_IP_END: Long = 0xC613_FFFFL

    private const val TUN_DNS_V4: Long = 0xAC13_0002L
    private val TUN_LINK_V6_START: BigInteger = parseIpv6ToBigInt("fdfe:dcba:9876::")!!
    private val TUN_LINK_V6_END: BigInteger = TUN_LINK_V6_START.add(BigInteger.valueOf(3L))

    val DEFAULT_PRIVATE_EXCLUDES: List<String> = listOf(
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )

    private data class RangeV4(val start: Long, val end: Long)
    private data class RangeV6(val start: BigInteger, val end: BigInteger)

    fun plan(excludedCidrs: List<String>): VpnRoutePlan {
        val v4Excludes = ArrayList<RangeV4>()
        val v6Excludes = ArrayList<RangeV6>()

        val allRaw = LinkedHashSet<String>(DEFAULT_PRIVATE_EXCLUDES.size + excludedCidrs.size)
        allRaw.addAll(DEFAULT_PRIVATE_EXCLUDES)
        allRaw.addAll(excludedCidrs)

        for (raw in allRaw) {
            val s = raw.substringBefore('#').trim().removePrefix("- ").trim()
            if (s.isEmpty()) continue
            val slashIdx = s.indexOf('/')
            val ipPart = if (slashIdx >= 0) s.substring(0, slashIdx).trim() else s
            val bitsPart = if (slashIdx >= 0) s.substring(slashIdx + 1).trim() else null

            val v4 = parseIpv4ToLong(ipPart)
            if (v4 != null) {
                val prefixLen = if (bitsPart == null) 32 else bitsPart.toIntOrNull() ?: continue
                if (prefixLen !in 1..32) continue
                val hostBits = 32 - prefixLen
                val blockSize = 1L shl hostBits
                val mask = (IPV4_MAX shl hostBits) and IPV4_MAX
                val start = v4 and mask
                val end = start + blockSize - 1L
                if (start <= FAKE_IP_END && end >= FAKE_IP_START) continue
                v4Excludes.add(RangeV4(start, end))
                continue
            }

            if (ipPart.contains(':')) {
                val v6 = parseIpv6ToBigInt(ipPart) ?: continue
                val prefixLen = if (bitsPart == null) 128 else bitsPart.toIntOrNull() ?: continue
                if (prefixLen !in 1..128) continue
                val hostBits = 128 - prefixLen
                val start = v6.shiftRight(hostBits).shiftLeft(hostBits)
                val end = start.add(BigInteger.ONE.shiftLeft(hostBits)).subtract(BigInteger.ONE)
                v6Excludes.add(RangeV6(start, end))
            }
        }

        val v4ProtectedExcludes = subtractFromV4Ranges(mergeV4(v4Excludes), RangeV4(TUN_DNS_V4, TUN_DNS_V4))
        val v4Included = complementV4(v4ProtectedExcludes)
        val v4Routes = ArrayList<CidrRoute>(64)
        for (r in v4Included) {
            decomposeV4(r.start, r.end, v4Routes)
        }

        val v6ProtectedExcludes = subtractFromV6Ranges(mergeV6(v6Excludes), RangeV6(TUN_LINK_V6_START, TUN_LINK_V6_END))
        val v6Included = complementV6(v6ProtectedExcludes)
        val v6Routes = ArrayList<CidrRoute>(32)
        for (r in v6Included) {
            decomposeV6(r.start, r.end, v6Routes)
        }

        return VpnRoutePlan(
            ipv4Routes = v4Routes.ifEmpty { listOf(CidrRoute("0.0.0.0", 0)) },
            ipv6Routes = v6Routes.ifEmpty { listOf(CidrRoute("::", 0)) },
        )
    }

    fun matchesAnyIpv4(routes: List<CidrRoute>, ipv4: String): Boolean {
        val target = parseIpv4ToLong(ipv4) ?: return false
        for (r in routes) {
            val base = parseIpv4ToLong(r.address) ?: continue
            if (r.prefixLength == 0) return true
            val hostBits = 32 - r.prefixLength
            val mask = (IPV4_MAX shl hostBits) and IPV4_MAX
            if ((target and mask) == (base and mask)) return true
        }
        return false
    }

    fun matchesAnyIpv6(routes: List<CidrRoute>, ipv6: String): Boolean {
        val target = parseIpv6ToBigInt(ipv6) ?: return false
        for (r in routes) {
            val base = parseIpv6ToBigInt(r.address) ?: continue
            if (r.prefixLength == 0) return true
            val hostBits = 128 - r.prefixLength
            if (target.shiftRight(hostBits) == base.shiftRight(hostBits)) return true
        }
        return false
    }

    private fun mergeV4(list: List<RangeV4>): List<RangeV4> {
        if (list.isEmpty()) return emptyList()
        val sorted = list.sortedWith(compareBy<RangeV4> { it.start }.thenBy { it.end })
        val out = ArrayList<RangeV4>(sorted.size)
        var curStart = sorted[0].start
        var curEnd = sorted[0].end
        for (i in 1 until sorted.size) {
            val next = sorted[i]
            if (next.start <= curEnd + 1L) {
                if (next.end > curEnd) curEnd = next.end
            } else {
                out.add(RangeV4(curStart, curEnd))
                curStart = next.start
                curEnd = next.end
            }
        }
        out.add(RangeV4(curStart, curEnd))
        return out
    }

    private fun subtractFromV4Ranges(ranges: List<RangeV4>, hole: RangeV4): List<RangeV4> {
        val out = ArrayList<RangeV4>(ranges.size + 1)
        for (r in ranges) {
            if (r.end < hole.start || r.start > hole.end) {
                out.add(r)
            } else {
                if (r.start < hole.start) out.add(RangeV4(r.start, hole.start - 1L))
                if (r.end > hole.end) out.add(RangeV4(hole.end + 1L, r.end))
            }
        }
        return out
    }

    private fun complementV4(excludes: List<RangeV4>): List<RangeV4> {
        if (excludes.isEmpty()) return listOf(RangeV4(0L, IPV4_MAX))
        val out = ArrayList<RangeV4>(excludes.size + 1)
        var cursor = 0L
        for (ex in excludes) {
            if (cursor < ex.start) out.add(RangeV4(cursor, ex.start - 1L))
            if (ex.end >= IPV4_MAX) return out
            cursor = ex.end + 1L
        }
        if (cursor <= IPV4_MAX) out.add(RangeV4(cursor, IPV4_MAX))
        return out
    }

    private fun decomposeV4(start: Long, end: Long, out: MutableList<CidrRoute>) {
        var cur = start
        while (cur <= end) {
            val alignSize = if (cur == 0L) (1L shl 32) else (cur and -cur)
            val remaining = end - cur + 1L
            val blockSize = java.lang.Long.highestOneBit(minOf(alignSize, remaining))
            val hostBits = java.lang.Long.numberOfTrailingZeros(blockSize)
            out.add(CidrRoute(ipv4LongToString(cur), 32 - hostBits))
            cur += blockSize
        }
    }

    private fun mergeV6(list: List<RangeV6>): List<RangeV6> {
        if (list.isEmpty()) return emptyList()
        val sorted = list.sortedWith(compareBy<RangeV6> { it.start }.thenBy { it.end })
        val out = ArrayList<RangeV6>(sorted.size)
        var curStart = sorted[0].start
        var curEnd = sorted[0].end
        for (i in 1 until sorted.size) {
            val next = sorted[i]
            if (next.start <= curEnd.add(BigInteger.ONE)) {
                if (next.end > curEnd) curEnd = next.end
            } else {
                out.add(RangeV6(curStart, curEnd))
                curStart = next.start
                curEnd = next.end
            }
        }
        out.add(RangeV6(curStart, curEnd))
        return out
    }

    private fun subtractFromV6Ranges(ranges: List<RangeV6>, hole: RangeV6): List<RangeV6> {
        val out = ArrayList<RangeV6>(ranges.size + 1)
        for (r in ranges) {
            if (r.end < hole.start || r.start > hole.end) {
                out.add(r)
            } else {
                if (r.start < hole.start) out.add(RangeV6(r.start, hole.start.subtract(BigInteger.ONE)))
                if (r.end > hole.end) out.add(RangeV6(hole.end.add(BigInteger.ONE), r.end))
            }
        }
        return out
    }

    private fun complementV6(excludes: List<RangeV6>): List<RangeV6> {
        if (excludes.isEmpty()) return listOf(RangeV6(BigInteger.ZERO, IPV6_MAX))
        val out = ArrayList<RangeV6>(excludes.size + 1)
        var cursor = BigInteger.ZERO
        for (ex in excludes) {
            if (cursor < ex.start) out.add(RangeV6(cursor, ex.start.subtract(BigInteger.ONE)))
            if (ex.end >= IPV6_MAX) return out
            cursor = ex.end.add(BigInteger.ONE)
        }
        if (cursor <= IPV6_MAX) out.add(RangeV6(cursor, IPV6_MAX))
        return out
    }

    private fun decomposeV6(start: BigInteger, end: BigInteger, out: MutableList<CidrRoute>) {
        var cur = start
        while (cur <= end) {
            val alignBits = if (cur == BigInteger.ZERO) 128 else minOf(cur.lowestSetBit, 128)
            val remaining = end.subtract(cur).add(BigInteger.ONE)
            val remBits = remaining.bitLength() - 1
            val hostBits = minOf(alignBits, remBits)
            out.add(CidrRoute(ipv6BigIntToString(cur), 128 - hostBits))
            cur = cur.add(BigInteger.ONE.shiftLeft(hostBits))
        }
    }

    private fun parseIpv4ToLong(raw: String): Long? {
        val parts = raw.split('.')
        if (parts.size != 4) return null
        var acc = 0L
        for (p in parts) {
            if (p.isEmpty() || p.length > 3) return null
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    private fun ipv4LongToString(v: Long): String {
        val a = (v ushr 24) and 0xFF
        val b = (v ushr 16) and 0xFF
        val c = (v ushr 8) and 0xFF
        val d = v and 0xFF
        return "$a.$b.$c.$d"
    }

    private fun parseIpv6ToBigInt(raw: String): BigInteger? {
        if (!raw.contains(':')) return null
        return runCatching {
            val addr = InetAddress.getByName(raw)
            val bytes = when (addr) {
                is Inet6Address -> addr.address
                is Inet4Address -> return null
                else -> return null
            }
            BigInteger(1, bytes)
        }.getOrNull()
    }

    private fun ipv6BigIntToString(v: BigInteger): String {
        val raw = v.toByteArray()
        val fixed = ByteArray(16)
        val copyLen = minOf(raw.size, 16)
        val srcStart = raw.size - copyLen
        val dstStart = 16 - copyLen
        System.arraycopy(raw, srcStart, fixed, dstStart, copyLen)
        return InetAddress.getByAddress(fixed).hostAddress ?: "::"
    }
}

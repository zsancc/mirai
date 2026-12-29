package version

import (
	"strconv"
	"strings"
)

// Normalize 清理版本号前后空白、前导 v/V（后接数字时）以及连字符子版本段中的 -v/-V
// （例如 "v1.19.36-mirai-v1.0.6" → "1.19.36-mirai-1.0.6"）。
func Normalize(v string) string {
	s := strings.TrimSpace(v)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if strings.IndexByte(s, '-') >= 0 {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '-' && i+2 < len(s) && (s[i+1] == 'v' || s[i+1] == 'V') && s[i+2] >= '0' && s[i+2] <= '9' {
				b.WriteByte('-')
				i++
				continue
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return strings.TrimSpace(s)
}

// Compare 按语义化版本号比较 a 与 b：a > b 返回 1，a < b 返回 -1，相等返回 0。
func Compare(a, b string) int {
	na := Normalize(a)
	nb := Normalize(b)
	if na == nb {
		return 0
	}
	if na == "" {
		return -1
	}
	if nb == "" {
		return 1
	}

	coreA, preA := splitPreRelease(na)
	coreB, preB := splitPreRelease(nb)

	partsA := strings.Split(coreA, ".")
	partsB := strings.Split(coreB, ".")
	maxLen := len(partsA)
	if len(partsB) > maxLen {
		maxLen = len(partsB)
	}
	for i := 0; i < maxLen; i++ {
		var pa, pb string
		if i < len(partsA) {
			pa = partsA[i]
		}
		if i < len(partsB) {
			pb = partsB[i]
		}
		if pa == pb {
			continue
		}
		numA, okA := parseNonNegInt(pa)
		numB, okB := parseNonNegInt(pb)
		if okA && okB {
			if numA > numB {
				return 1
			}
			if numA < numB {
				return -1
			}
			continue
		}
		if pa > pb {
			return 1
		}
		return -1
	}

	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	return comparePreRelease(preA, preB)
}

func splitPreRelease(v string) (core, pre string) {
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		return v[:idx], v[idx+1:]
	}
	return v, ""
}

func parseNonNegInt(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func comparePreRelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, okA := parseNonNegInt(pa[i])
		nb, okB := parseNonNegInt(pb[i])
		if okA && okB {
			if na > nb {
				return 1
			}
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	return 0
}

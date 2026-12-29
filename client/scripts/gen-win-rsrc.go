//go:build ignore

// gen-win-rsrc.go 生成 cmd/mirai-desktop/rsrc_windows_amd64.syso 与 rsrc_windows_arm64.syso：
// 内嵌多分辨率 PNG 编码 Mirai 品牌图标（16/24/32/48/64/256px）与 Win11 清单（ComCtl32 v6 + PerMonitorV2）。
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
)

func appManifestXML(arch string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="%s" name="Mirai.Desktop" type="win32"/>
  <description>Mirai Desktop Client</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
`, arch)
}

// renderBrandIconPNG 使用 4x4 超采样抗锯齿生成圆角渐变 + 白色几何 M 徽标。
func renderBrandIconPNG(size int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4

	margin := float64(size) * 0.04
	bx0, by0 := margin, margin
	bx1, by1 := float64(size)-margin, float64(size)-margin
	bw, bh := bx1-bx0, by1-by0
	cornerR := bw * 0.24

	p1x, p1y := bx0+bw*0.24, by0+bh*0.72
	p2x, p2y := bx0+bw*0.24, by0+bh*0.28
	p3x, p3y := bx0+bw*0.50, by0+bh*0.54
	p4x, p4y := bx0+bw*0.76, by0+bh*0.28
	p5x, p5y := bx0+bw*0.76, by0+bh*0.72
	halfStroke := math.Max(1.1, bw*0.118/2.0)

	distSeg := func(px, py, ax, ay, bx, by float64) float64 {
		dx, dy := bx-ax, by-ay
		l2 := dx*dx + dy*dy
		if l2 == 0 {
			return math.Hypot(px-ax, py-ay)
		}
		t := ((px-ax)*dx + (py-ay)*dy) / l2
		if t < 0 {
			t = 0
		} else if t > 1 {
			t = 1
		}
		return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
	}

	sdRoundRect := func(px, py float64) float64 {
		cx := (bx0 + bx1) / 2
		cy := (by0 + by1) / 2
		hx := bw/2 - cornerR
		hy := bh/2 - cornerR
		qx := math.Abs(px-cx) - hx
		qy := math.Abs(py-cy) - hy
		out := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
		in := math.Min(math.Max(qx, qy), 0)
		return out + in - cornerR
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				py := float64(y) + (float64(sy)+0.5)/float64(ss)
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/float64(ss)
					if sdRoundRect(px, py) > 0 {
						continue
					}
					t := (py - by0) / bh
					if t < 0 {
						t = 0
					} else if t > 1 {
						t = 1
					}
					// #3B82F6 -> #1D4ED8
					cr := 59.0*(1-t) + 29.0*t
					cg := 130.0*(1-t) + 78.0*t
					cb := 246.0*(1-t) + 216.0*t

					d1 := distSeg(px, py, p1x, p1y, p2x, p2y)
					d2 := distSeg(px, py, p2x, p2y, p3x, p3y)
					d3 := distSeg(px, py, p3x, p3y, p4x, p4y)
					d4 := distSeg(px, py, p4x, p4y, p5x, p5y)
					dMin := math.Min(math.Min(d1, d2), math.Min(d3, d4))
					if dMin <= halfStroke {
						cr, cg, cb = 255, 255, 255
					}
					rSum += cr
					gSum += cg
					bSum += cb
					aSum += 1.0
				}
			}
			n := float64(ss * ss)
			if aSum > 0 {
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(math.Round(rSum / aSum)),
					G: uint8(math.Round(gSum / aSum)),
					B: uint8(math.Round(bSum / aSum)),
					A: uint8(math.Round(aSum / n * 255.0)),
				})
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

type resEntry struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func buildGroupIconData(sizes []int, pngs [][]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	for i, sz := range sizes {
		w := uint8(sz)
		h := uint8(sz)
		if sz >= 256 {
			w, h = 0, 0
		}
		buf.WriteByte(w)
		buf.WriteByte(h)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))
	}
	return buf.Bytes()
}

func buildCOFFResourceSYSO(entries []resEntry, machine uint16, relocType uint16) []byte {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].resType != entries[j].resType {
			return entries[i].resType < entries[j].resType
		}
		if entries[i].resID != entries[j].resID {
			return entries[i].resID < entries[j].resID
		}
		return entries[i].langID < entries[j].langID
	})

	type langNode struct {
		langID uint32
		data   []byte
	}
	type idNode struct {
		resID uint32
		langs []langNode
	}
	type typeNode struct {
		resType uint32
		ids     []idNode
	}

	var types []typeNode
	for _, e := range entries {
		if len(types) == 0 || types[len(types)-1].resType != e.resType {
			types = append(types, typeNode{resType: e.resType})
		}
		tn := &types[len(types)-1]
		if len(tn.ids) == 0 || tn.ids[len(tn.ids)-1].resID != e.resID {
			tn.ids = append(tn.ids, idNode{resID: e.resID})
		}
		idn := &tn.ids[len(tn.ids)-1]
		idn.langs = append(idn.langs, langNode{langID: e.langID, data: e.data})
	}

	const dirHdrSize = 16
	const dirEntrySize = 8
	const dataEntrySize = 16

	rootSize := dirHdrSize + len(types)*dirEntrySize
	typeDirOffsets := make([]uint32, len(types))
	cur := uint32(rootSize)
	for i, tn := range types {
		typeDirOffsets[i] = cur
		cur += uint32(dirHdrSize + len(tn.ids)*dirEntrySize)
	}
	idDirOffsets := make([][]uint32, len(types))
	for i, tn := range types {
		idDirOffsets[i] = make([]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			idDirOffsets[i][j] = cur
			cur += uint32(dirHdrSize + len(idn.langs)*dirEntrySize)
		}
	}
	dataEntryOffsets := make([][][]uint32, len(types))
	var relocOffsets []uint32
	for i, tn := range types {
		dataEntryOffsets[i] = make([][]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			dataEntryOffsets[i][j] = make([]uint32, len(idn.langs))
			for k := range idn.langs {
				dataEntryOffsets[i][j][k] = cur
				relocOffsets = append(relocOffsets, cur)
				cur += dataEntrySize
			}
		}
	}
	align4 := func(v uint32) uint32 { return (v + 3) &^ 3 }
	cur = align4(cur)
	payloadOffsets := make([][][]uint32, len(types))
	for i, tn := range types {
		payloadOffsets[i] = make([][]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			payloadOffsets[i][j] = make([]uint32, len(idn.langs))
			for k, ln := range idn.langs {
				payloadOffsets[i][j][k] = cur
				cur = align4(cur + uint32(len(ln.data)))
			}
		}
	}
	totalRsrcSize := cur

	rsrc := make([]byte, totalRsrcSize)
	putDir := func(off uint32, idCount uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+12:], 0)
		binary.LittleEndian.PutUint16(rsrc[off+14:], idCount)
	}
	putDirEntry := func(off uint32, id uint32, target uint32, isSubDir bool) {
		binary.LittleEndian.PutUint32(rsrc[off:], id)
		val := target
		if isSubDir {
			val |= 0x80000000
		}
		binary.LittleEndian.PutUint32(rsrc[off+4:], val)
	}

	putDir(0, uint16(len(types)))
	for i, tn := range types {
		putDirEntry(uint32(dirHdrSize+i*dirEntrySize), tn.resType, typeDirOffsets[i], true)
	}
	for i, tn := range types {
		base := typeDirOffsets[i]
		putDir(base, uint16(len(tn.ids)))
		for j, idn := range tn.ids {
			putDirEntry(base+uint32(dirHdrSize+j*dirEntrySize), idn.resID, idDirOffsets[i][j], true)
		}
	}
	for i, tn := range types {
		for j, idn := range tn.ids {
			base := idDirOffsets[i][j]
			putDir(base, uint16(len(idn.langs)))
			for k, ln := range idn.langs {
				putDirEntry(base+uint32(dirHdrSize+k*dirEntrySize), ln.langID, dataEntryOffsets[i][j][k], false)
			}
		}
	}
	for i, tn := range types {
		for j, idn := range tn.ids {
			for k, ln := range idn.langs {
				deOff := dataEntryOffsets[i][j][k]
				pOff := payloadOffsets[i][j][k]
				binary.LittleEndian.PutUint32(rsrc[deOff+0:], pOff)
				binary.LittleEndian.PutUint32(rsrc[deOff+4:], uint32(len(ln.data)))
				binary.LittleEndian.PutUint32(rsrc[deOff+8:], 0)
				binary.LittleEndian.PutUint32(rsrc[deOff+12:], 0)
				copy(rsrc[pOff:], ln.data)
			}
		}
	}

	const coffHdrSize = 20
	const secHdrSize = 40
	rawDataPtr := uint32(coffHdrSize + secHdrSize)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symTabPtr := relocPtr + uint32(len(relocOffsets)*10)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, symTabPtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0004))

	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocOffsets)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))

	out.Write(rsrc)

	for _, rOff := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, rOff)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, relocType)
	}

	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, int16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteByte(3)
	out.WriteByte(0)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}

func main() {
	sizes := []int{16, 24, 32, 48, 64, 256}
	pngs := make([][]byte, len(sizes))
	baseEntries := make([]resEntry, 0, len(sizes)+2)
	for i, sz := range sizes {
		pngs[i] = renderBrandIconPNG(sz)
		baseEntries = append(baseEntries, resEntry{
			resType: 3,
			resID:   uint32(i + 1),
			langID:  0x0409,
			data:    pngs[i],
		})
	}
	baseEntries = append(baseEntries, resEntry{
		resType: 14,
		resID:   1,
		langID:  0x0409,
		data:    buildGroupIconData(sizes, pngs),
	})

	targets := []struct {
		goarch    string
		manifest  string
		machine   uint16
		relocType uint16
	}{
		{"amd64", "amd64", 0x8664, 0x0003},
		{"arm64", "arm64", 0xAA64, 0x0002},
	}

	outDir := filepath.Join("app", "cmd", "mirai-desktop")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		panic(err)
	}
	for _, t := range targets {
		entries := append([]resEntry{}, baseEntries...)
		entries = append(entries, resEntry{
			resType: 24,
			resID:   1,
			langID:  0x0409,
			data:    []byte(appManifestXML(t.manifest)),
		})
		syso := buildCOFFResourceSYSO(entries, t.machine, t.relocType)
		outPath := filepath.Join(outDir, fmt.Sprintf("rsrc_windows_%s.syso", t.goarch))
		if err := os.WriteFile(outPath, syso, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s failed: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Generated %s (%d bytes)\n", outPath, len(syso))
	}
}

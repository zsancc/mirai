//go:build windows

package clientcore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiMagic = "MIRAI1:"

func protectBytes(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return plain, nil
	}
	var inBlob windows.DataBlob
	inBlob.Size = uint32(len(plain))
	inBlob.Data = &plain[0]

	var outBlob windows.DataBlob
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	enc := unsafe.Slice(outBlob.Data, outBlob.Size)
	out := make([]byte, len(dpapiMagic)+hex.EncodedLen(len(enc)))
	copy(out, dpapiMagic)
	hex.Encode(out[len(dpapiMagic):], enc)
	return out, nil
}

func unprotectBytes(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(dpapiMagic)) {
		return data, nil
	}
	rawHex := strings.TrimSpace(string(data[len(dpapiMagic):]))
	cipherBytes, err := hex.DecodeString(rawHex)
	if err != nil {
		return nil, err
	}
	if len(cipherBytes) == 0 {
		return nil, errors.New("空 DPAPI 密文")
	}
	var inBlob windows.DataBlob
	inBlob.Size = uint32(len(cipherBytes))
	inBlob.Data = &cipherBytes[0]

	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	plain := make([]byte, outBlob.Size)
	copy(plain, unsafe.Slice(outBlob.Data, outBlob.Size))
	return plain, nil
}

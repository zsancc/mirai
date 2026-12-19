package crypto

import (
	"bytes"
	"testing"
	"time"
)

func TestKeyExchangeAndSessionKeys(t *testing.T) {
	sPriv, sPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cEphemPriv, cEphemPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sEphemPriv, sEphemPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	cPrefix := []byte("AbCdEf1234")
	sPrefix := []byte("XyZ9876543")

	cStatic, err := X25519Shared(cEphemPriv, sPub)
	if err != nil {
		t.Fatal(err)
	}
	sStatic, err := X25519Shared(sPriv, cEphemPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cStatic, sStatic) {
		t.Fatalf("static shared mismatch")
	}

	tag := ComputeUserAuthTag(psk, cStatic, cPrefix)
	if !VerifyUserAuthTag(psk, sStatic, cPrefix, tag[:]) {
		t.Fatalf("user auth tag verification failed")
	}
	wrongPSK, _ := GeneratePSK()
	if VerifyUserAuthTag(wrongPSK, sStatic, cPrefix, tag[:]) {
		t.Fatalf("wrong PSK should not verify")
	}

	cEphem, err := X25519Shared(cEphemPriv, sEphemPub)
	if err != nil {
		t.Fatal(err)
	}
	sEphem, err := X25519Shared(sEphemPriv, cEphemPub)
	if err != nil {
		t.Fatal(err)
	}

	cKeys, err := DeriveSessionKeys(cStatic, cEphem, psk, cPrefix, sPrefix)
	if err != nil {
		t.Fatal(err)
	}
	sKeys, err := DeriveSessionKeys(sStatic, sEphem, psk, cPrefix, sPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if cKeys != sKeys {
		t.Fatalf("derived session keys mismatch")
	}
}

func TestDirectionalCipherAndHeaderTamper(t *testing.T) {
	for _, suite := range []uint8{CipherAES256GCM, CipherChaCha20Poly1305} {
		var key, maskKey [KeySize]byte
		var base [NonceSize]byte
		copy(key[:], "0123456789abcdef0123456789abcdef")
		copy(maskKey[:], "fedcba9876543210fedcba9876543210")
		copy(base[:], "noncebase123")

		enc, err := NewDirectionalCipher(suite, key, base, maskKey)
		if err != nil {
			t.Fatal(err)
		}
		dec, err := NewDirectionalCipher(suite, key, base, maskKey)
		if err != nil {
			t.Fatal(err)
		}

		hdr := [6]byte{1, 0, 5, 0, 0, 0}
		payload := []byte("hello")
		wire, err := enc.SealFrame(nil, hdr, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(wire) != 6+len(payload)+TagSize {
			t.Fatalf("unexpected wire len: %d", len(wire))
		}

		var masked [6]byte
		copy(masked[:], wire[:6])
		plainHdr, seq, err := dec.UnmaskNextHeader(masked)
		if err != nil {
			t.Fatal(err)
		}
		if plainHdr != hdr {
			t.Fatalf("header mismatch: got %v want %v", plainHdr, hdr)
		}
		out, err := dec.OpenPayload(nil, masked, wire[6:], seq)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, payload) {
			t.Fatalf("payload mismatch")
		}

		// 验证篡改加密帧头（AAD）必须被 AEAD 拒绝
		wire2, err := enc.SealFrame(nil, hdr, payload)
		if err != nil {
			t.Fatal(err)
		}
		wire2[0] ^= 0x01
		copy(masked[:], wire2[:6])
		_, seq2, _ := dec.UnmaskNextHeader(masked)
		if _, err := dec.OpenPayload(nil, masked, wire2[6:], seq2); err == nil {
			t.Fatalf("tampered header should fail AEAD auth (suite=%d)", suite)
		}
	}
}

func TestReplayCacheSlidingWindow(t *testing.T) {
	now := time.Now()
	rc := NewReplayCache(100, 10*time.Second)
	rc.nowFunc = func() time.Time { return now }

	if rc.CheckAndAdd([]byte("pkt1")) {
		t.Fatal("first seen should not be replay")
	}
	if !rc.CheckAndAdd([]byte("pkt1")) {
		t.Fatal("duplicate should be detected as replay")
	}

	// 前进 11 秒：current 滚入 previous，依然能检测到重放
	now = now.Add(11 * time.Second)
	if !rc.CheckAndAdd([]byte("pkt1")) {
		t.Fatal("should still be detected in previous window")
	}

	// 再前进 25 秒：两张表都过期
	now = now.Add(25 * time.Second)
	if rc.CheckAndAdd([]byte("pkt1")) {
		t.Fatal("expired entry should no longer be treated as replay")
	}
}

package oast

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// interactsh sends IV || AES-CTR(plaintext). Decrypting that with CFB returns a
// correct first block and garbage after it, which json.Unmarshal rejects — so
// the whole out-of-band technique reported nothing while callbacks were
// arriving. Pin the mode, and pin the shape of the failure that hid it.
func TestDecryptMessageReadsCTRStream(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	plain := []byte(`{"protocol":"dns","unique-id":"abcdefghij","full-id":"s1x.abcdefghij","remote-address":"10.0.0.1"}`)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, aes.BlockSize)
	for i := range iv {
		iv[i] = byte(0xA0 + i)
	}
	ct := make([]byte, aes.BlockSize+len(plain))
	copy(ct, iv)
	cipher.NewCTR(block, iv).XORKeyStream(ct[aes.BlockSize:], plain)

	got, err := decryptMessage(key, base64.StdEncoding.EncodeToString(ct))
	if err != nil {
		t.Fatalf("decryptMessage: %v", err)
	}
	var in Interaction
	if err := json.Unmarshal(got, &in); err != nil {
		t.Fatalf("plaintext is not JSON: %v (%q)", err, got)
	}
	if in.FullID != "s1x.abcdefghij" || in.Protocol != "dns" {
		t.Fatalf("decoded wrong interaction: %+v", in)
	}
}

// The CFB reading of a CTR stream decodes exactly one block correctly, which is
// why the bug looked like "no interactions" instead of an error.
func TestCFBMisreadOfCTRStreamIsNotJSON(t *testing.T) {
	key := make([]byte, 32)
	block, _ := aes.NewCipher(key)
	iv := make([]byte, aes.BlockSize)
	plain := []byte(`{"protocol":"dns","unique-id":"abcdefghij"}`)
	body := make([]byte, len(plain))
	cipher.NewCTR(block, iv).XORKeyStream(body, plain)

	misread := make([]byte, len(body))
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(misread, body)

	if string(misread[:aes.BlockSize]) != string(plain[:aes.BlockSize]) {
		t.Fatalf("expected the first block to survive the misread, got %q", misread[:aes.BlockSize])
	}
	var in Interaction
	if err := json.Unmarshal(misread, &in); err == nil {
		t.Fatal("expected the CFB misread to fail JSON decoding")
	}
}

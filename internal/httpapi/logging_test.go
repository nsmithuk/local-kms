package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestCryptoLogsDoNotExposePayloads(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	s := newTestServer(t)
	keyID := createTestKey(t, s)
	secret := []byte("secret plaintext for log regression")
	var encrypted struct{ CiphertextBlob []byte }
	jsonOperation(t, s, "Encrypt", map[string]any{"KeyId": keyID, "Plaintext": secret}, http.StatusOK, &encrypted)
	jsonOperation(t, s, "Decrypt", map[string]any{"CiphertextBlob": encrypted.CiphertextBlob}, http.StatusOK, nil)
	jsonOperation(t, s, "ReEncrypt", map[string]any{"CiphertextBlob": encrypted.CiphertextBlob, "SourceKeyId": keyID, "DestinationKeyId": keyID}, http.StatusOK, nil)
	jsonOperation(t, s, "GenerateRandom", map[string]int{"NumberOfBytes": 32}, http.StatusOK, nil)
	var created struct{ KeyMetadata struct{ KeyId string } }
	jsonOperation(t, s, "CreateKey", map[string]string{"KeySpec": "ECC_NIST_P256", "KeyUsage": "KEY_AGREEMENT"}, http.StatusOK, &created)
	peer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jsonOperation(t, s, "DeriveSharedSecret", map[string]any{"KeyId": created.KeyMetadata.KeyId, "PublicKey": publicKey, "KeyAgreementAlgorithm": "ECDH"}, http.StatusOK, nil)
	jsonOperation(t, s, "CreateKey", map[string]string{"KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"}, http.StatusOK, &created)
	jsonOperation(t, s, "GenerateMac", map[string]any{"KeyId": created.KeyMetadata.KeyId, "Message": secret, "MacAlgorithm": "HMAC_SHA_256"}, http.StatusOK, nil)
	for _, prohibited := range []string{"Plaintext=", "SharedSecret=", "CiphertextBlob=", "Mac=", string(secret), base64.StdEncoding.EncodeToString(secret)} {
		if strings.Contains(logs.String(), prohibited) {
			t.Errorf("sensitive payload in logs: %s", prohibited)
		}
	}
	if !strings.Contains(logs.String(), "Decrypt Success") || !strings.Contains(logs.String(), "GenerateRandom Success") {
		t.Fatal("expected operation-level logging")
	}
}

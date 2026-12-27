package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/nsmithuk/local-kms/internal/kms"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
)

func TestDecodeImportTimestamp(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		seconds     int64
		nanos       int
	}{
		{"integer", "1800000000", 1800000000, 0},
		{"fraction", "1800000000.125", 1800000000, 125000000},
		{"exponent", "1.800000000125e9", 1800000000, 125000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, err := decodeImportKeyMaterial([]byte(fmt.Sprintf(`{"KeyId":"key","ValidTo":%s}`, tc.value)))
			if err != nil || in.ValidTo == nil || !in.ValidTo.Equal(time.Unix(tc.seconds, int64(tc.nanos))) {
				t.Fatalf("ValidTo: %v, error: %v", in.ValidTo, err)
			}
			if in.KeyId == nil || *in.KeyId != "key" {
				t.Fatal("other import fields were not decoded")
			}
		})
	}
	for _, body := range []string{`{}`, `{"ValidTo":null}`} {
		in, err := decodeImportKeyMaterial([]byte(body))
		if err != nil || in.ValidTo != nil {
			t.Fatalf("expected absent ValidTo: %v, %v", in.ValidTo, err)
		}
	}
	for _, value := range []string{`"1800000000"`, `true`, `{}`, `1e100`, `1e999`} {
		if _, err := decodeImportKeyMaterial([]byte(fmt.Sprintf(`{"ValidTo":%s}`, value))); err == nil {
			t.Fatalf("accepted invalid timestamp %s", value)
		}
	}
}

func jsonOperation(t *testing.T, s *Server, operation string, input any, status int, out any) {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	response := requestOperation(s, operation, string(body))
	if response.Code != status {
		t.Fatalf("%s: got HTTP %d, expected %d: %s", operation, response.Code, status, response.Body)
	}
	if out != nil {
		if err := json.Unmarshal(response.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
}

func createExternalKey(t *testing.T, s *Server, spec, usage string) string {
	t.Helper()
	var result struct {
		KeyMetadata struct {
			KeyId, KeyState string
			Enabled         bool
		}
	}
	jsonOperation(t, s, "CreateKey", map[string]any{
		"Origin": "EXTERNAL", "KeySpec": spec, "KeyUsage": usage,
	}, http.StatusOK, &result)
	if result.KeyMetadata.KeyState != "PendingImport" || result.KeyMetadata.Enabled {
		t.Fatal("an empty external key must be pending import and not enabled")
	}
	return result.KeyMetadata.KeyId
}

func importRequest(t *testing.T, s *Server, keyID string, material []byte) map[string]any {
	t.Helper()
	var params struct{ PublicKey, ImportToken []byte }
	jsonOperation(t, s, "GetParametersForImport", map[string]any{
		"KeyId": keyID, "WrappingKeySpec": "RSA_2048", "WrappingAlgorithm": "RSAES_OAEP_SHA_256",
	}, http.StatusOK, &params)
	parsed, err := x509.ParsePKIXPublicKey(params.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, parsed.(*rsa.PublicKey), material, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"KeyId": keyID, "EncryptedKeyMaterial": wrapped, "ImportToken": params.ImportToken,
		"ExpirationModel": "KEY_MATERIAL_DOES_NOT_EXPIRE",
	}
}

type describedMetadata struct {
	KeyState             string
	Enabled              bool
	CurrentKeyMaterialId string
	ValidTo              *float64
}

func describe(t *testing.T, s *Server, keyID string) describedMetadata {
	t.Helper()
	var out struct{ KeyMetadata describedMetadata }
	jsonOperation(t, s, "DescribeKey", map[string]string{"KeyId": keyID}, http.StatusOK, &out)
	return out.KeyMetadata
}

func TestImportedMaterialLifecycle(t *testing.T) {
	for _, mode := range []string{"delete", "expire"} {
		t.Run(mode, func(t *testing.T) {
			service, err := kms.NewKmsService("eu-west-2", "111122223333", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.Close() })
			s := NewServer(service)
			keyID := createExternalKey(t, s, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
			keyRequest := map[string]string{"KeyId": keyID}
			material := bytes.Repeat([]byte{0x34}, 32)
			in := importRequest(t, s, keyID, material)
			// ValidTo defaults to an expiring import, and the SDK may send fractional epoch seconds.
			delete(in, "ExpirationModel")
			in["ValidTo"] = float64(time.Now().Add(time.Hour).Unix()) + .125
			var imported struct{ KeyMaterialId string }
			jsonOperation(t, s, "ImportKeyMaterial", in, http.StatusOK, &imported)
			if imported.KeyMaterialId == "" {
				t.Fatal("no imported material ID")
			}
			md := describe(t, s, keyID)
			if !md.Enabled || md.KeyState != "Enabled" || md.ValidTo == nil || *md.ValidTo != in["ValidTo"].(float64) {
				t.Fatalf("unexpected imported metadata: %+v", md)
			}

			plaintext := []byte("existing ciphertext must survive reimport")
			var encrypted struct{ CiphertextBlob []byte }
			jsonOperation(t, s, "Encrypt", map[string]any{"KeyId": keyID, "Plaintext": plaintext}, http.StatusOK, &encrypted)

			if mode == "delete" {
				jsonOperation(t, s, "DeleteImportedKeyMaterial", keyRequest, http.StatusOK, nil)
			} else {
				// Move expiry into the past in the persisted record, without a wall-clock sleep.
				key, err := service.Db.LoadKey(service.ArnPrefix() + "key/" + keyID)
				if err != nil {
					t.Fatal(err)
				}
				symmetric := key.(*cmk.SymmetricKey)
				backing := symmetric.BackingKeys[imported.KeyMaterialId]
				past := time.Now().Add(-time.Second)
				backing.ValidTo = &past
				symmetric.BackingKeys[imported.KeyMaterialId] = backing
				if err := service.Db.SaveKey(symmetric); err != nil {
					t.Fatal(err)
				}
			}
			// DescribeKey is deliberately the first operation after expiry.
			md = describe(t, s, keyID)
			if md.Enabled || md.KeyState != "PendingImport" || md.ValidTo != nil {
				t.Fatalf("unexpected unavailable metadata: %+v", md)
			}
			var failure responseErr
			jsonOperation(t, s, "EnableKey", keyRequest, http.StatusBadRequest, &failure)
			if failure.Type != "KMSInvalidStateException" {
				t.Fatalf("EnableKey: %+v", failure)
			}
			decrypt := map[string]any{"KeyId": keyID, "CiphertextBlob": encrypted.CiphertextBlob}
			jsonOperation(t, s, "Decrypt", decrypt, http.StatusBadRequest, &failure)
			if failure.Type != "KMSInvalidStateException" {
				t.Fatalf("Decrypt: %+v", failure)
			}

			// The default import type now means EXISTING; wrong material must not be accepted.
			wrong := importRequest(t, s, keyID, bytes.Repeat([]byte{0x56}, 32))
			jsonOperation(t, s, "ImportKeyMaterial", wrong, http.StatusBadRequest, &failure)
			if failure.Type != "IncorrectKeyMaterialException" {
				t.Fatalf("wrong reimport: %+v", failure)
			}
			if describe(t, s, keyID).Enabled {
				t.Fatal("wrong reimport enabled key")
			}
			// Neither ImportType nor KeyMaterialId is required to restore the original material.
			var restored struct{ KeyMaterialId string }
			jsonOperation(t, s, "ImportKeyMaterial", importRequest(t, s, keyID, material), http.StatusOK, &restored)
			if restored.KeyMaterialId != imported.KeyMaterialId {
				t.Fatal("reimport changed material ID")
			}
			md = describe(t, s, keyID)
			if !md.Enabled || md.KeyState != "Enabled" || md.ValidTo != nil {
				t.Fatalf("unexpected restored metadata: %+v", md)
			}
			var decrypted struct{ Plaintext []byte }
			jsonOperation(t, s, "Decrypt", decrypt, http.StatusOK, &decrypted)
			if !bytes.Equal(decrypted.Plaintext, plaintext) {
				t.Fatal("failed to decrypt original ciphertext")
			}
		})
	}
}

func TestExpiredHmacMaterialCannotBeReenabled(t *testing.T) {
	service, err := kms.NewKmsService("eu-west-2", "111122223333", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	s := NewServer(service)
	keyID := createExternalKey(t, s, "HMAC_256", "GENERATE_VERIFY_MAC")
	keyRequest := map[string]string{"KeyId": keyID}
	material := bytes.Repeat([]byte{0x42}, 32)
	in := importRequest(t, s, keyID, material)
	in["ExpirationModel"] = "KEY_MATERIAL_EXPIRES"
	in["ValidTo"] = json.RawMessage(fmt.Sprintf("%de0", time.Now().Add(time.Hour).Unix()))
	jsonOperation(t, s, "ImportKeyMaterial", in, http.StatusOK, nil)
	jsonOperation(t, s, "DisableKey", keyRequest, http.StatusOK, nil)

	// Reimporting to renew a disabled key must not implicitly enable it.
	jsonOperation(t, s, "ImportKeyMaterial", importRequest(t, s, keyID, material), http.StatusOK, nil)
	if md := describe(t, s, keyID); md.Enabled || md.KeyState != "Disabled" {
		t.Fatalf("reimport changed disabled state: %+v", md)
	}
	key, err := service.Db.LoadKey(service.ArnPrefix() + "key/" + keyID)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Second)
	key.GetMetadata().ValidTo = &past
	if err := service.Db.SaveKey(key); err != nil {
		t.Fatal(err)
	}
	if md := describe(t, s, keyID); md.Enabled || md.KeyState != "PendingImport" {
		t.Fatalf("expired disabled key: %+v", md)
	}
	jsonOperation(t, s, "EnableKey", keyRequest, http.StatusBadRequest, nil)
	key, err = service.Db.LoadKey(service.ArnPrefix() + "key/" + keyID)
	if err != nil {
		t.Fatal(err)
	}
	if len(key.(*cmk.HmacKey).PrivateKey) != 0 {
		t.Fatal("expired HMAC material was not deleted")
	}
	jsonOperation(t, s, "ImportKeyMaterial", importRequest(t, s, keyID, material), http.StatusOK, nil)
	if md := describe(t, s, keyID); !md.Enabled || md.KeyState != "Enabled" {
		t.Fatalf("reimport failed to restore key: %+v", md)
	}
	jsonOperation(t, s, "GenerateMac", map[string]any{"KeyId": keyID, "MacAlgorithm": "HMAC_SHA_256", "Message": []byte("test")}, http.StatusOK, nil)
}

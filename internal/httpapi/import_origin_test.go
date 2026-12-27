package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
)

func TestGeneratedKeyCannotBeOverwrittenUsingLegacyImportToken(t *testing.T) {
	service, err := kms.NewKmsService("eu-west-2", "111122223333", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	s := NewServer(service)

	var created struct{ KeyMetadata struct{ KeyId string } }
	jsonOperation(t, s, "CreateKey", map[string]string{
		"KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY",
	}, http.StatusOK, &created)
	keyID := created.KeyMetadata.KeyId

	var failure responseErr
	jsonOperation(t, s, "GetParametersForImport", map[string]string{
		"KeyId": keyID, "WrappingAlgorithm": "RSAES_OAEP_SHA_256", "WrappingKeySpec": "RSA_2048",
	}, http.StatusBadRequest, &failure)
	if failure.Type != "UnsupportedOperationException" {
		t.Fatalf("GetParametersForImport: %+v", failure)
	}

	key, err := service.Db.LoadKey(service.ArnPrefix() + "key/" + keyID)
	if err != nil {
		t.Fatal(err)
	}
	if key.GetParametersForImport() != nil {
		t.Fatal("rejected request persisted import parameters")
	}

	var originalPublicKey struct{ PublicKey []byte }
	jsonOperation(t, s, "GetPublicKey", map[string]string{"KeyId": keyID}, http.StatusOK, &originalPublicKey)
	message := []byte("signature must remain valid")
	signRequest := map[string]any{"KeyId": keyID, "Message": message, "SigningAlgorithm": "ECDSA_SHA_256"}
	var signed struct{ Signature []byte }
	jsonOperation(t, s, "Sign", signRequest, http.StatusOK, &signed)

	// Simulate a valid token issued and persisted by a vulnerable predecessor.
	wrappingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	params := &cmk.ParametersForImport{
		ImportToken: cmk.GenerateRandomData(16), ParametersValidTo: time.Now().Add(time.Hour),
		PrivateKey: *wrappingKey, WrappingAlgorithm: types.AlgorithmSpecRsaesOaepSha256,
	}
	key.SetParametersForImport(params)
	if err := service.Db.SaveKey(key); err != nil {
		t.Fatal(err)
	}

	replacement, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	material, err := x509.MarshalPKCS8PrivateKey(replacement)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &wrappingKey.PublicKey, material, nil)
	if err != nil {
		t.Fatal(err)
	}
	jsonOperation(t, s, "ImportKeyMaterial", map[string]any{
		"KeyId": keyID, "EncryptedKeyMaterial": wrapped, "ImportToken": params.ImportToken,
		"ExpirationModel": "KEY_MATERIAL_DOES_NOT_EXPIRE",
	}, http.StatusBadRequest, &failure)
	if failure.Type != "UnsupportedOperationException" {
		t.Fatalf("ImportKeyMaterial: %+v", failure)
	}

	var currentPublicKey struct{ PublicKey []byte }
	jsonOperation(t, s, "GetPublicKey", map[string]string{"KeyId": keyID}, http.StatusOK, &currentPublicKey)
	if !bytes.Equal(originalPublicKey.PublicKey, currentPublicKey.PublicKey) {
		t.Fatal("rejected import replaced the generated public key")
	}
	signRequest["Signature"] = signed.Signature
	var verified struct{ SignatureValid bool }
	jsonOperation(t, s, "Verify", signRequest, http.StatusOK, &verified)
	if !verified.SignatureValid {
		t.Fatal("signature made before rejected import is no longer valid")
	}
}

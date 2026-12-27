package httpapi

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

type reencryptResult struct {
	CiphertextBlob                 []byte
	KeyId                          string
	SourceKeyId                    string
	DestinationEncryptionAlgorithm string
	SourceEncryptionAlgorithm      string
	DestinationKeyMaterialId       *string
	SourceKeyMaterialId            *string
}

func TestReEncryptUsesActualKeyMaterialAndDefaults(t *testing.T) {
	s := newTestServer(t)
	source := createTestKey(t, s)
	destination := createTestKey(t, s)
	arn := func(id string) string { return "arn:aws:kms:eu-west-2:111122223333:key/" + id }

	sourceBefore := describe(t, s, source).CurrentKeyMaterialId
	plaintext := []byte("ciphertext encrypted before rotation")
	sourceContext := map[string]string{"purpose": "original"}
	destinationContext := map[string]string{"purpose": "replacement"}
	var encrypted struct{ CiphertextBlob []byte }
	jsonOperation(t, s, "Encrypt", map[string]any{
		"KeyId": source, "Plaintext": plaintext, "EncryptionContext": sourceContext,
	}, http.StatusOK, &encrypted)

	jsonOperation(t, s, "RotateKeyOnDemand", map[string]string{"KeyId": source}, http.StatusOK, nil)
	sourceAfter := describe(t, s, source).CurrentKeyMaterialId
	if sourceAfter == sourceBefore {
		t.Fatal("source key did not rotate")
	}
	jsonOperation(t, s, "RotateKeyOnDemand", map[string]string{"KeyId": destination}, http.StatusOK, nil)
	destinationAfter := describe(t, s, destination).CurrentKeyMaterialId

	jsonOperation(t, s, "CreateAlias", map[string]string{"AliasName": "alias/source", "TargetKeyId": source}, http.StatusOK, nil)
	jsonOperation(t, s, "CreateAlias", map[string]string{"AliasName": "alias/destination", "TargetKeyId": destination}, http.StatusOK, nil)

	// Decrypt itself should also report the old backing material.
	var decrypted struct {
		Plaintext     []byte
		KeyMaterialId string
	}
	jsonOperation(t, s, "Decrypt", map[string]any{"CiphertextBlob": encrypted.CiphertextBlob, "EncryptionContext": sourceContext}, http.StatusOK, &decrypted)
	if decrypted.KeyMaterialId != sourceBefore || !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Fatal("Decrypt did not identify the original backing material")
	}

	for _, tc := range []struct {
		name, sourceID, destinationID, destinationArn, expectedMaterial string
	}{
		{"omitted source", "", destination, arn(destination), destinationAfter},
		{"aliases", "alias/source", "alias/destination", arn(destination), destinationAfter},
		{"same key after rotation", "", source, arn(source), sourceAfter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := map[string]any{
				"CiphertextBlob": encrypted.CiphertextBlob, "DestinationKeyId": tc.destinationID,
				"SourceEncryptionContext": sourceContext, "DestinationEncryptionContext": destinationContext,
			}
			if tc.sourceID != "" {
				in["SourceKeyId"] = tc.sourceID
			}
			var out reencryptResult
			jsonOperation(t, s, "ReEncrypt", in, http.StatusOK, &out)
			if out.SourceKeyId != arn(source) || out.KeyId != tc.destinationArn ||
				out.SourceEncryptionAlgorithm != string(types.EncryptionAlgorithmSpecSymmetricDefault) ||
				out.DestinationEncryptionAlgorithm != string(types.EncryptionAlgorithmSpecSymmetricDefault) {
				t.Fatalf("incorrect key identifiers or algorithms: %+v", out)
			}
			if out.SourceKeyMaterialId == nil || *out.SourceKeyMaterialId != sourceBefore ||
				out.DestinationKeyMaterialId == nil || *out.DestinationKeyMaterialId != tc.expectedMaterial {
				t.Fatalf("incorrect backing material identifiers: %+v", out)
			}
			var actual struct {
				Plaintext     []byte
				KeyMaterialId string
			}
			jsonOperation(t, s, "Decrypt", map[string]any{
				"CiphertextBlob": out.CiphertextBlob, "EncryptionContext": destinationContext,
			}, http.StatusOK, &actual)
			if !bytes.Equal(actual.Plaintext, plaintext) || actual.KeyMaterialId != tc.expectedMaterial {
				t.Fatal("re-encrypted ciphertext did not decrypt with the destination material/context")
			}
		})
	}
}

func TestReEncryptBetweenRsaAndSymmetricKeys(t *testing.T) {
	s := newTestServer(t)
	symmetricID := createTestKey(t, s)
	symmetricMaterial := describe(t, s, symmetricID).CurrentKeyMaterialId

	var created struct{ KeyMetadata struct{ KeyId, Arn string } }
	jsonOperation(t, s, "CreateKey", map[string]string{"KeySpec": "RSA_2048", "KeyUsage": "ENCRYPT_DECRYPT"}, http.StatusOK, &created)
	rsaID := created.KeyMetadata.KeyId
	const rsaAlgorithm = "RSAES_OAEP_SHA_256"
	const symmetricAlgorithm = "SYMMETRIC_DEFAULT"
	symmetricArn := "arn:aws:kms:eu-west-2:111122223333:key/" + symmetricID
	plaintext := []byte("mixed algorithm re-encryption")

	for _, tc := range []struct {
		name, sourceID, sourceArn, sourceAlgorithm, destinationID, destinationArn, destinationAlgorithm string
	}{
		{"RSA to symmetric", rsaID, created.KeyMetadata.Arn, rsaAlgorithm, symmetricID, symmetricArn, symmetricAlgorithm},
		{"symmetric to RSA", symmetricID, symmetricArn, symmetricAlgorithm, rsaID, created.KeyMetadata.Arn, rsaAlgorithm},
		{"RSA to RSA", rsaID, created.KeyMetadata.Arn, rsaAlgorithm, rsaID, created.KeyMetadata.Arn, rsaAlgorithm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encrypted struct{ CiphertextBlob []byte }
			jsonOperation(t, s, "Encrypt", map[string]any{
				"KeyId": tc.sourceID, "Plaintext": plaintext, "EncryptionAlgorithm": tc.sourceAlgorithm,
			}, http.StatusOK, &encrypted)
			in := map[string]any{"CiphertextBlob": encrypted.CiphertextBlob, "DestinationKeyId": tc.destinationID}
			if tc.sourceAlgorithm == rsaAlgorithm {
				in["SourceKeyId"] = tc.sourceID
				in["SourceEncryptionAlgorithm"] = tc.sourceAlgorithm
			}
			if tc.destinationAlgorithm == rsaAlgorithm {
				in["DestinationEncryptionAlgorithm"] = tc.destinationAlgorithm
			}
			var out reencryptResult
			jsonOperation(t, s, "ReEncrypt", in, http.StatusOK, &out)
			if out.SourceKeyId != tc.sourceArn || out.KeyId != tc.destinationArn ||
				out.SourceEncryptionAlgorithm != tc.sourceAlgorithm || out.DestinationEncryptionAlgorithm != tc.destinationAlgorithm {
				t.Fatalf("incorrect response: %+v", out)
			}
			checkMaterial := func(algorithm string, id *string) {
				t.Helper()
				if algorithm == rsaAlgorithm && id != nil {
					t.Fatal("RSA response contains a symmetric material identifier")
				}
				if algorithm == symmetricAlgorithm && (id == nil || *id != symmetricMaterial) {
					t.Fatal("incorrect symmetric material identifier")
				}
			}
			checkMaterial(tc.sourceAlgorithm, out.SourceKeyMaterialId)
			checkMaterial(tc.destinationAlgorithm, out.DestinationKeyMaterialId)
			var decrypted struct{ Plaintext []byte }
			jsonOperation(t, s, "Decrypt", map[string]any{
				"CiphertextBlob": out.CiphertextBlob, "KeyId": tc.destinationID, "EncryptionAlgorithm": tc.destinationAlgorithm,
			}, http.StatusOK, &decrypted)
			if !bytes.Equal(decrypted.Plaintext, plaintext) {
				t.Fatal("re-encrypted plaintext did not round trip")
			}
		})
	}
}

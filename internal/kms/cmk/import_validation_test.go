package cmk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/nsmithuk/local-kms/internal/kms/cmk/x509ecc"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func assertInvalidImportedMaterial(t *testing.T, err error) {
	t.Helper()
	var kmsErr *kmserr.KMSError
	if !errors.As(err, &kmsErr) || kmsErr.Cause != kmserr.CauseInvalidCiphertextException {
		t.Fatalf("expected InvalidCiphertextException, got %v", err)
	}
}

func TestRsaImportRequiresMatchingModulusSize(t *testing.T) {
	specs := []types.KeySpec{types.KeySpecRsa2048, types.KeySpecRsa3072, types.KeySpecRsa4096}
	bits := map[types.KeySpec]int{types.KeySpecRsa2048: 2048, types.KeySpecRsa3072: 3072, types.KeySpecRsa4096: 4096}
	materials := make(map[types.KeySpec][]byte)
	for _, spec := range specs {
		privateKey, err := rsa.GenerateKey(rand.Reader, bits[spec])
		if err != nil {
			t.Fatal(err)
		}
		material, err := x509.MarshalPKCS8PrivateKey(privateKey)
		if err != nil {
			t.Fatal(err)
		}
		materials[spec] = material
	}

	for _, spec := range specs {
		t.Run(string(spec), func(t *testing.T) {
			key, err := NewRsaKey(types.KeyMetadata{
				KeySpec: spec, KeyUsage: types.KeyUsageTypeSignVerify, Origin: types.OriginTypeExternal,
			}, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := key.ApplyImportedKeyMaterial(materials[spec], nil, "", nil); err != nil {
				t.Fatalf("matching key material rejected: %v", err)
			}
			modulus := key.PrivateKey.N
			if modulus.BitLen() != bits[spec] {
				t.Fatal("imported modulus has the wrong size")
			}
			for _, other := range specs {
				if other == spec {
					continue
				}
				t.Run(string(other), func(t *testing.T) {
					_, err := key.ApplyImportedKeyMaterial(materials[other], nil, "", nil)
					assertInvalidImportedMaterial(t, err)
					if key.PrivateKey.N.Cmp(modulus) != 0 {
						t.Fatal("rejected import replaced the existing key")
					}
				})
			}
		})
	}
}

func TestEcdsaImportRequiresMatchingNamedCurve(t *testing.T) {
	specs := []types.KeySpec{
		types.KeySpecEccNistP256, types.KeySpecEccNistP384,
		types.KeySpecEccNistP521, types.KeySpecEccSecgP256k1,
	}
	curves := map[types.KeySpec]elliptic.Curve{
		types.KeySpecEccNistP256: elliptic.P256(), types.KeySpecEccNistP384: elliptic.P384(),
		types.KeySpecEccNistP521: elliptic.P521(), types.KeySpecEccSecgP256k1: secp256k1.S256(),
	}
	materials := make(map[types.KeySpec][]byte)
	for _, spec := range specs {
		privateKey, err := ecdsa.GenerateKey(curves[spec], rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		material, err := x509ecc.MarshalPKCS8PrivateKey(privateKey)
		if err != nil {
			t.Fatal(err)
		}
		materials[spec] = material
	}

	for _, spec := range specs {
		t.Run(string(spec), func(t *testing.T) {
			key, err := NewEcdsaKey(types.KeyMetadata{
				KeySpec: spec, KeyUsage: types.KeyUsageTypeSignVerify, Origin: types.OriginTypeExternal,
			}, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := key.ApplyImportedKeyMaterial(materials[spec], nil, "", nil); err != nil {
				t.Fatalf("matching key material rejected: %v", err)
			}
			original := key.PrivateKey.D
			if key.PrivateKey.Curve != curves[spec] {
				t.Fatal("imported key has the wrong curve")
			}
			for _, other := range specs {
				if other == spec {
					continue
				}
				t.Run(string(other), func(t *testing.T) {
					_, err := key.ApplyImportedKeyMaterial(materials[other], nil, "", nil)
					assertInvalidImportedMaterial(t, err)
					if key.PrivateKey.Curve != curves[spec] || key.PrivateKey.D.Cmp(original) != 0 {
						t.Fatal("rejected import replaced the existing key")
					}
				})
			}
		})
	}
}

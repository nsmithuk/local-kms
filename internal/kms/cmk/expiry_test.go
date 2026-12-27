package cmk

import (
	"bytes"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func TestRotatedImportedMaterialExpiry(t *testing.T) {
	now := time.Now()
	expiration := now.Add(time.Hour)
	key, err := NewSymmetricKey(types.KeyMetadata{
		KeyId: aws.String("key"), Origin: types.OriginTypeExternal, KeyState: types.KeyStatePendingImport,
		KeySpec: types.KeySpecSymmetricDefault, KeyUsage: types.KeyUsageTypeEncryptDecrypt,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	importMaterial := func(material []byte, importType types.ImportType, expiry *time.Time) string {
		t.Helper()
		id, err := key.ApplyImportedKeyMaterial(material, nil, importType, expiry)
		if err != nil || id == nil {
			t.Fatalf("import: %v", err)
		}
		return *id
	}
	first := importMaterial(a, "", &expiration)
	second := importMaterial(b, types.ImportTypeNewKeyMaterial, nil)
	if first == second || *key.Metadata.CurrentKeyMaterialId != first {
		t.Fatal("staging changed the current material")
	}
	if err := key.RotateKeyOnDemand(); err != nil {
		t.Fatal(err)
	}
	pending := importMaterial(c, types.ImportTypeNewKeyMaterial, &expiration)
	if pending == second {
		t.Fatal("staging returned the current ID")
	}
	// Expiry of a non-current, permanently associated key disables the key;
	// expiry of staged material just discards it.
	changed, err := ExpireImportedKeyMaterial(key, expiration)
	if err != nil || !changed || key.Metadata.Enabled || key.Metadata.KeyState != types.KeyStatePendingImport {
		t.Fatalf("expiry: changed=%v err=%v state=%s", changed, err, key.Metadata.KeyState)
	}
	if key.PendingKey != nil || len(key.PreviousBackingKeys) != 1 || len(key.BackingKeys) != 1 {
		t.Fatal("incorrect expired backing keys")
	}
	if key.PreviousBackingKeys[first].Material != ([32]byte{}) {
		t.Fatal("expired key bytes retained")
	}
	if *key.Metadata.CurrentKeyMaterialId != second {
		t.Fatal("expiry changed the current ID")
	}
	// Delete the current key as well; restoring just one must not enable the KMS key.
	if err := key.DeleteImportedKeyMaterial(nil); err != nil {
		t.Fatal(err)
	}
	if importMaterial(a, "", nil) != first || key.Metadata.Enabled {
		t.Fatal("partially restored key was enabled or material ID changed")
	}
	if importMaterial(b, types.ImportTypeExistingKeyMaterial, nil) != second ||
		!key.Metadata.Enabled || key.Metadata.KeyState != types.KeyStateEnabled ||
		*key.Metadata.CurrentKeyMaterialId != second {
		t.Fatal("reimport did not recover the original rotation order")
	}
}

func TestPendingRotationExpiryDoesNotDisableKey(t *testing.T) {
	key, err := NewSymmetricKey(types.KeyMetadata{
		KeyId: aws.String("key"), Origin: types.OriginTypeExternal, KeyState: types.KeyStatePendingImport,
		KeySpec: types.KeySpecSymmetricDefault,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := key.ApplyImportedKeyMaterial(bytes.Repeat([]byte{1}, 32), nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	if _, err := key.ApplyImportedKeyMaterial(bytes.Repeat([]byte{2}, 32), nil, types.ImportTypeNewKeyMaterial, &expires); err != nil {
		t.Fatal(err)
	}
	changed, err := ExpireImportedKeyMaterial(key, expires)
	if err != nil || !changed || !key.Metadata.Enabled || key.PendingKey != nil ||
		*key.Metadata.CurrentKeyMaterialId != *first {
		t.Fatal("expiry of pending rotation affected usable material")
	}
	if err := key.RotateKeyOnDemand(); err == nil {
		t.Fatal("rotation without staged imported material succeeded")
	}
}

package cmk

import (
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// ExpireImportedKeyMaterial checks expiry at load time, before any operation can
// use or report on a key. It returns whether the updated record must be saved.
func ExpireImportedKeyMaterial(key Key, now time.Time) (bool, error) {
	metadata := key.GetMetadata()
	if metadata.Origin != types.OriginTypeExternal {
		return false, nil
	}
	changed := false
	if !key.IsPendingDeletion() && !HasImportedKeyMaterial(key) &&
		(metadata.KeyState != types.KeyStatePendingImport || metadata.Enabled) {
		markPendingImport(metadata)
		changed = true
	}
	if symmetric, ok := key.(*SymmetricKey); ok {
		expired := symmetric.expireImportedMaterial(now)
		return changed || expired, nil
	}
	if metadata.ValidTo == nil || now.Before(*metadata.ValidTo) {
		return changed, nil
	}
	if err := key.DeleteImportedKeyMaterial(nil); err != nil {
		return false, err
	}
	MarkImportedMaterialDeleted(key)
	return true, nil
}

// MarkImportedMaterialDeleted updates metadata after deleting non-symmetric
// material. Symmetric keys maintain state per backing key instead.
func MarkImportedMaterialDeleted(key Key) {
	metadata := key.GetMetadata()
	metadata.ValidTo = nil
	metadata.ExpirationModel = ""
	if !key.IsPendingDeletion() {
		markPendingImport(metadata)
	}
}

func markPendingImport(metadata *types.KeyMetadata) {
	metadata.KeyState = types.KeyStatePendingImport
	metadata.Enabled = false
}

// HasImportedKeyMaterial is used when changing the state of an external key.
// A key with missing permanently associated material must not be enabled.
func HasImportedKeyMaterial(key Key) bool {
	switch key := key.(type) {
	case *SymmetricKey:
		return key.hasImportedMaterial()
	case *RsaKey:
		return key.PrivateKey.N != nil
	case *EcdsaKey:
		return key.PrivateKey.Curve != nil
	case *Ed25519Key:
		return len(key.PrivateKey) != 0
	case *HmacKey:
		return len(key.PrivateKey) != 0
	default:
		return false
	}
}

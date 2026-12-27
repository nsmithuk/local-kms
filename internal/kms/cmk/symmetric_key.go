package cmk

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
	"gopkg.in/yaml.v3"
)

const DefaultRotationPeriodInDays int32 = 365

type SymmetricBackingKey struct {
	ParentKeyIdDigest [8]byte
	Material          [32]byte

	ExpirationModel types.ExpirationModelType
	ValidTo         *time.Time
}

func NewSymmetricBackingKey(k *SymmetricKey) SymmetricBackingKey {
	var key [32]byte
	copy(key[:], GenerateRandomData(32))
	return NewSymmetricBackingKeyWithMaterial(k, key)
}

func NewSymmetricBackingKeyWithMaterial(k *SymmetricKey, material [32]byte) SymmetricBackingKey {
	var digest [8]byte
	copy(digest[:], sha3.SumSHAKE256([]byte(k.GetId()), 8))

	return SymmetricBackingKey{
		Material:          material,
		ParentKeyIdDigest: digest,
	}
}

func (bk *SymmetricBackingKey) MaterialId() string {
	m := append(bk.ParentKeyIdDigest[:], bk.Material[:]...)
	return hex.EncodeToString(sha3.SumSHAKE256(m, 32))
}

//---------------------------------------------

type SymmetricKey struct {
	BaseKey
	NextKeyRotation      time.Time
	RotationPeriodInDays int32
	ManualKeyRotations   uint8
	BackingKeys          map[string]SymmetricBackingKey
	PreviousBackingKeys  map[string]SymmetricBackingKey
	PendingKey           *SymmetricBackingKey
}

func NewSymmetricKey(metadata types.KeyMetadata, policy string) (*SymmetricKey, error) {

	switch metadata.KeyUsage {
	case "":
		metadata.KeyUsage = types.KeyUsageTypeEncryptDecrypt
		fallthrough

	case types.KeyUsageTypeEncryptDecrypt:
		metadata.EncryptionAlgorithms = []types.EncryptionAlgorithmSpec{
			types.EncryptionAlgorithmSpecSymmetricDefault,
		}

	default:
		return nil, kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "KeyUsage %s is not compatible with KeySpec %s", metadata.KeyUsage, metadata.KeySpec)
	}

	//---

	return &SymmetricKey{
		BaseKey:     BaseKey{Metadata: metadata, Policy: policy, KeyType: TypeSymmetricKey},
		BackingKeys: make(map[string]SymmetricBackingKey),
	}, nil
}

func (k *SymmetricKey) ApplyNewKeyMaterial() error {
	key := NewSymmetricBackingKey(k)
	materialId := key.MaterialId()

	k.BackingKeys[materialId] = key
	k.Metadata.CurrentKeyMaterialId = &materialId

	return nil
}

func (k *SymmetricKey) ApplySeedingKeyMaterial(material SeedingKeyMaterial) error {
	if material.BackingKeys == nil || len(material.BackingKeys) < 1 {
		return fmt.Errorf("One or more BackingKeys are required for %s", k.KeyType)
	}

	for _, backingKey := range material.BackingKeys {
		keyBytes, err := hex.DecodeString(backingKey)
		if err != nil {
			return err
		}
		if len(keyBytes) != 32 {
			return fmt.Errorf("BackingKey must be exactly 32 bytes (got %d)", len(keyBytes))
		}

		var keyArr [32]byte
		copy(keyArr[:], keyBytes)
		key := NewSymmetricBackingKeyWithMaterial(k, keyArr)

		materialId := key.MaterialId()
		k.BackingKeys[materialId] = key

		// Results in the last key being set as the current material.
		k.Metadata.CurrentKeyMaterialId = &materialId
	}

	return nil
}

//---------------------------------------------

func (k *SymmetricKey) ApplyImportedKeyMaterial(material []byte, materialId *string, importType types.ImportType, validTo *time.Time) (*string, error) {
	if k.Metadata.Origin != types.OriginTypeExternal {
		return nil, kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "Cannot import key that is not an external key")
	}
	if len(material) != 32 {
		return nil, kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "material must be exactly 32 bytes")
	}

	var keyArr [32]byte
	copy(keyArr[:], material)
	key := NewSymmetricBackingKeyWithMaterial(k, keyArr)
	key.ValidTo = validTo
	key.ExpirationModel = expirationModel(validTo)
	id := key.MaterialId()

	// The default changes after the first successful import, including after deletion.
	firstImport := len(k.BackingKeys) == 0 && len(k.PreviousBackingKeys) == 0 &&
		k.PendingKey == nil && k.Metadata.CurrentKeyMaterialId == nil
	if importType == "" {
		if firstImport {
			importType = types.ImportTypeNewKeyMaterial
		} else {
			importType = types.ImportTypeExistingKeyMaterial
		}
	}

	_, active := k.BackingKeys[id]
	_, deleted := k.PreviousBackingKeys[id]
	pending := k.PendingKey != nil && k.PendingKey.MaterialId() == id

	switch importType {
	case types.ImportTypeNewKeyMaterial:
		if materialId != nil {
			return nil, kmserr.NewValidation("KeyMaterialId must not be specified for NEW_KEY_MATERIAL")
		}
		if active || deleted || pending {
			return nil, kmserr.NewClient(kmserr.CauseIncorrectKeyMaterialException, "Key material is already associated with this key")
		}
		if firstImport {
			if k.BackingKeys == nil {
				k.BackingKeys = make(map[string]SymmetricBackingKey)
			}
			k.BackingKeys[id] = key
			k.Metadata.CurrentKeyMaterialId = &id
		} else {
			if k.PendingKey != nil || len(k.PreviousBackingKeys) > 0 {
				return nil, kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "Key already has pending or missing imported key material")
			}
			k.PendingKey = &key
		}

	case types.ImportTypeExistingKeyMaterial:
		if materialId != nil && *materialId != id {
			return nil, kmserr.NewClient(kmserr.CauseIncorrectKeyMaterialException, "KeyMaterialId does not match the imported material")
		}
		if !active && !deleted && !pending {
			return nil, kmserr.NewClient(kmserr.CauseIncorrectKeyMaterialException, "Key material is not associated with this key")
		}
		if pending {
			k.PendingKey = &key
		} else {
			if k.BackingKeys == nil {
				k.BackingKeys = make(map[string]SymmetricBackingKey)
			}
			k.BackingKeys[id] = key
			delete(k.PreviousBackingKeys, id)
			// Older pre-release databases may have cleared the current ID on deletion.
			if k.Metadata.CurrentKeyMaterialId == nil && len(k.BackingKeys) == 1 && len(k.PreviousBackingKeys) == 0 {
				k.Metadata.CurrentKeyMaterialId = &id
			}
		}
	default:
		return nil, kmserr.NewValidation("unsupported ImportType %s", importType)
	}

	k.refreshImportedMaterialState()
	return &id, nil
}

func expirationModel(validTo *time.Time) types.ExpirationModelType {
	if validTo == nil {
		return types.ExpirationModelTypeKeyMaterialDoesNotExpire
	}
	return types.ExpirationModelTypeKeyMaterialExpires
}

func (k *SymmetricKey) DeleteImportedKeyMaterial(materialId *string) error {
	if k.Metadata.Origin != types.OriginTypeExternal {
		return kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "Cannot delete key that is not an external key")
	}
	if materialId == nil {
		materialId = k.Metadata.CurrentKeyMaterialId
	}
	if materialId == nil {
		return nil
	}

	id := *materialId
	if k.PendingKey != nil && k.PendingKey.MaterialId() == id {
		// Staged material is not yet permanently associated with the key.
		k.PendingKey = nil
	} else if _, ok := k.BackingKeys[id]; ok {
		k.removeBackingKey(id)
	} else if _, deleted := k.PreviousBackingKeys[id]; !deleted {
		return kmserr.NewClient(kmserr.CauseNotFoundException, "Key material %s does not exist", id)
	}
	k.refreshImportedMaterialState()
	return nil
}

func (k *SymmetricKey) removeBackingKey(id string) {
	if k.PreviousBackingKeys == nil {
		k.PreviousBackingKeys = make(map[string]SymmetricBackingKey)
	}
	// Retain the identifier, not the deleted key material.
	k.PreviousBackingKeys[id] = SymmetricBackingKey{}
	delete(k.BackingKeys, id)
}

func (k *SymmetricKey) hasImportedMaterial() bool {
	if k.Metadata.CurrentKeyMaterialId == nil || len(k.PreviousBackingKeys) != 0 {
		return false
	}
	_, ok := k.BackingKeys[*k.Metadata.CurrentKeyMaterialId]
	return ok
}

func (k *SymmetricKey) refreshImportedMaterialState() {
	metadata := &k.Metadata
	metadata.ValidTo = nil
	metadata.ExpirationModel = ""
	if metadata.CurrentKeyMaterialId != nil {
		if current, ok := k.BackingKeys[*metadata.CurrentKeyMaterialId]; ok {
			metadata.ValidTo = current.ValidTo
			metadata.ExpirationModel = current.ExpirationModel
		}
	}

	// Expiry/deletion must not cancel scheduled key deletion.
	if k.IsPendingDeletion() {
		return
	}
	if !k.hasImportedMaterial() {
		markPendingImport(metadata)
	} else if metadata.KeyState == types.KeyStatePendingImport {
		metadata.KeyState = types.KeyStateEnabled
		metadata.Enabled = true
	}
}

func (k *SymmetricKey) expireImportedMaterial(now time.Time) bool {
	changed := false

	// Earlier pre-release builds retained deleted key bytes. Only keep the IDs.
	for id, material := range k.PreviousBackingKeys {
		if material != (SymmetricBackingKey{}) {
			k.PreviousBackingKeys[id] = SymmetricBackingKey{}
			changed = true
		}
	}

	// Earlier pre-release builds stored expiry only on the key metadata.
	if id := k.Metadata.CurrentKeyMaterialId; id != nil {
		if current, ok := k.BackingKeys[*id]; ok && current.ExpirationModel == "" {
			current.ExpirationModel = expirationModel(k.Metadata.ValidTo)
			current.ValidTo = k.Metadata.ValidTo
			k.BackingKeys[*id] = current
			changed = true
		}
	}

	for id, material := range k.BackingKeys {
		if material.ValidTo != nil && !now.Before(*material.ValidTo) {
			k.removeBackingKey(id)
			changed = true
		}
	}
	if k.PendingKey != nil && k.PendingKey.ValidTo != nil && !now.Before(*k.PendingKey.ValidTo) {
		k.PendingKey = nil
		changed = true
	}
	if changed {
		k.refreshImportedMaterialState()
	}
	return changed
}

//---------------------------------------------

func (k *SymmetricKey) RotateKeyOnDemand() error {
	if k.ManualKeyRotations >= 25 {
		return kmserr.NewClient(kmserr.CauseLimitExceededException, "key has already rotated 25 times")
	}

	if k.PendingKey != nil {
		// We use the pending key
		materialId := k.PendingKey.MaterialId()

		// Then we enable this
		k.BackingKeys[materialId] = *k.PendingKey
		k.Metadata.CurrentKeyMaterialId = &materialId
		k.PendingKey = nil
	} else {
		// External keys can only rotate to material explicitly imported by the caller.
		if k.Metadata.Origin == types.OriginTypeExternal {
			return kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "Key has no imported key material pending rotation")
		}
		_ = k.ApplyNewKeyMaterial()
	}

	if k.Metadata.Origin == types.OriginTypeExternal {
		k.refreshImportedMaterialState()
	}
	k.ManualKeyRotations++
	return nil
}

func (k *SymmetricKey) RotateIfNeeded() bool {
	// Automatic rotation is suspended while the key is disabled or pending deletion.
	if k.Metadata.Origin != types.OriginTypeAwsKms || k.Metadata.KeyState != types.KeyStateEnabled || k.RotationPeriodInDays <= 0 {
		return false
	}

	now := time.Now()
	if now.Before(k.NextKeyRotation) {
		return false
	}

	_ = k.ApplyNewKeyMaterial()
	k.NextKeyRotation = now.AddDate(0, 0, int(k.RotationPeriodInDays))
	return true
}

func (k *SymmetricKey) ListKeyRotations(types.IncludeKeyMaterial) []types.RotationsListEntry {
	rotations := make([]types.RotationsListEntry, 0, len(k.BackingKeys)+len(k.PreviousBackingKeys))
	materialState := func(id string) types.KeyMaterialState {
		if k.Metadata.CurrentKeyMaterialId != nil && id == *k.Metadata.CurrentKeyMaterialId {
			return types.KeyMaterialStateCurrent
		}
		return types.KeyMaterialStateNonCurrent
	}

	for id, key := range k.BackingKeys {
		rotations = append(rotations, types.RotationsListEntry{
			KeyId:            aws.String(k.GetId()),
			ExpirationModel:  expirationModel(key.ValidTo),
			ValidTo:          key.ValidTo,
			ImportState:      types.ImportStateImported,
			KeyMaterialId:    aws.String(id),
			KeyMaterialState: materialState(id),
		})
	}
	for id := range k.PreviousBackingKeys {
		rotations = append(rotations, types.RotationsListEntry{
			KeyId:            aws.String(k.GetId()),
			ImportState:      types.ImportStatePendingImport,
			KeyMaterialId:    aws.String(id),
			KeyMaterialState: materialState(id),
		})
	}
	if k.PendingKey != nil {
		rotations = append(rotations, types.RotationsListEntry{
			KeyId:            aws.String(k.GetId()),
			ExpirationModel:  expirationModel(k.PendingKey.ValidTo),
			ValidTo:          k.PendingKey.ValidTo,
			ImportState:      types.ImportStateImported,
			KeyMaterialId:    aws.String(k.PendingKey.MaterialId()),
			KeyMaterialState: types.KeyMaterialStatePendingRotation,
		})
	}
	return rotations
}

func (k *SymmetricKey) UnmarshalYAML(value *yaml.Node) error {
	return nil
}

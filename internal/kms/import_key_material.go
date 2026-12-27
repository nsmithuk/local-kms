package kms

import (
	"bytes"
	"context"
	"crypto/sha3"
	"crypto/subtle"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
	"github.com/nsmithuk/local-kms/internal/kms/validation"
)

func (k KmsService) ImportKeyMaterial(ctx context.Context, req awskms.ImportKeyMaterialInput) (*awskms.ImportKeyMaterialOutput, []error) {

	validator := validation.Validator{}

	if req.ExpirationModel == "" {
		req.ExpirationModel = types.ExpirationModelTypeKeyMaterialExpires
	}
	if err := validator.ExpirationModel(req.ExpirationModel); err != nil {
		return nil, []error{err}
	}

	if req.ExpirationModel == types.ExpirationModelTypeKeyMaterialExpires {
		if req.ValidTo == nil {
			return nil, []error{
				kmserr.NewValidation("Value at 'validTo' failed to satisfy constraint: Member must not be null when ExpirationModel is KEY_MATERIAL_EXPIRES"),
			}
		}
		now := time.Now()
		if !now.Before(*req.ValidTo) {
			return nil, []error{
				kmserr.NewValidation("Value at 'validTo' failed to satisfy constraint: Member must be in the future"),
			}
		}
		if req.ValidTo.After(now.Add(365 * 24 * time.Hour)) {
			return nil, []error{kmserr.NewValidation("Value at 'validTo' failed to satisfy constraint: Member must be within 365 days")}
		}
	} else if req.ValidTo != nil {
		return nil, []error{
			kmserr.NewValidation("Value at 'validTo' failed to satisfy constraint: Member must be null when ExpirationModel is KEY_MATERIAL_DOES_NOT_EXPIRE"),
		}
	}

	if req.ImportType != "" {
		if err := validator.ImportType(req.ImportType); err != nil {
			return nil, []error{err}
		}
	}

	if len(req.EncryptedKeyMaterial) == 0 {
		return nil, []error{
			kmserr.NewValidation("EncryptedKeyMaterial is a required field"),
		}
	}

	key, err := k.getKeyWithState(req.KeyId, types.KeyStatePendingImport, types.KeyStateEnabled, types.KeyStateDisabled)
	if err != nil {
		return nil, []error{err}
	}

	params := key.GetParametersForImport()
	if params == nil {
		return nil, []error{
			kmserr.NewClient(kmserr.CauseInvalidImportTokenException, "Invalid import token"),
		}
	}

	if subtle.ConstantTimeCompare(params.ImportToken, req.ImportToken) == 0 {
		return nil, []error{
			kmserr.NewClient(kmserr.CauseInvalidImportTokenException, "Invalid import token"),
		}
	}
	if !time.Now().Before(params.ParametersValidTo) {
		return nil, []error{kmserr.NewClient(kmserr.CauseExpiredImportTokenException, "Import token has expired")}
	}

	//---

	unwrappedKey, err := params.UnwrapKeyMaterial(req.EncryptedKeyMaterial)
	if err != nil {
		return nil, []error{err}
	}

	//---

	digest := sha3.SumSHAKE256(unwrappedKey, 8)

	if _, isSymmetric := key.(*cmk.SymmetricKey); !isSymmetric {
		// Detect if the material has changed.
		// Symmetric Keys have their own way of doing this.

		if key.GetLastImportDigest() != nil && !bytes.Equal(key.GetLastImportDigest(), digest) {
			return nil, []error{
				kmserr.NewClient(kmserr.CauseIncorrectKeyMaterialException, "Imported key material did not match expected digest"),
			}
		}
	}

	//---

	materialId, err := key.ApplyImportedKeyMaterial(unwrappedKey, req.KeyMaterialId, req.ImportType, req.ValidTo)
	if err != nil {
		return nil, []error{err}
	}

	// Symmetric keys maintain expiry and state per backing key.
	if _, isSymmetric := key.(*cmk.SymmetricKey); !isSymmetric {
		metadata := key.GetMetadata()
		metadata.ExpirationModel = req.ExpirationModel
		metadata.ValidTo = req.ValidTo
		if metadata.KeyState == types.KeyStatePendingImport {
			metadata.KeyState = types.KeyStateEnabled
			metadata.Enabled = true
		}
	}

	//---

	key.SetLastImportDigest(digest)

	err = k.Db.SaveKey(key)
	if err != nil {
		return nil, []error{err}
	}

	//---

	slog.Info("ImportKeyMaterial Success",
		"KeyId", *key.GetMetadata().KeyId,
		"KeySpec", key.GetMetadata().KeySpec,
	)

	return &awskms.ImportKeyMaterialOutput{
		KeyId:         aws.String(key.GetArn()),
		KeyMaterialId: materialId,
	}, nil
}

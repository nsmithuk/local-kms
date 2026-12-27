package kms

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func (k KmsService) DeleteImportedKeyMaterial(ctx context.Context, req awskms.DeleteImportedKeyMaterialInput) (*awskms.DeleteImportedKeyMaterialOutput, []error) {
	key, err := k.getKeyWithState(req.KeyId, types.KeyStatePendingDeletion, types.KeyStatePendingImport, types.KeyStateEnabled, types.KeyStateDisabled)
	if err != nil {
		return nil, []error{err}
	}

	materialId := req.KeyMaterialId
	if materialId == nil {
		materialId = key.GetMetadata().CurrentKeyMaterialId
	}

	err = key.DeleteImportedKeyMaterial(materialId)
	if err != nil {
		if errors.Is(err, cmk.ErrOperationNotSupported) {
			return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "Deleting imported material is not supported for this key")}
		}
		return nil, []error{err}
	}

	if _, isSymmetric := key.(*cmk.SymmetricKey); !isSymmetric {
		cmk.MarkImportedMaterialDeleted(key)
	}

	//---

	err = k.Db.SaveKey(key)
	if err != nil {
		return nil, []error{err}
	}

	//---

	return &awskms.DeleteImportedKeyMaterialOutput{
		KeyId:         aws.String(key.GetArn()),
		KeyMaterialId: materialId,
	}, nil
}

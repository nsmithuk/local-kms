package kms

import (
	"context"
	"errors"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/data"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func (k KmsService) DisableKey(ctx context.Context, req awskms.DisableKeyInput) (*awskms.DisableKeyOutput, []error) {
	keyId, err := k.ResolveKeyArn(req.KeyId)
	if err != nil {
		return nil, []error{err}
	}

	key, err := k.Db.LoadKey(keyId)
	if err != nil {
		if errors.Is(err, data.ErrKeyNotFound) {
			return nil, []error{
				kmserr.NewClient(kmserr.CauseNotFoundException, "A key with the arn %s does not exists", keyId),
			}
		}
		return nil, []error{err}
	}

	if key.IsPendingDeletion() {
		return nil, []error{
			kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "%s is pending deletion.", key.GetArn()),
		}
	}

	if key.GetMetadata().KeyState == types.KeyStatePendingImport ||
		(key.GetMetadata().Origin == types.OriginTypeExternal && !cmk.HasImportedKeyMaterial(key)) {
		return nil, []error{kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "%s is pending import.", key.GetArn())}
	}

	key.GetMetadata().Enabled = false
	key.GetMetadata().KeyState = types.KeyStateDisabled

	if err := k.Db.SaveKey(key); err != nil {
		return nil, []error{err}
	}

	return &awskms.DisableKeyOutput{}, nil
}

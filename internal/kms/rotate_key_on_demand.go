package kms

import (
	"context"
	"errors"
	"log/slog"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func (k KmsService) RotateKeyOnDemand(ctx context.Context, req awskms.RotateKeyOnDemandInput) (*awskms.RotateKeyOnDemandOutput, []error) {

	key, err := k.getUsableKey(req.KeyId)
	if err != nil {
		return nil, []error{err}
	}

	err = key.RotateKeyOnDemand()
	if err != nil {
		if errors.Is(err, cmk.ErrOperationNotSupported) {
			return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "On-demand rotation is not supported for this key")}
		}
		return nil, []error{err}
	}

	//---

	err = k.Db.SaveKey(key)
	if err != nil {
		return nil, []error{err}
	}

	//---

	keyId := key.GetArn()

	slog.Info("RotateKeyOnDemand Success",
		"KeyId", *key.GetMetadata().KeyId,
	)

	//---

	return &awskms.RotateKeyOnDemandOutput{
		KeyId: &keyId,
	}, nil
}

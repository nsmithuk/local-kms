package kms

import (
	"context"
	"errors"
	"log/slog"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
	"github.com/nsmithuk/local-kms/internal/kms/validation"
)

func (k KmsService) Decrypt(ctx context.Context, req awskms.DecryptInput) (*awskms.DecryptOutput, []error) {

	ctb := cmk.CiphertextBlob(req.CiphertextBlob)
	ctbKeyId, err := ctb.KeyArn()
	if err == nil {
		// If there's no error, we found an ARN in the CiphertextBlob Metadata
		if req.KeyId == nil {
			req.KeyId = &ctbKeyId
		}
	}

	//---

	validator := validation.Validator{}
	validationErrors := make([]error, 0)

	if err = validator.RequiredPointer(req.CiphertextBlob, "CiphertextBlob"); err != nil {
		validationErrors = append(validationErrors, err)
	}

	if len(validationErrors) > 0 {
		return nil, validationErrors
	}

	if req.KeyId == nil {
		return nil, []error{kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid ciphertext")}
	}

	// ---

	key, err := k.getUsableKey(req.KeyId)
	if err != nil {
		return nil, []error{err}
	}

	keyId := key.GetArn()

	if len(ctbKeyId) > 0 && ctbKeyId != keyId {
		// If we have a supplied key, and one from metadata, they must match.
		return nil, []error{kmserr.NewClient(kmserr.CauseIncorrectKeyException, "KeyId '%s' does not match the key within the CiphertextBlob metadata", *req.KeyId)}
	}

	metadata := key.GetMetadata()

	//---

	if key.GetMetadata().KeySpec == types.KeySpecSymmetricDefault && req.EncryptionAlgorithm == "" {
		req.EncryptionAlgorithm = types.EncryptionAlgorithmSpecSymmetricDefault
	}

	if err = validator.RequiredString(string(req.EncryptionAlgorithm), "EncryptionAlgorithm"); err != nil {
		return nil, []error{err}
	}
	if err = validation.ValidateKeyAlgorithm(req.EncryptionAlgorithm, "EncryptionAlgorithm", metadata.EncryptionAlgorithms); err != nil {
		return nil, []error{err}
	}

	//---

	if key.GetMetadata().KeySpec != types.KeySpecSymmetricDefault && req.EncryptionContext != nil {
		return nil, []error{
			kmserr.NewValidation("encryption context is not supported for this key type"),
		}
	}

	//---

	plaintext, err := key.Decrypt(req.CiphertextBlob, req.EncryptionAlgorithm, req.EncryptionContext)
	if err != nil {
		if errors.Is(err, cmk.ErrOperationNotSupported) {
			return nil, []error{
				kmserr.NewClient(kmserr.CauseInvalidKeyUsageException, "Decrypt not supported with KeySpec %s", metadata.KeySpec),
			}
		}
		return nil, []error{err}
	}

	//---

	slog.Info("Decrypt Success",
		"KeyId", keyId,
		"KeySpec", metadata.KeySpec,
		"KeyUsage", metadata.KeyUsage,
		"EncryptionAlgorithm", req.EncryptionAlgorithm,
	)

	//---

	// The ciphertext may have been encrypted before a rotation. Report the
	// material actually used to decrypt it, not the current backing key.
	var materialId *string
	if metadata.KeySpec == types.KeySpecSymmetricDefault {
		id, err := ctb.MaterialId()
		if err != nil {
			return nil, []error{kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid ciphertext")}
		}
		materialId = &id
	}

	return &awskms.DecryptOutput{
		KeyId:               &keyId,
		Plaintext:           plaintext,
		EncryptionAlgorithm: req.EncryptionAlgorithm,
		KeyMaterialId:       materialId,
	}, nil
}

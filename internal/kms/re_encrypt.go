package kms

import (
	"context"
	"log/slog"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
)

func (k KmsService) ReEncrypt(ctx context.Context, req awskms.ReEncryptInput) (*awskms.ReEncryptOutput, []error) {

	slog.Info("ReEncrypt will call Decrypt, then Encrypt")

	decrypt, errs := k.Decrypt(ctx, awskms.DecryptInput{
		CiphertextBlob: req.CiphertextBlob,

		KeyId:               req.SourceKeyId,
		EncryptionAlgorithm: req.SourceEncryptionAlgorithm,
		EncryptionContext:   req.SourceEncryptionContext,
	})

	if errs != nil {
		return nil, errs
	}

	encrypt, errs := k.Encrypt(ctx, awskms.EncryptInput{
		Plaintext:           decrypt.Plaintext,
		KeyId:               req.DestinationKeyId,
		EncryptionAlgorithm: req.DestinationEncryptionAlgorithm,
		EncryptionContext:   req.DestinationEncryptionContext,
	})

	if errs != nil {
		return nil, errs
	}

	// Use the actual operation results, not the optional request fields.
	// EncryptOutput does not expose KeyMaterialId, so extract it from the
	// ciphertext that was just produced, rather than reloading the key.
	var destinationMaterialId *string
	if encrypt.EncryptionAlgorithm == types.EncryptionAlgorithmSpecSymmetricDefault {
		id, err := cmk.CiphertextBlob(encrypt.CiphertextBlob).MaterialId()
		if err != nil {
			return nil, []error{err}
		}
		destinationMaterialId = &id
	}

	return &awskms.ReEncryptOutput{
		CiphertextBlob:                 encrypt.CiphertextBlob,
		KeyId:                          encrypt.KeyId,
		DestinationEncryptionAlgorithm: encrypt.EncryptionAlgorithm,
		DestinationKeyMaterialId:       destinationMaterialId,
		SourceKeyId:                    decrypt.KeyId,
		SourceEncryptionAlgorithm:      decrypt.EncryptionAlgorithm,
		SourceKeyMaterialId:            decrypt.KeyMaterialId,
	}, nil
}

package kms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
	"github.com/nsmithuk/local-kms/internal/kms/validation"
)

func (k KmsService) GetParametersForImport(ctx context.Context, req awskms.GetParametersForImportInput) (*awskms.GetParametersForImportOutput, []error) {

	key, err := k.getKeyWithState(req.KeyId, types.KeyStatePendingImport)
	if err != nil {
		key, err = k.getUsableKey(req.KeyId)
		if err != nil {
			return nil, []error{err}
		}
	}

	validator := validation.Validator{}

	if err := validator.WrappingKeySpec(req.WrappingKeySpec); err != nil {
		return nil, []error{err}
	}

	if err := validator.WrappingAlgorithm(req.WrappingAlgorithm); err != nil {
		return nil, []error{err}
	}

	switch req.WrappingAlgorithm {
	case types.AlgorithmSpecSm2pke, types.AlgorithmSpecRsaesPkcs1V15:
		return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "unsupported algorithm: %s", req.WrappingAlgorithm)}
	}

	if req.WrappingKeySpec == types.WrappingKeySpecSm2 {
		return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "unsupported algorithm: %s", req.WrappingAlgorithm)}
	}

	//---

	metadata := key.GetMetadata()

	// You cannot use the RSAES_OAEP_SHA_* wrapping algorithms with the RSA_2048 wrapping key spec to wrap ECC_NIST_P521 key material.
	if metadata.KeySpec == types.KeySpecEccNistP521 && req.WrappingKeySpec == types.WrappingKeySpecRsa2048 {
		if !(req.WrappingAlgorithm == types.AlgorithmSpecRsaAesKeyWrapSha1 || req.WrappingAlgorithm == types.AlgorithmSpecRsaAesKeyWrapSha256) {
			return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "unsupported algorithm: %s", req.WrappingAlgorithm)}
		}
	}

	//---

	var bits int
	switch req.WrappingKeySpec {
	case types.WrappingKeySpecRsa2048:
		bits = 2048
	case types.WrappingKeySpecRsa3072:
		bits = 3072
	case types.WrappingKeySpecRsa4096:
		bits = 4096
	default:
		return nil, []error{kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "unsupported wrappingKeySpec: %s", req.WrappingKeySpec)}
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, []error{err}
	}

	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		return nil, []error{err}
	}

	params := &cmk.ParametersForImport{
		ImportToken:       cmk.GenerateRandomData(128 / 8),
		ParametersValidTo: time.Now().Add(24 * time.Duration(time.Hour)),
		PrivateKey:        *rsaKey,
		WrappingAlgorithm: req.WrappingAlgorithm,
	}

	key.SetParametersForImport(params)

	//---

	err = k.Db.SaveKey(key)
	if err != nil {
		return nil, []error{err}
	}

	//---

	return &awskms.GetParametersForImportOutput{
		KeyId:             aws.String(key.GetArn()),
		ImportToken:       params.ImportToken,
		PublicKey:         pubKeyBytes,
		ParametersValidTo: &params.ParametersValidTo,
	}, nil
}

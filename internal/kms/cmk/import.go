package cmk

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms/cmk/wrapping"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

type ParametersForImport struct {
	ParametersValidTo time.Time
	ImportToken       []byte
	PrivateKey        rsa.PrivateKey
	WrappingAlgorithm types.AlgorithmSpec
}

func (p *ParametersForImport) UnwrapKeyMaterial(ciphertext []byte) ([]byte, error) {

	switch p.WrappingAlgorithm {
	case types.AlgorithmSpecRsaAesKeyWrapSha1:
		return p.unwrapAesKeyMaterial(ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA1})
	case types.AlgorithmSpecRsaAesKeyWrapSha256:
		return p.unwrapAesKeyMaterial(ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	case types.AlgorithmSpecRsaesOaepSha1:
		return p.decryptWrappedMaterial(ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA1})
	case types.AlgorithmSpecRsaesOaepSha256:
		return p.decryptWrappedMaterial(ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	case types.AlgorithmSpecRsaesPkcs1V15:
		return p.decryptWrappedMaterial(ciphertext, &rsa.PKCS1v15DecryptOptions{})
	}

	return nil, fmt.Errorf("unsupported wrappingAlgorithm: %s", p.WrappingAlgorithm)
}

func (p *ParametersForImport) decryptWrappedMaterial(ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	plaintext, err := p.PrivateKey.Decrypt(rand.Reader, ciphertext, opts)
	if errors.Is(err, rsa.ErrDecryption) {
		return nil, kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid encrypted key material")
	}
	return plaintext, err
}

func (p *ParametersForImport) unwrapAesKeyMaterial(ciphertext []byte, decrypterOps crypto.DecrypterOpts) ([]byte, error) {
	rsaKeyBytes := p.PrivateKey.Size()
	if len(ciphertext) <= rsaKeyBytes {
		return nil, kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid encrypted key material")
	}

	encryptedKEK := ciphertext[:rsaKeyBytes]
	wrappedKeyMaterial := ciphertext[rsaKeyBytes:]

	//---

	// Unencrypted KEK
	kek, err := p.decryptWrappedMaterial(encryptedKEK, decrypterOps)
	if err != nil {
		return nil, err
	}

	//---

	if len(kek) != 32 {
		return nil, kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid encrypted key material")
	}

	// Unwraps and decrypts
	plaintext, err := wrapping.AesKeyUnwrapWithPadding(kek, wrappedKeyMaterial)
	if err != nil {
		return nil, kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid encrypted key material")
	}

	return plaintext, nil
}

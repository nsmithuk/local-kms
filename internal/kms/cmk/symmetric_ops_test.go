package cmk

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func TestSymmetricEncryptionContext(t *testing.T) {
	key, err := NewSymmetricKey(types.KeyMetadata{
		KeyId: aws.String("test-key"),
		Arn:   aws.String("arn:aws:kms:eu-west-2:111122223333:key/test-key"),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := key.ApplyNewKeyMaterial(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name           string
		encryptContext map[string]string
		decryptContext map[string]string
		matches        bool
	}{
		{
			name:           "different key value boundary",
			encryptContext: map[string]string{"a": "bc"},
			decryptContext: map[string]string{"ab": "c"},
		},
		{
			name:           "different pair boundaries",
			encryptContext: map[string]string{"a": "b", "c": "d"},
			decryptContext: map[string]string{"ab": "cd"},
		},
		{
			name:           "same pairs in different order",
			encryptContext: map[string]string{"a": "b", "c": "d"},
			decryptContext: map[string]string{"c": "d", "a": "b"},
			matches:        true,
		},
		{
			name:           "different value",
			encryptContext: map[string]string{"a": "b"},
			decryptContext: map[string]string{"a": "c"},
		},
		{
			name:           "empty value",
			encryptContext: map[string]string{"a": ""},
			decryptContext: map[string]string{"a": ""},
			matches:        true,
		},
		{
			name:           "missing empty pair",
			encryptContext: map[string]string{"": ""},
			decryptContext: nil,
		},
		{
			name:           "empty context",
			encryptContext: nil,
			decryptContext: map[string]string{},
			matches:        true,
		},
		{
			name:           "unicode",
			encryptContext: map[string]string{"é": "你好"},
			decryptContext: map[string]string{"é": "你好"},
			matches:        true,
		},
		{
			name:           "long value with embedded null",
			encryptContext: map[string]string{"a": strings.Repeat("x", 128) + "\x00"},
			decryptContext: map[string]string{"a": strings.Repeat("x", 128) + "\x00"},
			matches:        true,
		},
	}

	plaintext := []byte("test plaintext")
	algorithm := types.EncryptionAlgorithmSpecSymmetricDefault
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ciphertext, err := key.Encrypt(plaintext, algorithm, tt.encryptContext)
			if err != nil {
				t.Fatal(err)
			}

			decrypted, err := key.Decrypt(ciphertext, algorithm, tt.decryptContext)
			if !tt.matches {
				if err == nil {
					t.Fatal("decryption accepted a different encryption context")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Fatalf("decrypted %q, want %q", decrypted, plaintext)
			}
		})
	}
}

func TestPackContextEncoding(t *testing.T) {
	key := &SymmetricKey{}
	context := map[string]string{"é": "好", "a": ""}
	// Lengths are measured in bytes. Keys are sorted lexicographically.
	want := []byte{1, 'a', 0, 2, 0xc3, 0xa9, 3, 0xe5, 0xa5, 0xbd}
	if got := key.packContext(context); !bytes.Equal(got, want) {
		t.Fatalf("encoded context %x, want %x", got, want)
	}
	if got := key.packContext(nil); len(got) != 0 {
		t.Fatalf("nil context produced additional data: %x", got)
	}
	if got := key.packContext(map[string]string{}); len(got) != 0 {
		t.Fatalf("empty context produced additional data: %x", got)
	}
}

package validation

import (
	"errors"
	"testing"

	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func TestRequiredPointer(t *testing.T) {
	var nilString *string
	var nilBytes []byte
	emptyString := ""
	tests := []struct {
		name    string
		value   any
		missing bool
	}{
		{"untyped nil", nil, true},
		{"nil string pointer", nilString, true},
		{"nil byte slice", nilBytes, true},
		{"pointer to empty string", &emptyString, false},
		{"empty non-nil bytes", []byte{}, false},
	}
	validator := Validator{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.RequiredPointer(tc.value, "Value")
			if !tc.missing {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var kmsErr *kmserr.KMSError
			if !errors.As(err, &kmsErr) || kmsErr.Cause != kmserr.CauseValidationException {
				t.Fatalf("expected ValidationException, got %v", err)
			}
		})
	}
}

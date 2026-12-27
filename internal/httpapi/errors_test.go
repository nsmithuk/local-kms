package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func TestErrorResponses(t *testing.T) {
	tests := []struct {
		name      string
		errs      []error
		status    int
		errorType string
		message   string
	}{
		{
			name:      "validation",
			errs:      []error{kmserr.NewValidation("missing %s", "field")},
			status:    http.StatusBadRequest,
			errorType: "ValidationException",
			message:   "1 validation error detected: missing field",
		},
		{
			name: "wrapped operation error",
			errs: []error{fmt.Errorf("decrypt: %w",
				kmserr.NewClient(kmserr.CauseInvalidCiphertextException, "Invalid ciphertext"))},
			status:    http.StatusBadRequest,
			errorType: "InvalidCiphertextException",
			message:   "Invalid ciphertext",
		},
		{
			name:      "first client error",
			errs:      []error{kmserr.NewClient(kmserr.CauseNotFoundException, "Key not found"), kmserr.NewValidation("another error")},
			status:    http.StatusBadRequest,
			errorType: "NotFoundException",
			message:   "Key not found",
		},
		{
			name:      "backend error",
			errs:      []error{errors.New("private storage error")},
			status:    http.StatusInternalServerError,
			errorType: "KMSInternalException",
			message:   "An internal error occurred",
		},
		{
			name:      "backend error alongside validation error",
			errs:      []error{kmserr.NewValidation("missing field"), errors.New("private storage error")},
			status:    http.StatusInternalServerError,
			errorType: "KMSInternalException",
			message:   "An internal error occurred",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{kmsHandlers: map[string]kmsHandler{
				"Test": func(context.Context, []byte) (any, []error) {
					return nil, tc.errs
				},
			}}
			response := requestOperation(s, "Test", "{}")
			if response.Code != tc.status {
				t.Fatalf("status: %d, expected %d; body: %s", response.Code, tc.status, response.Body)
			}
			if got := response.Header().Get("x-amzn-ErrorType"); got != tc.errorType {
				t.Errorf("error header: %q, expected %q", got, tc.errorType)
			}
			var result responseErr
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Type != tc.errorType || result.Message != tc.message {
				t.Errorf("got %+v, expected %q: %q", result, tc.errorType, tc.message)
			}
		})
	}
}

func TestMalformedRequestErrors(t *testing.T) {
	s := newTestServer(t)
	for _, tc := range []struct{ operation, body string }{
		{"GenerateRandom", `{"NumberOfBytes":`},
		{"GenerateRandom", `{"NumberOfBytes":"not-an-integer"}`},
		{"ImportKeyMaterial", `{"ValidTo":`},
		{"Encrypt", `{"Plaintext":"not!base64"}`},
	} {
		t.Run(tc.operation+tc.body, func(t *testing.T) {
			response := requestOperation(s, tc.operation, tc.body)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status: %d; response: %s", response.Code, response.Body)
			}
			var result responseErr
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Type != "SerializationException" || strings.HasPrefix(result.Message, "1 validation error detected:") {
				t.Errorf("unexpected serialization response: %+v", result)
			}
		})
	}
}

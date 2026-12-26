package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nsmithuk/local-kms/internal/kms"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()

	service, err := kms.NewKmsService("eu-west-2", "111122223333", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})

	return NewServer(service)
}

func requestOperation(s *Server, operation, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+operation)

	response := httptest.NewRecorder()
	s.ServeHTTP(response, req)
	return response
}

func createTestKey(t *testing.T, s *Server) string {
	t.Helper()

	response := requestOperation(s, "CreateKey", "{}")
	if response.Code != http.StatusOK {
		t.Fatalf("CreateKey: %d %s", response.Code, response.Body)
	}

	var result struct {
		KeyMetadata struct {
			KeyId string
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result.KeyMetadata.KeyId
}

func concurrentRequests(s *Server, count int, operation, body string) []*httptest.ResponseRecorder {
	responses := make([]*httptest.ResponseRecorder, count)
	start := make(chan struct{})
	var wg sync.WaitGroup

	for i := range responses {
		wg.Go(func() {
			<-start
			responses[i] = requestOperation(s, operation, body)
		})
	}

	close(start)
	wg.Wait()
	return responses
}

func TestConcurrentRotations(t *testing.T) {
	s := newTestServer(t)
	keyID := createTestKey(t, s)

	const count = 25
	body := fmt.Sprintf(`{"KeyId":%q}`, keyID)
	for _, response := range concurrentRequests(s, count, "RotateKeyOnDemand", body) {
		if response.Code != http.StatusOK {
			t.Fatalf("RotateKeyOnDemand: %d %s", response.Code, response.Body)
		}
	}

	response := requestOperation(s, "ListKeyRotations", fmt.Sprintf(`{"KeyId":%q,"IncludeKeyMaterial":"ALL_KEY_MATERIAL"}`, keyID))
	if response.Code != http.StatusOK {
		t.Fatalf("ListKeyRotations: %d %s", response.Code, response.Body)
	}

	var result struct {
		Rotations []json.RawMessage
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if got, want := len(result.Rotations), count+1; got != want {
		t.Errorf("expected %d backing keys after %d successful rotations, got %d", want, count, got)
	}
}

func TestConcurrentCreateAlias(t *testing.T) {
	s := newTestServer(t)
	keyID := createTestKey(t, s)

	const count = 25
	body := fmt.Sprintf(`{"AliasName":"alias/concurrent","TargetKeyId":%q}`, keyID)
	successes := 0
	for _, response := range concurrentRequests(s, count, "CreateAlias", body) {
		switch response.Code {
		case http.StatusOK:
			successes++
		case http.StatusBadRequest:
			var result responseErr
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Type != "AlreadyExistsException" {
				t.Errorf("CreateAlias: expected AlreadyExistsException, got %s", result.Type)
			}
		default:
			t.Errorf("CreateAlias: %d %s", response.Code, response.Body)
		}
	}
	if successes != 1 {
		t.Errorf("expected exactly one successful CreateAlias, got %d", successes)
	}
}

package seed

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/nsmithuk/local-kms/internal/kms"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
)

func newSeedService(t *testing.T) *kms.KmsService {
	t.Helper()
	service, err := kms.NewKmsService("eu-west-2", "111122223333", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	return service
}

func writeSeed(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "seed.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

const seedKeyID = "bb1ae7fc-9259-46e1-8e55-2678ac5db78e"
const secondKeyID = "bb1ae7fc-9259-46e1-8e55-2678ac5db78f"
const material = "3434343434343434343434343434343434343434343434343434343434343434"

func TestInvalidSeedFiles(t *testing.T) {
	cases := []struct{ name, content, want string }{
		{"empty", "", "expected Version: 2"},
		{"legacy", "Version: 1\nKeys: []\n", "expected Version: 2"},
		{"missing version", "Keys: []\n", "expected Version: 2"},
		{"fractional version", "Version: 2.5\nKeys: []\n", "expected Version: 2"},
		{"malformed", "Version: 2\nKeys: [", "invalid YAML"},
		{"unknown field", "Version: 2\nKayes: []\n", "invalid YAML"},
		{"multiple documents", "Version: 2\n---\nVersion: 2\n", "exactly one YAML document"},
		{"missing key id", "Version: 2\nKeys: [{Metadata: {KeySpec: SYMMETRIC_DEFAULT}}]\n", "KeyId"},
		{"missing key spec", "Version: 2\nKeys: [{KeyId: a}]\n", "KeySpec"},
		{"asymmetric rotation", "Version: 2\nKeys: [{KeyId: a, Metadata: {KeySpec: RSA_2048, KeyUsage: SIGN_VERIFY}, NextKeyRotation: '2025-01-01T00:00:00Z'}]\n", "NextKeyRotation requires"},
		{"missing alias target", "Version: 2\nAliases: [{AliasName: alias/test, TargetKeyId: missing}]\n", "seed alias"},
		{"invalid alias", "Version: 2\nAliases: [{AliasName: test, TargetKeyId: a}]\n", "AliasName"},
		{"bad material", "Version: 2\nKeys: [{KeyId: a, Metadata: {KeySpec: SYMMETRIC_DEFAULT}, Material: {BackingKeys: [deadbeef]}}]\n", "exactly 32 bytes"},
	}
	service := newSeedService(t)
	seeder := NewSeeder(service)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := seeder.Seed(writeSeed(t, tc.content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "deadbeef") {
				t.Fatal("seed error contains key material")
			}
		})
	}
	if err := seeder.Seed(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestSeedDoesNotIgnoreDatabaseReadErrors(t *testing.T) {
	// A zero Database returns a normal storage error without touching disk.
	closed := &kms.KmsService{AWSRegion: "eu-west-2", AWSAccountId: "111122223333"}
	content := fmt.Sprintf("Version: 2\nKeys: [{KeyId: %s, Metadata: {KeySpec: SYMMETRIC_DEFAULT}, Material: {BackingKeys: ['%s']}}]\n", seedKeyID, material)
	if err := NewSeeder(closed).Seed(writeSeed(t, content)); err == nil || !strings.Contains(err.Error(), "load seed key") {
		t.Fatalf("expected storage failure, got %v", err)
	}
	aliasContent := "Version: 2\nAliases: [{AliasName: alias/test, TargetKeyId: key}]\n"
	if err := NewSeeder(closed).Seed(writeSeed(t, aliasContent)); err == nil || !strings.Contains(err.Error(), "load seed alias") {
		t.Fatalf("expected alias storage failure, got %v", err)
	}
}

func TestSeededRotationAndIdempotence(t *testing.T) {
	service := newSeedService(t)
	seeder := NewSeeder(service)
	future := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	past := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	seed := func(first, second time.Time, firstMaterial, aliasTarget string) string {
		return fmt.Sprintf(`Version: 2
Keys:
  - KeyId: %s
    Metadata: {KeySpec: SYMMETRIC_DEFAULT}
    NextKeyRotation: "%s"
    Material:
      BackingKeys: ["%s"]
  - KeyId: %s
    Metadata: {KeySpec: SYMMETRIC_DEFAULT}
    NextKeyRotation: "%s"
    Material:
      BackingKeys: ["%s"]
Aliases:
  - AliasName: alias/seeded
    TargetKeyId: %s
`, seedKeyID, first.Format(time.RFC3339), firstMaterial, secondKeyID, second.Format(time.RFC3339), material, aliasTarget)
	}
	if err := seeder.Seed(writeSeed(t, seed(future, past, material, seedKeyID))); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	status, errs := service.GetKeyRotationStatus(ctx, awskms.GetKeyRotationStatusInput{KeyId: aws.String(seedKeyID)})
	if len(errs) > 0 || !status.KeyRotationEnabled || status.RotationPeriodInDays == nil ||
		*status.RotationPeriodInDays != 365 || status.NextRotationDate == nil || !status.NextRotationDate.Equal(future) {
		t.Fatalf("unexpected rotation status: %+v, errors: %v", status, errs)
	}

	loadKey := func(id string) *cmk.SymmetricKey {
		t.Helper()
		key, err := service.Db.LoadKey(service.ArnPrefix() + "key/" + id)
		if err != nil {
			t.Fatal(err)
		}
		return key.(*cmk.SymmetricKey)
	}
	first := loadKey(seedKeyID)
	if len(first.BackingKeys) != 1 || !first.NextKeyRotation.Equal(future) {
		t.Fatal("future rotation date caused premature rotation")
	}
	second := loadKey(secondKeyID)
	if len(second.BackingKeys) != 2 || !second.NextKeyRotation.After(time.Now().Add(364*24*time.Hour)) {
		t.Fatal("past rotation date did not rotate on first load")
	}
	var original [32]byte
	for i := range original {
		original[i] = 0x34
	}
	originalBackingKey := cmk.NewSymmetricBackingKeyWithMaterial(second, original)
	originalID := originalBackingKey.MaterialId()
	if _, ok := second.BackingKeys[originalID]; !ok || *second.Metadata.CurrentKeyMaterialId == originalID {
		t.Fatal("rotation did not retain the original material as non-current")
	}

	// Existing keys and aliases must not be overwritten by seeding again.
	firstMaterialID, secondMaterialID := *first.Metadata.CurrentKeyMaterialId, *second.Metadata.CurrentKeyMaterialId
	changedMaterial := strings.Repeat("aa", 32)
	if err := seeder.Seed(writeSeed(t, seed(past, past, changedMaterial, secondKeyID))); err != nil {
		t.Fatal(err)
	}
	first = loadKey(seedKeyID)
	second = loadKey(secondKeyID)
	if *first.Metadata.CurrentKeyMaterialId != firstMaterialID || !first.NextKeyRotation.Equal(future) ||
		*second.Metadata.CurrentKeyMaterialId != secondMaterialID || len(second.BackingKeys) != 2 {
		t.Fatal("reseeding changed persisted key material or rotation settings")
	}
	resolved, err := service.ResolveKeyArn(aws.String("alias/seeded"))
	if err != nil || resolved != first.GetArn() {
		t.Fatalf("reseeding changed existing alias: %s, %v", resolved, err)
	}
	// A due rotation is suspended while a seeded key is disabled.
	if _, errs := service.DisableKey(ctx, awskms.DisableKeyInput{KeyId: aws.String(seedKeyID)}); len(errs) > 0 {
		t.Fatal(errs)
	}
	first = loadKey(seedKeyID)
	first.NextKeyRotation = past
	if err := service.Db.SaveKey(first); err != nil {
		t.Fatal(err)
	}
	first = loadKey(seedKeyID)
	if *first.Metadata.CurrentKeyMaterialId != firstMaterialID {
		t.Fatal("disabled key rotated")
	}
	if _, errs := service.EnableKey(ctx, awskms.EnableKeyInput{KeyId: aws.String(seedKeyID)}); len(errs) > 0 {
		t.Fatal(errs)
	}
	first = loadKey(seedKeyID)
	if *first.Metadata.CurrentKeyMaterialId == firstMaterialID || len(first.BackingKeys) != 2 {
		t.Fatal("rotation did not resume after enabling the key")
	}

}

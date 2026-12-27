package seed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nsmithuk/local-kms/internal/kms"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/data"
	"github.com/nsmithuk/local-kms/internal/kms/validation"
	"gopkg.in/yaml.v3"
)

//----------------------------------------------------
// Input format

type Config struct {
	Version int     `yaml:"Version"`
	Aliases []Alias `yaml:"Aliases,omitempty"`
	Keys    []Key   `yaml:"Keys"`
}

type Alias struct {
	AliasName   string `yaml:"AliasName"`
	TargetKeyId string `yaml:"TargetKeyId"`
}

type Key struct {
	KeyId           string                 `yaml:"KeyId"`
	Metadata        KeyMetadata            `yaml:"Metadata"` // optional fields inside may be empty
	NextKeyRotation *time.Time             `yaml:"NextKeyRotation,omitempty"`
	Material        cmk.SeedingKeyMaterial `yaml:"Material"` // varies per key type
}

type KeyMetadata struct {
	Description *string            `yaml:"Description,omitempty"`
	KeySpec     types.KeySpec      `yaml:"KeySpec"`
	KeyUsage    types.KeyUsageType `yaml:"KeyUsage,omitempty"`
}

func (m *KeyMetadata) getCreateKeyInput() awskms.CreateKeyInput {
	return awskms.CreateKeyInput{
		Description: m.Description,
		KeySpec:     m.KeySpec,
		KeyUsage:    m.KeyUsage,
	}
}

//----------------------------------------------------

type Seeder struct {
	kmsService *kms.KmsService
}

func NewSeeder(kmsService *kms.KmsService) *Seeder {
	return &Seeder{kmsService: kmsService}
}

func (s *Seeder) Seed(seedPath string) error {
	config, err := getInput(seedPath)
	if err != nil {
		return err
	}

	for _, entry := range config.Keys {
		if strings.TrimSpace(entry.KeyId) == "" || strings.HasPrefix(entry.KeyId, "arn:") || strings.HasPrefix(entry.KeyId, "alias/") {
			return fmt.Errorf("seed key requires a non-empty KeyId (not an ARN or alias)")
		}
		if entry.Metadata.KeySpec == "" {
			return fmt.Errorf("seed key %q: Metadata.KeySpec is required", entry.KeyId)
		}

		key, errs := s.kmsService.CreateKeyWithoutMaterial(context.Background(), entry.Metadata.getCreateKeyInput(), entry.KeyId)
		if len(errs) > 0 {
			return fmt.Errorf("seed key %q: %v", entry.KeyId, errs)
		}
		if key == nil {
			return fmt.Errorf("seed key %q: unsupported KeySpec", entry.KeyId)
		}

		if entry.NextKeyRotation != nil {
			symmetricKey, ok := key.(*cmk.SymmetricKey)
			if !ok {
				return fmt.Errorf("seed key %q: NextKeyRotation requires a symmetric encryption key", entry.KeyId)
			}
			symmetricKey.RotationPeriodInDays = cmk.DefaultRotationPeriodInDays
			symmetricKey.NextKeyRotation = *entry.NextKeyRotation
		}

		if key.GetMetadata().KeySpec == types.KeySpecSymmetricDefault && len(key.GetArn()) > 255 {
			return fmt.Errorf("seed key %q: key ARN is too long for the ciphertext format", entry.KeyId)
		}

		_, err := s.kmsService.Db.LoadKey(key.GetArn())
		if err == nil {
			slog.Info("Key from seed file is already in the database; skipping",
				"arn", key.GetArn(),
				"keyspec", key.GetMetadata().KeySpec,
			)
			continue
		}
		if !errors.Is(err, data.ErrKeyNotFound) {
			return fmt.Errorf("load seed key %q: %w", entry.KeyId, err)
		}

		if entry.Material.PrivateKeyPem != nil && len(entry.Material.BackingKeys) > 0 {
			return fmt.Errorf("seed key %q: specify either PrivateKeyPem or BackingKeys, not both", entry.KeyId)
		}
		if err := key.ApplySeedingKeyMaterial(entry.Material); err != nil {
			return fmt.Errorf("seed key %q: %w", entry.KeyId, err)
		}

		if err := s.kmsService.Db.SaveKey(key); err != nil {
			return fmt.Errorf("save seed key %q: %w", entry.KeyId, err)
		}
	}

	validator := validation.Validator{}
	for _, alias := range config.Aliases {
		if err := validator.AliasName(&alias.AliasName); err != nil {
			return fmt.Errorf("seed alias: %w", err)
		}
		if err := validator.AliasKeyId(&alias.TargetKeyId); err != nil {
			return fmt.Errorf("seed alias %q: %w", alias.AliasName, err)
		}

		aliasArn := s.kmsService.ArnPrefix() + alias.AliasName
		_, err := s.kmsService.Db.LoadAlias(aliasArn)
		if err == nil {
			slog.Info("Alias from seed file is already in the database; skipping",
				"arn", aliasArn,
			)
			continue
		}
		if !errors.Is(err, data.ErrAliasNotFound) {
			return fmt.Errorf("load seed alias %q: %w", alias.AliasName, err)
		}

		// Use the same validation and resolution as the public CreateAlias API.
		if _, errs := s.kmsService.CreateAlias(context.Background(), awskms.CreateAliasInput{
			AliasName: &alias.AliasName, TargetKeyId: &alias.TargetKeyId,
		}); len(errs) > 0 {
			return fmt.Errorf("seed alias %q: %v", alias.AliasName, errs)
		}
	}
	return nil
}

func getInput(seedPath string) (*Config, error) {
	path, err := filepath.Abs(seedPath)
	if err != nil {
		return nil, err
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read seed file: %w", err)
	}

	// Check the version first to provide a clear error for older formats.
	// YAML decoding errors can contain excerpts of private key material,
	// so do not include the underlying decoder error in startup logs.
	var header struct {
		Version yaml.Node `yaml:"Version"`
	}
	if err := yaml.Unmarshal(content, &header); err != nil {
		return nil, fmt.Errorf("invalid YAML in seed file %q (check syntax and Version)", path)
	}
	var version int
	if header.Version.Tag != "!!int" || header.Version.Decode(&version) != nil {
		return nil, fmt.Errorf("seed file %q has missing or invalid Version; expected Version: 2", path)
	}
	if version != 2 {
		return nil, fmt.Errorf("seed file %q has unsupported Version %d; expected Version: 2", path, version)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	var seed Config
	if err := decoder.Decode(&seed); err != nil {
		return nil, fmt.Errorf("invalid YAML in seed file %q (check Version: 2 fields and value types)", path)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("seed file %q must contain exactly one YAML document", path)
	}
	return &seed, nil
}

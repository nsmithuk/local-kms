package kms

import (
	"errors"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/cockroachdb/pebble"
	"github.com/nsmithuk/local-kms/internal/kms/cmk"
	"github.com/nsmithuk/local-kms/internal/kms/data"
	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

type KmsService struct {
	AWSRegion    string
	AWSAccountId string
	Db           data.Database
}

func NewKmsService(region, accountId, dbPath string) (*KmsService, error) {
	db, err := pebble.Open(dbPath, &pebble.Options{})
	if err != nil {
		return nil, err
	}

	return &KmsService{
		AWSRegion:    region,
		AWSAccountId: accountId,
		Db:           data.NewDatabase(db),
	}, nil
}

func (k KmsService) Close() error {
	return k.Db.Close()
}

func (k KmsService) getUsableKey(keyId *string) (cmk.Key, error) {
	return k.getKeyWithState(keyId, types.KeyStateEnabled)
}

// Both import operations must check origin, including when an older database
// already contains import parameters for an AWS_KMS-generated key.
func (k KmsService) getImportKey(keyId *string) (cmk.Key, error) {
	key, err := k.getKeyWithState(keyId, types.KeyStatePendingImport, types.KeyStateEnabled, types.KeyStateDisabled)
	if err != nil {
		return nil, err
	}
	if key.GetMetadata().Origin != types.OriginTypeExternal {
		return nil, kmserr.NewClient(kmserr.CauseUnsupportedOperationException, "%s does not support imported key material", key.GetArn())
	}
	return key, nil
}

func (k KmsService) getKeyWithState(keyId *string, states ...types.KeyState) (cmk.Key, error) {
	arn, err := k.ResolveKeyArn(keyId)
	if err != nil {
		return nil, err
	}

	key, err := k.Db.LoadKey(arn)
	if err != nil {
		if errors.Is(err, data.ErrKeyNotFound) {
			return nil, kmserr.NewClient(kmserr.CauseNotFoundException, "A key with the arn %s does not exists", arn)
		}
		return nil, err
	}

	metadata := key.GetMetadata()

	if !slices.Contains(states, metadata.KeyState) {
		switch metadata.KeyState {
		case types.KeyStateDisabled:
			return nil, kmserr.NewClient(kmserr.CauseDisabledException, "%s is disabled.", key.GetArn())
		case types.KeyStatePendingImport:
			return nil, kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "%s is pending import.", key.GetArn())
		case types.KeyStatePendingDeletion:
			return nil, kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "%s is pending deletion.", key.GetArn())
		default:
			return nil, kmserr.NewClient(kmserr.CauseKMSInvalidStateException, "key %s has state %s. Expected: %v", key.GetArn(), metadata.KeyState, states)
		}
	}

	return key, nil
}

func (k KmsService) ResolveKeyArn(keyId *string) (string, error) {
	if keyId == nil {
		return "", kmserr.NewValidation("'KeyId' is a required field")
	}

	if strings.HasPrefix(*keyId, "alias/") || strings.HasPrefix(*keyId, k.ArnPrefix()+"alias/") {
		aliasArn := *keyId

		if !strings.HasPrefix(aliasArn, "arn:") {
			aliasArn = k.ArnPrefix() + "alias/" + strings.TrimPrefix(aliasArn, "alias/")
		}

		alias, err := k.Db.LoadAlias(aliasArn)
		if err != nil {
			if errors.Is(err, data.ErrAliasNotFound) {
				return "", kmserr.NewClient(kmserr.CauseNotFoundException, "Alias %s not found", aliasArn)
			}
			return "", err
		}

		if alias.TargetKeyId == nil || *alias.TargetKeyId == "" {
			return "", kmserr.NewClient(kmserr.CauseNotFoundException, "Alias %s has no target key", aliasArn)
		}

		return *alias.TargetKeyId, nil
	}

	if strings.HasPrefix(*keyId, "arn:") {
		return *keyId, nil
	}

	return k.ArnPrefix() + "key/" + *keyId, nil
}

func (k KmsService) ArnPrefix() string {
	return "arn:aws:kms:" + k.AWSRegion + ":" + k.AWSAccountId + ":"
}

package validation

import (
	"strings"

	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func (*Validator) AliasName(name *string) error {
	if name == nil || *name == "" {
		return kmserr.NewValidation("AliasName is a required parameter")
	}
	if !strings.HasPrefix(*name, "alias/") {
		return kmserr.NewClient(kmserr.CauseInvalidAliasNameException, "AliasName must start with 'alias/'")
	}
	if strings.HasPrefix(*name, "alias/aws/") || *name == "alias/aws" {
		return kmserr.NewClient(kmserr.CauseInvalidAliasNameException, "Aliases with prefix 'alias/aws/' are reserved")
	}
	return nil
}

func (*Validator) AliasKeyId(id *string) error {
	if id == nil || *id == "" {
		return kmserr.NewValidation("'TargetKeyId' is a required field")
	}
	if strings.HasPrefix(*id, "alias/") {
		return kmserr.NewValidation("'TargetKeyId' cannot be another alias")
	}
	return nil
}

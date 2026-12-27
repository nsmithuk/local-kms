package validation

import awskmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

func (*Validator) KeySpec(value awskmstypes.KeySpec) error {
	return ValidateEnum(value, "KeySpec")
}

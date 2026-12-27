package validation

import awskmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

func (*Validator) DataKeySpec(value awskmstypes.DataKeySpec) error {
	return ValidateEnum(value, "KeySpec")
}

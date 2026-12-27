package validation

import awskmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

func (*Validator) Origin(value awskmstypes.OriginType) error {
	return ValidateEnum(value, "origin")
}

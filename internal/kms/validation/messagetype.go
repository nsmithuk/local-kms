package validation

import awskmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

func (*Validator) MessageType(value awskmstypes.MessageType) error {
	return ValidateEnum(value, "MessageType")
}

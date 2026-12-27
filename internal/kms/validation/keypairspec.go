package validation

import awskmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

func (*Validator) KeyPairSpec(value awskmstypes.DataKeyPairSpec) error {
	return ValidateEnum(value, "KeyPairSpec")
}

package kmserr

import (
	"fmt"
)

type ErrType string

const (
	TypeValidation ErrType = "Validation"
	TypeClient     ErrType = "Client"
)

//---

type ErrCause string

const (
	CauseValidationException              ErrCause = "ValidationException"
	CauseSerializationException           ErrCause = "SerializationException"
	CauseInvalidCiphertextException       ErrCause = "InvalidCiphertextException"
	CauseIncorrectKeyException            ErrCause = "IncorrectKeyException"
	CauseInvalidKeyUsageException         ErrCause = "InvalidKeyUsageException"
	CauseDisabledException                ErrCause = "DisabledException"
	CauseInvalidMarkerException           ErrCause = "InvalidMarkerException"
	CauseExpiredImportTokenException      ErrCause = "ExpiredImportTokenException"
	CauseKMSInvalidStateException         ErrCause = "KMSInvalidStateException"
	CauseKMSInvalidSignatureException     ErrCause = "KMSInvalidSignatureException"
	CauseKMSInvalidMacException           ErrCause = "KMSInvalidMacException"
	CauseAlreadyExistsException           ErrCause = "AlreadyExistsException"
	CauseNotFoundException                ErrCause = "NotFoundException"
	CauseTagException                     ErrCause = "TagException"
	CauseLimitExceededException           ErrCause = "LimitExceededException"
	CauseMalformedPolicyDocumentException ErrCause = "MalformedPolicyDocumentException"
	CauseUnsupportedOperationException    ErrCause = "UnsupportedOperationException"
	CauseInvalidAliasNameException        ErrCause = "InvalidAliasNameException"
	CauseInvalidImportTokenException      ErrCause = "InvalidImportTokenException"
	CauseIncorrectKeyMaterialException    ErrCause = "IncorrectKeyMaterialException"
)

//---

type KMSError struct {
	Type    ErrType
	Cause   ErrCause
	Message error
}

func (e KMSError) Error() string {
	return fmt.Sprintf("%s: %s: %s", e.Type, e.Cause, e.Message)
}

func newError(t ErrType, c ErrCause, format string, args ...any) error {
	return &KMSError{
		Type:    t,
		Cause:   c,
		Message: fmt.Errorf(format, args...),
	}
}

// NewValidation reports a request parameter constraint failure.
func NewValidation(format string, args ...any) error {
	return newError(TypeValidation, CauseValidationException, format, args...)
}

// NewClient reports an operation-specific AWS error without a validation prefix.
func NewClient(c ErrCause, format string, args ...any) error {
	return newError(TypeClient, c, format, args...)
}

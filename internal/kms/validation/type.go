package validation

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

type Enum[T any] interface {
	comparable
	Values() []T
}

func ValidateEnum[T Enum[T]](value T, fieldName string) error {
	options := value.Values()
	for _, option := range options {
		if value == option {
			return nil
		}
	}

	// Not a valid value.

	values := make([]string, 0, len(options))
	for _, v := range options {
		values = append(values, fmt.Sprint(v))
	}
	sort.Strings(values)
	sortedOptions := "[" + strings.Join(values, ", ") + "]"

	return kmserr.NewValidation(
		"Value '%v' at '%s' failed to satisfy constraint: Member must satisfy enum value set: %s",
		value, fieldName, sortedOptions,
	)
}

// ValidateKeyAlgorithm distinguishes an unknown enum value from a known
// algorithm that this particular key cannot use.
func ValidateKeyAlgorithm[T Enum[T]](value T, fieldName string, supported []T) error {
	if err := ValidateEnum(value, fieldName); err != nil {
		return err
	}
	if !slices.Contains(supported, value) {
		return kmserr.NewClient(kmserr.CauseInvalidKeyUsageException,
			"%s %v is not supported for this key", fieldName, value)
	}
	return nil
}

package validation

import (
	"reflect"

	"github.com/nsmithuk/local-kms/internal/kms/kmserr"
)

func (v *Validator) RequiredString(value string, field string) error {
	if len(value) == 0 {
		return kmserr.NewValidation("'%s' is a required field", field)
	}
	return nil
}

func (v *Validator) RequiredPointer(value any, field string) error {
	switch rv := reflect.ValueOf(value); rv.Kind() {
	case reflect.Invalid:
		return kmserr.NewValidation("'%s' is a required field", field)
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface, reflect.Chan, reflect.Func:
		if rv.IsNil() {
			return kmserr.NewValidation("'%s' is a required field", field)
		}
	}
	return nil
}

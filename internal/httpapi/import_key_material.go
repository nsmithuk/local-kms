package httpapi

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
)

// AWS JSON represents timestamps as epoch seconds, including fractional seconds
// (and scientific notation). Keep this conversion at the API boundary.
func decodeImportKeyMaterial(body []byte) (awskms.ImportKeyMaterialInput, error) {
	var in struct {
		awskms.ImportKeyMaterialInput
		ValidTo *float64
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return awskms.ImportKeyMaterialInput{}, err
	}
	if in.ValidTo != nil {
		// Reject dates outside the range that JSON can persist as an RFC3339 timestamp.
		if *in.ValidTo < -62167219200 || *in.ValidTo >= 253402300800 {
			return awskms.ImportKeyMaterialInput{}, fmt.Errorf("ValidTo is outside the supported timestamp range")
		}
		seconds, fraction := math.Modf(*in.ValidTo)
		t := time.Unix(int64(seconds), int64(math.Round(fraction*1e9))).UTC()
		in.ImportKeyMaterialInput.ValidTo = &t
	}
	return in.ImportKeyMaterialInput, nil
}

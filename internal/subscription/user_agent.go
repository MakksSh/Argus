package subscription

import (
	"errors"
	"strings"
)

const DefaultUserAgent = "Argus/XrayManager/github.com/MakksSh/Argus"
const MaxUserAgent = 256

var ErrUserAgent = errors.New("User-Agent must be at most 256 printable ASCII bytes")

// NormalizeUserAgent admits printable ASCII header values only. Trim the
// spaces HTTP would discard anyway, but never silently remove controls.
func NormalizeUserAgent(value string) (string, error) {
	if len(value) > MaxUserAgent {
		return "", ErrUserAgent
	}
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' || value[i] > '~' {
			return "", ErrUserAgent
		}
	}
	value = strings.Trim(value, " ")
	if value == "" {
		return DefaultUserAgent, nil
	}
	return value, nil
}

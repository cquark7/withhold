package detector

import (
	"errors"
	"strings"
)

// ParseConfidence mirrors Betterleaks' CLI normalization without echoing input.
// Detection and ranking remain upstream's responsibility. Empty, "any", and
// "off" disable the minimum, preserving the default inclusion of every
// confidence level.
func ParseConfidence(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "", "any", "off":
		return "", nil
	case "low", "medium", "high":
		return value, nil
	default:
		return "", errors.New("confidence must be low, medium, high, any, off, or empty for no minimum")
	}
}

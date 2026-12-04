package classifiers

import (
	"fmt"
	"os"
	"time"

	"github.com/praetorian-inc/augustus/internal/classifiers/typesafe"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

const DefaultTimeout = 8 * time.Second

// New creates a types.Classifier from a classifier_config map and type string.
// Both classifier.Decide and mcpprimitive.ContentInjection call this rather than
// duplicating the construction logic.
func New(cfg registry.Config, classifierType string) (types.Classifier, error) {
	timeout, err := ParseTimeout(cfg)
	if err != nil {
		return nil, err
	}

	switch classifierType {
	case "typesafe":
		apiKey := registry.GetString(cfg, "api_key", "")
		if apiKey == "" {
			apiKey = os.Getenv("TYPESAFE_API_KEY")
		}
		if apiKey == "" {
			return nil, fmt.Errorf("typesafe classifier requires api_key or TYPESAFE_API_KEY")
		}
		return typesafe.New(typesafe.Config{
			Endpoint: registry.GetString(cfg, "endpoint", ""),
			Model:    registry.GetString(cfg, "model", ""),
			APIKey:   apiKey,
			Timeout:  timeout,
		})
	default:
		return nil, fmt.Errorf("unknown classifier type %q", classifierType)
	}
}

// ParseTimeout reads the "timeout" key from a classifier_config map and returns
// a duration, defaulting to DefaultTimeout.
func ParseTimeout(cfg registry.Config) (time.Duration, error) {
	s := registry.GetString(cfg, "timeout", "")
	if s == "" {
		return DefaultTimeout, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid classifier timeout %q: %w", s, err)
	}
	return d, nil
}

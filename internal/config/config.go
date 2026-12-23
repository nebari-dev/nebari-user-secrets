// Package config loads and validates the service's values-rendered config
// file.
package config

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
	"github.com/nebari-dev/nebari-user-secrets/internal/service"
)

// Guard modes.
const (
	GuardEnforced   = "enforced"
	GuardUnverified = "unverified"
)

// Config is the service configuration.
type Config struct {
	Namespace  string          `json:"namespace"`
	Registry   registry.Config `json:"registry"`
	Keycloak   Keycloak        `json:"keycloak"`
	TLS        TLS             `json:"tls"`
	Guard      Guard           `json:"guard"`
	Limits     service.Limits  `json:"limits"`
	Kubernetes Kubernetes      `json:"kubernetes"`
	// InitImage is the image of the init container the injector adds to
	// labelled pods (the service image unless overridden).
	InitImage string `json:"initImage"`
	// ResolveURL is the resolve endpoint the injected init container calls;
	// it defaults to the service's in-cluster URL in Namespace.
	ResolveURL string `json:"resolveURL"`
	// InitTokenSeconds is the lifetime of the projected token the injector
	// mounts into the init container, 600 to 86400; it defaults to the API
	// server's minimum, 600.
	InitTokenSeconds int64 `json:"initTokenSeconds"`
}

// Kubernetes sets the rate limit of the delivery client and, separately, of the
// management API's. The policy guard's client has client-go's defaults.
type Kubernetes struct {
	QPS   float32 `json:"qps"`
	Burst int     `json:"burst"`
}

// MinInitTokenSeconds is the API server's minimum projected token lifetime,
// and the default. MaxInitTokenSeconds (one day) bounds the lifetime of a
// token the init container needs for about 30 seconds.
const (
	MinInitTokenSeconds int64 = 600
	MaxInitTokenSeconds int64 = 86400
)

// Kubernetes client defaults.
const (
	DefaultKubernetesQPS   float32 = 50
	DefaultKubernetesBurst int     = 100
)

// Keycloak names the realm whose access tokens the management API accepts.
type Keycloak struct {
	JWKSURL string `json:"jwksURL"`
	// AllowPlaintextJWKS accepts an http JWKSURL. Whoever can answer in
	// Keycloak's place on that path can then sign in as any user.
	AllowPlaintextJWKS bool     `json:"allowPlaintextJWKS"`
	Issuers            []string `json:"issuers"`
	ClientID           string   `json:"clientID"`
}

// TLS names the serving certificate and key for the management listener.
type TLS struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// Guard selects how the policy guard gates delivery.
type Guard struct {
	Mode string `json:"mode"` // enforced (default) or unverified
}

// Load reads, defaults and validates the file at path. Unknown fields are
// rejected.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.Guard.Mode == "" {
		c.Guard.Mode = GuardEnforced
	}
	d := service.DefaultLimits()
	for _, l := range []struct {
		v   *int
		def int
	}{{&c.Limits.MaxSecrets, d.MaxSecrets}, {&c.Limits.MaxValueBytes, d.MaxValueBytes}, {&c.Limits.MaxRecordBytes, d.MaxRecordBytes}} {
		if *l.v < 0 {
			return nil, fmt.Errorf("config: limits must not be negative")
		}
		if *l.v == 0 {
			*l.v = l.def
		}
	}
	if c.Kubernetes.QPS == 0 {
		c.Kubernetes.QPS = DefaultKubernetesQPS
	}
	if c.Kubernetes.Burst == 0 {
		c.Kubernetes.Burst = DefaultKubernetesBurst
	}
	if c.ResolveURL == "" && c.Namespace != "" {
		c.ResolveURL = "https://user-secrets." + c.Namespace + ".svc:8443/api/v1/resolve"
	}
	if c.InitTokenSeconds == 0 {
		c.InitTokenSeconds = MinInitTokenSeconds
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	switch {
	case c.Namespace == "":
		return fmt.Errorf("config: namespace is required")
	case c.Keycloak.JWKSURL == "":
		return fmt.Errorf("config: keycloak.jwksURL is required")
	case !c.Keycloak.validJWKSURL():
		return fmt.Errorf("config: keycloak.jwksURL must be an https URL (or http with keycloak.allowPlaintextJWKS)")
	case len(c.Keycloak.Issuers) == 0 || slices.Contains(c.Keycloak.Issuers, ""):
		return fmt.Errorf("config: keycloak.issuers needs at least one entry and no empty entries")
	case c.Keycloak.ClientID == "":
		return fmt.Errorf("config: keycloak.clientID is required")
	case c.TLS.CertFile == "" || c.TLS.KeyFile == "":
		return fmt.Errorf("config: tls.certFile and tls.keyFile are required")
	case c.Guard.Mode != GuardEnforced && c.Guard.Mode != GuardUnverified:
		return fmt.Errorf("config: guard.mode must be %q or %q", GuardEnforced, GuardUnverified)
	case c.Kubernetes.QPS <= 0:
		return fmt.Errorf("config: kubernetes.qps must be greater than 0")
	case c.Kubernetes.Burst < 1:
		return fmt.Errorf("config: kubernetes.burst must be at least 1")
	case float32(c.Kubernetes.Burst) < c.Kubernetes.QPS:
		return fmt.Errorf("config: kubernetes.burst must be at least kubernetes.qps")
	case c.InitImage == "":
		return fmt.Errorf("config: initImage is required")
	case !isHTTPSURL(c.ResolveURL):
		return fmt.Errorf("config: resolveURL must be an https URL with a host")
	case c.InitTokenSeconds < MinInitTokenSeconds || c.InitTokenSeconds > MaxInitTokenSeconds:
		return fmt.Errorf("config: initTokenSeconds must be between %d and %d", MinInitTokenSeconds, MaxInitTokenSeconds)
	}
	return nil
}

func (k Keycloak) validJWKSURL() bool {
	u, err := url.Parse(k.JWKSURL)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && k.AllowPlaintextJWKS))
}

func isHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// Warnings lists conditions the operator should see in the startup log.
func (c *Config) Warnings() []string {
	var w []string
	if c.Guard.Mode == GuardUnverified {
		w = append(w, "guard.mode is unverified: secrets are delivered without a verified policy guard")
	}
	if strings.HasPrefix(strings.ToLower(c.Keycloak.JWKSURL), "http:") {
		w = append(w, "keycloak.jwksURL is plaintext http: whoever can answer in Keycloak's place can sign in as any user")
	}
	return w
}

// BuildRegistry validates and builds the registry from the config.
func (c *Config) BuildRegistry() (*registry.Registry, error) {
	raw, err := yaml.Marshal(c.Registry)
	if err != nil {
		return nil, fmt.Errorf("encode registry: %w", err)
	}
	return registry.Load(bytes.NewReader(raw))
}

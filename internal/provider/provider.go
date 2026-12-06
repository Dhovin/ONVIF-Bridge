package provider

import (
	"context"
	"fmt"
	"sync"
)

// AuthChallenge represents an interactive authentication step (e.g. 2FA TOTP/SMS).
type AuthChallenge struct {
	Type       string `json:"type"`
	SessionID  string `json:"session_id"`
	PromptText string `json:"prompt_text"`
}

// DiscoveredCamera represents a normalized camera discovered from a provider account.
type DiscoveredCamera struct {
	DeviceID        string
	Name            string
	Manufacturer    string
	Model           string
	FirmwareVersion string
	HardwareMAC     string
	LocalIP         string
	MainStreamURL   string
	SubStreamURL    string
	Width           int
	Height          int
	Online          bool
	Metadata        map[string]string
}

// Provider defines the pluggable interface for camera service integrations.
type Provider interface {
	Type() string
	DisplayName() string
	Authenticate(ctx context.Context, creds map[string]string, mfaCode string) (tokens map[string]string, challenge *AuthChallenge, err error)
	Discover(ctx context.Context, creds map[string]string, tokens map[string]string) ([]DiscoveredCamera, error)
}

// Registry stores available camera providers by type name.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry creates an empty provider registry.
func NewRegistry() *Registry {
	return &Registry{providers: make(map[string]Provider)}
}

// Register adds a provider to the registry.
func (r *Registry) Register(p Provider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[p.Type()] = p
}

// Get retrieves a provider by type.
func (r *Registry) Get(providerType string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[providerType]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", providerType)
	}
	return p, nil
}

// List returns metadata about all registered providers.
func (r *Registry) List() []Provider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Provider, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, p)
	}
	return out
}

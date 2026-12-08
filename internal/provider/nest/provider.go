package nest

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

// Provider implements provider.Provider for Google Nest / Google Home cameras via SDM API.
type Provider struct {
	client *Client
}

// NewProvider returns a Google Nest provider using the default SDM OAuth & API client.
func NewProvider() *Provider {
	return &Provider{client: NewClient()}
}

// NewProviderWithClient returns a Google Nest provider backed by a custom Client (useful for testing).
func NewProviderWithClient(c *Client) *Provider {
	return &Provider{client: c}
}

func (p *Provider) Type() string        { return "nest" }
func (p *Provider) DisplayName() string { return "Google Nest" }

// Authenticate validates Google Device Access credentials and exchanges an auth code for a
// refresh_token (or verifies an existing refresh_token).
func (p *Provider) Authenticate(ctx context.Context, creds map[string]string, _ string) (map[string]string, *provider.AuthChallenge, error) {
	projectID, clientID, clientSecret, redirectURI, authCode, refreshToken, err := SanitizeAndValidateInputs(
		creds["project_id"],
		creds["client_id"],
		creds["client_secret"],
		creds["redirect_uri"],
		creds["auth_code"],
		creds["refresh_token"],
	)
	if err != nil {
		return nil, nil, err
	}

	if creds != nil {
		creds["project_id"] = projectID
		creds["client_id"] = clientID
		creds["client_secret"] = clientSecret
		creds["redirect_uri"] = redirectURI
	}

	var tokRes *TokenResponse
	if refreshToken != "" {
		tokRes, err = p.client.RefreshAccessToken(ctx, clientID, clientSecret, refreshToken)
	} else {
		tokRes, err = p.client.ExchangeAuthCode(ctx, clientID, clientSecret, authCode, redirectURI)
	}
	if err != nil {
		return nil, nil, err
	}

	finalRefresh := tokRes.RefreshToken
	if finalRefresh == "" {
		finalRefresh = refreshToken
	}
	if creds != nil {
		creds["refresh_token"] = finalRefresh
		delete(creds, "auth_code")
	}

	return map[string]string{
		"access_token":  tokRes.AccessToken,
		"refresh_token": finalRefresh,
	}, nil, nil
}

// Discover lists Google Nest cameras from the SDM API and builds go2rtc nest: stream URIs.
func (p *Provider) Discover(ctx context.Context, creds map[string]string, tokens map[string]string) ([]provider.DiscoveredCamera, error) {
	projectID := StripWhitespace(creds["project_id"])
	clientID := StripWhitespace(creds["client_id"])
	clientSecret := StripWhitespace(creds["client_secret"])
	refreshTok := StripWhitespace(tokens["refresh_token"])
	if refreshTok == "" {
		refreshTok = StripWhitespace(creds["refresh_token"])
	}
	if projectID == "" || clientID == "" || clientSecret == "" || refreshTok == "" {
		return nil, fmt.Errorf("google nest credentials incomplete (project_id, client_id, client_secret, and refresh_token required)")
	}

	accessToken := ""
	if tokens != nil {
		accessToken = StripWhitespace(tokens["access_token"])
	}
	if accessToken == "" {
		tokRes, err := p.client.RefreshAccessToken(ctx, clientID, clientSecret, refreshTok)
		if err != nil {
			return nil, fmt.Errorf("google nest token refresh failed: %w", err)
		}
		accessToken = tokRes.AccessToken
		if tokens != nil {
			tokens["access_token"] = accessToken
			if tokRes.RefreshToken != "" {
				tokens["refresh_token"] = tokRes.RefreshToken
				refreshTok = tokRes.RefreshToken
			}
		}
	}

	devices, err := p.client.ListCameras(ctx, accessToken, projectID)
	if errors.Is(err, ErrTokenExpired) {
		tokRes, refErr := p.client.RefreshAccessToken(ctx, clientID, clientSecret, refreshTok)
		if refErr != nil {
			return nil, fmt.Errorf("google nest re-authentication failed: %w", refErr)
		}
		accessToken = tokRes.AccessToken
		if tokens != nil {
			tokens["access_token"] = accessToken
			if tokRes.RefreshToken != "" {
				tokens["refresh_token"] = tokRes.RefreshToken
				refreshTok = tokRes.RefreshToken
			}
		}
		devices, err = p.client.ListCameras(ctx, accessToken, projectID)
	}
	if err != nil {
		return nil, err
	}

	out := make([]provider.DiscoveredCamera, 0, len(devices))
	for _, d := range devices {
		out = append(out, provider.DiscoveredCamera{
			DeviceID:     d.DeviceID,
			Name:         d.DisplayName,
			Manufacturer: "Google Nest",
			Model:        d.Model,
			MainStreamURL: buildNestStreamURL(
				clientID,
				clientSecret,
				projectID,
				refreshTok,
				d.DeviceID,
				d.PreferredProtocol,
			),
			SubStreamURL: "",
			Width:        d.Width,
			Height:       d.Height,
			Online:       d.Online,
			Metadata: map[string]string{
				"device_type":         d.Type,
				"protocol":            d.PreferredProtocol,
				"supported_protocols": strings.Join(d.SupportedProtocols, ","),
				"room":                d.RoomName,
				"stream_backend":      "go2rtc-nest",
			},
		})
	}
	return out, nil
}

func buildNestStreamURL(clientID, clientSecret, projectID, refreshToken, deviceID, protocol string) string {
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("client_secret", clientSecret)
	q.Set("project_id", projectID)
	q.Set("refresh_token", refreshToken)
	q.Set("device_id", deviceID)
	if protocol != "" {
		q.Set("protocols", protocol)
	}
	return "nest:?" + q.Encode()
}

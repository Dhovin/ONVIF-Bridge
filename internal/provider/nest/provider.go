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
				"device_type":    d.Type,
				"protocol":       d.PreferredProtocol,
				"room":           d.RoomName,
				"stream_backend": "go2rtc-nest",
			},
		})
	}
	return out, nil
}

// ProbeResult summarizes live OAuth and SDM device diagnostics for a Google Nest camera.
type ProbeResult struct {
	OAuthOK            bool     `json:"oauth_ok"`
	OAuthError         string   `json:"oauth_error,omitempty"`
	OAuthHint          string   `json:"oauth_hint,omitempty"`
	SDMOK              bool     `json:"sdm_ok"`
	SDMError           string   `json:"sdm_error,omitempty"`
	DeviceFound        bool     `json:"device_found"`
	Online             bool     `json:"online"`
	Model              string   `json:"model,omitempty"`
	SupportedProtocols []string `json:"supported_protocols,omitempty"`
	MaxResolution      string   `json:"max_resolution,omitempty"`
}

// ProbeDevice refreshes the Google OAuth access token and checks live SDM device connectivity/capabilities.
func (p *Provider) ProbeDevice(ctx context.Context, creds, tokens map[string]string, deviceID string) (*ProbeResult, bool) {
	res := &ProbeResult{}
	projectID := StripWhitespace(creds["project_id"])
	clientID := StripWhitespace(creds["client_id"])
	clientSecret := StripWhitespace(creds["client_secret"])
	refreshTok := StripWhitespace(tokens["refresh_token"])
	if refreshTok == "" {
		refreshTok = StripWhitespace(creds["refresh_token"])
	}
	if projectID == "" || clientID == "" || clientSecret == "" || refreshTok == "" {
		res.OAuthError = "google nest credentials incomplete (project_id, client_id, client_secret, and refresh_token required)"
		return res, false
	}

	tokRes, err := p.client.RefreshAccessToken(ctx, clientID, clientSecret, refreshTok)
	if err != nil {
		res.OAuthError = err.Error()
		if strings.Contains(strings.ToLower(err.Error()), "invalid_grant") {
			res.OAuthHint = "Google revoked the refresh token. If your Google Cloud OAuth consent screen is in 'Testing' mode, refresh tokens expire every 7 days — publish the app to 'Production' in Google Cloud Console and reconnect the Nest account."
		}
		return res, false
	}

	res.OAuthOK = true
	tokensUpdated := false
	if tokens != nil {
		if tokens["access_token"] != tokRes.AccessToken {
			tokens["access_token"] = tokRes.AccessToken
			tokensUpdated = true
		}
		if tokRes.RefreshToken != "" && tokens["refresh_token"] != tokRes.RefreshToken {
			tokens["refresh_token"] = tokRes.RefreshToken
			tokensUpdated = true
		}
	}

	devices, err := p.client.ListCameras(ctx, tokRes.AccessToken, projectID)
	if err != nil {
		res.SDMError = err.Error()
		return res, tokensUpdated
	}
	res.SDMOK = true

	targetID := strings.TrimSpace(deviceID)
	for _, d := range devices {
		if strings.EqualFold(strings.TrimSpace(d.DeviceID), targetID) {
			res.DeviceFound = true
			res.Online = d.Online
			res.Model = d.Model
			res.SupportedProtocols = append([]string(nil), d.SupportedProtocols...)
			if d.Width > 0 && d.Height > 0 {
				res.MaxResolution = fmt.Sprintf("%dx%d", d.Width, d.Height)
			}
			break
		}
	}
	return res, tokensUpdated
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

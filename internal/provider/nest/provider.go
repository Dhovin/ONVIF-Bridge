package nest

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

// LoopbackWSAuthToken authenticates go2rtc's pkg/hass WebRTC client against
// ONVIF Bridge's loopback-only /api/websocket endpoint.
const LoopbackWSAuthToken = "onvif-bridge"

// Provider implements provider.Provider for Google Nest / Google Home cameras via SDM API
// and manages independent per-camera WebRTC sessions with continuous ExtendWebRtcStream renewal.
type Provider struct {
	client       *Client
	localWebPort int
	sessions     *sessionManager
}

// NewProvider returns a Google Nest provider using default SDM endpoints and loopback port 8080.
func NewProvider() *Provider {
	return NewProviderWithPort(8080)
}

// NewProviderWithPort returns a Google Nest provider pointing WebRTC signaling URLs at localWebPort.
func NewProviderWithPort(localWebPort int) *Provider {
	if localWebPort <= 0 {
		localWebPort = 8080
	}
	c := NewClient()
	return &Provider{
		client:       c,
		localWebPort: localWebPort,
		sessions:     newSessionManager(c),
	}
}

// NewProviderWithClient returns a Google Nest provider backed by a custom Client (useful for testing).
func NewProviderWithClient(c *Client) *Provider {
	return &Provider{
		client:       c,
		localWebPort: 8080,
		sessions:     newSessionManager(c),
	}
}

func (p *Provider) Type() string        { return "nest" }
func (p *Provider) DisplayName() string { return "Google Nest" }

// LocalWebPort returns the loopback port used for native Nest WebRTC signaling.
func (p *Provider) LocalWebPort() int {
	if p.localWebPort <= 0 {
		return 8080
	}
	return p.localWebPort
}

// SetStreamActivityChecker registers a callback returning true while a device's stream should stay alive.
func (p *Provider) SetStreamActivityChecker(fn func(deviceID string) bool) {
	p.sessions.setActivityChecker(fn)
}

// NativeWebRTCStreamURL returns the loopback hass:// URL that makes go2rtc use
// pkg/hass (audio + video + SCTP app data channel) through ONVIF Bridge's session manager.
func NativeWebRTCStreamURL(localWebPort int, deviceID string) string {
	if localWebPort <= 0 {
		localWebPort = 8080
	}
	q := url.Values{}
	q.Set("entity_id", strings.TrimSpace(deviceID))
	q.Set("token", LoopbackWSAuthToken)
	return fmt.Sprintf("hass://127.0.0.1:%d?%s", localWebPort, q.Encode())
}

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

// Discover lists Google Nest cameras from the SDM API.
// WebRTC cameras use ONVIF Bridge's native per-camera session manager (hass:// loopback)
// so multiple cameras renew independently and continuously without go2rtc's shared-API bug.
// Legacy RTSP-only cameras fall back to go2rtc's nest:? producer.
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
		streamURL := NativeWebRTCStreamURL(p.LocalWebPort(), d.DeviceID)
		backend := "native-nest-webrtc"
		if strings.EqualFold(d.PreferredProtocol, "RTSP") {
			streamURL = buildNestStreamURL(
				clientID,
				clientSecret,
				projectID,
				refreshTok,
				d.DeviceID,
				d.PreferredProtocol,
			)
			backend = "go2rtc-nest"
		}
		out = append(out, provider.DiscoveredCamera{
			DeviceID:      d.DeviceID,
			Name:          d.DisplayName,
			Manufacturer:  "Google Nest",
			Model:         d.Model,
			MainStreamURL: streamURL,
			SubStreamURL:  "",
			Width:         d.Width,
			Height:        d.Height,
			Online:        d.Online,
			Metadata: map[string]string{
				"device_type":    d.Type,
				"protocol":       d.PreferredProtocol,
				"room":           d.RoomName,
				"stream_backend": backend,
			},
		})
	}
	return out, nil
}

// MigrateLegacyCamera upgrades existing WebRTC Nest cameras from go2rtc's nest:? URL
// (or an outdated loopback port) to the native per-camera hass:// loopback session manager.
func MigrateLegacyCamera(cam config.Camera, localWebPort int) (config.Camera, bool) {
	if cam.Provider != "nest" {
		return cam, false
	}
	if strings.EqualFold(cam.Metadata["protocol"], "RTSP") || strings.Contains(strings.ToUpper(cam.MainStreamURL), "PROTOCOLS=RTSP") {
		return cam, false
	}
	devID := strings.TrimSpace(cam.ProviderDeviceID)
	if devID == "" {
		return cam, false
	}
	wantURL := NativeWebRTCStreamURL(localWebPort, devID)
	changed := false
	if cam.MainStreamURL != wantURL {
		if strings.HasPrefix(cam.MainStreamURL, "nest:") || strings.HasPrefix(cam.MainStreamURL, "hass://127.0.0.1:") {
			cam.MainStreamURL = wantURL
			changed = true
		}
	}
	if cam.Metadata == nil {
		cam.Metadata = make(map[string]string)
	}
	if cam.MainStreamURL == wantURL && cam.Metadata["stream_backend"] != "native-nest-webrtc" {
		cam.Metadata["stream_backend"] = "native-nest-webrtc"
		changed = true
	}
	return cam, changed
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
			res.OAuthHint = "Google revoked the refresh token. If your Google Cloud OAuth consent screen is in 'Testing' mode, refresh tokens expire every 7 days — publish the app to 'Production' in Google Cloud Console and click Re-authorize on the Google Nest account."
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
	p.sessions.cacheToken(accountTokenKey(projectID, clientID), tokRes.AccessToken, tokRes.RefreshToken, tokRes.ExpiresIn)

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

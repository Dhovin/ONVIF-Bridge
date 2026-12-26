package nest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultOAuthTokenURL = "https://www.googleapis.com/oauth2/v4/token"
	DefaultSDMBaseURL    = "https://smartdevicemanagement.googleapis.com"
	DefaultRedirectURI   = "https://www.google.com"
)

var (
	uuidRegex       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	ErrTokenExpired = errors.New("google nest access token expired or invalid")
)

// TokenResponse represents the OAuth2 token payload returned by Google.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// Device describes a Google Nest camera/doorbell/display parsed from the SDM API.
type Device struct {
	DeviceID              string
	ResourceName          string
	Type                  string
	Model                 string
	DisplayName           string
	RoomName              string
	Width                 int
	Height                int
	HasExplicitResolution bool
	SupportedProtocols    []string
	PreferredProtocol     string
	Online                bool
}

// WebRTCSession holds the result of GenerateWebRtcStream or ExtendWebRtcStream.
type WebRTCSession struct {
	AnswerSDP      string
	MediaSessionID string
	ExpiresAt      time.Time
}

// SDMCommandError represents an error returned by Google Smart Device Management executeCommand.
type SDMCommandError struct {
	StatusCode int
	Code       int
	Status     string
	Message    string
}

func (e *SDMCommandError) Error() string {
	if e.Code != 0 || e.Status != "" || e.Message != "" {
		return fmt.Sprintf("google SDM error (%d %s): %s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("google SDM command failed (HTTP %d)", e.StatusCode)
}

// EffectiveStatusCode returns the HTTP status code or SDM error code if HTTP status is unset.
func (e *SDMCommandError) EffectiveStatusCode() int {
	if e.StatusCode != 0 {
		return e.StatusCode
	}
	return e.Code
}

// Client handles Google OAuth2 token operations and Smart Device Management API calls.
type Client struct {
	OAuthTokenURL string
	SDMBaseURL    string
	HTTPClient    *http.Client
}

// NewClient constructs a Nest SDM API client with default production endpoints.
func NewClient() *Client {
	return &Client{
		OAuthTokenURL: DefaultOAuthTokenURL,
		SDMBaseURL:    DefaultSDMBaseURL,
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// StripWhitespace removes all whitespace characters (spaces, tabs, newlines) from s.
func StripWhitespace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// ExtractAuthCode extracts an OAuth authorization code from a raw code, "code=..." snippet,
// or full redirected URL (such as https://www.google.com/?code=4%2F0A...&scope=...).
func ExtractAuthCode(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil {
			if code := strings.TrimSpace(u.Query().Get("code")); code != "" {
				return StripWhitespace(code)
			}
		}
	}
	if strings.HasPrefix(trimmed, "code=") || strings.Contains(trimmed, "&code=") {
		qStr := strings.TrimPrefix(trimmed, "?")
		if vals, err := url.ParseQuery(qStr); err == nil {
			if code := strings.TrimSpace(vals.Get("code")); code != "" {
				return StripWhitespace(code)
			}
		}
	}
	return StripWhitespace(trimmed)
}

// SanitizeAndValidateInputs cleans and validates Google Nest Device Access credentials.
func SanitizeAndValidateInputs(projectID, clientID, clientSecret, redirectURI, authCode, refreshToken string) (string, string, string, string, string, string, error) {
	cleanProjectID := StripWhitespace(projectID)
	cleanClientID := StripWhitespace(clientID)
	cleanClientSecret := StripWhitespace(clientSecret)
	cleanRedirect := StripWhitespace(redirectURI)
	if cleanRedirect == "" {
		cleanRedirect = DefaultRedirectURI
	}
	cleanCode := ExtractAuthCode(authCode)
	cleanRefresh := StripWhitespace(refreshToken)

	if !uuidRegex.MatchString(cleanProjectID) {
		return "", "", "", "", "", "", fmt.Errorf("Device Access Project ID must be a 36-character UUID (got %d characters)", len(cleanProjectID))
	}
	if cleanClientID == "" {
		return "", "", "", "", "", "", errors.New("OAuth Client ID is required")
	}
	if cleanClientSecret == "" {
		return "", "", "", "", "", "", errors.New("OAuth Client Secret is required")
	}
	if cleanCode == "" && cleanRefresh == "" {
		return "", "", "", "", "", "", errors.New("Authorization Code (or redirected Google URL) or Refresh Token is required")
	}
	return cleanProjectID, cleanClientID, cleanClientSecret, cleanRedirect, cleanCode, cleanRefresh, nil
}

// BuildAuthURL constructs the Partner Connections Manager URL used to authorize SDM device access.
func BuildAuthURL(projectID, clientID, redirectURI string) string {
	cleanRedirect := StripWhitespace(redirectURI)
	if cleanRedirect == "" {
		cleanRedirect = DefaultRedirectURI
	}
	q := url.Values{}
	q.Set("redirect_uri", cleanRedirect)
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	q.Set("client_id", StripWhitespace(clientID))
	q.Set("response_type", "code")
	q.Set("scope", "https://www.googleapis.com/auth/sdm.service")
	return fmt.Sprintf("https://nestservices.google.com/partnerconnections/%s/auth?%s",
		url.PathEscape(StripWhitespace(projectID)), q.Encode())
}

// ExchangeAuthCode exchanges a one-time Google authorization code for access and refresh tokens.
func (c *Client) ExchangeAuthCode(ctx context.Context, clientID, clientSecret, authCode, redirectURI string) (*TokenResponse, error) {
	cleanRedirect := StripWhitespace(redirectURI)
	if cleanRedirect == "" {
		cleanRedirect = DefaultRedirectURI
	}
	form := url.Values{}
	form.Set("client_id", StripWhitespace(clientID))
	form.Set("client_secret", StripWhitespace(clientSecret))
	form.Set("code", ExtractAuthCode(authCode))
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", cleanRedirect)

	tok, err := c.postOAuthForm(ctx, form)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(tok.RefreshToken) == "" {
		return nil, errors.New("Google OAuth response did not include a refresh_token; re-open the authorization URL and approve consent again (prompt=consent)")
	}
	return tok, nil
}

// RefreshAccessToken exchanges a Google OAuth refresh_token for a fresh access_token.
func (c *Client) RefreshAccessToken(ctx context.Context, clientID, clientSecret, refreshToken string) (*TokenResponse, error) {
	cleanRefresh := StripWhitespace(refreshToken)
	if cleanRefresh == "" {
		return nil, ErrTokenExpired
	}
	form := url.Values{}
	form.Set("client_id", StripWhitespace(clientID))
	form.Set("client_secret", StripWhitespace(clientSecret))
	form.Set("refresh_token", cleanRefresh)
	form.Set("grant_type", "refresh_token")

	tok, err := c.postOAuthForm(ctx, form)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(tok.RefreshToken) == "" {
		tok.RefreshToken = cleanRefresh
	}
	return tok, nil
}

func (c *Client) postOAuthForm(ctx context.Context, form url.Values) (*TokenResponse, error) {
	tokenURL := strings.TrimSpace(c.OAuthTokenURL)
	if tokenURL == "" {
		tokenURL = DefaultOAuthTokenURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("google oauth request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read google oauth response: %w", err)
	}

	var raw struct {
		AccessToken      string `json:"access_token"`
		RefreshToken     string `json:"refresh_token"`
		ExpiresIn        int    `json:"expires_in"`
		TokenType        string `json:"token_type"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("google oauth HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if resp.StatusCode >= 400 || raw.Error != "" || raw.AccessToken == "" {
		msg := strings.TrimSpace(raw.ErrorDescription)
		if strings.EqualFold(strings.TrimSpace(raw.Error), "invalid_grant") {
			base := "google oauth error (invalid_grant)"
			if msg != "" {
				base = fmt.Sprintf("google oauth error (invalid_grant): %s", msg)
			}
			return nil, fmt.Errorf("%s — Google Cloud OAuth apps in 'Testing' mode expire refresh tokens after 7 days. Click Re-authorize on the Google Nest account and publish your OAuth consent screen to 'In production' in Google Cloud Console.", base)
		}
		if raw.Error != "" && msg != "" {
			return nil, fmt.Errorf("google oauth error (%s): %s", raw.Error, msg)
		}
		if raw.Error != "" {
			return nil, fmt.Errorf("google oauth error (%s)", raw.Error)
		}
		if msg != "" {
			return nil, fmt.Errorf("google oauth failed (HTTP %d): %s", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("google oauth failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	return &TokenResponse{
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
		ExpiresIn:    raw.ExpiresIn,
		TokenType:    raw.TokenType,
	}, nil
}

type sdmDevicesResponse struct {
	Devices []struct {
		Name            string         `json:"name"`
		Type            string         `json:"type"`
		Traits          map[string]any `json:"traits"`
		ParentRelations []struct {
			Parent      string `json:"parent"`
			DisplayName string `json:"displayName"`
		} `json:"parentRelations"`
	} `json:"devices"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

// ListCameras queries Google Smart Device Management and returns all streaming cameras/doorbells.
func (c *Client) ListCameras(ctx context.Context, accessToken, projectID string) ([]Device, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return nil, ErrTokenExpired
	}
	cleanProject := StripWhitespace(projectID)
	if cleanProject == "" {
		return nil, errors.New("Device Access Project ID is required")
	}

	baseURL := strings.TrimRight(c.SDMBaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultSDMBaseURL
	}
	endpoint := fmt.Sprintf("%s/v1/enterprises/%s/devices", baseURL, url.PathEscape(cleanProject))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("google SDM devices request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read google SDM devices response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrTokenExpired
	}

	var parsed sdmDevicesResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode google SDM devices (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode >= 400 || parsed.Error != nil {
		if parsed.Error != nil {
			return nil, fmt.Errorf("google SDM error (%d %s): %s", parsed.Error.Code, parsed.Error.Status, parsed.Error.Message)
		}
		return nil, fmt.Errorf("google SDM HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	out := make([]Device, 0, len(parsed.Devices))
	for _, raw := range parsed.Devices {
		liveRaw, hasLive := raw.Traits["sdm.devices.traits.CameraLiveStream"]
		if !hasLive {
			continue
		}
		liveMap, _ := liveRaw.(map[string]any)

		devID := raw.Name
		if idx := strings.LastIndex(raw.Name, "/devices/"); idx >= 0 {
			devID = raw.Name[idx+len("/devices/"):]
		} else if idx := strings.LastIndex(raw.Name, "/"); idx >= 0 {
			devID = raw.Name[idx+1:]
		}
		devID = strings.TrimSpace(devID)
		if devID == "" {
			continue
		}

		model := friendlyNestModel(raw.Type)
		var roomName, customName string
		if infoMap, ok := raw.Traits["sdm.devices.traits.Info"].(map[string]any); ok {
			if cn, ok := infoMap["customName"].(string); ok {
				customName = strings.TrimSpace(cn)
			}
		}
		for _, pr := range raw.ParentRelations {
			if strings.TrimSpace(pr.DisplayName) != "" {
				roomName = strings.TrimSpace(pr.DisplayName)
				break
			}
		}

		displayName := customName
		if displayName == "" {
			if roomName != "" {
				displayName = roomName + " " + model
			} else {
				displayName = model
			}
		}

		var width, height int
		hasExplicitRes := false
		if resMap, ok := liveMap["maxVideoResolution"].(map[string]any); ok {
			if w, ok := resMap["width"].(float64); ok && w > 0 {
				width = int(w)
			}
			if h, ok := resMap["height"].(float64); ok && h > 0 {
				height = int(h)
			}
			if width > 0 && height > 0 {
				hasExplicitRes = true
			}
		}

		var protocols []string
		hasWebRTC, hasRTSP := false, false
		if protoList, ok := liveMap["supportedProtocols"].([]any); ok {
			for _, item := range protoList {
				if p, ok := item.(string); ok {
					p = strings.TrimSpace(p)
					if p != "" {
						protocols = append(protocols, p)
						if strings.EqualFold(p, "WEB_RTC") {
							hasWebRTC = true
						}
						if strings.EqualFold(p, "RTSP") {
							hasRTSP = true
						}
					}
				}
			}
		}
		preferred := ""
		if hasWebRTC {
			preferred = "WEB_RTC"
		} else if hasRTSP {
			preferred = "RTSP"
		}

		online := true
		if connMap, ok := raw.Traits["sdm.devices.traits.Connectivity"].(map[string]any); ok {
			if st, ok := connMap["status"].(string); ok && strings.EqualFold(strings.TrimSpace(st), "OFFLINE") {
				online = false
			}
		}

		out = append(out, Device{
			DeviceID:              devID,
			ResourceName:          raw.Name,
			Type:                  raw.Type,
			Model:                 model,
			DisplayName:           displayName,
			RoomName:              roomName,
			Width:                 width,
			Height:                height,
			HasExplicitResolution: hasExplicitRes,
			SupportedProtocols:    protocols,
			PreferredProtocol:     preferred,
			Online:                online,
		})
	}
	return out, nil
}

type sdmCommandResponse struct {
	Results struct {
		AnswerSDP      string `json:"answerSdp"`
		MediaSessionID string `json:"mediaSessionId"`
		ExpiresAt      string `json:"expiresAt"`
	} `json:"results"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

func (c *Client) executeSDMCommand(ctx context.Context, accessToken, projectID, deviceID, command string, params map[string]any) (*sdmCommandResponse, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return nil, ErrTokenExpired
	}
	cleanProject := StripWhitespace(projectID)
	cleanDevice := StripWhitespace(deviceID)
	if cleanProject == "" || cleanDevice == "" {
		return nil, errors.New("Device Access Project ID and Device ID are required")
	}

	payload, err := json.Marshal(map[string]any{
		"command": command,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	baseURL := strings.TrimRight(c.SDMBaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultSDMBaseURL
	}
	endpoint := fmt.Sprintf("%s/v1/enterprises/%s/devices/%s:executeCommand",
		baseURL, url.PathEscape(cleanProject), url.PathEscape(cleanDevice))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("google SDM command request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read google SDM command response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrTokenExpired
	}

	var parsed sdmCommandResponse
	if len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, &parsed); err != nil {
			if resp.StatusCode >= 400 {
				return nil, &SDMCommandError{
					StatusCode: resp.StatusCode,
					Code:       resp.StatusCode,
					Message:    strings.TrimSpace(string(respBytes)),
				}
			}
			return nil, fmt.Errorf("decode google SDM command response (HTTP %d): %w", resp.StatusCode, err)
		}
	}

	if resp.StatusCode >= 400 || parsed.Error != nil {
		cmdErr := &SDMCommandError{StatusCode: resp.StatusCode}
		if parsed.Error != nil {
			cmdErr.Code = parsed.Error.Code
			cmdErr.Status = parsed.Error.Status
			cmdErr.Message = parsed.Error.Message
		} else {
			cmdErr.Code = resp.StatusCode
			cmdErr.Message = strings.TrimSpace(string(respBytes))
		}
		return nil, cmdErr
	}
	return &parsed, nil
}

func parseSDMTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

// GenerateWebRTCStream starts a new Google SDM WebRTC session for deviceID.
func (c *Client) GenerateWebRTCStream(ctx context.Context, accessToken, projectID, deviceID, offerSDP string) (*WebRTCSession, error) {
	parsed, err := c.executeSDMCommand(ctx, accessToken, projectID, deviceID,
		"sdm.devices.commands.CameraLiveStream.GenerateWebRtcStream",
		map[string]any{"offerSdp": offerSDP},
	)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(parsed.Results.AnswerSDP) == "" {
		return nil, errors.New("google SDM GenerateWebRtcStream response missing answerSdp")
	}
	return &WebRTCSession{
		AnswerSDP:      parsed.Results.AnswerSDP,
		MediaSessionID: strings.TrimSpace(parsed.Results.MediaSessionID),
		ExpiresAt:      parseSDMTime(parsed.Results.ExpiresAt),
	}, nil
}

// ExtendWebRTCStream extends an active Google SDM WebRTC session before it expires.
func (c *Client) ExtendWebRTCStream(ctx context.Context, accessToken, projectID, deviceID, mediaSessionID string) (*WebRTCSession, error) {
	sid := strings.TrimSpace(mediaSessionID)
	if sid == "" {
		return nil, errors.New("mediaSessionId is required to extend WebRTC stream")
	}
	parsed, err := c.executeSDMCommand(ctx, accessToken, projectID, deviceID,
		"sdm.devices.commands.CameraLiveStream.ExtendWebRtcStream",
		map[string]any{"mediaSessionId": sid},
	)
	if err != nil {
		return nil, err
	}
	nextID := strings.TrimSpace(parsed.Results.MediaSessionID)
	if nextID == "" {
		nextID = sid
	}
	return &WebRTCSession{
		MediaSessionID: nextID,
		ExpiresAt:      parseSDMTime(parsed.Results.ExpiresAt),
	}, nil
}

// StopWebRTCStream closes an active Google SDM WebRTC session so device slots are freed immediately.
func (c *Client) StopWebRTCStream(ctx context.Context, accessToken, projectID, deviceID, mediaSessionID string) error {
	sid := strings.TrimSpace(mediaSessionID)
	if sid == "" {
		return nil
	}
	_, err := c.executeSDMCommand(ctx, accessToken, projectID, deviceID,
		"sdm.devices.commands.CameraLiveStream.StopWebRtcStream",
		map[string]any{"mediaSessionId": sid},
	)
	return err
}

func friendlyNestModel(sdmType string) string {
	switch strings.ToUpper(strings.TrimSpace(sdmType)) {
	case "SDM.DEVICES.TYPES.DOORBELL":
		return "Nest Doorbell"
	case "SDM.DEVICES.TYPES.CAMERA":
		return "Nest Camera"
	case "SDM.DEVICES.TYPES.DISPLAY":
		return "Nest Hub Max"
	default:
		if idx := strings.LastIndex(sdmType, "."); idx >= 0 && idx+1 < len(sdmType) {
			return "Nest " + sdmType[idx+1:]
		}
		return "Nest Camera"
	}
}

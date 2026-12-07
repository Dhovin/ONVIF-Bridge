package wyze

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	emailRegex = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	uuidRegex  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

const (
	DefaultAuthBaseURL   = "https://auth-prod.api.wyze.com"
	DefaultAPIBaseURL    = "https://api.wyzecam.com"
	DefaultWebRTCBaseURL = "https://webrtc.api.wyze.com"

	wyzeAppName       = "com.hualai.WyzeCam"
	wyzeAppVer        = "com.hualai.WyzeCam___2.50.0.437"
	wyzeAppVersion    = "2.50.0.437"
	wyzeKVSAppVersion = "3.1.0.6"
	wyzeKVSUserAgent  = "Wyze/3.1.0.6 (iPhone; iOS 17.1.1; Scale/3.00)"
	wyzePhoneID       = "bc151f39-787b-4871-be27-5a20fd0a1937"
	wyzeSC            = "9f275790cab94a72bd206c8876429f3c"
	wyzeSV            = "9d74946e652647e9b6c9d59326aef104"
	wyzePhoneSystem   = "1"
)

var (
	ErrTokenExpired    = errors.New("wyze access token expired or invalid")
	ErrKVSNotSupported = errors.New("wyze camera does not support WebRTC/KVS signaling")
)

// MFAChallengeError is returned by Login when Wyze requires a 2FA code.
type MFAChallengeError struct {
	Type           string
	VerificationID string
	Prompt         string
}

func (e *MFAChallengeError) Error() string {
	return fmt.Sprintf("wyze MFA required (%s): %s", e.Type, e.Prompt)
}

// LoginResult holds tokens returned from Wyze authentication.
type LoginResult struct {
	AccessToken  string
	RefreshToken string
	UserID       string
}

// Device represents a Wyze device parsed from get_object_list.
type Device struct {
	MAC             string
	Nickname        string
	ProductType     string
	ProductModel    string
	FirmwareVersion string
	IP              string
	P2PID           string
	ENR             string
	ConnState       int
	DTLS            bool
}

// Client handles Wyze cloud API authentication and device enumeration.
type Client struct {
	AuthBaseURL   string
	APIBaseURL    string
	WebRTCBaseURL string
	HTTPClient    *http.Client
}

// NewClient constructs a Wyze API client with default production endpoints.
func NewClient() *Client {
	return &Client{
		AuthBaseURL:   DefaultAuthBaseURL,
		APIBaseURL:    DefaultAPIBaseURL,
		WebRTCBaseURL: DefaultWebRTCBaseURL,
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// WithProxy returns a shallow copy of Client configured to route HTTP requests through rawProxyURL.
// Supports http://, https://, and socks5:// (including host:port shorthand). Empty string returns c unchanged.
func (c *Client) WithProxy(rawProxyURL string) (*Client, error) {
	raw := strings.TrimSpace(rawProxyURL)
	if raw == "" {
		return c, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", rawProxyURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "socks5h" {
		parsed.Scheme = "socks5"
		scheme = "socks5"
	}
	if scheme != "http" && scheme != "https" && scheme != "socks5" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http://, https://, or socks5://)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: missing host", rawProxyURL)
	}

	var baseTr *http.Transport
	if c.HTTPClient != nil {
		if t, ok := c.HTTPClient.Transport.(*http.Transport); ok && t != nil {
			baseTr = t.Clone()
		}
	}
	if baseTr == nil {
		if t, ok := http.DefaultTransport.(*http.Transport); ok {
			baseTr = t.Clone()
		} else {
			baseTr = &http.Transport{}
		}
	}
	baseTr.Proxy = http.ProxyURL(parsed)

	timeout := 20 * time.Second
	if c.HTTPClient != nil && c.HTTPClient.Timeout > 0 {
		timeout = c.HTTPClient.Timeout
	}

	cp := *c
	cp.HTTPClient = &http.Client{
		Transport: baseTr,
		Timeout:   timeout,
	}
	return &cp, nil
}

// TripleMD5 computes md5(md5(md5(password))) as required by Wyze auth.
// If password already starts with "md5:", the pre-hashed hex digest is returned.
func TripleMD5(password string) string {
	if strings.HasPrefix(password, "md5:") {
		return strings.TrimPrefix(password, "md5:")
	}
	h := password
	for i := 0; i < 3; i++ {
		sum := md5.Sum([]byte(h))
		h = hex.EncodeToString(sum[:])
	}
	return h
}

type loginRequest struct {
	Email            string `json:"email"`
	Password         string `json:"password"`
	MFAType          string `json:"mfa_type,omitempty"`
	VerificationID   string `json:"verification_id,omitempty"`
	VerificationCode string `json:"verification_code,omitempty"`
}

type loginResponse struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	UserID       string   `json:"user_id"`
	MFAOptions   []string `json:"mfa_options"`
	MFADetails   struct {
		TotpApps []struct {
			AppID string `json:"app_id"`
		} `json:"totp_apps"`
		Phone string `json:"phone"`
	} `json:"mfa_details"`
	SMSSessionID string `json:"sms_session_id"`
	EmailCodeID  string `json:"email_session_id"`
	ErrorCode    int    `json:"errorCode"`
	Description  string `json:"description"`
	Message      string `json:"msg"`
}

// StripWhitespace removes all whitespace characters (spaces, tabs, newlines) from s.
func StripWhitespace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// SanitizeAndValidateLoginInputs strips accidental whitespace and verifies Wyze credential formatting.
func SanitizeAndValidateLoginInputs(email, password, apiID, apiKey string) (string, string, string, string, error) {
	cleanEmail := StripWhitespace(email)
	cleanPassword := strings.TrimSpace(password)
	cleanAPIID := StripWhitespace(apiID)
	cleanAPIKey := StripWhitespace(apiKey)

	if cleanEmail == "" || !emailRegex.MatchString(cleanEmail) {
		return "", "", "", "", errors.New("wyze email address is invalid")
	}
	if cleanPassword == "" {
		return "", "", "", "", errors.New("wyze password is required")
	}
	if cleanAPIID == "" || cleanAPIKey == "" {
		return "", "", "", "", errors.New("wyze Key ID and API Key from developer-api-console.wyze.com are required")
	}
	if !uuidRegex.MatchString(cleanAPIID) {
		if uuidRegex.MatchString(cleanAPIKey) {
			return "", "", "", "", errors.New("Key ID and API Key appear to be swapped (Key ID must be the 36-character UUID)")
		}
		return "", "", "", "", fmt.Errorf("Key ID must be a 36-character UUID (got %d characters)", len(cleanAPIID))
	}
	if uuidRegex.MatchString(cleanAPIKey) {
		return "", "", "", "", errors.New("API Key looks like a UUID; paste the secret API Key from the Wyze Developer Console instead")
	}
	if len(cleanAPIKey) < 20 {
		return "", "", "", "", fmt.Errorf("API Key looks truncated (got %d characters; Wyze API Keys are typically 60 characters)", len(cleanAPIKey))
	}
	return cleanEmail, cleanPassword, cleanAPIID, cleanAPIKey, nil
}

// Login authenticates against Wyze using Email, Password, API ID, API Key, and optional MFA parameters.
func (c *Client) Login(ctx context.Context, email, password, apiID, apiKey, mfaType, verificationID, mfaCode string) (*LoginResult, error) {
	cleanEmail, cleanPassword, cleanAPIID, cleanAPIKey, err := SanitizeAndValidateLoginInputs(email, password, apiID, apiKey)
	if err != nil {
		return nil, err
	}

	payload := loginRequest{
		Email:    cleanEmail,
		Password: TripleMD5(cleanPassword),
	}
	if cleanMFA := StripWhitespace(mfaCode); cleanMFA != "" {
		if mfaType == "" {
			mfaType = "TotpVerificationCode"
		}
		payload.MFAType = mfaType
		payload.VerificationID = strings.TrimSpace(verificationID)
		payload.VerificationCode = cleanMFA
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	url := strings.TrimRight(c.AuthBaseURL, "/") + "/api/user/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Keyid", cleanAPIID)
	req.Header.Set("Apikey", cleanAPIKey)
	req.Header.Set("User-Agent", "onvif-bridge/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wyze login request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read wyze login response: %w", err)
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, formatRateLimitError("login", resp, respBytes)
	}

	var parsed loginResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("wyze login HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if len(parsed.MFAOptions) > 0 && parsed.AccessToken == "" {
		chosenType := parsed.MFAOptions[0]
		verID := ""
		prompt := "Enter the 2FA verification code from your authenticator app or SMS."
		for _, opt := range parsed.MFAOptions {
			if opt == "TotpVerificationCode" {
				chosenType = opt
				if len(parsed.MFADetails.TotpApps) > 0 {
					verID = parsed.MFADetails.TotpApps[0].AppID
				}
				prompt = "Enter your Wyze Authenticator (TOTP) 6-digit code."
				break
			}
			if opt == "PrimaryPhone" && verID == "" {
				chosenType = opt
				verID = parsed.SMSSessionID
				prompt = "Enter the SMS verification code sent to your phone."
			}
			if opt == "EmailVerificationCode" && verID == "" {
				chosenType = opt
				verID = parsed.EmailCodeID
				prompt = "Enter the verification code sent to your email."
			}
		}
		return nil, &MFAChallengeError{
			Type:           chosenType,
			VerificationID: verID,
			Prompt:         prompt,
		}
	}

	if resp.StatusCode >= 400 || parsed.AccessToken == "" {
		slog.Warn("wyze login rejected",
			"http_status", resp.StatusCode,
			"wyze_error_code", parsed.ErrorCode,
			"email_len", len(cleanEmail),
			"password_len", len(cleanPassword),
			"api_id_len", len(cleanAPIID),
			"api_key_len", len(cleanAPIKey),
		)
		msg := parsed.Description
		if msg == "" {
			msg = parsed.Message
		}
		if msg == "" {
			msg = strings.TrimSpace(string(respBytes))
		}
		if parsed.ErrorCode != 0 {
			return nil, fmt.Errorf("wyze login failed (HTTP %d, code %d): %s", resp.StatusCode, parsed.ErrorCode, msg)
		}
		return nil, fmt.Errorf("wyze login failed (HTTP %d): %s", resp.StatusCode, msg)
	}

	return &LoginResult{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		UserID:       parsed.UserID,
	}, nil
}

type getObjectListResponse struct {
	Code string `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		DeviceList []struct {
			MAC          string `json:"mac"`
			Nickname     string `json:"nickname"`
			ProductType  string `json:"product_type"`
			ProductModel string `json:"product_model"`
			FirmwareVer  string `json:"firmware_ver"`
			ENR          string `json:"enr"`
			ConnState    int    `json:"conn_state"`
			DeviceParams struct {
				IP    string `json:"ip"`
				P2PID string `json:"p2p_id"`
				DTLS  int    `json:"dtls_flag"`
			} `json:"device_params"`
		} `json:"device_list"`
	} `json:"data"`
}

// GetCameras queries get_object_list and returns all Wyze Camera devices.
func (c *Client) GetCameras(ctx context.Context, accessToken string) ([]Device, error) {
	if strings.TrimSpace(accessToken) == "" {
		return nil, ErrTokenExpired
	}

	payload := map[string]any{
		"access_token":      accessToken,
		"app_name":          wyzeAppName,
		"app_ver":           wyzeAppVer,
		"app_version":       wyzeAppVersion,
		"phone_id":          wyzePhoneID,
		"phone_system_type": wyzePhoneSystem,
		"sc":                wyzeSC,
		"sv":                wyzeSV,
		"ts":                time.Now().UnixMilli(),
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	url := strings.TrimRight(c.APIBaseURL, "/") + "/app/v2/home_page/get_object_list"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "onvif-bridge/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wyze get_object_list request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read wyze get_object_list response: %w", err)
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, formatRateLimitError("get_object_list", resp, respBytes)
	}

	var parsed getObjectListResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode wyze get_object_list (HTTP %d): %w", resp.StatusCode, err)
	}

	if parsed.Code == "2001" || parsed.Code == "1001" || resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrTokenExpired
	}
	if parsed.Code != "" && parsed.Code != "1" {
		return nil, fmt.Errorf("wyze get_object_list error %s: %s", parsed.Code, parsed.Msg)
	}

	var cams []Device
	for _, d := range parsed.Data.DeviceList {
		if !strings.EqualFold(d.ProductType, "Camera") {
			continue
		}
		dtls := true
		if d.DeviceParams.DTLS == 0 && strings.HasPrefix(d.ProductModel, "WYZEC1") {
			dtls = false
		}
		cams = append(cams, Device{
			MAC:             strings.ToUpper(strings.TrimSpace(d.MAC)),
			Nickname:        strings.TrimSpace(d.Nickname),
			ProductType:     d.ProductType,
			ProductModel:    d.ProductModel,
			FirmwareVersion: d.FirmwareVer,
			IP:              strings.TrimSpace(d.DeviceParams.IP),
			P2PID:           strings.TrimSpace(d.DeviceParams.P2PID),
			ENR:             strings.TrimSpace(d.ENR),
			ConnState:       d.ConnState,
			DTLS:            dtls,
		})
	}
	return cams, nil
}

// KVSSignalingResponse holds AWS KVS WebRTC signaling details formatted for go2rtc's #format=wyze.
type KVSSignalingResponse struct {
	Result       string           `json:"result"`
	Cam          string           `json:"cam,omitempty"`
	ClientID     string           `json:"ClientId"`
	SignalingURL string           `json:"signalingUrl"`
	Servers      []map[string]any `json:"servers"`
}

// GetKVSSignaling fetches AWS KVS WebRTC signaling credentials for a camera MAC from Wyze.
func (c *Client) GetKVSSignaling(ctx context.Context, accessToken, mac string) (*KVSSignalingResponse, error) {
	token := strings.TrimSpace(accessToken)
	if token == "" {
		return nil, ErrTokenExpired
	}
	cleanMAC := strings.ToUpper(strings.ReplaceAll(StripWhitespace(mac), ":", ""))
	if cleanMAC == "" {
		return nil, errors.New("wyze camera MAC address is required for KVS signaling")
	}

	baseURL := strings.TrimRight(c.WebRTCBaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultWebRTCBaseURL
	}
	endpoint := fmt.Sprintf("%s/signaling/device/%s?use_trickle=true", baseURL, url.PathEscape(cleanMAC))
	start := time.Now()
	slog.Debug("requesting wyze KVS signaling", "mac", cleanMAC, "endpoint", endpoint)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", wyzeKVSUserAgent)
	req.Header.Set("Appversion", wyzeKVSAppVersion)
	req.Header.Set("Env", "prod")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		slog.Warn("wyze KVS signaling transport error", "mac", cleanMAC, "elapsed_ms", time.Since(start).Milliseconds(), "error", err)
		return nil, fmt.Errorf("wyze KVS signaling request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		slog.Warn("wyze KVS signaling response read failed", "mac", cleanMAC, "http_status", resp.StatusCode, "error", err)
		return nil, fmt.Errorf("read wyze KVS signaling response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return nil, formatRateLimitError("kvs_signaling", resp, respBytes)
	case http.StatusUnauthorized:
		slog.Warn("wyze KVS signaling unauthorized; token expired", "mac", cleanMAC, "http_status", resp.StatusCode)
		return nil, ErrTokenExpired
	case http.StatusNotFound:
		slog.Warn("wyze camera does not support KVS WebRTC signaling", "mac", cleanMAC, "http_status", resp.StatusCode)
		return nil, ErrKVSNotSupported
	}

	var raw map[string]any
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		slog.Warn("wyze KVS signaling invalid JSON response", "mac", cleanMAC, "http_status", resp.StatusCode, "error", err)
		return nil, fmt.Errorf("decode wyze KVS signaling (HTTP %d): %w", resp.StatusCode, err)
	}

	codeStr := anyToCodeString(raw["code"])
	if codeStr == "" {
		codeStr = anyToCodeString(raw["errorCode"])
	}
	if codeStr == "2001" || codeStr == "1001" {
		slog.Warn("wyze KVS signaling returned expired token code", "mac", cleanMAC, "code", codeStr)
		return nil, ErrTokenExpired
	}
	if codeStr != "" && codeStr != "0" && codeStr != "1" {
		msg := anyToString(raw["msg"])
		if msg == "" {
			msg = anyToString(raw["description"])
		}
		if msg == "" {
			msg = codeStr
		}
		slog.Warn("wyze KVS signaling error code", "mac", cleanMAC, "http_status", resp.StatusCode, "code", codeStr, "msg", msg)
		return nil, fmt.Errorf("wyze KVS signaling error %s: %s", codeStr, msg)
	}
	if resp.StatusCode >= 400 {
		msg := anyToString(raw["msg"])
		if msg == "" {
			msg = anyToString(raw["description"])
		}
		if msg == "" {
			msg = strings.TrimSpace(string(respBytes))
		}
		slog.Warn("wyze KVS signaling HTTP error", "mac", cleanMAC, "http_status", resp.StatusCode, "msg", msg)
		return nil, fmt.Errorf("wyze KVS signaling HTTP %d: %s", resp.StatusCode, msg)
	}

	payload := raw
	if dataMap, ok := raw["data"].(map[string]any); ok && dataMap != nil {
		payload = dataMap
	}
	results, ok := payload["results"].(map[string]any)
	if !ok || results == nil {
		slog.Warn("wyze KVS signaling response missing results object", "mac", cleanMAC, "http_status", resp.StatusCode)
		return nil, errors.New("wyze KVS signaling response missing results object")
	}

	rawSigURL := anyToString(results["signalingUrl"])
	if rawSigURL == "" {
		slog.Warn("wyze KVS signaling response missing signalingUrl", "mac", cleanMAC, "http_status", resp.StatusCode)
		return nil, errors.New("wyze KVS signaling response missing signalingUrl")
	}
	// Preserve '+' in AWS SigV4 URLs by using url.PathUnescape rather than url.QueryUnescape.
	sigURL, unescErr := url.PathUnescape(rawSigURL)
	if unescErr != nil {
		sigURL = rawSigURL
	}

	var servers []map[string]any
	if rawServers, ok := results["servers"].([]any); ok {
		servers = make([]map[string]any, 0, len(rawServers))
		for _, item := range rawServers {
			srvMap, ok := item.(map[string]any)
			if !ok || srvMap == nil {
				continue
			}
			copied := make(map[string]any, len(srvMap))
			for k, v := range srvMap {
				copied[k] = v
			}
			if u, hasURL := copied["url"]; hasURL {
				copied["urls"] = u
				delete(copied, "url")
			}
			servers = append(servers, copied)
		}
	}

	sigHost := ""
	if su, uerr := url.Parse(sigURL); uerr == nil {
		sigHost = su.Host
	}
	slog.Info("wyze KVS signaling succeeded",
		"mac", cleanMAC,
		"signaling_host", sigHost,
		"ice_servers", len(servers),
		"elapsed_ms", time.Since(start).Milliseconds(),
	)

	return &KVSSignalingResponse{
		Result:       "ok",
		Cam:          cleanMAC,
		ClientID:     extractKVSClientID(sigURL),
		SignalingURL: sigURL,
		Servers:      servers,
	}, nil
}

func extractKVSClientID(sigURL string) string {
	if u, err := url.Parse(sigURL); err == nil {
		if cid := strings.TrimSpace(u.Query().Get("X-Amz-ClientId")); cid != "" {
			return cid
		}
	}
	return uuid.NewString()
}

func anyToString(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func anyToCodeString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case float64:
		if val == 0 {
			return ""
		}
		return fmt.Sprintf("%.0f", val)
	case int:
		if val == 0 {
			return ""
		}
		return fmt.Sprintf("%d", val)
	default:
		return ""
	}
}

// Refresh exchanges a Wyze refresh_token for a new access_token without hitting /api/user/login.
func (c *Client) Refresh(ctx context.Context, refreshToken, apiID, apiKey string) (*LoginResult, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return nil, ErrTokenExpired
	}
	bodyBytes, err := json.Marshal(map[string]string{
		"refresh_token": strings.TrimSpace(refreshToken),
	})
	if err != nil {
		return nil, err
	}

	url := strings.TrimRight(c.AuthBaseURL, "/") + "/api/user/refresh"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Keyid", strings.TrimSpace(apiID))
	req.Header.Set("Apikey", strings.TrimSpace(apiKey))
	req.Header.Set("User-Agent", "onvif-bridge/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wyze refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read wyze refresh response: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, formatRateLimitError("refresh", resp, respBytes)
	}

	var parsed loginResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("wyze refresh HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode >= 400 || parsed.AccessToken == "" {
		return nil, ErrTokenExpired
	}
	return &LoginResult{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		UserID:       parsed.UserID,
	}, nil
}

func formatRateLimitError(op string, resp *http.Response, body []byte) error {
	retryAfter := strings.TrimSpace(resp.Header.Get("Retry-After"))
	resetBy := strings.TrimSpace(resp.Header.Get("X-RateLimit-Reset-By"))
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 200 {
		snippet = snippet[:200]
	}

	slog.Warn("wyze API returned HTTP 429 Too Many Requests",
		"operation", op,
		"retry_after", retryAfter,
		"ratelimit_reset_by", resetBy,
		"body", snippet,
	)

	var hints []string
	if retryAfter != "" {
		hints = append(hints, "Retry-After: "+retryAfter)
	}
	if resetBy != "" {
		hints = append(hints, "Reset-By: "+resetBy)
	}
	detail := ""
	if len(hints) > 0 {
		detail = " (" + strings.Join(hints, ", ") + ")"
	}
	return fmt.Errorf("Wyze rate-limited this IP/account (HTTP 429%s). Wait 15–30 minutes before retrying, ensure no VPN/proxy or other Wyze bridges are hammering login, and verify Key ID vs API Key are not swapped (or provide an existing Access Token under Advanced)", detail)
}

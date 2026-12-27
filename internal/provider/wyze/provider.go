package wyze

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

type accountAuthState struct {
	mu               sync.Mutex
	accessToken      string
	refreshToken     string
	rateLimitedUntil time.Time
	lastRateLimitErr *RateLimitError
	lastLoginAt      time.Time
	lastVerifiedAt   time.Time
}

type cachedKVSSignaling struct {
	resp      *KVSSignalingResponse
	err       error
	expiresAt time.Time
}

// Provider implements provider.Provider for Wyze cameras.
type Provider struct {
	client       *Client
	localWebPort int

	nowFunc             func() time.Time
	loginCooldown       time.Duration
	sigCacheTTL         time.Duration
	sigErrCacheTTL      time.Duration
	tokenVerifyInterval time.Duration

	mu       sync.Mutex
	accounts map[string]*accountAuthState
	sigCache map[string]cachedKVSSignaling
}

// NewProvider returns a Wyze provider using the default Wyze API client and web port 8080.
func NewProvider() *Provider {
	return NewProviderWithPort(8080)
}

// NewProviderWithPort returns a Wyze provider configured with the local Web UI/API port for built-in KVS signaling.
func NewProviderWithPort(webPort int) *Provider {
	if webPort <= 0 {
		webPort = 8080
	}
	return &Provider{
		client:              NewClient(),
		localWebPort:        webPort,
		nowFunc:             time.Now,
		loginCooldown:       30 * time.Second,
		sigCacheTTL:         25 * time.Second,
		sigErrCacheTTL:      15 * time.Second,
		tokenVerifyInterval: 15 * time.Minute,
		accounts:            make(map[string]*accountAuthState),
		sigCache:            make(map[string]cachedKVSSignaling),
	}
}

// NewProviderWithClient returns a Wyze provider backed by a custom Client (useful for testing).
func NewProviderWithClient(c *Client) *Provider {
	return &Provider{
		client:              c,
		localWebPort:        8080,
		nowFunc:             time.Now,
		loginCooldown:       30 * time.Second,
		sigCacheTTL:         25 * time.Second,
		sigErrCacheTTL:      15 * time.Second,
		tokenVerifyInterval: 15 * time.Minute,
		accounts:            make(map[string]*accountAuthState),
		sigCache:            make(map[string]cachedKVSSignaling),
	}
}

func (p *Provider) now() time.Time {
	if p.nowFunc != nil {
		return p.nowFunc()
	}
	return time.Now()
}

func accountKey(creds map[string]string) string {
	if email := strings.ToLower(StripWhitespace(creds["email"])); email != "" {
		return email
	}
	if apiID := StripWhitespace(creds["api_id"]); apiID != "" {
		return apiID
	}
	return "default"
}

func (p *Provider) getAccountState(creds map[string]string) *accountAuthState {
	key := accountKey(creds)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.accounts == nil {
		p.accounts = make(map[string]*accountAuthState)
	}
	st, ok := p.accounts[key]
	if !ok {
		st = &accountAuthState{}
		p.accounts[key] = st
	}
	return st
}

// InvalidateSignalingCache clears cached KVS signaling results for mac (or all entries if mac is empty).
func (p *Provider) InvalidateSignalingCache(mac string) {
	cleanMAC := strings.ToUpper(strings.ReplaceAll(StripWhitespace(mac), ":", ""))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sigCache == nil {
		return
	}
	if cleanMAC == "" {
		clear(p.sigCache)
		return
	}
	suffix := ":" + cleanMAC
	for k := range p.sigCache {
		if k == cleanMAC || strings.HasSuffix(k, suffix) {
			delete(p.sigCache, k)
		}
	}
}

// SetLocalWebPort overrides the local HTTP port used for built-in KVS WebRTC signaling URLs.
func (p *Provider) SetLocalWebPort(port int) {
	if port > 0 {
		p.localWebPort = port
	}
}

// LocalWebPort returns the configured local HTTP port for built-in KVS WebRTC signaling URLs.
func (p *Provider) LocalWebPort() int {
	if p.localWebPort <= 0 {
		return 8080
	}
	return p.localWebPort
}

func (p *Provider) Type() string        { return "wyze" }
func (p *Provider) DisplayName() string { return "Wyze" }

func effectiveProxy(creds map[string]string) string {
	for _, v := range []string{
		creds["proxy_url"],
		os.Getenv("WYZE_PROXY_URL"),
		os.Getenv("wyze_proxy_url"),
	} {
		if p := StripWhitespace(v); p != "" {
			return p
		}
	}
	return ""
}

func effectiveBridgeURL(creds map[string]string) string {
	if b := StripWhitespace(creds["bridge_url"]); b != "" {
		return b
	}
	return StripWhitespace(os.Getenv("WYZE_BRIDGE_URL"))
}

func effectiveStreamMode(creds map[string]string) string {
	mode := strings.ToLower(StripWhitespace(creds["stream_mode"]))
	if mode == "" {
		mode = strings.ToLower(StripWhitespace(os.Getenv("WYZE_STREAM_MODE")))
	}
	if mode == "p2p" {
		return "p2p"
	}
	return "kvs"
}

// SupportsKVSWebRTC reports whether the Wyze camera model supports AWS KVS WebRTC signaling.
func SupportsKVSWebRTC(productModel string) bool {
	switch strings.ToUpper(strings.TrimSpace(productModel)) {
	case "WYZEC1", "HL_PANP", "WVOD1", "HL_WCO2", "AN_RSCW", "WYZEDB3", "HL_DB2", "GW_BE1", "AN_RDB1":
		return false
	default:
		return true
	}
}

// Is2KModel reports whether the Wyze camera model streams 2560x1440 video.
func Is2KModel(productModel string) bool {
	switch strings.ToUpper(strings.TrimSpace(productModel)) {
	case "HL_CAM4", "HL_CAM3P", "HL_PANP", "HL_DB2", "HL_CFL2":
		return true
	default:
		return false
	}
}

// Authenticate logs into the Wyze account and returns tokens or an MFA challenge.
// If creds["access_token"] is provided, it is used directly without calling /api/user/login.
func (p *Provider) Authenticate(ctx context.Context, creds map[string]string, mfaCode string) (map[string]string, *provider.AuthChallenge, error) {
	if tok := StripWhitespace(creds["access_token"]); tok != "" {
		return map[string]string{
			"access_token":  tok,
			"refresh_token": StripWhitespace(creds["refresh_token"]),
		}, nil, nil
	}

	// Persist sanitized credentials back into creds map so stored config stays clean.
	if creds != nil {
		if creds["email"] != "" {
			creds["email"] = StripWhitespace(creds["email"])
		}
		if creds["password"] != "" {
			creds["password"] = strings.TrimSpace(creds["password"])
		}
		if creds["api_id"] != "" {
			creds["api_id"] = StripWhitespace(creds["api_id"])
		}
		if creds["api_key"] != "" {
			creds["api_key"] = StripWhitespace(creds["api_key"])
		}
		if creds["proxy_url"] != "" {
			creds["proxy_url"] = StripWhitespace(creds["proxy_url"])
		}
		if creds["bridge_url"] != "" {
			creds["bridge_url"] = StripWhitespace(creds["bridge_url"])
		}
	}

	client, err := p.client.WithProxy(effectiveProxy(creds))
	if err != nil {
		return nil, nil, err
	}

	st := p.getAccountState(creds)
	now := p.now()
	st.mu.Lock()
	if now.Before(st.rateLimitedUntil) && st.lastRateLimitErr != nil {
		rl := st.lastRateLimitErr
		st.mu.Unlock()
		return nil, nil, rl
	}
	st.mu.Unlock()

	res, err := client.Login(
		ctx,
		creds["email"],
		creds["password"],
		creds["api_id"],
		creds["api_key"],
		creds["mfa_type"],
		creds["verification_id"],
		mfaCode,
	)
	if err != nil {
		var rlErr *RateLimitError
		if errors.As(err, &rlErr) {
			st.mu.Lock()
			st.rateLimitedUntil = rlErr.ResetAt
			st.lastRateLimitErr = rlErr
			st.mu.Unlock()
			return nil, nil, err
		}
		var mfaErr *MFAChallengeError
		if errors.As(err, &mfaErr) {
			return map[string]string{
					"mfa_type":        mfaErr.Type,
					"verification_id": mfaErr.VerificationID,
				}, &provider.AuthChallenge{
					Type:       mfaErr.Type,
					SessionID:  mfaErr.VerificationID,
					PromptText: mfaErr.Prompt,
				}, nil
		}
		return nil, nil, err
	}

	st.mu.Lock()
	st.accessToken = res.AccessToken
	st.refreshToken = res.RefreshToken
	st.lastLoginAt = p.now()
	st.lastVerifiedAt = p.now()
	st.rateLimitedUntil = time.Time{}
	st.lastRateLimitErr = nil
	st.mu.Unlock()

	return map[string]string{
		"access_token":  res.AccessToken,
		"refresh_token": res.RefreshToken,
		"user_id":       res.UserID,
	}, nil, nil
}

func (p *Provider) refreshOrReloginLocked(
	ctx context.Context,
	st *accountAuthState,
	client *Client,
	creds, tokens map[string]string,
	failedToken string,
) (bool, error) {
	now := p.now()
	if now.Before(st.rateLimitedUntil) && st.lastRateLimitErr != nil {
		return false, st.lastRateLimitErr
	}

	// Singleflight deduplication: reuse a freshly rotated token obtained by another goroutine.
	if st.accessToken != "" && st.accessToken != failedToken {
		tokens["access_token"] = st.accessToken
		if st.refreshToken != "" {
			tokens["refresh_token"] = st.refreshToken
		}
		return true, nil
	}

	ref := StripWhitespace(tokens["refresh_token"])
	if ref == "" {
		ref = st.refreshToken
	}
	if ref != "" {
		curAccess := StripWhitespace(tokens["access_token"])
		if curAccess == "" {
			curAccess = failedToken
		}
		refRes, refErr := client.Refresh(ctx, curAccess, ref)
		var rlErr *RateLimitError
		if errors.As(refErr, &rlErr) {
			st.rateLimitedUntil = rlErr.ResetAt
			st.lastRateLimitErr = rlErr
			return false, rlErr
		}
		if refErr == nil && refRes.AccessToken != "" {
			tokens["access_token"] = refRes.AccessToken
			st.accessToken = refRes.AccessToken
			if refRes.RefreshToken != "" {
				tokens["refresh_token"] = refRes.RefreshToken
				st.refreshToken = refRes.RefreshToken
			}
			st.lastVerifiedAt = p.now()
			st.rateLimitedUntil = time.Time{}
			st.lastRateLimitErr = nil
			return true, nil
		}
		if refErr != nil && !errors.Is(refErr, ErrTokenExpired) {
			slog.Warn("wyze token refresh failed", "account", accountKey(creds), "error", refErr)
		}
	}

	// Avoid looping on a static access_token when no password is stored.
	if StripWhitespace(creds["access_token"]) != "" && strings.TrimSpace(creds["password"]) == "" {
		return false, errors.New("wyze static access_token expired; update token or provide password + API key")
	}

	cooldown := p.loginCooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	if !st.lastLoginAt.IsZero() && now.Sub(st.lastLoginAt) < cooldown {
		rem := int((cooldown - now.Sub(st.lastLoginAt)).Seconds()) + 1
		return false, fmt.Errorf("wyze login cooldown active (%ds remaining) to prevent HTTP 429 rate limiting", rem)
	}

	st.lastLoginAt = now
	res, err := client.Login(
		ctx,
		creds["email"],
		creds["password"],
		creds["api_id"],
		creds["api_key"],
		creds["mfa_type"],
		creds["verification_id"],
		"",
	)
	if err != nil {
		var rlErr *RateLimitError
		if errors.As(err, &rlErr) {
			st.rateLimitedUntil = rlErr.ResetAt
			st.lastRateLimitErr = rlErr
			return false, rlErr
		}
		var mfaErr *MFAChallengeError
		if errors.As(err, &mfaErr) {
			return false, errors.New("wyze token expired and requires MFA re-verification")
		}
		return false, fmt.Errorf("wyze re-authentication failed: %w", err)
	}

	tokens["access_token"] = res.AccessToken
	if res.RefreshToken != "" {
		tokens["refresh_token"] = res.RefreshToken
	}
	if res.UserID != "" {
		tokens["user_id"] = res.UserID
	}
	st.accessToken = res.AccessToken
	st.refreshToken = res.RefreshToken
	st.lastVerifiedAt = p.now()
	st.rateLimitedUntil = time.Time{}
	st.lastRateLimitErr = nil
	return true, nil
}

// Discover fetches all Wyze cameras and maps them to go2rtc wyze:// P2P or native KVS WebRTC URIs.
func (p *Provider) Discover(ctx context.Context, creds map[string]string, tokens map[string]string) ([]provider.DiscoveredCamera, error) {
	client, err := p.client.WithProxy(effectiveProxy(creds))
	if err != nil {
		return nil, err
	}

	st := p.getAccountState(creds)
	st.mu.Lock()
	if p.now().Before(st.rateLimitedUntil) && st.lastRateLimitErr != nil {
		rl := st.lastRateLimitErr
		st.mu.Unlock()
		return nil, rl
	}
	if tokens["access_token"] == "" && st.accessToken != "" {
		tokens["access_token"] = st.accessToken
		if tokens["refresh_token"] == "" && st.refreshToken != "" {
			tokens["refresh_token"] = st.refreshToken
		}
	}
	failedToken := tokens["access_token"]
	st.mu.Unlock()

	devices, err := client.GetCameras(ctx, failedToken)
	var rlErr *RateLimitError
	if errors.As(err, &rlErr) {
		st.mu.Lock()
		st.rateLimitedUntil = rlErr.ResetAt
		st.lastRateLimitErr = rlErr
		st.mu.Unlock()
		return nil, rlErr
	}
	if errors.Is(err, ErrTokenExpired) {
		st.mu.Lock()
		_, authErr := p.refreshOrReloginLocked(ctx, st, client, creds, tokens, failedToken)
		st.mu.Unlock()
		if authErr != nil {
			return nil, authErr
		}
		devices, err = client.GetCameras(ctx, tokens["access_token"])
		if errors.As(err, &rlErr) {
			st.mu.Lock()
			st.rateLimitedUntil = rlErr.ResetAt
			st.lastRateLimitErr = rlErr
			st.mu.Unlock()
			return nil, rlErr
		}
	}
	if err != nil {
		return nil, err
	}

	st.mu.Lock()
	st.accessToken = tokens["access_token"]
	if tokens["refresh_token"] != "" {
		st.refreshToken = tokens["refresh_token"]
	}
	st.lastVerifiedAt = p.now()
	st.mu.Unlock()

	dtlsOverride := strings.ToLower(strings.TrimSpace(creds["dtls"]))
	bridgeURL := effectiveBridgeURL(creds)

	var bridgeCams map[string]BridgeCamera
	var bridgeHost string
	var bridgeBase string
	if bridgeURL != "" {
		bridgeBase = strings.TrimRight(strings.TrimSpace(bridgeURL), "/")
		if !strings.Contains(bridgeBase, "://") {
			bridgeBase = "http://" + bridgeBase
		}
		var bErr error
		bridgeCams, bridgeHost, bErr = FetchBridgeCameras(ctx, bridgeBase)
		if bErr != nil {
			// Fallback to hostname parsing + slugified nickname if wyze-bridge /api isn't ready yet.
			if u, perr := url.Parse(bridgeBase); perr == nil && u.Hostname() != "" {
				bridgeHost = u.Hostname()
			}
		}
	}

	out := make([]provider.DiscoveredCamera, 0, len(devices))
	for _, d := range devices {
		dtls := d.DTLS
		if dtlsOverride == "false" {
			dtls = false
		} else if dtlsOverride == "true" {
			dtls = true
		}

		name := d.Nickname
		if name == "" {
			name = "Wyze " + d.ProductModel
		}

		var mainURL, subURL, backend string
		width, height := 1920, 1080
		streamMode := effectiveStreamMode(creds)
		port := p.localWebPort
		if port <= 0 {
			port = 8080
		}

		if bridgeURL != "" && bridgeHost != "" {
			normMAC := strings.ToUpper(strings.ReplaceAll(d.MAC, ":", ""))
			uriSlug := SlugifyWyzeBridge(name)
			bc, hasBC := bridgeCams[normMAC]
			if hasBC && bc.NameURI != "" {
				uriSlug = bc.NameURI
			}
			if hasBC && bc.WebRTC {
				backend = "wyze-bridge-kvs"
				mainURL = fmt.Sprintf("webrtc:%s/signaling/%s?kvs#format=wyze", bridgeBase, uriSlug)
			} else {
				backend = "wyze-bridge-rtsp"
				mainURL = fmt.Sprintf("rtsp://%s:8554/%s", bridgeHost, uriSlug)
			}
			if hasBC && strings.TrimSpace(bc.RTSPSubURL) != "" {
				subURL = strings.TrimSpace(bc.RTSPSubURL)
			} else if hasBC && bc.Substream && !bc.WebRTC {
				subURL = fmt.Sprintf("rtsp://%s:8554/%s-sd", bridgeHost, uriSlug)
			} else {
				subURL = ""
			}
			if (hasBC && bc.Is2K) || Is2KModel(d.ProductModel) {
				width, height = 2560, 1440
			}
		} else if streamMode != "p2p" && SupportsKVSWebRTC(d.ProductModel) {
			backend = "native-kvs"
			mainURL = NativeKVSStreamURL(port, d.MAC)
			subURL = ""
			if Is2KModel(d.ProductModel) {
				width, height = 2560, 1440
			}
		} else {
			backend = "go2rtc-p2p"
			mainURL = buildWyzeStreamURL(d, dtls, "hd")
			subURL = buildWyzeStreamURL(d, dtls, "sd")
			if Is2KModel(d.ProductModel) {
				width, height = 2560, 1440
			}
		}

		out = append(out, provider.DiscoveredCamera{
			DeviceID:        d.MAC,
			Name:            name,
			Manufacturer:    "Wyze",
			Model:           d.ProductModel,
			FirmwareVersion: d.FirmwareVersion,
			HardwareMAC:     d.MAC,
			LocalIP:         d.IP,
			MainStreamURL:   mainURL,
			SubStreamURL:    subURL,
			Width:           width,
			Height:          height,
			Online:          d.ConnState == 1,
			Metadata: map[string]string{
				"local_ip":       d.IP,
				"p2p_id":         d.P2PID,
				"enr":            d.ENR,
				"dtls":           fmt.Sprintf("%t", dtls),
				"stream_backend": backend,
			},
		})
		p.InvalidateSignalingCache(d.MAC)
	}
	return out, nil
}

// NativeKVSStreamURL returns the built-in go2rtc WebRTC KVS signaling source URI for a Wyze camera MAC.
func NativeKVSStreamURL(webPort int, mac string) string {
	if webPort <= 0 {
		webPort = 8080
	}
	cleanMAC := strings.ToUpper(strings.ReplaceAll(StripWhitespace(mac), ":", ""))
	return fmt.Sprintf("webrtc:http://127.0.0.1:%d/api/wyze/signaling/%s?kvs#format=wyze", webPort, cleanMAC)
}

// MigrateLegacyCamera upgrades saved wyze:// local P2P cameras to built-in KVS WebRTC
// (unless the account opted into p2p mode or an external bridge_url) and keeps WEB_PORT synced.
func MigrateLegacyCamera(cam config.Camera, accountCreds map[string]string, webPort int) (config.Camera, bool) {
	if cam.Provider != "wyze" {
		return cam, false
	}
	if IsLocalRTSPEnabled(cam.Metadata) {
		return cam, false
	}
	if effectiveBridgeURL(accountCreds) != "" || effectiveStreamMode(accountCreds) == "p2p" || !SupportsKVSWebRTC(cam.Model) {
		return cam, false
	}

	rawMAC := strings.TrimSpace(cam.ProviderDeviceID)
	if rawMAC == "" {
		rawMAC = strings.TrimSpace(cam.SerialNumber)
	}
	cleanMAC := strings.ToUpper(strings.ReplaceAll(StripWhitespace(rawMAC), ":", ""))
	if cleanMAC == "" {
		return cam, false
	}

	wantURL := NativeKVSStreamURL(webPort, cleanMAC)
	if strings.HasPrefix(cam.MainStreamURL, "wyze://") {
		cam.MainStreamURL = wantURL
		cam.SubStreamURL = ""
		if Is2KModel(cam.Model) && (cam.Width < 2560 || cam.Height < 1440) {
			cam.Width = 2560
			cam.Height = 1440
		}
		meta := make(map[string]string, len(cam.Metadata)+1)
		for k, v := range cam.Metadata {
			meta[k] = v
		}
		meta["stream_backend"] = "native-kvs"
		cam.Metadata = meta
		return cam, true
	}

	if strings.HasPrefix(cam.MainStreamURL, "webrtc:http://127.0.0.1:") &&
		strings.Contains(cam.MainStreamURL, "/api/wyze/signaling/") &&
		cam.MainStreamURL != wantURL {
		cam.MainStreamURL = wantURL
		return cam, true
	}

	return cam, false
}

// BuildLocalP2PStreamURLs constructs go2rtc wyze:// HD and SD stream URLs from stored camera metadata.
func BuildLocalP2PStreamURLs(cam config.Camera) (mainURL, subURL string, ok bool) {
	ip := strings.TrimSpace(cam.Metadata["local_ip"])
	uid := strings.TrimSpace(cam.Metadata["p2p_id"])
	enr := strings.TrimSpace(cam.Metadata["enr"])
	mac := strings.ToUpper(strings.ReplaceAll(StripWhitespace(cam.ProviderDeviceID), ":", ""))
	if mac == "" {
		mac = strings.ToUpper(strings.ReplaceAll(StripWhitespace(cam.SerialNumber), ":", ""))
	}
	if ip == "" || uid == "" || enr == "" || mac == "" {
		return "", "", false
	}
	dtls := !strings.EqualFold(strings.TrimSpace(cam.Metadata["dtls"]), "false")
	d := Device{
		MAC:          mac,
		ProductModel: cam.Model,
		IP:           ip,
		P2PID:        uid,
		ENR:          enr,
		DTLS:         dtls,
	}
	return buildWyzeStreamURL(d, dtls, "hd"), buildWyzeStreamURL(d, dtls, "sd"), true
}

// GetKVSSignaling fetches AWS KVS WebRTC signaling data for mac with a short-lived cache,
// per-account auth mutex, HTTP 429 cooldown circuit breaker, real token refresh, and
// evicted-token recovery when signaling returns unexpected 404/5xx errors.
func (p *Provider) GetKVSSignaling(ctx context.Context, creds, tokens map[string]string, mac string) (*KVSSignalingResponse, bool, error) {
	client, err := p.client.WithProxy(effectiveProxy(creds))
	if err != nil {
		return nil, false, err
	}
	cleanMAC := strings.ToUpper(strings.ReplaceAll(StripWhitespace(mac), ":", ""))
	cacheKey := accountKey(creds) + ":" + cleanMAC

	st := p.getAccountState(creds)
	now := p.now()
	st.mu.Lock()
	if now.Before(st.rateLimitedUntil) && st.lastRateLimitErr != nil {
		rl := st.lastRateLimitErr
		st.mu.Unlock()
		return nil, false, rl
	}
	tokensUpdated := false
	if tokens["access_token"] == "" && st.accessToken != "" {
		tokens["access_token"] = st.accessToken
		if tokens["refresh_token"] == "" && st.refreshToken != "" {
			tokens["refresh_token"] = st.refreshToken
		}
		tokensUpdated = true
	}
	st.mu.Unlock()

	p.mu.Lock()
	if p.sigCache != nil {
		if cached, ok := p.sigCache[cacheKey]; ok && now.Before(cached.expiresAt) {
			p.mu.Unlock()
			return cached.resp, tokensUpdated, cached.err
		}
	}
	p.mu.Unlock()

	failedToken := tokens["access_token"]
	sig, err := client.GetKVSSignaling(ctx, failedToken, cleanMAC)
	var rlErr *RateLimitError
	if errors.As(err, &rlErr) {
		st.mu.Lock()
		st.rateLimitedUntil = rlErr.ResetAt
		st.lastRateLimitErr = rlErr
		st.mu.Unlock()
		return nil, tokensUpdated, rlErr
	}

	if errors.Is(err, ErrTokenExpired) {
		st.mu.Lock()
		refreshed, authErr := p.refreshOrReloginLocked(ctx, st, client, creds, tokens, failedToken)
		st.mu.Unlock()
		if refreshed {
			tokensUpdated = true
		}
		if authErr != nil {
			return nil, tokensUpdated, authErr
		}
		sig, err = client.GetKVSSignaling(ctx, tokens["access_token"], cleanMAC)
		if errors.As(err, &rlErr) {
			st.mu.Lock()
			st.rateLimitedUntil = rlErr.ResetAt
			st.lastRateLimitErr = rlErr
			st.mu.Unlock()
			return nil, tokensUpdated, rlErr
		}
	}

	// Evicted-token 404/5xx recovery: verify token health once per tokenVerifyInterval.
	verifyInterval := p.tokenVerifyInterval
	if verifyInterval <= 0 {
		verifyInterval = 15 * time.Minute
	}
	if err != nil && !errors.Is(err, ErrTokenExpired) {
		shouldRetry := false
		var recoverErr error
		st.mu.Lock()
		now = p.now()
		if !now.Before(st.rateLimitedUntil) && (st.lastVerifiedAt.IsZero() || now.Sub(st.lastVerifiedAt) >= verifyInterval) {
			st.lastVerifiedAt = now
			curTok := tokens["access_token"]
			_, checkErr := client.GetCameras(ctx, curTok)
			if errors.As(checkErr, &rlErr) {
				st.rateLimitedUntil = rlErr.ResetAt
				st.lastRateLimitErr = rlErr
				recoverErr = rlErr
			} else if errors.Is(checkErr, ErrTokenExpired) {
				refreshed, authErr := p.refreshOrReloginLocked(ctx, st, client, creds, tokens, curTok)
				if refreshed {
					tokensUpdated = true
					shouldRetry = true
				}
				if authErr != nil {
					recoverErr = authErr
				}
			}
		}
		st.mu.Unlock()

		if recoverErr != nil {
			return nil, tokensUpdated, recoverErr
		}
		if shouldRetry {
			sig, err = client.GetKVSSignaling(ctx, tokens["access_token"], cleanMAC)
			if errors.As(err, &rlErr) {
				st.mu.Lock()
				st.rateLimitedUntil = rlErr.ResetAt
				st.lastRateLimitErr = rlErr
				st.mu.Unlock()
				return nil, tokensUpdated, rlErr
			}
		}
	}

	now = p.now()
	if err == nil {
		st.mu.Lock()
		st.lastVerifiedAt = now
		st.mu.Unlock()
		ttl := p.sigCacheTTL
		if ttl <= 0 {
			ttl = 25 * time.Second
		}
		p.mu.Lock()
		if p.sigCache == nil {
			p.sigCache = make(map[string]cachedKVSSignaling)
		}
		p.sigCache[cacheKey] = cachedKVSSignaling{resp: sig, expiresAt: now.Add(ttl)}
		p.mu.Unlock()
		return sig, tokensUpdated, nil
	}

	if !errors.Is(err, ErrTokenExpired) {
		errTTL := p.sigErrCacheTTL
		if errTTL <= 0 {
			errTTL = 15 * time.Second
		}
		p.mu.Lock()
		if p.sigCache == nil {
			p.sigCache = make(map[string]cachedKVSSignaling)
		}
		p.sigCache[cacheKey] = cachedKVSSignaling{err: err, expiresAt: now.Add(errTTL)}
		p.mu.Unlock()
	}
	return nil, tokensUpdated, err
}

func buildWyzeStreamURL(d Device, dtls bool, subtype string) string {
	host := d.IP
	if host == "" {
		host = "0.0.0.0"
	}
	q := url.Values{}
	q.Set("uid", d.P2PID)
	if d.ENR != "" {
		q.Set("enr", d.ENR)
	}
	q.Set("mac", d.MAC)
	q.Set("model", d.ProductModel)
	q.Set("dtls", fmt.Sprintf("%t", dtls))
	if subtype != "" {
		q.Set("subtype", subtype)
	}
	return fmt.Sprintf("wyze://%s?%s", host, q.Encode())
}

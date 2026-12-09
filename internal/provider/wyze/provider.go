package wyze

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

// Provider implements provider.Provider for Wyze cameras.
type Provider struct {
	client       *Client
	localWebPort int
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
		client:       NewClient(),
		localWebPort: webPort,
	}
}

// NewProviderWithClient returns a Wyze provider backed by a custom Client (useful for testing).
func NewProviderWithClient(c *Client) *Provider {
	return &Provider{
		client:       c,
		localWebPort: 8080,
	}
}

// SetLocalWebPort overrides the local HTTP port used for built-in KVS WebRTC signaling URLs.
func (p *Provider) SetLocalWebPort(port int) {
	if port > 0 {
		p.localWebPort = port
	}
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

	return map[string]string{
		"access_token":  res.AccessToken,
		"refresh_token": res.RefreshToken,
		"user_id":       res.UserID,
	}, nil, nil
}

// Discover fetches all Wyze cameras and maps them to go2rtc wyze:// P2P stream URIs.
func (p *Provider) Discover(ctx context.Context, creds map[string]string, tokens map[string]string) ([]provider.DiscoveredCamera, error) {
	client, err := p.client.WithProxy(effectiveProxy(creds))
	if err != nil {
		return nil, err
	}

	accessToken := tokens["access_token"]
	devices, err := client.GetCameras(ctx, accessToken)
	if errors.Is(err, ErrTokenExpired) {
		if ref := strings.TrimSpace(tokens["refresh_token"]); ref != "" {
			if refRes, refErr := client.Refresh(ctx, ref, creds["api_id"], creds["api_key"]); refErr == nil && refRes.AccessToken != "" {
				tokens["access_token"] = refRes.AccessToken
				if refRes.RefreshToken != "" {
					tokens["refresh_token"] = refRes.RefreshToken
				}
				devices, err = client.GetCameras(ctx, tokens["access_token"])
			}
		}
	}
	if errors.Is(err, ErrTokenExpired) {
		// Attempt silent re-login if credentials are stored without interactive MFA blocking.
		newTokens, challenge, authErr := p.Authenticate(ctx, creds, "")
		if authErr != nil {
			return nil, fmt.Errorf("wyze re-authentication failed: %w", authErr)
		}
		if challenge != nil {
			return nil, fmt.Errorf("wyze token expired and requires MFA re-verification")
		}
		for k, v := range newTokens {
			tokens[k] = v
		}
		devices, err = client.GetCameras(ctx, tokens["access_token"])
	}
	if err != nil {
		return nil, err
	}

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
				"dtls":           fmt.Sprintf("%t", dtls),
				"stream_backend": backend,
			},
		})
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

// GetKVSSignaling fetches AWS KVS WebRTC signaling data for mac, automatically refreshing
// expired Wyze tokens via refresh_token or silent re-authentication when possible.
func (p *Provider) GetKVSSignaling(ctx context.Context, creds, tokens map[string]string, mac string) (*KVSSignalingResponse, bool, error) {
	client, err := p.client.WithProxy(effectiveProxy(creds))
	if err != nil {
		return nil, false, err
	}

	sig, err := client.GetKVSSignaling(ctx, tokens["access_token"], mac)
	tokensUpdated := false
	if errors.Is(err, ErrTokenExpired) {
		if ref := StripWhitespace(tokens["refresh_token"]); ref != "" {
			if refRes, refErr := client.Refresh(ctx, ref, StripWhitespace(creds["api_id"]), StripWhitespace(creds["api_key"])); refErr == nil && refRes.AccessToken != "" {
				tokens["access_token"] = refRes.AccessToken
				if refRes.RefreshToken != "" {
					tokens["refresh_token"] = refRes.RefreshToken
				}
				tokensUpdated = true
				sig, err = client.GetKVSSignaling(ctx, tokens["access_token"], mac)
			}
		}
	}
	if errors.Is(err, ErrTokenExpired) {
		newTokens, challenge, authErr := p.Authenticate(ctx, creds, "")
		if authErr != nil {
			return nil, tokensUpdated, fmt.Errorf("wyze re-authentication failed: %w", authErr)
		}
		if challenge != nil {
			return nil, tokensUpdated, fmt.Errorf("wyze token expired and requires MFA re-verification")
		}
		for k, v := range newTokens {
			tokens[k] = v
		}
		tokensUpdated = true
		sig, err = client.GetKVSSignaling(ctx, tokens["access_token"], mac)
	}
	if err != nil {
		return nil, tokensUpdated, err
	}
	return sig, tokensUpdated, nil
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

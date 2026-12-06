package wyze

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

// Provider implements provider.Provider for Wyze cameras.
type Provider struct {
	client *Client
}

// NewProvider returns a Wyze provider using the default Wyze API client.
func NewProvider() *Provider {
	return &Provider{client: NewClient()}
}

// NewProviderWithClient returns a Wyze provider backed by a custom Client (useful for testing).
func NewProviderWithClient(c *Client) *Provider {
	return &Provider{client: c}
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
			subURL = ""
			if (hasBC && bc.Is2K) || d.ProductModel == "HL_CAM4" {
				width, height = 2560, 1440
			}
		} else {
			backend = "go2rtc-p2p"
			mainURL = buildWyzeStreamURL(d, dtls, "hd")
			subURL = buildWyzeStreamURL(d, dtls, "sd")
			if d.ProductModel == "HL_CAM4" {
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

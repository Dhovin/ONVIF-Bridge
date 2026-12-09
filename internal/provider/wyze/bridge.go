package wyze

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var nonAlnumDash = regexp.MustCompile(`[^a-z0-9-]+`)

// BridgeCamera describes one camera returned by mrlt8/wyze-bridge /api.
type BridgeCamera struct {
	MAC          string `json:"mac"`
	NameURI      string `json:"name_uri"`
	Nickname     string `json:"nickname"`
	ProductModel string `json:"product_model"`
	FirmwareVer  string `json:"firmware_ver"`
	RTSPURL      string `json:"rtsp_url"`
	RTSPSubURL   string `json:"rtsp_sub_url"`
	Substream    bool   `json:"substream"`
	Enabled      bool   `json:"enabled"`
	Connected    bool   `json:"connected"`
	WebRTC       bool   `json:"webrtc"`
	Is2K         bool   `json:"is_2k"`
}

// FetchBridgeCameras queries <bridgeURL>/api and returns cameras keyed by normalized uppercase MAC (no colons).
func FetchBridgeCameras(ctx context.Context, bridgeURL string) (map[string]BridgeCamera, string, error) {
	base := strings.TrimRight(strings.TrimSpace(bridgeURL), "/")
	if base == "" {
		return nil, "", fmt.Errorf("empty bridge URL")
	}
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Hostname() == "" {
		return nil, "", fmt.Errorf("invalid wyze-bridge URL %q", bridgeURL)
	}
	bridgeHost := parsed.Hostname()

	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api", nil)
	if err != nil {
		return nil, bridgeHost, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, bridgeHost, fmt.Errorf("query wyze-bridge %s/api: %w", base, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, bridgeHost, err
	}
	if resp.StatusCode >= 400 {
		return nil, bridgeHost, fmt.Errorf("wyze-bridge %s/api returned HTTP %d", base, resp.StatusCode)
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawMap); err != nil {
		return nil, bridgeHost, fmt.Errorf("parse wyze-bridge /api JSON: %w", err)
	}

	// Support both {"cameras": {slug: {...}}} and top-level {slug: {...}} formats.
	if camRaw, ok := rawMap["cameras"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(camRaw, &nested); err == nil {
			rawMap = nested
		}
	}

	out := make(map[string]BridgeCamera, len(rawMap))
	for slug, raw := range rawMap {
		var cam BridgeCamera
		if err := json.Unmarshal(raw, &cam); err != nil {
			continue
		}
		if cam.MAC == "" && cam.NameURI == "" && cam.Nickname == "" {
			continue
		}
		if cam.NameURI == "" {
			cam.NameURI = slug
		}
		normMAC := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(cam.MAC), ":", ""))
		if normMAC != "" {
			out[normMAC] = cam
		}
	}
	return out, bridgeHost, nil
}

// SlugifyWyzeBridge mirrors docker-wyze-bridge's default camera URI slug format.
func SlugifyWyzeBridge(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.ReplaceAll(s, "_", "-")
	s = nonAlnumDash.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	return s
}

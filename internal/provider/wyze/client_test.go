package wyze

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

func TestTripleMD5(t *testing.T) {
	got := TripleMD5("secret123")
	if len(got) != 32 {
		t.Fatalf("expected 32-char hex digest, got %q", got)
	}
	if TripleMD5("md5:deadbeef") != "deadbeef" {
		t.Fatalf("expected md5: prefix passthrough")
	}
}

const (
	testUUID   = "11111111-2222-3333-4444-555555555555"
	testAPIKey = "abcdef1234567890abcdef1234567890abcdef1234567890"
)

func TestLoginAndDiscoverMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/login":
			if r.Header.Get("Keyid") != testUUID || r.Header.Get("Apikey") != testAPIKey {
				t.Fatalf("missing Keyid/Apikey headers: %v", r.Header)
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["password"] != TripleMD5("my-pass") {
				t.Fatalf("expected triple-md5 password, got %s", body["password"])
			}
			if body["verification_code"] == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"mfa_options": []string{"TotpVerificationCode"},
					"mfa_details": map[string]any{
						"totp_apps": []map[string]string{{"app_id": "totp-app-1"}},
					},
				})
				return
			}
			if body["verification_code"] != "654321" || body["verification_id"] != "totp-app-1" {
				t.Fatalf("unexpected MFA body: %+v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok-abc",
				"refresh_token": "ref-xyz",
				"user_id":       "usr-1",
			})

		case "/app/v2/home_page/get_object_list":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["access_token"] != "tok-abc" {
				t.Fatalf("expected access_token tok-abc, got %v", body["access_token"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"data": map[string]any{
					"device_list": []map[string]any{
						{
							"mac":           "2CAA8E998877",
							"nickname":      "Garage Cam",
							"product_type":  "Camera",
							"product_model": "HL_CAM4",
							"firmware_ver":  "4.52.9.100",
							"enr":           "ENRKEY123",
							"conn_state":    1,
							"device_params": map[string]any{
								"ip":        "192.168.1.77",
								"p2p_id":    "WYZEUID9988",
								"dtls_flag": 1,
							},
						},
						{
							"mac":           "2CAA8E000001",
							"nickname":      "Living Room Plug",
							"product_type":  "Plug",
							"product_model": "WLPP1",
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.AuthBaseURL = srv.URL
	client.APIBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	creds := map[string]string{
		"email":       "user@example.com",
		"password":    "my-pass",
		"api_id":      testUUID,
		"api_key":     testAPIKey,
		"stream_mode": "p2p",
	}

	// Step 1: Expect MFA challenge
	mfaState, challenge, err := prov.Authenticate(context.Background(), creds, "")
	if err != nil {
		t.Fatalf("Authenticate step 1 failed: %v", err)
	}
	if challenge == nil || challenge.Type != "TotpVerificationCode" {
		t.Fatalf("expected TOTP MFA challenge, got %+v", challenge)
	}

	// Step 2: Submit MFA code
	creds["mfa_type"] = mfaState["mfa_type"]
	creds["verification_id"] = mfaState["verification_id"]
	tokens, challenge2, err := prov.Authenticate(context.Background(), creds, "654321")
	if err != nil {
		t.Fatalf("Authenticate step 2 failed: %v", err)
	}
	if challenge2 != nil {
		t.Fatalf("expected no challenge after MFA code")
	}
	if tokens["access_token"] != "tok-abc" {
		t.Fatalf("unexpected access token: %+v", tokens)
	}

	// Step 3: Discover cameras (plug should be filtered out)
	cams, err := prov.Discover(context.Background(), creds, tokens)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(cams) != 1 {
		t.Fatalf("expected 1 camera, got %d", len(cams))
	}
	c := cams[0]
	if c.Name != "Garage Cam" || c.DeviceID != "2CAA8E998877" || !c.Online {
		t.Fatalf("unexpected camera metadata: %+v", c)
	}
	if !strings.HasPrefix(c.MainStreamURL, "wyze://192.168.1.77?") ||
		!strings.Contains(c.MainStreamURL, "uid=WYZEUID9988") ||
		!strings.Contains(c.MainStreamURL, "enr=ENRKEY123") ||
		!strings.Contains(c.MainStreamURL, "dtls=true") ||
		!strings.Contains(c.MainStreamURL, "subtype=hd") {
		t.Fatalf("unexpected MainStreamURL: %s", c.MainStreamURL)
	}
	if !strings.Contains(c.SubStreamURL, "subtype=sd") {
		t.Fatalf("expected subtype=sd in SubStreamURL: %s", c.SubStreamURL)
	}
}

func TestLoginRateLimit429AndAccessTokenBypass(t *testing.T) {
	loginCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/login" {
			loginCalled = true
			w.Header().Set("Retry-After", "900")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := NewClient()
	client.AuthBaseURL = srv.URL
	client.APIBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	_, _, err := prov.Authenticate(context.Background(), map[string]string{
		"email":    "user@example.com",
		"password": "secret",
		"api_id":   testUUID,
		"api_key":  testAPIKey,
	}, "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 429") || !strings.Contains(err.Error(), "Retry-After: 900") {
		t.Fatalf("expected formatted HTTP 429 error with Retry-After, got %v", err)
	}
	if !loginCalled {
		t.Fatalf("expected login endpoint to be called")
	}

	// Verify direct access_token bypasses /api/user/login completely.
	loginCalled = false
	toks, ch, err := prov.Authenticate(context.Background(), map[string]string{
		"email":        "user@example.com",
		"access_token": "direct-token-123",
	}, "")
	if err != nil || ch != nil || toks["access_token"] != "direct-token-123" {
		t.Fatalf("unexpected access_token bypass result: toks=%+v ch=%v err=%v", toks, ch, err)
	}
	if loginCalled {
		t.Fatalf("expected /api/user/login NOT to be called when access_token is supplied")
	}
}

func TestClientWithProxy(t *testing.T) {
	proxyHit := false
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"proxied-tok","refresh_token":"proxied-ref","user_id":"u1"}`))
	}))
	defer proxySrv.Close()

	base := NewClient()
	base.AuthBaseURL = "http://wyze-target.invalid"

	if _, err := base.WithProxy("ftp://127.0.0.1:21"); err == nil {
		t.Fatalf("expected error for unsupported proxy scheme")
	}

	proxied, err := base.WithProxy(proxySrv.URL)
	if err != nil {
		t.Fatalf("WithProxy failed: %v", err)
	}
	res, err := proxied.Login(context.Background(), "a@b.com", "pw", testUUID, testAPIKey, "", "", "")
	if err != nil {
		t.Fatalf("proxied Login failed: %v", err)
	}
	if !proxyHit || res.AccessToken != "proxied-tok" {
		t.Fatalf("expected request to hit proxy and return proxied-tok, hit=%v res=%+v", proxyHit, res)
	}
}

func TestBridgeModeDiscovery(t *testing.T) {
	wyzeAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/v2/home_page/get_object_list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"data": map[string]any{
					"device_list": []map[string]any{
						{
							"mac":           "80482C28CE69",
							"nickname":      "Back Yard Cam",
							"product_type":  "Camera",
							"product_model": "HL_CAM4",
							"firmware_ver":  "4.52.9.100",
							"enr":           "ENR123",
							"conn_state":    1,
							"device_params": map[string]any{"ip": "10.1.20.46", "p2p_id": "UID1", "dtls_flag": 1},
						},
						{
							"mac":           "2CAA8EE7B8C1",
							"nickname":      "Legacy Cam",
							"product_type":  "Camera",
							"product_model": "WYZEC1-JZ",
							"firmware_ver":  "4.9.9.100",
							"enr":           "ENR456",
							"conn_state":    1,
							"device_params": map[string]any{"ip": "10.1.20.47", "p2p_id": "UID2", "dtls_flag": 0},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer wyzeAPI.Close()

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cameras": map[string]any{
					"back-yard-cam": map[string]any{
						"mac":           "80482C28CE69",
						"name_uri":      "back-yard-cam",
						"nickname":      "Back Yard Cam",
						"product_model": "HL_CAM4",
						"enabled":       true,
						"webrtc":        true,
						"is_2k":         true,
					},
					"legacy-cam": map[string]any{
						"mac":           "2CAA8EE7B8C1",
						"name_uri":      "legacy-cam",
						"nickname":      "Legacy Cam",
						"product_model": "WYZEC1-JZ",
						"enabled":       true,
						"webrtc":        false,
						"is_2k":         false,
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer bridgeSrv.Close()

	client := NewClient()
	client.AuthBaseURL = wyzeAPI.URL
	client.APIBaseURL = wyzeAPI.URL
	prov := NewProviderWithClient(client)

	cams, err := prov.Discover(context.Background(), map[string]string{
		"bridge_url": bridgeSrv.URL,
	}, map[string]string{
		"access_token": "tok-1",
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(cams) != 2 {
		t.Fatalf("expected 2 cameras, got %d", len(cams))
	}
	wantKVS := "webrtc:" + bridgeSrv.URL + "/signaling/back-yard-cam?kvs#format=wyze"
	if cams[0].MainStreamURL != wantKVS || cams[0].SubStreamURL != "" || cams[0].Width != 2560 || cams[0].Height != 1440 {
		t.Fatalf("unexpected KVS bridge cam: %+v (want url=%s)", cams[0], wantKVS)
	}
	if cams[0].Metadata["stream_backend"] != "wyze-bridge-kvs" {
		t.Fatalf("expected wyze-bridge-kvs, got %q", cams[0].Metadata["stream_backend"])
	}
	if cams[1].MainStreamURL != "rtsp://127.0.0.1:8554/legacy-cam" || cams[1].Metadata["stream_backend"] != "wyze-bridge-rtsp" {
		t.Fatalf("unexpected RTSP bridge cam: %+v", cams[1])
	}
}

func TestSanitizeAndValidateLoginInputs(t *testing.T) {
	email, pw, id, key, err := SanitizeAndValidateLoginInputs(
		"  user@example.com\n ",
		"  myPassword123!  ",
		" 11111111-2222-3333-4444-555555555555 ",
		" abcdef1234567890abcdef1234567890\t\n",
	)
	if err != nil {
		t.Fatalf("expected valid sanitized inputs, got %v", err)
	}
	if email != "user@example.com" || pw != "myPassword123!" || id != testUUID || key != "abcdef1234567890abcdef1234567890" {
		t.Fatalf("unexpected sanitized outputs: %q %q %q %q", email, pw, id, key)
	}

	// Swapped Key ID and API Key
	if _, _, _, _, err := SanitizeAndValidateLoginInputs("user@example.com", "pw", testAPIKey, testUUID); err == nil || !strings.Contains(err.Error(), "swapped") {
		t.Fatalf("expected swapped error, got %v", err)
	}

	// Truncated Key ID
	if _, _, _, _, err := SanitizeAndValidateLoginInputs("user@example.com", "pw", "4281e5b8-61bd-438a-9704-d7ff00946", testAPIKey); err == nil || !strings.Contains(err.Error(), "36-character UUID") {
		t.Fatalf("expected UUID length error, got %v", err)
	}

	// Truncated API Key
	if _, _, _, _, err := SanitizeAndValidateLoginInputs("user@example.com", "pw", testUUID, "shortkey"); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated API Key error, got %v", err)
	}

	// Invalid email
	if _, _, _, _, err := SanitizeAndValidateLoginInputs("not-an-email", "pw", testUUID, testAPIKey); err == nil {
		t.Fatalf("expected invalid email error")
	}

	// Lowercase wyze_proxy_url env fallback
	t.Setenv("WYZE_PROXY_URL", "")
	t.Setenv("wyze_proxy_url", " http://192.168.10.51:8118 ")
	if got := effectiveProxy(map[string]string{}); got != "http://192.168.10.51:8118" {
		t.Fatalf("expected lowercase wyze_proxy_url fallback, got %q", got)
	}
}

func TestGetKVSSignaling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/signaling/device/80482C28CE69":
			if r.URL.RawQuery != "use_trickle=true" {
				t.Fatalf("expected use_trickle=true, got %q", r.URL.RawQuery)
			}
			if r.Header.Get("Authorization") != "Bearer valid-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Appversion") != wyzeKVSAppVersion || r.Header.Get("Env") != "prod" || !strings.Contains(r.Header.Get("User-Agent"), "Wyze/") {
				t.Fatalf("missing expected KVS headers: %+v", r.Header)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"results": map[string]any{
					// %2B must become '+' (not space) and %3A must become ':'
					"signalingUrl": "wss%3A//example.kinesisvideo.us-west-2.amazonaws.com%2F%3FX-Amz-Signature%3Dabc%2Bdef%3D",
					"servers": []map[string]any{
						{
							"url":        "turn:1.2.3.4:3478?transport=udp",
							"username":   "u1",
							"credential": "p1",
						},
					},
				},
			})
		case "/signaling/device/DEADBEEF0001":
			w.WriteHeader(http.StatusNotFound)
		case "/signaling/device/EXPIRED00001":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "2001", "msg": "token expired"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.WebRTCBaseURL = srv.URL

	sig, err := client.GetKVSSignaling(context.Background(), "valid-tok", "80:48:2c:28:ce:69")
	if err != nil {
		t.Fatalf("GetKVSSignaling failed: %v", err)
	}
	if sig.Result != "ok" || sig.ClientID == "" || sig.Cam != "80482C28CE69" {
		t.Fatalf("unexpected signaling envelope: %+v", sig)
	}
	wantURL := "wss://example.kinesisvideo.us-west-2.amazonaws.com/?X-Amz-Signature=abc+def="
	if sig.SignalingURL != wantURL {
		t.Fatalf("signalingUrl = %q, want %q", sig.SignalingURL, wantURL)
	}
	if len(sig.Servers) != 1 || sig.Servers[0]["urls"] != "turn:1.2.3.4:3478?transport=udp" {
		t.Fatalf("expected servers[0].urls rewrite, got %+v", sig.Servers)
	}
	if _, hasOldKey := sig.Servers[0]["url"]; hasOldKey {
		t.Fatalf("expected old 'url' key to be removed: %+v", sig.Servers[0])
	}

	if _, err := client.GetKVSSignaling(context.Background(), "bad-tok", "80482C28CE69"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired on 401, got %v", err)
	}
	if _, err := client.GetKVSSignaling(context.Background(), "valid-tok", "EXPIRED00001"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired on code 2001, got %v", err)
	}
	if _, err := client.GetKVSSignaling(context.Background(), "valid-tok", "DEADBEEF0001"); !errors.Is(err, ErrKVSNotSupported) {
		t.Fatalf("expected ErrKVSNotSupported on 404, got %v", err)
	}
}

func TestDiscoverNativeKVSAndP2PMode(t *testing.T) {
	wyzeAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/v2/home_page/get_object_list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"data": map[string]any{
					"device_list": []map[string]any{
						{
							"mac":           "80482C28CE69",
							"nickname":      "Back Yard Cam",
							"product_type":  "Camera",
							"product_model": "HL_CAM4",
							"firmware_ver":  "4.52.9.100",
							"enr":           "ENR1",
							"conn_state":    1,
							"device_params": map[string]any{"ip": "10.1.20.46", "p2p_id": "UID1", "dtls_flag": 1},
						},
						{
							"mac":           "2CAA8E112233",
							"nickname":      "Pet Cam",
							"product_type":  "Camera",
							"product_model": "WYZE_CAKP2JFUS",
							"firmware_ver":  "4.36.11.1",
							"enr":           "ENR2",
							"conn_state":    1,
							"device_params": map[string]any{"ip": "10.1.20.107", "p2p_id": "UID2", "dtls_flag": 1},
						},
						{
							"mac":           "2CAA8E999999",
							"nickname":      "Old V1",
							"product_type":  "Camera",
							"product_model": "WYZEC1",
							"firmware_ver":  "3.9.4",
							"enr":           "ENR3",
							"conn_state":    1,
							"device_params": map[string]any{"ip": "10.1.20.108", "p2p_id": "UID3", "dtls_flag": 0},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer wyzeAPI.Close()

	client := NewClient()
	client.AuthBaseURL = wyzeAPI.URL
	client.APIBaseURL = wyzeAPI.URL
	prov := NewProviderWithClient(client)
	prov.SetLocalWebPort(8100)

	// Default mode: native KVS WebRTC for supported models, P2P fallback for WYZEC1.
	cams, err := prov.Discover(context.Background(), map[string]string{}, map[string]string{"access_token": "tok-1"})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(cams) != 3 {
		t.Fatalf("expected 3 cameras, got %d", len(cams))
	}
	wantV4 := "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze"
	if cams[0].MainStreamURL != wantV4 || cams[0].SubStreamURL != "" || cams[0].Width != 2560 || cams[0].Height != 1440 || cams[0].Metadata["stream_backend"] != "native-kvs" {
		t.Fatalf("unexpected native-kvs v4 cam: %+v", cams[0])
	}
	wantV3 := "webrtc:http://127.0.0.1:8100/api/wyze/signaling/2CAA8E112233?kvs#format=wyze"
	if cams[1].MainStreamURL != wantV3 || cams[1].SubStreamURL != "" || cams[1].Width != 1920 || cams[1].Metadata["stream_backend"] != "native-kvs" {
		t.Fatalf("unexpected native-kvs v3 cam: %+v", cams[1])
	}
	if !strings.HasPrefix(cams[2].MainStreamURL, "wyze://") || cams[2].Metadata["stream_backend"] != "go2rtc-p2p" {
		t.Fatalf("expected WYZEC1 fallback to go2rtc-p2p, got %+v", cams[2])
	}

	// Explicit p2p mode switches all cameras to wyze://.
	camsP2P, err := prov.Discover(context.Background(), map[string]string{"stream_mode": "p2p"}, map[string]string{"access_token": "tok-1"})
	if err != nil {
		t.Fatalf("Discover p2p failed: %v", err)
	}
	if !strings.HasPrefix(camsP2P[0].MainStreamURL, "wyze://") || camsP2P[0].SubStreamURL == "" || camsP2P[0].Metadata["stream_backend"] != "go2rtc-p2p" {
		t.Fatalf("expected p2p mode for HL_CAM4, got %+v", camsP2P[0])
	}
}

func TestProviderGetKVSSignalingTokenRefresh(t *testing.T) {
	sigAttempt := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/signaling/device/80482C28CE69":
			sigAttempt++
			if r.Header.Get("Authorization") == "Bearer expired-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer fresh-tok" {
				t.Fatalf("unexpected Authorization header: %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"results": map[string]any{
					"signalingUrl": "wss://kvs.example.com/ok",
					"servers":      []any{},
				},
			})
		case "/api/user/refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-tok",
				"refresh_token": "fresh-ref",
				"user_id":       "u1",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.AuthBaseURL = srv.URL
	client.WebRTCBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	creds := map[string]string{"api_id": testUUID, "api_key": testAPIKey}
	tokens := map[string]string{"access_token": "expired-tok", "refresh_token": "old-ref"}

	sig, updated, err := prov.GetKVSSignaling(context.Background(), creds, tokens, "80482C28CE69")
	if err != nil {
		t.Fatalf("GetKVSSignaling refresh failed: %v", err)
	}
	if !updated || sigAttempt != 2 {
		t.Fatalf("expected token refresh retry (updated=%v attempts=%d)", updated, sigAttempt)
	}
	if tokens["access_token"] != "fresh-tok" || tokens["refresh_token"] != "fresh-ref" {
		t.Fatalf("expected updated tokens map, got %+v", tokens)
	}
	if sig.SignalingURL != "wss://kvs.example.com/ok" || sig.Result != "ok" {
		t.Fatalf("unexpected signaling response: %+v", sig)
	}
}

func TestMigrateLegacyCamera(t *testing.T) {
	legacy := config.Camera{
		ID:               "cam-1",
		Provider:         "wyze",
		ProviderDeviceID: "80:48:2C:28:CE:69",
		Name:             "Back Yard Cam",
		Model:            "HL_CAM4",
		MainStreamURL:    "wyze://10.1.20.46?uid=UID1&enr=ENR1&subtype=hd",
		SubStreamURL:     "wyze://10.1.20.46?uid=UID1&enr=ENR1&subtype=sd",
		Width:            1920,
		Height:           1080,
		DiscoveryHidden:  false,
	}

	// Default account migrates legacy wyze:// -> native KVS WebRTC on port 8100 + 2560x1440.
	migrated, changed := MigrateLegacyCamera(legacy, map[string]string{}, 8100)
	if !changed {
		t.Fatalf("expected legacy wyze:// camera to be migrated")
	}
	wantURL := "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze"
	if migrated.MainStreamURL != wantURL || migrated.SubStreamURL != "" || migrated.Width != 2560 || migrated.Height != 1440 {
		t.Fatalf("unexpected migrated camera: %+v", migrated)
	}
	if migrated.Metadata["stream_backend"] != "native-kvs" {
		t.Fatalf("expected native-kvs metadata, got %+v", migrated.Metadata)
	}

	// Explicit p2p mode or external bridge_url prevents auto-migration.
	if _, ch := MigrateLegacyCamera(legacy, map[string]string{"stream_mode": "p2p"}, 8100); ch {
		t.Fatalf("expected stream_mode=p2p to skip auto-migration")
	}
	if _, ch := MigrateLegacyCamera(legacy, map[string]string{"bridge_url": "http://wyze-bridge:5000"}, 8100); ch {
		t.Fatalf("expected bridge_url to skip auto-migration")
	}

	// Legacy WYZEC1 without WebRTC stays on P2P.
	v1 := legacy
	v1.Model = "WYZEC1"
	if _, ch := MigrateLegacyCamera(v1, map[string]string{}, 8100); ch {
		t.Fatalf("expected WYZEC1 to remain on wyze:// P2P")
	}

	// Existing native KVS camera updates its port when WEB_PORT changes.
	migrated2, changed2 := MigrateLegacyCamera(migrated, map[string]string{}, 8080)
	if !changed2 || migrated2.MainStreamURL != "webrtc:http://127.0.0.1:8080/api/wyze/signaling/80482C28CE69?kvs#format=wyze" {
		t.Fatalf("expected native-kvs port update, changed=%v cam=%+v", changed2, migrated2)
	}
}

func TestKVSSignalingClientIDExtractionAndFallback(t *testing.T) {
	mode := "with_query_client_id"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sigURL := "wss://v-abc.kinesisvideo.us-west-2.amazonaws.com/?X-Amz-ClientId=session-uuid-123_userid_abc&X-Amz-Expires=43200"
		if mode == "without_query_client_id" {
			sigURL = "wss://v-abc.kinesisvideo.us-west-2.amazonaws.com/?X-Amz-Expires=43200"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": "1",
			"results": map[string]any{
				"signalingUrl": sigURL,
				"servers":      []any{},
			},
		})
	}))
	defer srv.Close()

	client := NewClient()
	client.WebRTCBaseURL = srv.URL

	sig1, err := client.GetKVSSignaling(context.Background(), "tok", "80482C28CE69")
	if err != nil {
		t.Fatalf("GetKVSSignaling with X-Amz-ClientId failed: %v", err)
	}
	if sig1.ClientID != "session-uuid-123_userid_abc" {
		t.Fatalf("expected extracted X-Amz-ClientId, got %q", sig1.ClientID)
	}

	mode = "without_query_client_id"
	sig2, err := client.GetKVSSignaling(context.Background(), "tok", "80482C28CE69")
	if err != nil {
		t.Fatalf("GetKVSSignaling fallback 1 failed: %v", err)
	}
	sig3, err := client.GetKVSSignaling(context.Background(), "tok", "80482C28CE69")
	if err != nil {
		t.Fatalf("GetKVSSignaling fallback 2 failed: %v", err)
	}
	if sig2.ClientID == "" || sig2.ClientID == wyzePhoneID || sig2.ClientID == sig3.ClientID {
		t.Fatalf("expected unique non-static fallback UUID ClientIds, got %q and %q", sig2.ClientID, sig3.ClientID)
	}
}

package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

func TestHandleWyzeSignaling(t *testing.T) {
	mockWyze := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/signaling/device/80482C28CE69":
			if r.Header.Get("Authorization") == "Bearer expired-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"results": map[string]any{
					"signalingUrl": "wss%3A//kvs.example.com/stream%2Bsig",
					"servers": []map[string]any{
						{"url": "stun:stun.l.google.com:19302"},
					},
				},
			})
		case "/app/user/refresh_token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"data": map[string]any{
					"access_token":  "refreshed-tok",
					"refresh_token": "refreshed-ref",
					"user_id":       "u1",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockWyze.Close()

	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:          dataDir,
		WebPort:          8100,
		Go2RTCAPIPort:    1984,
		Go2RTCRTSPPort:   8554,
		NetworkMode:      config.NetworkModePorts,
		BaseONVIFPort:    8001,
		DefaultONVIFUser: "onvif",
		DefaultONVIFPass: "onvif1234",
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}

	_, err = st.UpsertAccount(config.Account{
		ID:       "acc-wyze-1",
		Provider: "wyze",
		Name:     "Home Wyze",
		Credentials: map[string]string{
			"email":   "user@example.com",
			"api_id":  "11111111-2222-3333-4444-555555555555",
			"api_key": "abcdef1234567890abcdef1234567890",
		},
		Tokens: map[string]string{
			"access_token":  "expired-tok",
			"refresh_token": "old-ref",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.AddCamera(config.Camera{
		AccountID:        "acc-wyze-1",
		Provider:         "wyze",
		ProviderDeviceID: "80482C28CE69",
		SerialNumber:     "80482C28CE69",
		Name:             "Back Yard Cam",
		MainStreamURL:    "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
	})
	if err != nil {
		t.Fatal(err)
	}

	client := wyze.NewClient()
	client.APIBaseURL = mockWyze.URL
	client.WebRTCBaseURL = mockWyze.URL
	prov := wyze.NewProviderWithClient(client)
	prov.SetLocalWebPort(8100)

	reg := provider.NewRegistry()
	reg.Register(prov)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	g2r := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2r, nm, logger)

	srv := NewServer(st, g2r, reg, om, logger)

	req := httptest.NewRequest(http.MethodGet, "/api/wyze/signaling/80:48:2C:28:CE:69?kvs", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var body wyze.KVSSignalingResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Result != "ok" || body.ClientID == "" || body.SignalingURL != "wss://kvs.example.com/stream+sig" {
		t.Fatalf("unexpected signaling response: %+v", body)
	}
	if len(body.Servers) != 1 || body.Servers[0]["urls"] != "stun:stun.l.google.com:19302" {
		t.Fatalf("expected rewritten ICE server urls, got %+v", body.Servers)
	}

	// Verify refreshed token was persisted back into the store.
	updatedAcc, err := st.GetAccount("acc-wyze-1")
	if err != nil {
		t.Fatal(err)
	}
	if updatedAcc.Tokens["access_token"] != "refreshed-tok" {
		t.Fatalf("expected persisted refreshed access_token, got %+v", updatedAcc.Tokens)
	}
}

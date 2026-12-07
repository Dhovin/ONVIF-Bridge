package web

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/logging"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

func TestDiagnosticsLogsDebugModeAndProbeRedaction(t *testing.T) {
	mockGo2RTC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			w.WriteHeader(http.StatusOK)
		case "/api/streams":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"back_yard_cam_main": map[string]any{
					"producers": []map[string]any{
						{
							"id":         1,
							"format_name": "webrtc",
							"protocol":   "webrtc",
							"url":        "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
							"medias":     []string{"video, recvonly, H264"},
							"bytes_recv": 1024,
						},
					},
					"consumers": []map[string]any{
						{"format_name": "rtsp", "protocol": "rtsp+tcp", "remote_addr": "192.168.10.1:50000"},
					},
				},
			})
		case "/api/frame.jpeg":
			_, _ = w.Write([]byte("JPEG_FRAME_BYTES"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGo2RTC.Close()

	mockWyze := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/signaling/device/80482C28CE69" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"results": map[string]any{
					"signalingUrl": "wss://kvs.example.com/?X-Amz-Signature=SUPER_SECRET_SIG",
					"servers":      []map[string]any{{"url": "stun:stun.l.google.com:19302"}},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockWyze.Close()

	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:          dataDir,
		WebPort:          8100,
		Go2RTCURL:        mockGo2RTC.URL,
		Go2RTCAPIPort:    1984,
		Go2RTCRTSPPort:   8554,
		NetworkMode:      config.NetworkModePorts,
		BaseONVIFPort:    8001,
		DefaultONVIFUser: "onvif",
		DefaultONVIFPass: "SECRET_ONVIF_PASS",
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}

	_, err = st.UpsertAccount(config.Account{
		ID:       "acc-wyze",
		Provider: "wyze",
		Name:     "Wyze Home",
		Credentials: map[string]string{
			"email":    "user@example.com",
			"password": "SECRET_WYZE_PASSWORD",
			"api_id":   "11111111-2222-3333-4444-555555555555",
			"api_key":  "SECRET_WYZE_API_KEY_1234567890",
		},
		Tokens: map[string]string{
			"access_token":  "SECRET_WYZE_ACCESS_TOKEN",
			"refresh_token": "SECRET_WYZE_REFRESH_TOKEN",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cam, err := st.AddCamera(config.Camera{
		AccountID:        "acc-wyze",
		Provider:         "wyze",
		ProviderDeviceID: "80482C28CE69",
		Name:             "Back Yard Cam",
		Model:            "HL_CAM4",
		MainStreamURL:    "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		Enabled:          true,
		Metadata:         map[string]string{"stream_backend": "native-kvs"},
	})
	if err != nil {
		t.Fatal(err)
	}

	wyzeClient := wyze.NewClient()
	wyzeClient.WebRTCBaseURL = mockWyze.URL
	wyzeProv := wyze.NewProviderWithClient(wyzeClient)
	wyzeProv.SetLocalWebPort(8100)

	reg := provider.NewRegistry()
	reg.Register(wyzeProv)

	logMgr := logging.NewManager(false, 100)
	logger := slog.New(slog.NewTextHandler(logMgr.SlogWriter(&bytes.Buffer{}), &slog.HandlerOptions{Level: logMgr.Level}))

	g2r := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2r, nm, logger)
	srv := NewServer(st, g2r, reg, om, logger)
	srv.SetLogManager(logMgr)

	// 1. Toggle debug_mode via PUT /api/settings
	setReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"debug_mode":true}`))
	setRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setRec, setReq)
	if setRec.Code != http.StatusOK || !logMgr.IsDebug() {
		t.Fatalf("expected 200 and debug mode enabled, code=%d debug=%v", setRec.Code, logMgr.IsDebug())
	}

	// 2. GET /api/diagnostics returns live stream stats + zero leaked secrets
	diagReq := httptest.NewRequest(http.MethodGet, "/api/diagnostics?lines=50", nil)
	diagRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/diagnostics, got %d: %s", diagRec.Code, diagRec.Body.String())
	}
	diagBody := diagRec.Body.String()
	for _, secret := range []string{"SECRET_ONVIF_PASS", "SECRET_WYZE_PASSWORD", "SECRET_WYZE_API_KEY_1234567890", "SECRET_WYZE_ACCESS_TOKEN", "SECRET_WYZE_REFRESH_TOKEN"} {
		if strings.Contains(diagBody, secret) {
			t.Fatalf("secret %q leaked in /api/diagnostics response!", secret)
		}
	}
	if !strings.Contains(diagBody, `"main_producers":1`) || !strings.Contains(diagBody, `"debug_mode":true`) {
		t.Fatalf("expected live producer count and debug_mode=true in diagnostics: %s", diagBody)
	}

	// 3. POST /api/cameras/{id}/probe-stream tests signaling + snapshot cleanly without leaking secrets
	probeReq := httptest.NewRequest(http.MethodPost, "/api/cameras/"+cam.ID+"/probe-stream", nil)
	probeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from probe-stream, got %d: %s", probeRec.Code, probeRec.Body.String())
	}
	probeBody := probeRec.Body.String()
	if strings.Contains(probeBody, "SUPER_SECRET_SIG") {
		t.Fatalf("AWS signature leaked in probe-stream response!")
	}
	if !strings.Contains(probeBody, `"signaling_ok":true`) || !strings.Contains(probeBody, `"snapshot_ok":true`) {
		t.Fatalf("expected signaling_ok and snapshot_ok in probe-stream: %s", probeBody)
	}

	// 4. GET /api/logs?format=text returns plain text logs
	logsReq := httptest.NewRequest(http.MethodGet, "/api/logs?format=text", nil)
	logsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logsRec, logsReq)
	if logsRec.Code != http.StatusOK || !strings.Contains(logsRec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected /api/logs?format=text response: code=%d ct=%q", logsRec.Code, logsRec.Header().Get("Content-Type"))
	}
}

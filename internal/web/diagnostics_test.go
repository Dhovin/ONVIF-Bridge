package web

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/logging"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/nest"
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

func TestNestDiagnosticsProbeKeepAliveAndSurgicalReconnect(t *testing.T) {
	var mu sync.Mutex
	var streamOps []string

	mockGo2RTC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			w.WriteHeader(http.StatusOK)
		case "/api/streams":
			switch r.Method {
			case http.MethodDelete:
				mu.Lock()
				streamOps = append(streamOps, "DELETE:"+r.URL.Query().Get("src"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			case http.MethodPut:
				mu.Lock()
				streamOps = append(streamOps, "PUT:"+r.URL.Query().Get("name"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"front_doorbell_main_raw": map[string]any{
						"producers": []map[string]any{
							{"id": 1, "format_name": "nest/webrtc", "bytes_recv": 20480},
						},
						"consumers": []map[string]any{
							{"format_name": "rtsp", "remote_addr": "127.0.0.1:41000"},
						},
					},
					"front_doorbell_main": map[string]any{
						"producers": []map[string]any{
							{"id": 2, "format_name": "rtsp", "bytes_recv": 10240},
						},
						"consumers": []map[string]any{
							{"format_name": "mp4", "remote_addr": "127.0.0.1:50001"},
							{"format_name": "rtsp", "remote_addr": "192.168.10.1:50002"},
						},
					},
				})
			}
		case "/api/frame.jpeg":
			_, _ = w.Write([]byte("JPEG_NEST_BYTES"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGo2RTC.Close()

	const projectID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v4/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.SECRET_NEST_ACCESS",
				"expires_in":   3600,
			})
		case "/v1/enterprises/" + projectID + "/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + projectID + "/devices/AVPHwEuDoorbell1",
						"type": "sdm.devices.types.DOORBELL",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Front Doorbell"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"maxVideoResolution": map[string]any{"width": 1600, "height": 1200},
								"supportedProtocols": []string{"WEB_RTC"},
							},
							"sdm.devices.traits.Connectivity": map[string]any{"status": "ONLINE"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGoogle.Close()

	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:        dataDir,
		Go2RTCURL:      mockGo2RTC.URL,
		Go2RTCAPIPort:  1984,
		Go2RTCRTSPPort: 8554,
		NetworkMode:    config.NetworkModePorts,
		BaseONVIFPort:  8001,
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.UpsertAccount(config.Account{
		ID:       "acc-nest",
		Provider: "nest",
		Name:     "Google Home",
		Credentials: map[string]string{
			"project_id":    projectID,
			"client_id":     "cid-nest",
			"client_secret": "SECRET_NEST_CLIENT_SECRET",
			"refresh_token": "1//SECRET_NEST_REFRESH",
		},
		Tokens: map[string]string{
			"access_token":  "ya29.old",
			"refresh_token": "1//SECRET_NEST_REFRESH",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cam, err := st.AddCamera(config.Camera{
		AccountID:        "acc-nest",
		Provider:         "nest",
		ProviderDeviceID: "AVPHwEuDoorbell1",
		Name:             "Front Doorbell",
		Slug:             "front_doorbell",
		Model:            "Nest Doorbell",
		CodecMode:        config.CodecTranscodeH264,
		MainStreamURL:    "nest:?client_id=cid-nest&client_secret=SECRET_NEST_CLIENT_SECRET&project_id=" + projectID + "&refresh_token=1//SECRET_NEST_REFRESH&device_id=AVPHwEuDoorbell1",
		Enabled:          true,
		KeepAlive:        true,
		Metadata:         map[string]string{"stream_backend": "go2rtc-nest"},
	})
	if err != nil {
		t.Fatal(err)
	}

	nestClient := nest.NewClient()
	nestClient.OAuthTokenURL = mockGoogle.URL + "/oauth2/v4/token"
	nestClient.SDMBaseURL = mockGoogle.URL
	reg := provider.NewRegistry()
	reg.Register(nest.NewProviderWithClient(nestClient))

	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g2r := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2r, nm, logger)
	srv := NewServer(st, g2r, reg, om, logger)

	// 1. Diagnostics reports keep_alive_enabled and separates external vs loopback main consumers.
	diagReq := httptest.NewRequest(http.MethodGet, "/api/diagnostics?lines=20", nil)
	diagRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(diagRec, diagReq)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("diagnostics failed: %d %s", diagRec.Code, diagRec.Body.String())
	}
	diagBody := diagRec.Body.String()
	for _, secret := range []string{"SECRET_NEST_CLIENT_SECRET", "SECRET_NEST_REFRESH", "ya29.SECRET_NEST_ACCESS"} {
		if strings.Contains(diagBody, secret) {
			t.Fatalf("secret %q leaked in diagnostics: %s", secret, diagBody)
		}
	}
	if !strings.Contains(diagBody, `"keep_alive_enabled":true`) || !strings.Contains(diagBody, `"external_main_consumers":1`) {
		t.Fatalf("expected keep_alive_enabled=true and external_main_consumers=1 in diagnostics: %s", diagBody)
	}

	// 2. Probe stream includes live Nest OAuth + SDM probe without leaking secrets.
	probeReq := httptest.NewRequest(http.MethodPost, "/api/cameras/"+cam.ID+"/probe-stream", nil)
	probeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK {
		t.Fatalf("probe-stream failed: %d %s", probeRec.Code, probeRec.Body.String())
	}
	probeBody := probeRec.Body.String()
	for _, secret := range []string{"SECRET_NEST_CLIENT_SECRET", "SECRET_NEST_REFRESH", "ya29.SECRET_NEST_ACCESS"} {
		if strings.Contains(probeBody, secret) {
			t.Fatalf("secret %q leaked in probe-stream: %s", secret, probeBody)
		}
	}
	if !strings.Contains(probeBody, `"oauth_ok":true`) || !strings.Contains(probeBody, `"sdm_ok":true`) || !strings.Contains(probeBody, `"online":true`) {
		t.Fatalf("expected oauth_ok, sdm_ok, online in probe-stream: %s", probeBody)
	}

	// 3. Reconnect performs surgical DELETE + PUT on front_doorbell_main_raw.
	recReq := httptest.NewRequest(http.MethodPost, "/api/cameras/"+cam.ID+"/reconnect", nil)
	recRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRec, recReq)
	if recRec.Code != http.StatusOK || !strings.Contains(recRec.Body.String(), `"status":"stream_reset"`) {
		t.Fatalf("expected surgical stream_reset response, got %d %s", recRec.Code, recRec.Body.String())
	}
	mu.Lock()
	gotOps := append([]string(nil), streamOps...)
	mu.Unlock()
	if len(gotOps) != 2 || gotOps[0] != "DELETE:front_doorbell_main_raw" || gotOps[1] != "PUT:front_doorbell_main_raw" {
		t.Fatalf("unexpected surgical reset ops: %+v", gotOps)
	}

	// 4. PUT /api/cameras/{id} toggles keep_alive cleanly.
	updReq := httptest.NewRequest(http.MethodPut, "/api/cameras/"+cam.ID, strings.NewReader(`{"keep_alive":false}`))
	updRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update camera failed: %d %s", updRec.Code, updRec.Body.String())
	}
	updatedCam, err := st.GetCamera(cam.ID)
	if err != nil || updatedCam.KeepAlive {
		t.Fatalf("expected keep_alive toggled to false, got %+v err=%v", updatedCam, err)
	}
}

func TestUpdateCameraDimensionsRecomputesSubDimensions(t *testing.T) {
	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:        dataDir,
		Go2RTCAPIPort:  1984,
		Go2RTCRTSPPort: 8554,
		NetworkMode:    config.NetworkModePorts,
		BaseONVIFPort:  8001,
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}
	cam, err := st.AddCamera(config.Camera{
		Name:          "Front Door doorbell",
		Slug:          "front_door_doorbell",
		Provider:      "nest",
		MainStreamURL: "nest:?device_id=db1",
		Width:         1920,
		Height:        1080,
		SubWidth:      640,
		SubHeight:     360,
		Enabled:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g2r := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2r, nm, logger)
	srv := NewServer(st, g2r, provider.NewRegistry(), om, logger)

	req := httptest.NewRequest(http.MethodPut, "/api/cameras/"+cam.ID, strings.NewReader(`{"width":1080,"height":1080}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/cameras failed: %d %s", rec.Code, rec.Body.String())
	}

	updated, err := st.GetCamera(cam.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Width != 1080 || updated.Height != 1080 || updated.SubWidth != 360 || updated.SubHeight != 360 {
		t.Fatalf("expected 1080x1080 main and 360x360 sub, got %dx%d main and %dx%d sub", updated.Width, updated.Height, updated.SubWidth, updated.SubHeight)
	}
}

func TestWyzeStreamModeSwitchENRRedactionAndErrorClear(t *testing.T) {
	mockWyze := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/signaling/device/80482C28CE69" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"results": map[string]any{
					"signalingUrl": "wss://kvs.example.com/?X-Amz-Signature=SIG",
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
		DataDir:        dataDir,
		WebPort:        8100,
		Go2RTCAPIPort:  1984,
		Go2RTCRTSPPort: 8554,
		NetworkMode:    config.NetworkModePorts,
		BaseONVIFPort:  8001,
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := st.UpsertAccount(config.Account{
		ID:        "acc-wyze-1",
		Provider:  "wyze",
		Name:      "Wyze Home",
		LastError: "stale HTTP 429 error",
		Credentials: map[string]string{
			"email":       "user@example.com",
			"stream_mode": "kvs",
		},
		Tokens: map[string]string{"access_token": "tok-ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cam, err := st.AddCamera(config.Camera{
		AccountID:        acc.ID,
		Provider:         "wyze",
		ProviderDeviceID: "80482C28CE69",
		Name:             "Back Yard Cam",
		Model:            "HL_CAM4",
		MainStreamURL:    "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		Enabled:          true,
		Metadata: map[string]string{
			"local_ip":       "10.1.20.46",
			"p2p_id":         "MNN8LV6CR6K5USHT111A",
			"enr":            "TOP_SECRET_ENR_KEY",
			"dtls":           "true",
			"stream_backend": "native-kvs",
		},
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

	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g2r := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2r, nm, logger)
	srv := NewServer(st, g2r, reg, om, logger)

	// 1. Successful signaling clears stale account LastError.
	sigReq := httptest.NewRequest(http.MethodGet, "/api/wyze/signaling/80482C28CE69", nil)
	sigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sigRec, sigReq)
	if sigRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from signaling, got %d: %s", sigRec.Code, sigRec.Body.String())
	}
	accAfter, _ := st.GetAccount(acc.ID)
	if accAfter.LastError != "" {
		t.Fatalf("expected stale LastError to be cleared on successful signaling, got %q", accAfter.LastError)
	}

	// 2. GET /api/cameras must omit Metadata["enr"].
	camsReq := httptest.NewRequest(http.MethodGet, "/api/cameras", nil)
	camsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(camsRec, camsReq)
	if strings.Contains(camsRec.Body.String(), "TOP_SECRET_ENR_KEY") {
		t.Fatalf("ENR leaked in GET /api/cameras response: %s", camsRec.Body.String())
	}

	// 3. PUT /api/accounts/{id}/stream-mode switches cleanly to p2p without calling Wyze cloud.
	p2pReq := httptest.NewRequest(http.MethodPut, "/api/accounts/"+acc.ID+"/stream-mode", strings.NewReader(`{"stream_mode":"p2p"}`))
	p2pRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(p2pRec, p2pReq)
	if p2pRec.Code != http.StatusOK {
		t.Fatalf("expected 200 switching to p2p, got %d: %s", p2pRec.Code, p2pRec.Body.String())
	}
	if strings.Contains(p2pRec.Body.String(), "TOP_SECRET_ENR_KEY") {
		t.Fatalf("ENR leaked in stream-mode response: %s", p2pRec.Body.String())
	}
	camP2P, _ := st.GetCamera(cam.ID)
	if !strings.HasPrefix(camP2P.MainStreamURL, "wyze://10.1.20.46?") || camP2P.Metadata["stream_backend"] != "go2rtc-p2p" {
		t.Fatalf("expected camera switched to go2rtc-p2p, got %+v", camP2P)
	}

	// 4. Switching back to kvs restores native-kvs signaling URL.
	kvsReq := httptest.NewRequest(http.MethodPut, "/api/accounts/"+acc.ID+"/stream-mode", strings.NewReader(`{"stream_mode":"kvs"}`))
	kvsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kvsRec, kvsReq)
	if kvsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 switching back to kvs, got %d: %s", kvsRec.Code, kvsRec.Body.String())
	}
	camKVS, _ := st.GetCamera(cam.ID)
	if camKVS.MainStreamURL != "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze" || camKVS.SubStreamURL != "" || camKVS.Metadata["stream_backend"] != "native-kvs" {
		t.Fatalf("expected camera switched back to native-kvs, got %+v", camKVS)
	}
}

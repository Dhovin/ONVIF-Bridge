package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

func TestWyzeLocalRTSPLifecycleSyncAndTestEndpoint(t *testing.T) {
	var mu sync.Mutex
	cloudIP := "10.1.20.41"
	var g2rOps []string
	var g2rFrameFail atomic.Bool
	mockMedias := []string{"video, recvonly, H264", "audio, recvonly, AAC/16000"}

	mockWyze := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/v2/home_page/get_object_list" {
			mu.Lock()
			ip := cloudIP
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "1",
				"data": map[string]any{
					"device_list": []map[string]any{
						{
							"mac":           "2CAA8E112233",
							"nickname":      "Pet Cam",
							"product_type":  "Camera",
							"product_model": "WYZE_CAKP2JFUS",
							"firmware_ver":  "4.36.14.3247",
							"conn_state":    1,
							"enr":           "ENR_PET",
							"device_params": map[string]any{"ip": ip, "p2p_id": "UID_PET", "dtls": 1},
						},
						{
							"mac":           "80482C28CE69",
							"nickname":      "Back Yard Cam",
							"product_type":  "Camera",
							"product_model": "HL_CAM4",
							"firmware_ver":  "4.52.8.0",
							"conn_state":    1,
							"enr":           "ENR_YARD",
							"device_params": map[string]any{"ip": "10.1.20.46", "p2p_id": "UID_YARD", "dtls": 1},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockWyze.Close()

	mockG2R := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			w.WriteHeader(http.StatusOK)
		case "/api/streams":
			switch r.Method {
			case http.MethodPut:
				mu.Lock()
				g2rOps = append(g2rOps, "PUT:"+r.URL.Query().Get("name"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				mu.Lock()
				g2rOps = append(g2rOps, "DELETE:"+r.URL.Query().Get("src"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				mu.Lock()
				med := append([]string(nil), mockMedias...)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"pet_cam_rtsptest": map[string]any{
						"producers": []map[string]any{{"id": 1, "medias": med}},
					},
				})
			}
		case "/api/frame.jpeg":
			if g2rFrameFail.Load() {
				w.WriteHeader(http.StatusGatewayTimeout)
				_, _ = w.Write([]byte("i/o timeout"))
				return
			}
			w.Header().Set("Content-Type", "image/jpeg")
			_, _ = w.Write([]byte("FAKEJPEG"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockG2R.Close()

	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:          dataDir,
		WebPort:          8100,
		Go2RTCURL:        mockG2R.URL,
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
	acc, err := st.UpsertAccount(config.Account{
		ID:       "acc-wyze-rtsp",
		Provider: "wyze",
		Name:     "Wyze Home",
		Credentials: map[string]string{
			"email":       "u@example.com",
			"stream_mode": "kvs",
		},
		Tokens: map[string]string{
			"access_token":  "tok-valid",
			"refresh_token": "ref-valid",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	wc := wyze.NewClient()
	wc.APIBaseURL = mockWyze.URL
	wc.AuthBaseURL = mockWyze.URL
	wp := wyze.NewProviderWithClient(wc)
	wp.SetLocalWebPort(8100)
	reg := provider.NewRegistry()
	reg.Register(wp)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	g2rMgr := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2rMgr, nm, logger)
	srv := NewServer(st, g2rMgr, reg, om, logger)
	var failAuthProbe atomic.Bool
	srv.rtspProbeFn = func(_ context.Context, _ wyze.LocalRTSPConfig, _ string) (*wyze.RTSPProbeResult, error) {
		if failAuthProbe.Load() {
			return &wyze.RTSPProbeResult{Stage: "auth", TCPConnected: true, TLSHandshakeOK: true, StatusCode: 401}, errors.New("RTSP DESCRIBE returned RTSP/1.0 401 Unauthorized")
		}
		mu.Lock()
		med := append([]string(nil), mockMedias...)
		mu.Unlock()
		return &wyze.RTSPProbeResult{Stage: "ok", TCPConnected: true, TLSHandshakeOK: true, Medias: med, FirstRTPBytes: 1200}, nil
	}
	var lastFFURL atomic.Value
	srv.ffmpegSnapshotFn = func(_ context.Context, rawURL string) ([]byte, error) {
		lastFFURL.Store(rawURL)
		return []byte("FFJPEG"), nil
	}

	// 1. Initial sync discovers both Wyze cameras.
	rrSync := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrSync, httptest.NewRequest(http.MethodPost, "/api/accounts/"+acc.ID+"/sync", nil))
	if rrSync.Code != http.StatusOK {
		t.Fatalf("initial sync failed (%d): %s", rrSync.Code, rrSync.Body.String())
	}
	var petCam, yardCam config.Camera
	for _, c := range st.ListCameras() {
		if c.ProviderDeviceID == "2CAA8E112233" {
			petCam = c
		} else {
			yardCam = c
		}
	}

	// 2. Enable Local RTSP via pasted RTSPS URL (matching known IP -> no host_override pinned).
	rrEnable := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrEnable, httptest.NewRequest(http.MethodPut, "/api/cameras/"+petCam.ID+"/local-rtsp",
		strings.NewReader(`{"enabled":true,"url":"rtsps://petcam:myRTSPSecret@10.1.20.41:322/stream0"}`)))
	if rrEnable.Code != http.StatusOK {
		t.Fatalf("enable local-rtsp failed (%d): %s", rrEnable.Code, rrEnable.Body.String())
	}
	bodyStr := rrEnable.Body.String()
	if strings.Contains(bodyStr, "myRTSPSecret") || strings.Contains(bodyStr, `"rtsp_pass"`) {
		t.Fatalf("RTSP password leaked in API response: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, `"rtsp_has_pass":"true"`) || !strings.Contains(bodyStr, `"stream_backend":"wyze-local-rtsp"`) {
		t.Fatalf("expected rtsp_has_pass and wyze-local-rtsp in response: %s", bodyStr)
	}
	storedPet, _ := st.GetCamera(petCam.ID)
	if storedPet.MainStreamURL != "rtspx://petcam:myRTSPSecret@10.1.20.41:322/stream0#backchannel=0#timeout=15" || storedPet.Metadata["rtsp_host_override"] != "" {
		t.Fatalf("unexpected stored Pet Cam after enable: %+v", storedPet)
	}

	// 3. Updating with blank password keeps saved password.
	rrUpdate := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrUpdate, httptest.NewRequest(http.MethodPut, "/api/cameras/"+petCam.ID+"/local-rtsp",
		strings.NewReader(`{"enabled":true,"scheme":"rtsp","port":554,"path":"/live","username":"petcam","password":""}`)))
	if rrUpdate.Code != http.StatusOK {
		t.Fatalf("update local-rtsp failed (%d): %s", rrUpdate.Code, rrUpdate.Body.String())
	}
	storedPet, _ = st.GetCamera(petCam.ID)
	if storedPet.MainStreamURL != "rtsp://petcam:myRTSPSecret@10.1.20.41:554/live#backchannel=0#timeout=15" || storedPet.Metadata["rtsp_pass"] != "myRTSPSecret" {
		t.Fatalf("expected saved password preserved on blank update, got %+v", storedPet)
	}

	// 4. Account stream-mode switch to P2P must leave Pet Cam on wyze-local-rtsp while switching Back Yard Cam.
	rrMode := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrMode, httptest.NewRequest(http.MethodPut, "/api/accounts/"+acc.ID+"/stream-mode",
		strings.NewReader(`{"stream_mode":"p2p"}`)))
	if rrMode.Code != http.StatusOK {
		t.Fatalf("stream-mode switch failed (%d): %s", rrMode.Code, rrMode.Body.String())
	}
	storedPet, _ = st.GetCamera(petCam.ID)
	storedYard, _ := st.GetCamera(yardCam.ID)
	if storedPet.Metadata["stream_backend"] != "wyze-local-rtsp" || !strings.HasPrefix(storedPet.MainStreamURL, "rtsp://") {
		t.Fatalf("expected Pet Cam untouched by account stream-mode switch, got %+v", storedPet)
	}
	if storedYard.Metadata["stream_backend"] != "go2rtc-p2p" || !strings.HasPrefix(storedYard.MainStreamURL, "wyze://") {
		t.Fatalf("expected Back Yard Cam switched to P2P, got %+v", storedYard)
	}

	// 5. Cloud Sync with new DHCP IP updates Pet Cam URL automatically.
	mu.Lock()
	cloudIP = "10.1.20.88"
	mu.Unlock()
	rrResync := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrResync, httptest.NewRequest(http.MethodPost, "/api/accounts/"+acc.ID+"/sync", nil))
	if rrResync.Code != http.StatusOK {
		t.Fatalf("resync failed (%d): %s", rrResync.Code, rrResync.Body.String())
	}
	storedPet, _ = st.GetCamera(petCam.ID)
	if storedPet.MainStreamURL != "rtsp://petcam:myRTSPSecret@10.1.20.88:554/live#backchannel=0#timeout=15" {
		t.Fatalf("expected automatic DHCP IP update to 10.1.20.88, got %q", storedPet.MainStreamURL)
	}

	// 6. POST /rtsp-test registers temporary stream, recommends passthrough for H264+AAC, and deletes temp stream.
	rrTest := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrTest, httptest.NewRequest(http.MethodPost, "/api/cameras/"+petCam.ID+"/rtsp-test",
		strings.NewReader(`{"scheme":"rtsps","port":322,"path":"/stream0","username":"petcam","password":""}`)))
	if rrTest.Code != http.StatusOK {
		t.Fatalf("rtsp-test failed (%d): %s", rrTest.Code, rrTest.Body.String())
	}
	var testResp map[string]any
	if err := json.Unmarshal(rrTest.Body.Bytes(), &testResp); err != nil {
		t.Fatal(err)
	}
	if testResp["ok"] != true || testResp["engine"] != "go2rtc" || testResp["recommended_codec_mode"] != config.CodecPassthrough || !strings.HasPrefix(testResp["snapshot_data_url"].(string), "data:image/jpeg;base64,") {
		t.Fatalf("unexpected rtsp-test response (H264+AAC): %+v", testResp)
	}
	mu.Lock()
	opsCopy := append([]string(nil), g2rOps...)
	mockMedias = []string{"video, recvonly, H264", "audio, recvonly, PCMA/8000"}
	mu.Unlock()
	if len(opsCopy) < 2 || opsCopy[0] != "PUT:pet_cam_rtsptest" || opsCopy[len(opsCopy)-1] != "DELETE:pet_cam_rtsptest" {
		t.Fatalf("expected temp stream PUT and DELETE cleanup, got %+v", opsCopy)
	}

	// H264 + PCMA recommends transcode_h264; when go2rtc fails, automatic FFmpeg fallback succeeds.
	g2rFrameFail.Store(true)
	rrTest2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrTest2, httptest.NewRequest(http.MethodPost, "/api/cameras/"+petCam.ID+"/rtsp-test",
		strings.NewReader(`{"scheme":"rtsps","port":322,"path":"/stream0","username":"petcam","password":""}`)))
	var testResp2 map[string]any
	_ = json.Unmarshal(rrTest2.Body.Bytes(), &testResp2)
	if testResp2["ok"] != true || testResp2["engine"] != "ffmpeg" || testResp2["recommended_codec_mode"] != config.CodecTranscodeH264 {
		t.Fatalf("expected ffmpeg fallback with transcode_h264 for H264+PCMA, got %+v", testResp2)
	}
	if gotFF, _ := lastFFURL.Load().(string); gotFF != "rtsps://petcam:myRTSPSecret@10.1.20.88:322/stream0" {
		t.Fatalf("expected raw rtsps:// passed to ffmpeg fallback, got %q", gotFF)
	}
	g2rFrameFail.Store(false)

	// Probe auth failure surfaces accurate stage=auth without misleading port-322 firewall error.
	failAuthProbe.Store(true)
	rrTestAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrTestAuth, httptest.NewRequest(http.MethodPost, "/api/cameras/"+petCam.ID+"/rtsp-test",
		strings.NewReader(`{"scheme":"rtsps","port":322,"path":"/stream0","username":"petcam","password":"bad"}`)))
	var authResp map[string]any
	_ = json.Unmarshal(rrTestAuth.Body.Bytes(), &authResp)
	if authResp["ok"] != false || !strings.Contains(strings.ToLower(authResp["hint"].(string)), "authentication failed") {
		t.Fatalf("expected accurate auth failure hint, got %+v", authResp)
	}
	failAuthProbe.Store(false)

	// Saving with engine=ffmpeg stores raw rtsps:// and rtsp_engine=ffmpeg.
	rrSaveFF := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrSaveFF, httptest.NewRequest(http.MethodPut, "/api/cameras/"+petCam.ID+"/local-rtsp",
		strings.NewReader(`{"enabled":true,"scheme":"rtsps","port":322,"path":"/stream0","username":"petcam","password":"","engine":"ffmpeg"}`)))
	if rrSaveFF.Code != http.StatusOK {
		t.Fatalf("save ffmpeg engine failed (%d): %s", rrSaveFF.Code, rrSaveFF.Body.String())
	}
	storedPet, _ = st.GetCamera(petCam.ID)
	if storedPet.MainStreamURL != "rtsps://petcam:myRTSPSecret@10.1.20.88:322/stream0" || storedPet.Metadata["rtsp_engine"] != "ffmpeg" {
		t.Fatalf("expected stored ffmpeg rtsps:// URL and rtsp_engine=ffmpeg, got %+v", storedPet)
	}

	// 7. Disable local RTSP restores the account's current mode (P2P).
	rrDisable := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDisable, httptest.NewRequest(http.MethodPut, "/api/cameras/"+petCam.ID+"/local-rtsp",
		strings.NewReader(`{"enabled":false}`)))
	if rrDisable.Code != http.StatusOK {
		t.Fatalf("disable local-rtsp failed (%d): %s", rrDisable.Code, rrDisable.Body.String())
	}
	storedPet, _ = st.GetCamera(petCam.ID)
	if storedPet.Metadata["stream_backend"] != "go2rtc-p2p" || !strings.HasPrefix(storedPet.MainStreamURL, "wyze://") || storedPet.Metadata["local_rtsp"] != "" {
		t.Fatalf("expected Pet Cam restored to go2rtc-p2p after disabling local RTSP, got %+v", storedPet)
	}

	// 8. Missing IP without host_override returns 400.
	_, _ = st.UpdateCamera(petCam.ID, func(c *config.Camera) error {
		delete(c.Metadata, "local_ip")
		return nil
	})
	rrNoIP := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrNoIP, httptest.NewRequest(http.MethodPut, "/api/cameras/"+petCam.ID+"/local-rtsp",
		strings.NewReader(`{"enabled":true,"scheme":"rtsps","port":322,"path":"/live","username":"u","password":"p"}`)))
	if rrNoIP.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when camera IP unknown and no host_override, got %d: %s", rrNoIP.Code, rrNoIP.Body.String())
	}
}

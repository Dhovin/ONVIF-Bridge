package nest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

func TestMultiCameraRepeatingExtendAndStop(t *testing.T) {
	var mu sync.Mutex
	extends := map[string][]string{}
	stops := map[string][]string{}
	var tokenRefreshes atomic.Int32
	var force401Once atomic.Bool
	force401Once.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth2/v4/token":
			n := tokenRefreshes.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-" + string(rune('0'+n)),
				"expires_in":   3600,
			})
		case strings.HasSuffix(r.URL.Path, ":executeCommand"):
			parts := strings.Split(strings.TrimSuffix(r.URL.Path, ":executeCommand"), "/")
			devID := parts[len(parts)-1]

			var body struct {
				Command string         `json:"command"`
				Params  map[string]any `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}

			if body.Command == "sdm.devices.commands.CameraLiveStream.GenerateWebRtcStream" {
				if devID == "camA" && force401Once.CompareAndSwap(true, false) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]any{
						"answerSdp":      "v=0\r\nanswer-" + devID,
						"mediaSessionId": "sess-" + devID,
						"expiresAt":      time.Now().Add(40 * time.Millisecond).UTC().Format(time.RFC3339Nano),
					},
				})
				return
			}

			if body.Command == "sdm.devices.commands.CameraLiveStream.ExtendWebRtcStream" {
				sid, _ := body.Params["mediaSessionId"].(string)
				mu.Lock()
				extends[devID] = append(extends[devID], sid)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]any{
						"mediaSessionId": sid,
						"expiresAt":      time.Now().Add(40 * time.Millisecond).UTC().Format(time.RFC3339Nano),
					},
				})
				return
			}

			if body.Command == "sdm.devices.commands.CameraLiveStream.StopWebRtcStream" {
				sid, _ := body.Params["mediaSessionId"].(string)
				mu.Lock()
				stops[devID] = append(stops[devID], sid)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{})
				return
			}

			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.OAuthTokenURL = srv.URL + "/oauth2/v4/token"
	client.SDMBaseURL = srv.URL
	prov := NewProviderWithClient(client)
	prov.sessions.extendLead = 5 * time.Millisecond
	prov.sessions.minExtendWait = 15 * time.Millisecond
	prov.sessions.maxExtendWait = 30 * time.Millisecond
	prov.sessions.defaultDuration = 40 * time.Millisecond
	prov.sessions.genRetryDelays = []time.Duration{5 * time.Millisecond}

	creds := map[string]string{
		"project_id":    testProjectUUID,
		"client_id":     "cid-shared",
		"client_secret": "csec-shared",
		"refresh_token": "1//perm-ref",
	}
	tokensA := map[string]string{"access_token": "stale-tok", "refresh_token": "1//perm-ref"}
	tokensB := map[string]string{"access_token": "stale-tok", "refresh_token": "1//perm-ref"}

	ansA, updatedA, err := prov.StartWebRTCStream(context.Background(), creds, tokensA, "camA", "v=0\r\nofferA")
	if err != nil || !updatedA || ansA != "v=0\r\nanswer-camA" {
		t.Fatalf("camA start failed: ans=%q updated=%v err=%v", ansA, updatedA, err)
	}
	ansB, _, err := prov.StartWebRTCStream(context.Background(), creds, tokensB, "camB", "v=0\r\nofferB")
	if err != nil || ansB != "v=0\r\nanswer-camB" {
		t.Fatalf("camB start failed: ans=%q err=%v", ansB, err)
	}

	// Wait until BOTH cameras have completed at least 3 repeating ExtendWebRtcStream cycles.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		nA, nB := len(extends["camA"]), len(extends["camB"])
		mu.Unlock()
		if nA >= 3 && nB >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	extA := append([]string(nil), extends["camA"]...)
	extB := append([]string(nil), extends["camB"]...)
	mu.Unlock()
	if len(extA) < 3 || len(extB) < 3 {
		t.Fatalf("expected >=3 repeating extends for BOTH cameras, got camA=%d camB=%d", len(extA), len(extB))
	}
	for _, sid := range extA {
		if sid != "sess-camA" {
			t.Fatalf("camA session overwritten: got %q", sid)
		}
	}
	for _, sid := range extB {
		if sid != "sess-camB" {
			t.Fatalf("camB session overwritten: got %q", sid)
		}
	}

	stA, okA := prov.SessionStatus("camA")
	if !okA || !stA.Active || stA.ExtendCount < 3 || stA.MediaSessionID != "sess-camA" {
		t.Fatalf("unexpected camA session status: ok=%v status=%+v", okA, stA)
	}

	// Replacing camA should stop the previous session cleanly.
	if _, _, err := prov.StartWebRTCStream(context.Background(), creds, tokensA, "camA", "v=0\r\nofferA2"); err != nil {
		t.Fatalf("camA restart failed: %v", err)
	}
	mu.Lock()
	stopCountAfterReplace := len(stops["camA"])
	mu.Unlock()
	if stopCountAfterReplace < 1 {
		t.Fatalf("expected StopWebRtcStream on session replace for camA")
	}

	// Stopping all streams should stop both remaining active sessions.
	prov.StopAllStreams(context.Background())
	mu.Lock()
	stopA := len(stops["camA"])
	stopB := len(stops["camB"])
	mu.Unlock()
	if stopA < 2 || stopB < 1 {
		t.Fatalf("expected StopWebRtcStream for both cameras on StopAllStreams, got camA=%d camB=%d", stopA, stopB)
	}
	if tokenRefreshes.Load() != 1 {
		t.Fatalf("expected single shared OAuth refresh under per-account lock, got %d", tokenRefreshes.Load())
	}
}

func TestActivityCheckerStopsInactiveSession(t *testing.T) {
	var stopped atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/v4/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-refreshed",
				"expires_in":   3600,
			})
			return
		}
		var body struct {
			Command string `json:"command"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body.Command {
		case "sdm.devices.commands.CameraLiveStream.GenerateWebRtcStream":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": map[string]any{
					"answerSdp":      "v=0\r\nans",
					"mediaSessionId": "sess-idle",
					"expiresAt":      time.Now().Add(30 * time.Millisecond).UTC().Format(time.RFC3339Nano),
				},
			})
		case "sdm.devices.commands.CameraLiveStream.ExtendWebRtcStream":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": map[string]any{
					"mediaSessionId": "sess-idle",
					"expiresAt":      time.Now().Add(30 * time.Millisecond).UTC().Format(time.RFC3339Nano),
				},
			})
		case "sdm.devices.commands.CameraLiveStream.StopWebRtcStream":
			stopped.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.OAuthTokenURL = srv.URL + "/oauth2/v4/token"
	client.SDMBaseURL = srv.URL
	prov := NewProviderWithClient(client)
	prov.sessions.extendLead = 5 * time.Millisecond
	prov.sessions.minExtendWait = 15 * time.Millisecond
	prov.sessions.maxExtendWait = 25 * time.Millisecond
	prov.SetStreamActivityChecker(func(string) bool { return false })

	creds := map[string]string{
		"project_id":    testProjectUUID,
		"client_id":     "cid",
		"client_secret": "csec",
		"refresh_token": "1//ref",
	}
	tokens := map[string]string{"access_token": "tok", "refresh_token": "1//ref"}
	if _, _, err := prov.StartWebRTCStream(context.Background(), creds, tokens, "idleCam", "v=0\r\noffer"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if stopped.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !stopped.Load() {
		t.Fatalf("expected inactive Nest session to stop automatically after 2 inactive checks")
	}
}

func TestMigrateLegacyCamera(t *testing.T) {
	webrtcCam := config.Camera{
		Provider:         "nest",
		ProviderDeviceID: "DEV_WRTC",
		MainStreamURL:    "nest:?client_id=cid&client_secret=sec&device_id=DEV_WRTC&protocols=WEB_RTC",
		Metadata:         map[string]string{"protocol": "WEB_RTC", "stream_backend": "go2rtc-nest"},
	}
	migrated, changed := MigrateLegacyCamera(webrtcCam, 8100)
	if !changed {
		t.Fatalf("expected WebRTC camera to migrate")
	}
	want := NativeWebRTCStreamURL(8100, "DEV_WRTC")
	if migrated.MainStreamURL != want || migrated.Metadata["stream_backend"] != "native-nest-webrtc" {
		t.Fatalf("unexpected migrated camera: %+v", migrated)
	}

	rtspCam := config.Camera{
		Provider:         "nest",
		ProviderDeviceID: "DEV_RTSP",
		MainStreamURL:    "nest:?client_id=cid&device_id=DEV_RTSP&protocols=RTSP",
		Metadata:         map[string]string{"protocol": "RTSP", "stream_backend": "go2rtc-nest"},
	}
	if _, changedRTSP := MigrateLegacyCamera(rtspCam, 8100); changedRTSP {
		t.Fatalf("expected legacy RTSP-only Nest camera to remain untouched")
	}
}

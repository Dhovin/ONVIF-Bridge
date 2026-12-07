package go2rtc

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/jpeg"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

func TestDeleteStreamSyncAliasConsumersAndSnapshotRetry(t *testing.T) {
	putStreams := make(map[string]string)
	var deletedQuery string
	var frameCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/streams":
			switch r.Method {
			case http.MethodPut:
				putStreams[r.URL.Query().Get("name")] = r.URL.Query().Get("src")
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				deletedQuery = r.URL.RawQuery
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"back_yard_cam_main": map[string]any{
						"consumers": []map[string]any{
							{"format_name": "rtsp", "protocol": "rtsp+tcp", "remote_addr": "192.168.10.1:41234", "user_agent": "unifi"},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}

		case "/api/frame.jpeg":
			n := frameCalls.Add(1)
			if n == 1 {
				// Simulate transient cold-start empty body (200 OK, 0 bytes).
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write([]byte("JPEGDATA"))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL)

	// 1. DeleteStream must use ?src=<name> (not ?name=).
	if err := client.DeleteStream(context.Background(), "old_sub"); err != nil {
		t.Fatalf("DeleteStream failed: %v", err)
	}
	if deletedQuery != "src=old_sub" {
		t.Fatalf("expected DELETE query 'src=old_sub', got %q", deletedQuery)
	}

	// 2. SyncCamera with empty SubStreamURL derives low-res _sub stream from _main.
	cam := config.Camera{
		Slug:          "back_yard_cam",
		Enabled:       true,
		MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		SubStreamURL:  "",
		CodecMode:     config.CodecPassthrough,
		AudioEnabled:  true,
	}
	if err := client.SyncCamera(context.Background(), cam, 8554); err != nil {
		t.Fatalf("SyncCamera failed: %v", err)
	}
	if putStreams["back_yard_cam_main"] != cam.MainStreamURL {
		t.Fatalf("unexpected _main src: %q", putStreams["back_yard_cam_main"])
	}
	wantDerivedSub := "ffmpeg:back_yard_cam_main#width=-2#height=360#video=h264#bitrate=512k#audio=aac/16000"
	if putStreams["back_yard_cam_sub"] != wantDerivedSub {
		t.Fatalf("expected derived _sub %q, got %q", wantDerivedSub, putStreams["back_yard_cam_sub"])
	}

	// 3. ListStreamConsumers parses active remote_addr.
	cons, err := client.ListStreamConsumers(context.Background())
	if err != nil {
		t.Fatalf("ListStreamConsumers failed: %v", err)
	}
	if len(cons["back_yard_cam_main"]) != 1 || cons["back_yard_cam_main"][0].RemoteAddr != "192.168.10.1:41234" {
		t.Fatalf("unexpected consumers map: %+v", cons)
	}

	// 4. GetSnapshot retries once on empty HTTP 200 frame.
	jpegBytes, err := client.GetSnapshot(context.Background(), "back_yard_cam_main")
	if err != nil {
		t.Fatalf("GetSnapshot retry failed: %v", err)
	}
	if string(jpegBytes) != "JPEGDATA" || frameCalls.Load() != 2 {
		t.Fatalf("expected retried JPEGDATA in 2 calls, got %q (%d calls)", string(jpegBytes), frameCalls.Load())
	}
}

func TestBuildCameraStreamsTwoStageTranscodeAndSyncConfig(t *testing.T) {
	// 1. Google Nest in transcode_h264 creates a two-stage pipeline (_main_raw + ffmpeg scale).
	nestCam := config.Camera{
		Slug:          "office_camera",
		Enabled:       true,
		CodecMode:     config.CodecTranscodeH264,
		AudioEnabled:  true,
		Height:        1080,
		MainStreamURL: "nest:?client_id=cid&device_id=did",
	}
	nestStreams := BuildCameraStreams(nestCam, 8554)
	if nestStreams["office_camera_main_raw"] != "nest:?client_id=cid&device_id=did" {
		t.Fatalf("unexpected Nest _main_raw stream: %+v", nestStreams)
	}
	if nestStreams["office_camera_main"] != "ffmpeg:office_camera_main_raw#width=-2#height=1080#video=h264#bitrate=2500k#audio=aac/16000" {
		t.Fatalf("unexpected Nest _main transcode stream: %+v", nestStreams)
	}
	if nestStreams["office_camera_sub"] != "ffmpeg:office_camera_main#width=-2#height=360#video=h264#bitrate=512k#audio=aac/16000" {
		t.Fatalf("expected derived low-res _sub from _main, got %+v", nestStreams)
	}
	if !NeedsYAMLReload(nestCam) {
		t.Fatalf("expected Nest transcoded camera to require YAML reload")
	}

	// 2. Doorbell (1440x1440) caps scaled height at 1080.
	doorbellCam := config.Camera{
		Slug:          "front_door_doorbell",
		Enabled:       true,
		CodecMode:     config.CodecTranscodeH264,
		AudioEnabled:  false,
		Height:        1440,
		MainStreamURL: "nest:?device_id=db1",
	}
	dbStreams := BuildCameraStreams(doorbellCam, 8554)
	if dbStreams["front_door_doorbell_main"] != "ffmpeg:front_door_doorbell_main_raw#width=-2#height=1080#video=h264#bitrate=2500k" {
		t.Fatalf("expected height capped at 1080 without audio, got %q", dbStreams["front_door_doorbell_main"])
	}

	// 3. Wyze KVS in transcode_h264 also uses two-stage pipeline.
	wyzeCam := config.Camera{
		Slug:          "back_yard_cam",
		Enabled:       true,
		CodecMode:     config.CodecTranscodeH264,
		AudioEnabled:  true,
		Height:        1440,
		MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
	}
	wyzeStreams := BuildCameraStreams(wyzeCam, 8554)
	if wyzeStreams["back_yard_cam_main_raw"] != wyzeCam.MainStreamURL ||
		wyzeStreams["back_yard_cam_main"] != "ffmpeg:back_yard_cam_main_raw#width=-2#height=1080#video=h264#bitrate=2500k#audio=aac/16000" {
		t.Fatalf("unexpected Wyze KVS transcode streams: %+v", wyzeStreams)
	}

	// 4. Native RTSP URL transcodes directly without _raw stage.
	rtspCam := config.Camera{
		Slug:          "patio",
		Enabled:       true,
		CodecMode:     config.CodecTranscodeH264,
		AudioEnabled:  true,
		Height:        720,
		MainStreamURL: "rtsp://user:pass@192.168.1.50/stream1",
	}
	rtspStreams := BuildCameraStreams(rtspCam, 8554)
	if _, hasRaw := rtspStreams["patio_main_raw"]; hasRaw {
		t.Fatalf("expected direct RTSP transcode without _raw stream, got %+v", rtspStreams)
	}
	if rtspStreams["patio_main"] != "ffmpeg:rtsp://user:pass@192.168.1.50/stream1#width=-2#height=720#video=h264#bitrate=2500k#audio=aac/16000" {
		t.Fatalf("unexpected direct RTSP transcode string: %q", rtspStreams["patio_main"])
	}

	// 5. RemoveCamera deletes _main, _main_raw, _sub, and _sub_raw.
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, r.URL.Query().Get("src"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := NewClient(srv.URL)
	if err := c.RemoveCamera(context.Background(), "office_camera"); err != nil {
		t.Fatalf("RemoveCamera failed: %v", err)
	}
	wantDeleted := "office_camera_main,office_camera_main_raw,office_camera_sub,office_camera_sub_raw"
	if strings.Join(deleted, ",") != wantDeleted {
		t.Fatalf("expected deletes %s, got %s", wantDeleted, strings.Join(deleted, ","))
	}

	// 6. SyncConfig reports changed=true -> false -> true accurately.
	dir := t.TempDir()
	mgr := NewManager(config.BootstrapConfig{
		DataDir:       dir,
		Go2RTCAPIPort: 1984,
	}, slog.Default())
	mgr.nvencProbeFn = func(context.Context) (bool, string) { return false, "no gpu" }
	st := config.State{
		Settings: config.Settings{Go2RTCRTSPPort: 8554},
		Cameras:  []config.Camera{nestCam},
	}
	cfgPath, changed1, err := mgr.SyncConfig(st)
	if err != nil || !changed1 {
		t.Fatalf("expected first SyncConfig changed=true, got changed=%v err=%v", changed1, err)
	}
	raw, rerr := os.ReadFile(cfgPath)
	if rerr != nil || !strings.Contains(string(raw), "office_camera_main_raw") {
		t.Fatalf("expected go2rtc.yaml to contain office_camera_main_raw, err=%v", rerr)
	}
	yamlStr := string(raw)
	if strings.Contains(yamlStr, "-tune:v zerolatency") {
		t.Fatalf("expected go2rtc.yaml NOT to contain -tune:v zerolatency, got:\n%s", yamlStr)
	}
	for _, want := range []string{"-use_wallclock_as_timestamps 1", "+discardcorrupt+nobuffer", "-fps_mode passthrough", "-g 30", "-bf 0", "-profile:v main", "sliced-threads=0:slices=1", "rc-lookahead=0", "repeat-headers=1", "level: info"} {
		if !strings.Contains(yamlStr, want) {
			t.Fatalf("expected go2rtc.yaml ffmpeg/log config to contain %q, got:\n%s", want, yamlStr)
		}
	}
	if strings.Contains(yamlStr, "webrtc: trace") {
		t.Fatalf("expected webrtc: trace to be absent when DebugMode is false, got:\n%s", yamlStr)
	}
	if _, changed2, err := mgr.SyncConfig(st); err != nil || changed2 {
		t.Fatalf("expected identical second SyncConfig changed=false, got changed=%v err=%v", changed2, err)
	}
	st.Cameras[0].AudioEnabled = false
	st.Settings.DebugMode = true
	cfgPath3, changed3, err := mgr.SyncConfig(st)
	if err != nil || !changed3 {
		t.Fatalf("expected modified third SyncConfig changed=true, got changed=%v err=%v", changed3, err)
	}
	raw3, rerr := os.ReadFile(cfgPath3)
	if rerr != nil {
		t.Fatalf("read debug go2rtc.yaml: %v", rerr)
	}
	for _, want := range []string{"level: debug", "webrtc: trace"} {
		if !strings.Contains(string(raw3), want) {
			t.Fatalf("expected debug go2rtc.yaml to contain %q, got:\n%s", want, string(raw3))
		}
	}
}

func TestHardwareAccelSelection(t *testing.T) {
	newMgr := func(avail bool, errMsg string) *Manager {
		m := NewManager(config.BootstrapConfig{
			DataDir:       t.TempDir(),
			Go2RTCAPIPort: 1984,
		}, slog.Default())
		m.nvencProbeFn = func(context.Context) (bool, string) { return avail, errMsg }
		return m
	}

	// 1. auto + NVENC available -> uses h264_nvenc and reports Active == "nvenc".
	m1 := newMgr(true, "")
	hw1 := m1.HardwareStatus(config.HWAccelAuto)
	if hw1.Active != config.HWAccelNVENC || !hw1.NVENCAvailable {
		t.Fatalf("expected Active=nvenc when auto+available, got %+v", hw1)
	}
	cfg1, _, err := m1.SyncConfig(config.State{Settings: config.Settings{Go2RTCRTSPPort: 8554, HWAccel: config.HWAccelAuto}})
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(cfg1)
	for _, want := range []string{"h264_nvenc", "-tune:v ll", "-fps_mode passthrough", "-bf 0"} {
		if !strings.Contains(string(b1), want) {
			t.Fatalf("expected nvenc go2rtc.yaml to contain %q, got:\n%s", want, string(b1))
		}
	}

	// 2. auto + NVENC unavailable -> falls back to libx264, Active == "cpu".
	m2 := newMgr(false, "no nvidia device")
	hw2 := m2.HardwareStatus(config.HWAccelAuto)
	if hw2.Active != config.HWAccelCPU || hw2.NVENCAvailable {
		t.Fatalf("expected Active=cpu when auto+unavailable, got %+v", hw2)
	}
	cfg2, _, err := m2.SyncConfig(config.State{Settings: config.Settings{Go2RTCRTSPPort: 8554, HWAccel: config.HWAccelAuto}})
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(cfg2)
	if !strings.Contains(string(b2), "libx264") || strings.Contains(string(b2), "h264_nvenc") {
		t.Fatalf("expected libx264 fallback, got:\n%s", string(b2))
	}

	// 3. cpu + NVENC available -> forces libx264, Active == "cpu".
	m3 := newMgr(true, "")
	hw3 := m3.HardwareStatus(config.HWAccelCPU)
	if hw3.Active != config.HWAccelCPU {
		t.Fatalf("expected Active=cpu when hw_accel=cpu, got %+v", hw3)
	}
	cfg3, _, err := m3.SyncConfig(config.State{Settings: config.Settings{Go2RTCRTSPPort: 8554, HWAccel: config.HWAccelCPU}})
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := os.ReadFile(cfg3)
	if !strings.Contains(string(b3), "libx264") || strings.Contains(string(b3), "h264_nvenc") {
		t.Fatalf("expected cpu override to use libx264, got:\n%s", string(b3))
	}

	// 4. nvenc forced -> uses h264_nvenc and reports Active == "nvenc".
	m4 := newMgr(false, "probe skipped")
	hw4 := m4.HardwareStatus(config.HWAccelNVENC)
	if hw4.Active != config.HWAccelNVENC {
		t.Fatalf("expected Active=nvenc when forced, got %+v", hw4)
	}
	cfg4, _, err := m4.SyncConfig(config.State{Settings: config.Settings{Go2RTCRTSPPort: 8554, HWAccel: config.HWAccelNVENC}})
	if err != nil {
		t.Fatal(err)
	}
	b4, _ := os.ReadFile(cfg4)
	if !strings.Contains(string(b4), "h264_nvenc") {
		t.Fatalf("expected forced nvenc to emit h264_nvenc, got:\n%s", string(b4))
	}
}

func TestPassthroughAACMode(t *testing.T) {
	cam := config.Camera{
		Slug:          "great_room",
		Enabled:       true,
		CodecMode:     config.CodecPassthroughAAC,
		AudioEnabled:  true,
		MainStreamURL: "nest:?device_id=d1&protocols=RTSP",
	}
	streams := BuildCameraStreams(cam, 8554)
	want := "nest:?device_id=d1&protocols=RTSP" + SourceSeparator + "ffmpeg:great_room_main#audio=aac/16000"
	if streams["great_room_main"] != want {
		t.Fatalf("unexpected _main: %q", streams["great_room_main"])
	}
	if _, ok := streams["great_room_main_raw"]; ok {
		t.Fatalf("passthrough_aac must not create a _raw stage: %+v", streams)
	}
	if parts := SplitSources(streams["great_room_main"]); len(parts) != 2 || parts[0] != cam.MainStreamURL {
		t.Fatalf("unexpected split: %+v", parts)
	}
	if !NeedsYAMLReload(cam) {
		t.Fatalf("expected YAML reload for ffmpeg audio track")
	}
	if q := MainStreamQuery(cam); q != "?video&audio=aac" {
		t.Fatalf("unexpected query %q", q)
	}

	// Audio disabled: behaves exactly like passthrough.
	cam.AudioEnabled = false
	streams = BuildCameraStreams(cam, 8554)
	if streams["great_room_main"] != cam.MainStreamURL || MainStreamQuery(cam) != "" {
		t.Fatalf("audio-off passthrough_aac should be plain passthrough: %+v", streams)
	}

	// Plain passthrough unchanged.
	cam.CodecMode = config.CodecPassthrough
	cam.AudioEnabled = true
	if BuildCameraStreams(cam, 8554)["great_room_main"] != cam.MainStreamURL || MainStreamQuery(cam) != "" {
		t.Fatalf("passthrough behaviour changed")
	}
}

func TestDerivedSubDimensionsAndJPEGSize(t *testing.T) {
	// 4:3 Nest Hub Max: scale=-2:360 gives 480x360, not the old fixed 640x360.
	if w, h := DerivedSubDimensions(config.Camera{Width: 1152, Height: 864}); w != 480 || h != 360 {
		t.Fatalf("4:3 sub = %dx%d, want 480x360", w, h)
	}
	if w, h := DerivedSubDimensions(config.Camera{Width: 1920, Height: 1080}); w != 640 || h != 360 {
		t.Fatalf("16:9 sub = %dx%d, want 640x360", w, h)
	}
	if w, h := DerivedSubDimensions(config.Camera{}); w != 640 || h != 360 {
		t.Fatalf("unknown sub = %dx%d, want 640x360", w, h)
	}
	if w, h := DerivedSubDimensions(config.Camera{Width: 1152, Height: 864, SubHeight: 480}); w != 640 || h != 480 {
		t.Fatalf("custom sub height = %dx%d, want 640x480", w, h)
	}

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, image.NewGray(image.Rect(0, 0, 1152, 864)), nil); err != nil {
		t.Fatal(err)
	}
	if w, h, err := DimensionsFromJPEG(buf.Bytes()); err != nil || w != 1152 || h != 864 {
		t.Fatalf("DimensionsFromJPEG = %d,%d,%v", w, h, err)
	}
	if _, _, err := DimensionsFromJPEG([]byte("not a jpeg")); err == nil {
		t.Fatalf("expected error for non-JPEG input")
	}
}

func TestSnapshotRateLimitCooldown(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Error(w, "streams: nest: wrong status: 429 Too Many Requests", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	if _, err := c.GetSnapshot(context.Background(), "hub_main"); err == nil {
		t.Fatal("expected error from rate-limited upstream")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", got)
	}

	// During the cooldown no request reaches go2rtc (so no new Nest session is opened).
	now = now.Add(RateLimitCooldown / 2)
	_, err := c.GetSnapshot(context.Background(), "hub_main")
	if err == nil || !strings.Contains(err.Error(), "rate-limited") {
		t.Fatalf("expected cooldown error, got %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("cooldown should suppress upstream requests, got %d hits", got)
	}

	// Other streams are unaffected.
	_, _ = c.GetSnapshot(context.Background(), "other_main")
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("other stream should still be fetched, got %d hits", got)
	}

	// After the cooldown, fetching resumes.
	now = now.Add(RateLimitCooldown)
	_, _ = c.GetSnapshot(context.Background(), "hub_main")
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("expected fetch to resume after cooldown, got %d hits", got)
	}
}

func TestIsRateLimitError(t *testing.T) {
	for _, s := range []string{"wrong status: 429 Too Many Requests", "RESOURCE_EXHAUSTED: Rate limited"} {
		if !IsRateLimitError(s) {
			t.Errorf("expected rate limit for %q", s)
		}
	}
	if IsRateLimitError("wrong status: 400 Bad Request") {
		t.Error("400 is not a rate limit")
	}
}

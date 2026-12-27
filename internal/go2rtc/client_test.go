package go2rtc

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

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
		Provider:      "wyze",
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
	wantDerivedSub := "ffmpeg:back_yard_cam_main#width=-2#height=360#video=h264#bitrate=512k#audio=copy"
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
	if nestStreams["office_camera_main"] != "ffmpeg:office_camera_main_raw#width=-2#height=1080#video=h264#bitrate=2000k#audio=aac" {
		t.Fatalf("unexpected Nest _main transcode stream: %+v", nestStreams)
	}
	if nestStreams["office_camera_sub"] != "ffmpeg:office_camera_main_raw#width=-2#height=360#video=h264#bitrate=512k#audio=aac" {
		t.Fatalf("expected derived low-res _sub from _main_raw, got %+v", nestStreams)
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
	if dbStreams["front_door_doorbell_main"] != "ffmpeg:front_door_doorbell_main_raw#width=-2#height=1080#video=h264#bitrate=2000k" {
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
		wyzeStreams["back_yard_cam_main"] != "ffmpeg:back_yard_cam_main_raw#width=-2#height=1080#video=h264#bitrate=2000k#audio=aac" {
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
	if rtspStreams["patio_main"] != "ffmpeg:rtsp://user:pass@192.168.1.50/stream1#width=-2#height=720#video=h264#bitrate=2000k#audio=aac" {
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
	for _, forbidden := range []string{"-tune:v zerolatency", "-use_wallclock_as_timestamps", "first_pts=0", "-probesize", "-analyzeduration", "-bsf:v dump_extra", "-avoid_negative_ts", "-aud 1", "+discardcorrupt", "aresample=async", "ice_servers"} {
		if strings.Contains(yamlStr, forbidden) {
			t.Fatalf("expected go2rtc.yaml NOT to contain %q, got:\n%s", forbidden, yamlStr)
		}
	}
	for _, want := range []string{
		"-fflags +nobuffer -flags low_delay -err_detect ignore_err",
		"-timeout 15000000",
		"-c:a aac -ar 16000 -ac 1 -b:a 64k",
		"-fps_mode vfr",
		"-force_key_frames expr:gte(t,n_forced*2)",
		"-g 30",
		"-keyint_min 15",
		"-bf 0",
		"-profile:v main",
		"sliced-threads=0:slices=1",
		"rc-lookahead=0",
		"repeat-headers=1",
		"level: info",
	} {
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
	for _, want := range []string{
		"h264_nvenc",
		"-tune:v ll",
		"-rc:v vbr",
		"-cq:v 26",
		"-init_qpI 28",
		"-bsf:v dump_extra",
		"-ar 16000",
		"-force_key_frames expr:gte(t,n_forced*2)",
		"-fps_mode vfr",
		"-bf 0",
	} {
		if !strings.Contains(string(b1), want) {
			t.Fatalf("expected nvenc go2rtc.yaml to contain %q, got:\n%s", want, string(b1))
		}
	}
	for _, forbidden := range []string{"-aud 1", "-avoid_negative_ts", "-rc:v cbr", "-strict_gop 1", "+discardcorrupt", "aresample=async"} {
		if strings.Contains(string(b1), forbidden) {
			t.Fatalf("expected nvenc go2rtc.yaml NOT to contain %q, got:\n%s", forbidden, string(b1))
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

func TestResetStreamSequence(t *testing.T) {
	var ops []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/streams" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodDelete:
			ops = append(ops, "DELETE:"+r.URL.Query().Get("src"))
		case http.MethodPut:
			ops = append(ops, "PUT:"+r.URL.Query().Get("name")+"="+r.URL.Query().Get("src"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	if err := c.ResetStream(context.Background(), "front_doorbell_main_raw", "nest:?device_id=db1"); err != nil {
		t.Fatalf("ResetStream failed: %v", err)
	}
	if len(ops) != 2 || ops[0] != "DELETE:front_doorbell_main_raw" || ops[1] != "PUT:front_doorbell_main_raw=nest:?device_id=db1" {
		t.Fatalf("unexpected ResetStream operations: %+v", ops)
	}
	if !IsTrustedOnlySource("ffmpeg:cam_main") || IsTrustedOnlySource("nest:?device_id=db1") {
		t.Fatalf("unexpected IsTrustedOnlySource behavior")
	}
}

func TestBuildCameraStreamsRTSPX(t *testing.T) {
	// Passthrough mode serves rtspx:// directly on _main and derives 360p _sub.
	passCam := config.Camera{
		Slug:          "pet_cam",
		Enabled:       true,
		Provider:      "wyze",
		CodecMode:     config.CodecPassthrough,
		AudioEnabled:  true,
		Height:        1080,
		MainStreamURL: "rtspx://pet:sec@10.1.20.55:322/stream0#backchannel=0#timeout=15",
	}
	passStreams := BuildCameraStreams(passCam, 8554)
	if passStreams["pet_cam_main"] != passCam.MainStreamURL {
		t.Fatalf("expected direct rtspx:// on _main in passthrough mode, got %+v", passStreams)
	}
	if _, hasRaw := passStreams["pet_cam_main_raw"]; hasRaw {
		t.Fatalf("did not expect _main_raw in passthrough mode, got %+v", passStreams)
	}
	if passStreams["pet_cam_sub"] != "ffmpeg:pet_cam_main#width=-2#height=360#video=h264#bitrate=512k#audio=copy" {
		t.Fatalf("unexpected derived _sub in passthrough mode: %q", passStreams["pet_cam_sub"])
	}

	// Transcode mode uses two-stage pipeline so go2rtc handles TLS (rtspx://) before ffmpeg.
	txCam := passCam
	txCam.CodecMode = config.CodecTranscodeH264
	txStreams := BuildCameraStreams(txCam, 8554)
	if txStreams["pet_cam_main_raw"] != txCam.MainStreamURL {
		t.Fatalf("expected _main_raw to hold rtspx:// in transcode mode, got %+v", txStreams)
	}
	if txStreams["pet_cam_main"] != "ffmpeg:pet_cam_main_raw#width=-2#height=1080#video=h264#bitrate=2000k#audio=aac" {
		t.Fatalf("unexpected transcoded _main: %q", txStreams["pet_cam_main"])
	}
	if txStreams["pet_cam_sub"] != "ffmpeg:pet_cam_main_raw#width=-2#height=360#video=h264#bitrate=512k#audio=aac" {
		t.Fatalf("unexpected transcoded _sub: %q", txStreams["pet_cam_sub"])
	}

	// FFmpeg engine with rtsps:// wraps with ffmpeg:...+copy in passthrough and direct transcode in transcode_h264.
	ffPassCam := config.Camera{
		Slug:          "pet_cam",
		Enabled:       true,
		Provider:      "wyze",
		CodecMode:     config.CodecPassthrough,
		AudioEnabled:  true,
		Height:        1080,
		MainStreamURL: "rtsps://pet:sec@10.1.20.55:322/stream0",
		Metadata:      map[string]string{"rtsp_engine": "ffmpeg"},
	}
	ffPassStreams := BuildCameraStreams(ffPassCam, 8554)
	if ffPassStreams["pet_cam_main"] != "ffmpeg:rtsps://pet:sec@10.1.20.55:322/stream0#video=copy#audio=copy" {
		t.Fatalf("unexpected ffmpeg rtsps passthrough stream: %+v", ffPassStreams)
	}
	ffTxCam := ffPassCam
	ffTxCam.CodecMode = config.CodecTranscodeH264
	ffTxStreams := BuildCameraStreams(ffTxCam, 8554)
	if ffTxStreams["pet_cam_main"] != "ffmpeg:rtsps://pet:sec@10.1.20.55:322/stream0#width=-2#height=1080#video=h264#bitrate=2000k#audio=aac" {
		t.Fatalf("unexpected ffmpeg rtsps transcode stream: %+v", ffTxStreams)
	}
}

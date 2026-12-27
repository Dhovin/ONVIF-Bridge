package wyze

import (
	"strings"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

func TestParseAndBuildLocalRTSPURL(t *testing.T) {
	// RTSPS URL with special characters in password, /stream0 path, and trailing #fragment stripped.
	cfg, host, err := ParseLocalRTSPURL("rtsps://petcam:p%40ss%3Aword@10.1.20.55/stream0#backchannel=0#timeout=15")
	if err != nil {
		t.Fatalf("ParseLocalRTSPURL failed: %v", err)
	}
	if cfg.Scheme != "rtsps" || cfg.Port != 322 || cfg.Path != "/stream0" || host != "10.1.20.55" || cfg.Username != "petcam" || cfg.Password != "p@ss:word" {
		t.Fatalf("unexpected parsed cfg=%+v host=%q", cfg, host)
	}

	built, err := BuildLocalRTSPURL(cfg, host)
	if err != nil {
		t.Fatalf("BuildLocalRTSPURL failed: %v", err)
	}
	if !strings.HasPrefix(built, "rtspx://") || !strings.Contains(built, "@10.1.20.55:322/stream0#backchannel=0#timeout=15") || !strings.Contains(built, "p%40ss%3Aword") {
		t.Fatalf("unexpected built rtspx URL: %q", built)
	}
	// FFmpeg engine builds standard rtsps:// without rtspx:// or #fragments.
	cfgFF := cfg
	cfgFF.Engine = "ffmpeg"
	builtFF, err := BuildLocalRTSPURL(cfgFF, host)
	if err != nil || !strings.HasPrefix(builtFF, "rtsps://") || strings.Contains(builtFF, "#") {
		t.Fatalf("unexpected built ffmpeg rtsps URL: %q err=%v", builtFF, err)
	}
	if disp := BuildDisplayRTSPURL(cfg, host); disp != "rtsps://10.1.20.55:322/stream0" {
		t.Fatalf("unexpected display URL: %q", disp)
	}

	// Standard RTSP defaults to port 554 and /live when omitted.
	cfg2, host2, err := ParseLocalRTSPURL("rtsp://user1:pass1@10.1.20.60")
	if err != nil {
		t.Fatalf("ParseLocalRTSPURL rtsp failed: %v", err)
	}
	if cfg2.Scheme != "rtsp" || cfg2.Port != 554 || cfg2.Path != "/live" || host2 != "10.1.20.60" {
		t.Fatalf("unexpected rtsp parsed cfg=%+v host=%q", cfg2, host2)
	}
	built2, err := BuildLocalRTSPURL(cfg2, host2)
	if err != nil || built2 != "rtsp://user1:pass1@10.1.20.60:554/live#backchannel=0#timeout=15" {
		t.Fatalf("unexpected built rtsp URL: %q err=%v", built2, err)
	}

	// Invalid scheme rejected.
	if _, _, err := ParseLocalRTSPURL("http://10.1.20.55/live"); err == nil {
		t.Fatalf("expected error for http scheme")
	}
	// Missing host rejected.
	if _, _, err := ParseLocalRTSPURL("rtsp:///live"); err == nil {
		t.Fatalf("expected error for missing host")
	}
	// Out-of-range port rejected.
	if _, _, err := ParseLocalRTSPURL("rtsp://10.1.20.55:70000/live"); err == nil {
		t.Fatalf("expected error for invalid port")
	}
}

func TestRebuildLocalRTSPStreamAndMigrateSkip(t *testing.T) {
	cam := config.Camera{
		Provider:         "wyze",
		ProviderDeviceID: "2CAA8E112233",
		Model:            "WYZE_CAKP2JFUS",
		MainStreamURL:    "rtspx://pet:sec@10.1.20.10:322/stream0",
		SubStreamURL:     "wyze://10.1.20.10?subtype=sd",
		Metadata: map[string]string{
			"local_ip": "10.1.20.99",
		},
	}
	ApplyLocalRTSPMetadata(cam.Metadata, LocalRTSPConfig{
		Scheme:   "rtsps",
		Port:     322,
		Path:     "/stream0",
		Username: "pet",
		Password: "sec",
	})

	rebuilt, changed := RebuildLocalRTSPStream(cam)
	if !changed {
		t.Fatalf("expected RebuildLocalRTSPStream to update host IP from 10.1.20.10 -> 10.1.20.99")
	}
	if rebuilt.MainStreamURL != "rtspx://pet:sec@10.1.20.99:322/stream0#backchannel=0#timeout=15" || rebuilt.SubStreamURL != "" || rebuilt.Metadata["stream_backend"] != LocalRTSPBackend {
		t.Fatalf("unexpected rebuilt camera: %+v", rebuilt)
	}

	// Host override pins IP even if local_ip changes.
	rebuilt.Metadata["rtsp_host_override"] = "10.1.20.200"
	rebuilt.Metadata["local_ip"] = "10.1.20.123"
	pinned, changed2 := RebuildLocalRTSPStream(rebuilt)
	if !changed2 || pinned.MainStreamURL != "rtspx://pet:sec@10.1.20.200:322/stream0#backchannel=0#timeout=15" {
		t.Fatalf("expected host override to take precedence, got changed=%v url=%q", changed2, pinned.MainStreamURL)
	}

	// MigrateLegacyCamera must skip cameras with local_rtsp=true.
	if _, mig := MigrateLegacyCamera(pinned, map[string]string{"stream_mode": "kvs"}, 8100); mig {
		t.Fatalf("expected MigrateLegacyCamera to skip local RTSP override camera")
	}
}

func TestSupportsLocalRTSP(t *testing.T) {
	if !SupportsLocalRTSP("WYZE_CAKP2JFUS") || !SupportsLocalRTSP("WYZEC1-JZ") || !SupportsLocalRTSP("WYZECP1_JEF") {
		t.Fatalf("expected v3/v2/Pan v1 to report supported")
	}
	if SupportsLocalRTSP("HL_CAM4") {
		t.Fatalf("expected HL_CAM4 not in known RTSP firmware list")
	}
}

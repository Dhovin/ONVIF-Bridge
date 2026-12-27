package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestManagerRingBufferAndLevel(t *testing.T) {
	mgr := NewManager(false, 3)
	if mgr.IsDebug() {
		t.Fatalf("expected initial debug=false")
	}

	var rawOut bytes.Buffer
	slogOut := mgr.SlogWriter(&rawOut)
	logger := slog.New(slog.NewTextHandler(slogOut, &slog.HandlerOptions{Level: mgr.Level}))

	logger.Debug("hidden debug line")
	if len(mgr.Lines("", 10)) != 0 {
		t.Fatalf("expected debug line suppressed at INFO level")
	}

	mgr.SetDebug(true)
	if !mgr.IsDebug() {
		t.Fatalf("expected debug=true after SetDebug(true)")
	}
	logger.Debug("visible debug line", "k", "v")
	logger.Info("line 2")
	logger.Info("line 3")
	logger.Info("line 4")

	// Ring capacity is 3, so oldest line should be evicted cleanly.
	lines := mgr.Lines("bridge", 10)
	if len(lines) != 3 {
		t.Fatalf("expected 3 buffered lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0].Line, "line 2") || !strings.Contains(lines[2].Line, "line 4") {
		t.Fatalf("unexpected ring order after eviction: %+v", lines)
	}

	// Subprocess source tagging & filtering.
	g2rW := mgr.SubprocessWriter("go2rtc", &bytes.Buffer{})
	_, _ = g2rW.Write([]byte("12:00:00 INF partial"))
	_, _ = g2rW.Write([]byte(" line complete\n"))
	g2rLines := mgr.Lines("go2rtc", 10)
	if len(g2rLines) != 1 || g2rLines[0].Line != "12:00:00 INF partial line complete" {
		t.Fatalf("expected buffered go2rtc line, got %+v", g2rLines)
	}
	if len(mgr.Lines("bridge", 10)) != 2 {
		t.Fatalf("expected bridge filter to exclude go2rtc lines")
	}
}

func TestSecretAndURLRedaction(t *testing.T) {
	in := `Authorization: Bearer tok_secret_123 password=myPass! client_secret=GOCSPX-secret {"refresh_token":"1//refTok","api_key":"wyzeSecret60"}`
	red := RedactSecrets(in)
	for _, secret := range []string{"tok_secret_123", "myPass!", "GOCSPX-secret", "1//refTok", "wyzeSecret60"} {
		if strings.Contains(red, secret) {
			t.Fatalf("secret %q leaked in %q", secret, red)
		}
	}

	nestURL := "nest:?client_id=cid-1&client_secret=GOCSPX-abc&project_id=proj-1&refresh_token=1%2F%2Fxyz&device_id=DEV1&protocols=WEB_RTC"
	redNest := RedactURL(nestURL)
	if strings.Contains(redNest, "GOCSPX-abc") || strings.Contains(redNest, "1%2F%2Fxyz") || strings.Contains(redNest, "1//xyz") {
		t.Fatalf("nest secrets leaked in RedactURL: %q", redNest)
	}
	if !strings.Contains(redNest, "device_id=DEV1") || !strings.Contains(redNest, "protocols=WEB_RTC") {
		t.Fatalf("expected non-secret params preserved in %q", redNest)
	}

	wyzeURL := "wyze://10.1.20.46?uid=UID1&enr=SECRET_ENR&mac=80482C28CE69&subtype=hd"
	redWyze := RedactURL(wyzeURL)
	if strings.Contains(redWyze, "SECRET_ENR") || !strings.Contains(redWyze, "mac=80482C28CE69") {
		t.Fatalf("unexpected wyze URL redaction: %q", redWyze)
	}

	hassURL := "hass://127.0.0.1:8080?entity_id=AVPHwEu1&token=onvif-bridge"
	redHass := RedactURL(hassURL)
	if strings.Contains(redHass, "onvif-bridge") || !strings.Contains(redHass, "entity_id=AVPHwEu1") {
		t.Fatalf("unexpected hass URL redaction: %q", redHass)
	}

	rtspxURL := "rtspx://petcam:mySecret123@10.1.20.55:322/stream0#backchannel=0#timeout=15"
	redRTSPX := RedactURL(rtspxURL)
	if strings.Contains(redRTSPX, "mySecret123") || !strings.Contains(redRTSPX, "10.1.20.55:322/stream0#backchannel=0#timeout=15") || strings.Contains(redRTSPX, "%23") {
		t.Fatalf("unexpected rtspx URL redaction: %q", redRTSPX)
	}
	ffRTSPX := RedactURL("ffmpeg:" + rtspxURL + "#video=h264")
	if strings.Contains(ffRTSPX, "mySecret123") || !strings.HasPrefix(ffRTSPX, "ffmpeg:rtspx://") || strings.Contains(ffRTSPX, "%23") {
		t.Fatalf("unexpected ffmpeg:rtspx URL redaction: %q", ffRTSPX)
	}
}

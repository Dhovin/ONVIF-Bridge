package store

import (
	"strings"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

func testBootstrap(dir string) config.BootstrapConfig {
	return config.BootstrapConfig{
		DataDir:          dir,
		WebPort:          8080,
		Go2RTCAPIPort:    1984,
		Go2RTCRTSPPort:   8554,
		AdvertiseIP:      "192.168.1.50",
		NetworkMode:      config.NetworkModePorts,
		BaseONVIFPort:    8001,
		MacvlanParent:    "eth0",
		DefaultONVIFUser: "onvif",
		DefaultONVIFPass: "onvif1234",
	}
}

func TestStoreSaveReloadAndIdentityStability(t *testing.T) {
	dir := t.TempDir()
	boot := testBootstrap(dir)

	st, err := New(dir, boot)
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}

	discovered := []provider.DiscoveredCamera{
		{
			DeviceID:        "2CAA8E112233",
			Name:            "Front Porch",
			Manufacturer:    "WYZE",
			Model:           "HL_CAM4",
			FirmwareVersion: "4.52.8.1234",
			HardwareMAC:     "2CAA8E112233",
			LocalIP:         "192.168.1.101",
			MainStreamURL:   "wyze://192.168.1.101?uid=UID1&enr=ENR1&mac=2CAA8E112233&model=HL_CAM4&dtls=true&subtype=hd",
			SubStreamURL:    "wyze://192.168.1.101?uid=UID1&enr=ENR1&mac=2CAA8E112233&model=HL_CAM4&dtls=true&subtype=sd",
			Online:          true,
		},
		{
			DeviceID:        "2CAA8E445566",
			Name:            "Driveway",
			Manufacturer:    "WYZE",
			Model:           "WYZE_CAKP2JFUS",
			FirmwareVersion: "4.36.11.7095",
			HardwareMAC:     "2CAA8E445566",
			LocalIP:         "192.168.1.102",
			MainStreamURL:   "wyze://192.168.1.102?uid=UID2&enr=ENR2&mac=2CAA8E445566&model=WYZE_CAKP2JFUS&dtls=true&subtype=hd",
			Online:          true,
		},
	}

	cams, err := st.UpsertDiscoveredCameras("acc-1", "wyze", discovered)
	if err != nil {
		t.Fatalf("UpsertDiscoveredCameras failed: %v", err)
	}
	if len(cams) != 2 {
		t.Fatalf("expected 2 cameras, got %d", len(cams))
	}
	if cams[0].ONVIFPort != 8001 || cams[1].ONVIFPort != 8002 {
		t.Fatalf("unexpected port allocation: %d, %d", cams[0].ONVIFPort, cams[1].ONVIFPort)
	}
	if !strings.HasPrefix(cams[0].VirtualMAC, "02:") {
		t.Fatalf("expected locally administered MAC starting with 02:, got %s", cams[0].VirtualMAC)
	}
	if cams[0].VirtualMAC == cams[1].VirtualMAC {
		t.Fatalf("expected unique virtual MACs, both got %s", cams[0].VirtualMAC)
	}
	if cams[0].UUID == cams[1].UUID {
		t.Fatalf("expected unique UUIDs, both got %s", cams[0].UUID)
	}

	origUUID := cams[0].UUID
	origMAC := cams[0].VirtualMAC
	origPort := cams[0].ONVIFPort

	// Re-sync with changed LAN IP and rotated ENR key
	discovered[0].LocalIP = "192.168.1.222"
	discovered[0].MainStreamURL = "wyze://192.168.1.222?uid=UID1&enr=NEW_ENR&mac=2CAA8E112233&model=HL_CAM4&dtls=true&subtype=hd"

	updated, err := st.UpsertDiscoveredCameras("acc-1", "wyze", discovered[:1])
	if err != nil {
		t.Fatalf("re-sync UpsertDiscoveredCameras failed: %v", err)
	}
	if updated[0].UUID != origUUID || updated[0].VirtualMAC != origMAC || updated[0].ONVIFPort != origPort {
		t.Fatalf("identity changed across re-sync: uuid=%s/%s mac=%s/%s port=%d/%d",
			updated[0].UUID, origUUID, updated[0].VirtualMAC, origMAC, updated[0].ONVIFPort, origPort)
	}
	if !strings.Contains(updated[0].MainStreamURL, "NEW_ENR") {
		t.Fatalf("expected updated stream URL with NEW_ENR, got %s", updated[0].MainStreamURL)
	}

	// Reload from disk and verify persistence
	st2, err := New(dir, boot)
	if err != nil {
		t.Fatalf("reload store failed: %v", err)
	}
	reloaded := st2.ListCameras()
	if len(reloaded) != 2 {
		t.Fatalf("expected 2 reloaded cameras, got %d", len(reloaded))
	}
	if reloaded[0].UUID != origUUID || reloaded[0].VirtualMAC != origMAC {
		t.Fatalf("persisted identity mismatch after reload")
	}
}

func TestNestCameraDefaultsToTranscodeAndPreservesUserOverride(t *testing.T) {
	dir := t.TempDir()
	boot := testBootstrap(dir)
	st, err := New(dir, boot)
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}

	discovered := []provider.DiscoveredCamera{
		{
			DeviceID:      "nest-dev-1",
			Name:          "Office Camera",
			Manufacturer:  "Google Nest",
			Model:         "Nest Camera",
			MainStreamURL: "nest:?device_id=nest-dev-1",
			Online:        true,
			Metadata:      map[string]string{"stream_backend": "go2rtc-nest"},
		},
	}

	cams, err := st.UpsertDiscoveredCameras("acc-nest", "nest", discovered)
	if err != nil {
		t.Fatalf("UpsertDiscoveredCameras failed: %v", err)
	}
	if len(cams) != 1 || cams[0].CodecMode != config.CodecTranscodeH264 {
		t.Fatalf("expected new Nest camera to default to transcode_h264, got %+v", cams)
	}
	if cams[0].Metadata["nest_transcode_migrated"] != "true" {
		t.Fatalf("expected nest_transcode_migrated metadata flag, got %+v", cams[0].Metadata)
	}

	// Simulate user explicitly switching back to passthrough; re-sync must preserve both user choice and migration flag.
	if _, err := st.UpdateCamera(cams[0].ID, func(c *config.Camera) error {
		c.CodecMode = config.CodecPassthrough
		return nil
	}); err != nil {
		t.Fatalf("UpdateCamera failed: %v", err)
	}

	reSynced, err := st.UpsertDiscoveredCameras("acc-nest", "nest", discovered)
	if err != nil {
		t.Fatalf("re-sync UpsertDiscoveredCameras failed: %v", err)
	}
	if reSynced[0].CodecMode != config.CodecPassthrough || reSynced[0].Metadata["nest_transcode_migrated"] != "true" {
		t.Fatalf("expected user CodecMode override and migration flag preserved across re-sync, got %+v", reSynced[0])
	}
}

func TestResyncPreservesUserStreamEdits(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir, testBootstrap(dir))
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}
	discovered := []provider.DiscoveredCamera{{
		DeviceID:      "hub-1",
		Name:          "Great Room",
		Model:         "Nest Hub Max",
		MainStreamURL: "nest:?client_id=c&device_id=hub-1&protocols=WEB_RTC&refresh_token=old",
		Width:         1920,
		Height:        1080,
		Online:        true,
	}}
	cams, err := st.UpsertDiscoveredCameras("acc", "nest", discovered)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// User switches protocol, sets a sub stream, and corrects the dimensions.
	if _, err := st.UpdateCamera(cams[0].ID, func(c *config.Camera) error {
		c.MainStreamURL = strings.Replace(c.MainStreamURL, "WEB_RTC", "RTSP", 1)
		c.SubStreamURL = "ffmpeg:great_room_main#height=360"
		c.Width, c.Height, c.FPS = 1152, 864, 10
		if c.Metadata == nil {
			c.Metadata = map[string]string{}
		}
		c.Metadata[config.MetaUserSubStreamURL] = "1"
		c.Metadata[config.MetaUserDimensions] = "1"
		return nil
	}); err != nil {
		t.Fatalf("update: %v", err)
	}

	// Re-sync with a refreshed token: token updates, user choices survive.
	discovered[0].MainStreamURL = "nest:?client_id=c&device_id=hub-1&protocols=WEB_RTC&refresh_token=new"
	re, err := st.UpsertDiscoveredCameras("acc", "nest", discovered)
	if err != nil {
		t.Fatalf("re-sync: %v", err)
	}
	c := re[0]
	if !strings.Contains(c.MainStreamURL, "protocols=RTSP") || strings.Contains(c.MainStreamURL, "WEB_RTC") {
		t.Fatalf("user protocol not preserved: %q", c.MainStreamURL)
	}
	if !strings.Contains(c.MainStreamURL, "refresh_token=new") {
		t.Fatalf("refreshed credentials not applied: %q", c.MainStreamURL)
	}
	if c.SubStreamURL != "ffmpeg:great_room_main#height=360" {
		t.Fatalf("user sub stream not preserved: %q", c.SubStreamURL)
	}
	if c.Width != 1152 || c.Height != 864 || c.FPS != 10 {
		t.Fatalf("user dimensions not preserved: %dx%d@%d", c.Width, c.Height, c.FPS)
	}
	if c.Metadata[config.MetaUserSubStreamURL] != "1" || c.Metadata[config.MetaUserDimensions] != "1" {
		t.Fatalf("user flags lost: %+v", c.Metadata)
	}
}

func TestPreserveStreamProtocols(t *testing.T) {
	cases := []struct{ existing, discovered, want string }{
		{"", "nest:?a=1&protocols=WEB_RTC", "nest:?a=1&protocols=WEB_RTC"},
		{"nest:?a=1", "nest:?a=2&protocols=WEB_RTC", "nest:?a=2&protocols=WEB_RTC"},
		{"nest:?a=1&protocols=RTSP", "nest:?a=2&protocols=WEB_RTC", "nest:?a=2&protocols=RTSP"},
		{"rtsp://x?protocols=RTSP", "nest:?protocols=WEB_RTC", "nest:?protocols=WEB_RTC"},
	}
	for _, tc := range cases {
		if got := PreserveStreamProtocols(tc.existing, tc.discovered); got != tc.want {
			t.Errorf("PreserveStreamProtocols(%q, %q) = %q, want %q", tc.existing, tc.discovered, got, tc.want)
		}
	}
}

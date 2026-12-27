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
	if len(cams) != 1 || cams[0].CodecMode != config.CodecTranscodeH264 || !cams[0].KeepAlive {
		t.Fatalf("expected new Nest camera to default to transcode_h264 and keep_alive=true, got %+v", cams)
	}
	if cams[0].Metadata["nest_transcode_migrated"] != "true" || cams[0].Metadata["nest_keepalive_migrated"] != "true" {
		t.Fatalf("expected nest migration metadata flags, got %+v", cams[0].Metadata)
	}

	// Simulate user explicitly switching back to passthrough and disabling keep_alive; re-sync must preserve both user choices and migration flags.
	if _, err := st.UpdateCamera(cams[0].ID, func(c *config.Camera) error {
		c.CodecMode = config.CodecPassthrough
		c.KeepAlive = false
		return nil
	}); err != nil {
		t.Fatalf("UpdateCamera failed: %v", err)
	}

	reSynced, err := st.UpsertDiscoveredCameras("acc-nest", "nest", discovered)
	if err != nil {
		t.Fatalf("re-sync UpsertDiscoveredCameras failed: %v", err)
	}
	if reSynced[0].CodecMode != config.CodecPassthrough || reSynced[0].KeepAlive ||
		reSynced[0].Metadata["nest_transcode_migrated"] != "true" || reSynced[0].Metadata["nest_keepalive_migrated"] != "true" {
		t.Fatalf("expected user CodecMode/KeepAlive overrides and migration flags preserved across re-sync, got %+v", reSynced[0])
	}
}

func TestSyncSubStreamAndProportionalDimensions(t *testing.T) {
	dir := t.TempDir()
	boot := testBootstrap(dir)
	st, err := New(dir, boot)
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}

	discovered := []provider.DiscoveredCamera{
		{
			DeviceID:      "db-1",
			Name:          "Front Doorbell",
			Manufacturer:  "Google Nest",
			Model:         "Nest Doorbell",
			MainStreamURL: "nest:?device_id=db-1",
			Width:         1440,
			Height:        1440,
			Online:        true,
		},
		{
			DeviceID:      "2CAA8E998877",
			Name:          "Back Yard Cam",
			Manufacturer:  "Wyze",
			Model:         "HL_CAM4",
			HardwareMAC:   "2CAA8E998877",
			MainStreamURL: "wyze://10.1.20.46?subtype=hd",
			SubStreamURL:  "wyze://10.1.20.46?subtype=sd",
			Width:         2560,
			Height:        1440,
			Online:        true,
		},
	}

	cams, err := st.UpsertDiscoveredCameras("acc-1", "mixed", discovered)
	if err != nil {
		t.Fatalf("UpsertDiscoveredCameras failed: %v", err)
	}
	if cams[0].SubWidth != 360 || cams[0].SubHeight != 360 {
		t.Fatalf("expected 1440x1440 doorbell proportional sub 360x360, got %dx%d", cams[0].SubWidth, cams[0].SubHeight)
	}
	if cams[1].SubWidth != 640 || cams[1].SubHeight != 360 {
		t.Fatalf("expected 2560x1440 cam proportional sub 640x360, got %dx%d", cams[1].SubWidth, cams[1].SubHeight)
	}
	if cams[1].SubStreamURL != "wyze://10.1.20.46?subtype=sd" {
		t.Fatalf("expected native wyze SubStreamURL stored on sync, got %q", cams[1].SubStreamURL)
	}

	// Custom manual SubStreamURL on single-stream camera is preserved across account sync.
	if _, err := st.UpdateCamera(cams[0].ID, func(c *config.Camera) error {
		c.SubStreamURL = "rtsp://192.168.10.99/custom_sub"
		return nil
	}); err != nil {
		t.Fatalf("UpdateCamera failed: %v", err)
	}

	// Re-sync: switches Wyze from wyze:// to single-stream native-kvs (must clear stale wyze:// sub URL)
	// while preserving custom rtsp:// sub URL on doorbell and updating offered substreams.
	discovered[1].MainStreamURL = "webrtc:http://127.0.0.1:8100/api/wyze/signaling/2CAA8E998877?kvs#format=wyze"
	discovered[1].SubStreamURL = ""

	reSynced, err := st.UpsertDiscoveredCameras("acc-1", "mixed", discovered)
	if err != nil {
		t.Fatalf("re-sync failed: %v", err)
	}
	if reSynced[0].SubStreamURL != "rtsp://192.168.10.99/custom_sub" {
		t.Fatalf("expected custom user SubStreamURL preserved on single-stream sync, got %q", reSynced[0].SubStreamURL)
	}
	if reSynced[1].SubStreamURL != "" {
		t.Fatalf("expected stale wyze:// SubStreamURL cleared when switching to single-stream KVS, got %q", reSynced[1].SubStreamURL)
	}
}

func TestUpsertPreservesWyzeLocalRTSPOverride(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir, testBootstrap(dir))
	if err != nil {
		t.Fatal(err)
	}

	initial := []provider.DiscoveredCamera{
		{
			DeviceID:      "2CAA8E556677",
			Name:          "Pet Cam",
			Manufacturer:  "Wyze",
			Model:         "WYZE_CAKP2JFUS",
			HardwareMAC:   "2CAA8E556677",
			MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/2CAA8E556677?kvs#format=wyze",
			Online:        true,
			Metadata: map[string]string{
				"local_ip":       "10.1.20.11",
				"p2p_id":         "UID_OLD",
				"enr":            "ENR_OLD",
				"dtls":           "true",
				"stream_backend": "native-kvs",
			},
		},
	}
	cams, err := st.UpsertDiscoveredCameras("acc-wyze", "wyze", initial)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.UpdateCamera(cams[0].ID, func(c *config.Camera) error {
		c.MainStreamURL = "rtspx://pet:secret@10.1.20.11:322/stream0"
		c.SubStreamURL = ""
		c.Metadata["local_rtsp"] = "true"
		c.Metadata["rtsp_scheme"] = "rtsps"
		c.Metadata["rtsp_port"] = "322"
		c.Metadata["rtsp_path"] = "/stream0"
		c.Metadata["rtsp_user"] = "pet"
		c.Metadata["rtsp_pass"] = "secret"
		c.Metadata["stream_backend"] = "wyze-local-rtsp"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Re-sync returns new cloud IP/enr/p2p_id and KVS URL; store must keep RTSP override AND update cloud metadata.
	resyncInput := []provider.DiscoveredCamera{
		{
			DeviceID:      "2CAA8E556677",
			Name:          "Pet Cam",
			Manufacturer:  "Wyze",
			Model:         "WYZE_CAKP2JFUS",
			HardwareMAC:   "2CAA8E556677",
			MainStreamURL: "wyze://10.1.20.22?subtype=hd",
			SubStreamURL:  "wyze://10.1.20.22?subtype=sd",
			Online:        true,
			Metadata: map[string]string{
				"local_ip":       "10.1.20.22",
				"p2p_id":         "UID_NEW",
				"enr":            "ENR_NEW",
				"dtls":           "true",
				"stream_backend": "go2rtc-p2p",
			},
		},
	}
	resynced, err := st.UpsertDiscoveredCameras("acc-wyze", "wyze", resyncInput)
	if err != nil {
		t.Fatal(err)
	}
	got := resynced[0]
	if got.MainStreamURL != "rtspx://pet:secret@10.1.20.11:322/stream0" || got.SubStreamURL != "" {
		t.Fatalf("expected local RTSP stream URLs preserved on sync, got main=%q sub=%q", got.MainStreamURL, got.SubStreamURL)
	}
	if got.Metadata["local_rtsp"] != "true" || got.Metadata["rtsp_pass"] != "secret" || got.Metadata["stream_backend"] != "wyze-local-rtsp" {
		t.Fatalf("expected RTSP metadata preserved, got %+v", got.Metadata)
	}
	if got.Metadata["local_ip"] != "10.1.20.22" || got.Metadata["enr"] != "ENR_NEW" || got.Metadata["p2p_id"] != "UID_NEW" {
		t.Fatalf("expected fresh cloud metadata updated, got %+v", got.Metadata)
	}
}

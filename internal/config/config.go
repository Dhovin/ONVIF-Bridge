package config

import (
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	NetworkModePorts   = "ports"
	NetworkModeMacvlan = "macvlan"

	CodecPassthrough   = "passthrough"
	CodecTranscodeH264 = "transcode_h264"
	// CodecPassthroughAAC passes the source video through untouched (no FFmpeg in the
	// video path) and adds a separate FFmpeg audio-only AAC track. Useful for sources
	// whose audio UniFi Protect rejects (e.g. Opus from Google Nest WebRTC).
	CodecPassthroughAAC = "passthrough_aac"

	// Camera.Metadata keys recording settings the user changed by hand, so that
	// re-discovering an account (Sync) does not overwrite them.
	MetaUserSubStreamURL = "user_sub_stream_url"
	MetaUserDimensions   = "user_dimensions"

	HWAccelAuto  = "auto"
	HWAccelNVENC = "nvenc"
	HWAccelCPU   = "cpu"
)

// NormalizeHWAccel normalizes a hardware acceleration mode to "auto", "nvenc", or "cpu".
func NormalizeHWAccel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case HWAccelNVENC, "cuda", "gpu":
		return HWAccelNVENC
	case HWAccelCPU, "software", "off", "none":
		return HWAccelCPU
	default:
		return HWAccelAuto
	}
}

// BootstrapConfig holds startup configuration read from environment variables.
type BootstrapConfig struct {
	DataDir          string
	WebPort          int
	Go2RTCBin        string
	Go2RTCURL        string
	Go2RTCAPIPort    int
	Go2RTCRTSPPort   int
	AdvertiseIP      string
	NetworkMode      string
	BaseONVIFPort    int
	MacvlanParent    string
	DefaultONVIFUser string
	DefaultONVIFPass string
	DebugMode        bool
	HWAccel          string
}

// Settings holds persistent runtime settings editable from the Web UI.
type Settings struct {
	AdvertiseIP         string `json:"advertise_ip"`
	NetworkMode         string `json:"network_mode"`
	BaseONVIFPort       int    `json:"base_onvif_port"`
	MacvlanParent       string `json:"macvlan_parent"`
	Go2RTCRTSPPort      int    `json:"go2rtc_rtsp_port"`
	DefaultONVIFUser    string `json:"default_onvif_user"`
	DefaultONVIFPass    string `json:"default_onvif_pass"`
	WSDiscoveryDisabled bool   `json:"ws_discovery_disabled,omitempty"`
	DebugMode           bool   `json:"debug_mode,omitempty"`
	HWAccel             string `json:"hw_accel,omitempty"`
}

// Account represents a connected third-party camera service account.
type Account struct {
	ID          string            `json:"id"`
	Provider    string            `json:"provider"`
	Name        string            `json:"name"`
	Credentials map[string]string `json:"credentials"`
	Tokens      map[string]string `json:"tokens,omitempty"`
	LastSync    string            `json:"last_sync,omitempty"`
	LastError   string            `json:"last_error,omitempty"`
}

// Camera represents a managed virtual ONVIF camera backed by a stream source.
type Camera struct {
	ID               string            `json:"id"`
	Slug             string            `json:"slug"`
	AccountID        string            `json:"account_id,omitempty"`
	Provider         string            `json:"provider"`
	ProviderDeviceID string            `json:"provider_device_id"`
	Name             string            `json:"name"`
	Manufacturer     string            `json:"manufacturer"`
	Model            string            `json:"model"`
	FirmwareVersion  string            `json:"firmware_version"`
	SerialNumber     string            `json:"serial_number"`
	UUID             string            `json:"uuid"`
	VirtualMAC       string            `json:"virtual_mac"`
	ONVIFPort        int               `json:"onvif_port"`
	AssignedIP       string            `json:"assigned_ip,omitempty"`
	ONVIFUser        string            `json:"onvif_user,omitempty"`
	ONVIFPass        string            `json:"onvif_pass,omitempty"`
	MainStreamURL    string            `json:"main_stream_url"`
	SubStreamURL     string            `json:"sub_stream_url,omitempty"`
	Width            int               `json:"width"`
	Height           int               `json:"height"`
	SubWidth         int               `json:"sub_width"`
	SubHeight        int               `json:"sub_height"`
	FPS              int               `json:"fps"`
	AudioEnabled     bool              `json:"audio_enabled"`
	CodecMode        string            `json:"codec_mode"`
	Enabled          bool              `json:"enabled"`
	Online           bool              `json:"online"`
	DiscoveryHidden  bool              `json:"discovery_hidden,omitempty"`
	AdoptedBy        string            `json:"adopted_by,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// State is the full persistent configuration state serialized to config.json.
type State struct {
	Settings Settings  `json:"settings"`
	Accounts []Account `json:"accounts"`
	Cameras  []Camera  `json:"cameras"`
}

// LoadBootstrap reads environment variables and fills sensible defaults.
func LoadBootstrap() BootstrapConfig {
	advertiseIP := strings.TrimSpace(os.Getenv("ADVERTISE_IP"))
	if advertiseIP == "" {
		advertiseIP = DetectOutboundIP()
	}

	netMode := strings.ToLower(strings.TrimSpace(getEnv("NETWORK_MODE", NetworkModePorts)))
	if netMode != NetworkModeMacvlan {
		netMode = NetworkModePorts
	}

	return BootstrapConfig{
		DataDir:          getEnv("DATA_DIR", "/data"),
		WebPort:          getEnvInt("WEB_PORT", 8080),
		Go2RTCBin:        getEnv("GO2RTC_BIN", "/usr/local/bin/go2rtc"),
		Go2RTCURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("GO2RTC_URL")), "/"),
		Go2RTCAPIPort:    getEnvInt("GO2RTC_API_PORT", 1984),
		Go2RTCRTSPPort:   getEnvInt("GO2RTC_RTSP_PORT", 8554),
		AdvertiseIP:      advertiseIP,
		NetworkMode:      netMode,
		BaseONVIFPort:    getEnvInt("BASE_ONVIF_PORT", 8001),
		MacvlanParent:    getEnv("MACVLAN_PARENT", "eth0"),
		DefaultONVIFUser: getEnv("DEFAULT_ONVIF_USER", "onvif"),
		DefaultONVIFPass: getEnv("DEFAULT_ONVIF_PASS", "onvif1234"),
		DebugMode:        getEnvDebug(),
		HWAccel:          NormalizeHWAccel(os.Getenv("HW_ACCEL")),
	}
}

func getEnvDebug() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("DEBUG")))
	if v == "true" || v == "1" || v == "yes" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("LOG_LEVEL")), "debug")
}

// DefaultSettings builds initial persistent settings from bootstrap config.
func (b BootstrapConfig) DefaultSettings() Settings {
	return Settings{
		AdvertiseIP:      b.AdvertiseIP,
		NetworkMode:      b.NetworkMode,
		BaseONVIFPort:    b.BaseONVIFPort,
		MacvlanParent:    b.MacvlanParent,
		Go2RTCRTSPPort:   b.Go2RTCRTSPPort,
		DefaultONVIFUser: b.DefaultONVIFUser,
		DefaultONVIFPass: b.DefaultONVIFPass,
		DebugMode:        b.DebugMode,
		HWAccel:          NormalizeHWAccel(b.HWAccel),
	}
}

// EffectiveCredentials returns the camera's ONVIF username and password,
// falling back to global defaults when per-camera overrides are empty.
func (c Camera) EffectiveCredentials(s Settings) (string, string) {
	user := c.ONVIFUser
	if user == "" {
		user = s.DefaultONVIFUser
	}
	pass := c.ONVIFPass
	if pass == "" {
		pass = s.DefaultONVIFPass
	}
	return user, pass
}

// EffectivePort returns the ONVIF HTTP port based on the active network mode.
func (c Camera) EffectivePort(s Settings) int {
	if s.NetworkMode == NetworkModeMacvlan && c.AssignedIP != "" {
		return 8000
	}
	if c.ONVIFPort > 0 {
		return c.ONVIFPort
	}
	return s.BaseONVIFPort
}

// DetectOutboundIP returns the preferred non-loopback local IPv4 address.
func DetectOutboundIP() string {
	conn, err := net.Dial("udp4", "1.1.1.1:80")
	if err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.IsLoopback() {
			return addr.IP.String()
		}
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok {
					if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
						return ip4.String()
					}
				}
			}
		}
	}
	return "127.0.0.1"
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

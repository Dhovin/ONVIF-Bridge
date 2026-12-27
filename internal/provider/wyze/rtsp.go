package wyze

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

const (
	LocalRTSPBackend = "wyze-local-rtsp"
	DefaultRTSPPort  = 554
	DefaultRTSPSPort = 322
	DefaultRTSPPath  = "/live"
)

// LocalRTSPConfig stores per-camera local Wyze RTSP / RTSPS settings.
type LocalRTSPConfig struct {
	Scheme       string // "rtsp" or "rtsps"
	Port         int
	Path         string
	Username     string
	Password     string
	HostOverride string
	Engine       string // "go2rtc" (default) or "ffmpeg"
}

// SupportsLocalRTSP reports models with known Wyze RTSP/RTSPS firmware (UI hint only).
func SupportsLocalRTSP(productModel string) bool {
	switch strings.ToUpper(strings.TrimSpace(productModel)) {
	case "WYZE_CAKP2JFUS", "HL_CAM3", "WYZEC1-JZ", "WYZECP1_JEF":
		return true
	default:
		return false
	}
}

// NormalizeLocalRTSPConfig validates and fills defaults for Scheme, Port, and Path.
func NormalizeLocalRTSPConfig(cfg LocalRTSPConfig) (LocalRTSPConfig, error) {
	scheme := strings.ToLower(strings.TrimSpace(cfg.Scheme))
	switch scheme {
	case "", "rtsps", "rtspx":
		scheme = "rtsps"
	case "rtsp":
		scheme = "rtsp"
	default:
		return cfg, errors.New("RTSP protocol must be rtsp or rtsps")
	}
	cfg.Scheme = scheme

	if cfg.Port <= 0 {
		if scheme == "rtsps" {
			cfg.Port = DefaultRTSPSPort
		} else {
			cfg.Port = DefaultRTSPPort
		}
	} else if cfg.Port > 65535 {
		return cfg, errors.New("RTSP port must be between 1 and 65535")
	}

	p := strings.TrimSpace(cfg.Path)
	if p == "" || p == "/" {
		p = DefaultRTSPPath
	} else if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cfg.Path = p
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.HostOverride = strings.TrimSpace(cfg.HostOverride)
	if strings.EqualFold(strings.TrimSpace(cfg.Engine), "ffmpeg") {
		cfg.Engine = "ffmpeg"
	} else {
		cfg.Engine = "go2rtc"
	}
	return cfg, nil
}

// ParseLocalRTSPURL parses a URL copied from the Wyze app (rtsp://, rtsps://, or rtspx://).
func ParseLocalRTSPURL(raw string) (LocalRTSPConfig, string, error) {
	var cfg LocalRTSPConfig
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return cfg, "", errors.New("RTSP URL is empty")
	}
	trimmed, _, _ = strings.Cut(trimmed, "#")
	u, err := url.Parse(trimmed)
	if err != nil {
		return cfg, "", errors.New("invalid RTSP URL: " + err.Error())
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "rtsps", "rtspx":
		cfg.Scheme = "rtsps"
	case "rtsp":
		cfg.Scheme = "rtsp"
	default:
		return cfg, "", errors.New("RTSP URL must start with rtsp:// or rtsps://")
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return cfg, "", errors.New("RTSP URL is missing camera hostname or IP")
	}

	if portStr := u.Port(); portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return cfg, "", errors.New("RTSP URL has invalid port")
		}
		cfg.Port = p
	}

	path := u.Path
	if u.RawQuery != "" {
		if path == "" || path == "/" {
			path = DefaultRTSPPath
		}
		path += "?" + u.RawQuery
	}
	cfg.Path = path

	if u.User != nil {
		cfg.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			cfg.Password = pw
		}
	}

	cfg, err = NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return cfg, "", err
	}
	return cfg, host, nil
}

// BuildRawRTSPURL returns the standard rtsp:// or rtsps:// URL (no rtspx:// or #fragments),
// suitable for FFmpeg and direct RTSP clients.
func BuildRawRTSPURL(cfg LocalRTSPConfig, host string) (string, error) {
	norm, err := NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return "", err
	}
	targetHost := norm.HostOverride
	if targetHost == "" {
		targetHost = strings.TrimSpace(host)
	}
	if targetHost == "" {
		return "", errors.New("camera LAN IP is unknown")
	}
	pathPart := norm.Path
	rawQuery := ""
	if idx := strings.IndexByte(pathPart, '?'); idx >= 0 {
		rawQuery = pathPart[idx+1:]
		pathPart = pathPart[:idx]
	}
	u := url.URL{
		Scheme:   norm.Scheme,
		Host:     net.JoinHostPort(targetHost, strconv.Itoa(norm.Port)),
		Path:     pathPart,
		RawQuery: rawQuery,
	}
	if norm.Username != "" || norm.Password != "" {
		u.User = url.UserPassword(norm.Username, norm.Password)
	}
	return u.String(), nil
}

// BuildLocalRTSPURL returns a go2rtc-compatible RTSP URL.
// For engine="go2rtc", rtsps maps to rtspx:// (TLS without cert verification) and
// appends #backchannel=0#timeout=15 so go2rtc never sends ONVIF backchannel Require headers.
// For engine="ffmpeg", it returns the standard rtsp:// or rtsps:// URL.
func BuildLocalRTSPURL(cfg LocalRTSPConfig, host string) (string, error) {
	norm, err := NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return "", err
	}
	if norm.Engine == "ffmpeg" {
		return BuildRawRTSPURL(norm, host)
	}

	targetHost := norm.HostOverride
	if targetHost == "" {
		targetHost = strings.TrimSpace(host)
	}
	if targetHost == "" {
		return "", errors.New("camera LAN IP is unknown")
	}

	go2rtcScheme := "rtsp"
	if norm.Scheme == "rtsps" {
		go2rtcScheme = "rtspx"
	}

	pathPart := norm.Path
	rawQuery := ""
	if idx := strings.IndexByte(pathPart, '?'); idx >= 0 {
		rawQuery = pathPart[idx+1:]
		pathPart = pathPart[:idx]
	}

	u := url.URL{
		Scheme:   go2rtcScheme,
		Host:     net.JoinHostPort(targetHost, strconv.Itoa(norm.Port)),
		Path:     pathPart,
		RawQuery: rawQuery,
	}
	if norm.Username != "" || norm.Password != "" {
		u.User = url.UserPassword(norm.Username, norm.Password)
	}
	return u.String() + "#backchannel=0#timeout=15", nil
}

// BuildDisplayRTSPURL returns a credential-free display URL (e.g. rtsps://10.1.20.51:322/live).
func BuildDisplayRTSPURL(cfg LocalRTSPConfig, host string) string {
	norm, err := NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return ""
	}
	targetHost := norm.HostOverride
	if targetHost == "" {
		targetHost = strings.TrimSpace(host)
	}
	if targetHost == "" {
		return ""
	}
	pathPart := norm.Path
	rawQuery := ""
	if idx := strings.IndexByte(pathPart, '?'); idx >= 0 {
		rawQuery = pathPart[idx+1:]
		pathPart = pathPart[:idx]
	}
	u := url.URL{
		Scheme:   norm.Scheme,
		Host:     net.JoinHostPort(targetHost, strconv.Itoa(norm.Port)),
		Path:     pathPart,
		RawQuery: rawQuery,
	}
	return u.String()
}

// IsLocalRTSPEnabled reports whether a Wyze camera has the per-camera local RTSP override enabled.
func IsLocalRTSPEnabled(meta map[string]string) bool {
	return meta != nil && strings.EqualFold(strings.TrimSpace(meta["local_rtsp"]), "true")
}

// LocalRTSPFromMetadata reads local RTSP settings from camera metadata.
func LocalRTSPFromMetadata(meta map[string]string) (LocalRTSPConfig, bool) {
	if !IsLocalRTSPEnabled(meta) {
		return LocalRTSPConfig{}, false
	}
	port, _ := strconv.Atoi(strings.TrimSpace(meta["rtsp_port"]))
	cfg, err := NormalizeLocalRTSPConfig(LocalRTSPConfig{
		Scheme:       meta["rtsp_scheme"],
		Port:         port,
		Path:         meta["rtsp_path"],
		Username:     meta["rtsp_user"],
		Password:     meta["rtsp_pass"],
		HostOverride: meta["rtsp_host_override"],
		Engine:       meta["rtsp_engine"],
	})
	if err != nil {
		return LocalRTSPConfig{}, false
	}
	return cfg, true
}

// ApplyLocalRTSPMetadata writes normalized local RTSP settings into camera metadata.
func ApplyLocalRTSPMetadata(meta map[string]string, cfg LocalRTSPConfig) {
	norm, err := NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		norm = cfg
	}
	meta["local_rtsp"] = "true"
	meta["rtsp_scheme"] = norm.Scheme
	meta["rtsp_port"] = strconv.Itoa(norm.Port)
	meta["rtsp_path"] = norm.Path
	meta["rtsp_user"] = norm.Username
	meta["rtsp_pass"] = norm.Password
	meta["rtsp_engine"] = norm.Engine
	if norm.HostOverride != "" {
		meta["rtsp_host_override"] = norm.HostOverride
	} else {
		delete(meta, "rtsp_host_override")
	}
	meta["stream_backend"] = LocalRTSPBackend
}

// ClearLocalRTSPMetadata removes all local RTSP keys from camera metadata.
func ClearLocalRTSPMetadata(meta map[string]string) {
	for _, k := range []string{
		"local_rtsp",
		"rtsp_scheme",
		"rtsp_port",
		"rtsp_path",
		"rtsp_user",
		"rtsp_pass",
		"rtsp_host_override",
		"rtsp_engine",
		"rtsp_has_pass",
	} {
		delete(meta, k)
	}
}

// RebuildLocalRTSPStream recomputes MainStreamURL from metadata and current local_ip
// (or rtsp_host_override). Returns changed=false if local RTSP is disabled or host is unknown.
func RebuildLocalRTSPStream(cam config.Camera) (config.Camera, bool) {
	cfg, ok := LocalRTSPFromMetadata(cam.Metadata)
	if !ok {
		return cam, false
	}
	host := strings.TrimSpace(cam.Metadata["local_ip"])
	builtURL, err := BuildLocalRTSPURL(cfg, host)
	if err != nil {
		return cam, false
	}
	if cam.MainStreamURL == builtURL && cam.SubStreamURL == "" && cam.Metadata["stream_backend"] == LocalRTSPBackend {
		return cam, false
	}
	cam.MainStreamURL = builtURL
	cam.SubStreamURL = ""
	if cam.Metadata == nil {
		cam.Metadata = make(map[string]string)
	}
	cam.Metadata["stream_backend"] = LocalRTSPBackend
	return cam, true
}

package go2rtc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

type wyzeAccountConfig struct {
	APIID    string `yaml:"api_id"`
	APIKey   string `yaml:"api_key"`
	Password string `yaml:"password"`
}

type webrtcICEServer struct {
	URLs []string `yaml:"urls"`
}

type webrtcConfig struct {
	ICEServers []webrtcICEServer `yaml:"ice_servers,omitempty"`
}

type go2rtcConfig struct {
	API struct {
		Listen string `yaml:"listen"`
	} `yaml:"api"`
	RTSP struct {
		Listen string `yaml:"listen"`
	} `yaml:"rtsp"`
	WebRTC  *webrtcConfig                `yaml:"webrtc,omitempty"`
	Log     map[string]string            `yaml:"log"`
	FFmpeg  map[string]string            `yaml:"ffmpeg,omitempty"`
	Wyze    map[string]wyzeAccountConfig `yaml:"wyze,omitempty"`
	Streams map[string]string            `yaml:"streams,omitempty"`
}

// HardwareStatus reports configured and active FFmpeg hardware transcoding capabilities.
type HardwareStatus struct {
	Configured     string `json:"configured"`
	Active         string `json:"active"`
	NVENCAvailable bool   `json:"nvenc_available"`
	NVENCError     string `json:"nvenc_error,omitempty"`
}

// Manager supervises the embedded go2rtc binary (or connects to an external one).
type Manager struct {
	boot   config.BootstrapConfig
	client *Client
	logger *slog.Logger

	mu             sync.Mutex
	cmd            *exec.Cmd
	running        bool
	lastErr        string
	reloading      bool
	reloadDone     chan struct{}
	parentCtx      context.Context
	hasLocalBin    bool
	lastConfigYAML []byte
	stdout         io.Writer
	stderr         io.Writer

	nvencOnce    sync.Once
	nvencAvail   bool
	nvencErr     string
	nvencProbeFn func(ctx context.Context) (bool, string)
}

func (m *Manager) probeNVENC() (bool, string) {
	m.nvencOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if m.nvencProbeFn != nil {
			m.nvencAvail, m.nvencErr = m.nvencProbeFn(ctx)
			return
		}
		m.nvencAvail, m.nvencErr = runNVENCSmokeTest(ctx)
	})
	return m.nvencAvail, m.nvencErr
}

func runNVENCSmokeTest(ctx context.Context) (bool, string) {
	cmd := exec.CommandContext(ctx, "ffmpeg",
		"-hide_banner", "-v", "error",
		"-f", "lavfi", "-i", "color=c=black:s=256x256:r=1",
		"-frames:v", "1",
		"-c:v", "h264_nvenc",
		"-preset:v", "p2",
		"-tune:v", "ll",
		"-rc:v", "cbr",
		"-no-scenecut", "1",
		"-forced-idr", "1",
		"-strict_gop", "1",
		"-aud", "1",
		"-zerolatency", "1",
		"-b:v", "1000k",
		"-maxrate", "1000k",
		"-bufsize", "1000k",
		"-f", "null", "-",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return false, msg
	}
	return true, ""
}

// HardwareStatus returns the resolved hardware acceleration status for configured ("auto", "nvenc", or "cpu").
func (m *Manager) HardwareStatus(configured string) HardwareStatus {
	cfgMode := config.NormalizeHWAccel(configured)
	avail, errMsg := m.probeNVENC()
	active := config.HWAccelCPU
	switch cfgMode {
	case config.HWAccelNVENC:
		active = config.HWAccelNVENC
	case config.HWAccelAuto:
		if avail {
			active = config.HWAccelNVENC
		}
	}
	return HardwareStatus{
		Configured:     cfgMode,
		Active:         active,
		NVENCAvailable: avail,
		NVENCError:     errMsg,
	}
}

// SetOutputWriters sets optional stdout/stderr writers for the supervised go2rtc child process.
func (m *Manager) SetOutputWriters(stdout, stderr io.Writer) {
	m.mu.Lock()
	m.stdout = stdout
	m.stderr = stderr
	m.mu.Unlock()
}

// NewManager creates a go2rtc Manager.
func NewManager(boot config.BootstrapConfig, logger *slog.Logger) *Manager {
	apiURL := boot.Go2RTCURL
	if apiURL == "" {
		apiURL = fmt.Sprintf("http://127.0.0.1:%d", boot.Go2RTCAPIPort)
	}
	return &Manager{
		boot:   boot,
		client: NewClient(apiURL),
		logger: logger,
	}
}

// Client returns the REST client for go2rtc.
func (m *Manager) Client() *Client {
	return m.client
}

// WriteConfig serializes go2rtc.yaml inside DataDir from the current application state.
func (m *Manager) WriteConfig(st config.State) (string, error) {
	cfgPath, _, err := m.SyncConfig(st)
	return cfgPath, err
}

// SyncConfig serializes go2rtc.yaml inside DataDir, writes it only when the content
// changed or the file is missing, and reports whether the configuration changed.
func (m *Manager) SyncConfig(st config.State) (string, bool, error) {
	var cfg go2rtcConfig
	cfg.API.Listen = fmt.Sprintf("127.0.0.1:%d", m.boot.Go2RTCAPIPort)
	cfg.RTSP.Listen = fmt.Sprintf(":%d", st.Settings.Go2RTCRTSPPort)
	cfg.WebRTC = &webrtcConfig{
		ICEServers: []webrtcICEServer{
			{URLs: []string{"stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"}},
		},
	}
	cfg.Log = map[string]string{
		"format": "text",
		"level":  "info",
	}
	if st.Settings.DebugMode {
		cfg.Log["level"] = "debug"
		cfg.Log["webrtc"] = "trace"
	}
	hw := m.HardwareStatus(st.Settings.HWAccel)
	h264Args := "-c:v libx264 -g 30 -keyint_min 15 -sc_threshold 0 -bf 0 -fps_mode vfr -force_key_frames expr:gte(t,n_forced*2) -profile:v main -level:v 4.1 -preset:v superfast -pix_fmt:v yuv420p -x264-params sliced-threads=0:slices=1:rc-lookahead=0:sync-lookahead=0:bframes=0:repeat-headers=1 -bsf:v dump_extra -avoid_negative_ts make_zero -max_muxing_queue_size 1024"
	if hw.Active == config.HWAccelNVENC {
		h264Args = "-c:v h264_nvenc -g 30 -bf 0 -fps_mode vfr -force_key_frames expr:gte(t,n_forced*2) -profile:v main -level:v 4.1 -preset:v p2 -tune:v ll -rc:v cbr -no-scenecut 1 -forced-idr 1 -strict_gop 1 -aud 1 -zerolatency 1 -pix_fmt:v yuv420p -bsf:v dump_extra -avoid_negative_ts make_zero -max_muxing_queue_size 1024"
	}
	cfg.FFmpeg = map[string]string{
		"rtsp": "-fflags +discardcorrupt+nobuffer -flags low_delay -probesize 1000000 -analyzeduration 2000000 -timeout 20000000 -user_agent go2rtc/ffmpeg -rtsp_transport tcp -i {input}",
		"h264": h264Args,
		"aac":  "-c:a aac -ac 1 -b:a 64k -af aresample=async=1000:min_hard_comp=0.100",
	}

	wyzeMap := make(map[string]wyzeAccountConfig)
	for _, acc := range st.Accounts {
		if acc.Provider != "wyze" {
			continue
		}
		email := acc.Credentials["email"]
		if email == "" {
			continue
		}
		wyzeMap[email] = wyzeAccountConfig{
			APIID:    acc.Credentials["api_id"],
			APIKey:   acc.Credentials["api_key"],
			Password: acc.Credentials["password"],
		}
	}
	if len(wyzeMap) > 0 {
		cfg.Wyze = wyzeMap
	}

	rtspPort := st.Settings.Go2RTCRTSPPort
	if rtspPort <= 0 {
		rtspPort = 8554
	}
	streams := make(map[string]string)
	for _, cam := range st.Cameras {
		for k, v := range BuildCameraStreams(cam, rtspPort) {
			streams[k] = v
		}
	}
	if len(streams) > 0 {
		cfg.Streams = streams
	}

	raw, err := yaml.Marshal(&cfg)
	if err != nil {
		return "", false, fmt.Errorf("marshal go2rtc.yaml: %w", err)
	}
	cfgPath := filepath.Join(m.boot.DataDir, "go2rtc.yaml")

	m.mu.Lock()
	defer m.mu.Unlock()

	prev := m.lastConfigYAML
	_, statErr := os.Stat(cfgPath)
	fileExists := statErr == nil
	if prev == nil && fileExists {
		if diskBytes, rerr := os.ReadFile(cfgPath); rerr == nil {
			prev = diskBytes
		}
	}

	changed := prev == nil || !bytes.Equal(prev, raw)
	if changed || !fileExists {
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			return "", false, fmt.Errorf("write go2rtc.yaml: %w", err)
		}
		m.lastConfigYAML = append([]byte(nil), raw...)
	} else if m.lastConfigYAML == nil {
		m.lastConfigYAML = append([]byte(nil), prev...)
	}
	return cfgPath, changed, nil
}

// Start launches and supervises go2rtc until ctx is cancelled.
// If GO2RTC_URL is configured or the binary is absent, it operates in external mode without failing.
func (m *Manager) Start(ctx context.Context, initialState config.State) error {
	hw := m.HardwareStatus(initialState.Settings.HWAccel)
	if m.logger != nil {
		m.logger.Info("FFmpeg H.264 transcode mode resolved",
			"configured", hw.Configured,
			"active", hw.Active,
			"nvenc_available", hw.NVENCAvailable,
			"nvenc_error", hw.NVENCError,
		)
	}
	cfgPath, err := m.WriteConfig(initialState)
	if err != nil {
		return err
	}

	if m.boot.Go2RTCURL != "" {
		m.logger.Info("using external go2rtc instance", "url", m.boot.Go2RTCURL)
		return nil
	}

	if _, err := os.Stat(m.boot.Go2RTCBin); err != nil {
		m.logger.Warn("embedded go2rtc binary not found; running without local go2rtc process", "path", m.boot.Go2RTCBin)
		m.setStatus(false, "go2rtc binary not found")
		return nil
	}

	m.mu.Lock()
	m.parentCtx = ctx
	m.hasLocalBin = true
	m.mu.Unlock()

	readyCh := make(chan struct{})
	var once sync.Once

	go m.superviseLoop(ctx, cfgPath, func() {
		once.Do(func() { close(readyCh) })
	})

	select {
	case <-readyCh:
		return nil
	case <-time.After(8 * time.Second):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Reload rewrites go2rtc.yaml and restarts the supervised local go2rtc process
// so trusted local sources (exec:, ffmpeg:) take effect cleanly.
func (m *Manager) Reload(ctx context.Context, st config.State) error {
	if _, err := m.WriteConfig(st); err != nil {
		return err
	}
	m.mu.Lock()
	if !m.hasLocalBin || m.cmd == nil || m.cmd.Process == nil {
		m.mu.Unlock()
		return nil
	}
	done := make(chan struct{})
	m.reloading = true
	m.reloadDone = done
	proc := m.cmd.Process
	m.mu.Unlock()

	m.logger.Info("reloading embedded go2rtc configuration")
	_ = proc.Kill()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// NeedsYAMLReload reports whether a camera uses a local trusted producer (exec:/ffmpeg:)
// that go2rtc rejects via its REST API and therefore requires go2rtc.yaml reload.
func NeedsYAMLReload(cam config.Camera) bool {
	for _, src := range BuildCameraStreams(cam, 8554) {
		if IsTrustedOnlySource(src) {
			return true
		}
	}
	return false
}

func (m *Manager) superviseLoop(ctx context.Context, cfgPath string, onReady func()) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}

		m.mu.Lock()
		stdout := m.stdout
		stderr := m.stderr
		m.mu.Unlock()
		if stdout == nil {
			stdout = os.Stdout
		}
		if stderr == nil {
			stderr = os.Stderr
		}

		cmd := exec.CommandContext(ctx, m.boot.Go2RTCBin, "-config", cfgPath)
		cmd.Stdout = stdout
		cmd.Stderr = stderr

		m.logger.Info("starting embedded go2rtc", "bin", m.boot.Go2RTCBin, "config", cfgPath)
		if err := cmd.Start(); err != nil {
			m.setStatus(false, err.Error())
			m.logger.Error("failed to start go2rtc", "error", err)
		} else {
			m.mu.Lock()
			m.cmd = cmd
			m.running = true
			m.lastErr = ""
			m.mu.Unlock()

			go func() {
				for i := 0; i < 30; i++ {
					if ctx.Err() != nil {
						return
					}
					hctx, cancel := context.WithTimeout(ctx, time.Second)
					err := m.client.Health(hctx)
					cancel()
					if err == nil {
						onReady()
						m.mu.Lock()
						if m.reloadDone != nil {
							close(m.reloadDone)
							m.reloadDone = nil
						}
						m.mu.Unlock()
						return
					}
					time.Sleep(150 * time.Millisecond)
				}
			}()

			err = cmd.Wait()
			if ctx.Err() != nil {
				m.setStatus(false, "")
				return
			}

			m.mu.Lock()
			wasReloading := m.reloading
			m.reloading = false
			m.mu.Unlock()

			if wasReloading {
				m.setStatus(false, "")
				backoff = time.Second
				continue
			}

			errMsg := "exited cleanly"
			if err != nil {
				errMsg = err.Error()
			}
			m.setStatus(false, errMsg)
			m.logger.Warn("go2rtc exited unexpectedly, restarting", "error", errMsg, "backoff", backoff)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func (m *Manager) setStatus(running bool, lastErr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = running
	m.lastErr = lastErr
}

// Status returns whether go2rtc is healthy and any last startup/exit error.
func (m *Manager) Status(ctx context.Context) (healthy bool, running bool, lastErr string) {
	m.mu.Lock()
	running = m.running
	lastErr = m.lastErr
	m.mu.Unlock()

	hctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	healthy = m.client.Health(hctx) == nil
	return healthy, running, lastErr
}

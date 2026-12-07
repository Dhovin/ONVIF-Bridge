package go2rtc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

type cachedFrame struct {
	data      []byte
	fetchedAt time.Time
}

// Client communicates with the embedded (or external) go2rtc REST API.
type Client struct {
	baseURL    string
	httpClient *http.Client

	mu         sync.RWMutex
	frameCache map[string]cachedFrame
	lastErr    map[string]string
	// coolUntil holds, per stream, when snapshot fetches may hit go2rtc again after the
	// upstream answered "429 Too Many Requests" (e.g. Google SDM per-device limits).
	coolUntil map[string]time.Time
	now       func() time.Time
}

// RateLimitCooldown is how long snapshot fetches for a stream are paused after the
// upstream reports HTTP 429. Each cold snapshot of an idle cloud stream (Google Nest)
// opens a new upstream session, and retrying while rate-limited only extends the block.
var RateLimitCooldown = 10 * time.Minute

// IsRateLimitError reports whether a go2rtc/upstream error message is an HTTP 429.
func IsRateLimitError(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "429") || strings.Contains(m, "too many requests") || strings.Contains(m, "resource_exhausted")
}

// StreamProducer describes one active upstream source/producer in go2rtc.
type StreamProducer struct {
	ID         int      `json:"id"`
	FormatName string   `json:"format_name"`
	Protocol   string   `json:"protocol"`
	RemoteAddr string   `json:"remote_addr"`
	URL        string   `json:"url"`
	Source     string   `json:"source"`
	Medias     []string `json:"medias"`
	BytesRecv  int64    `json:"bytes_recv"`
	BytesSend  int64    `json:"bytes_send"`
}

// StreamConsumer describes one active client consuming a go2rtc stream.
type StreamConsumer struct {
	FormatName string `json:"format_name"`
	Protocol   string `json:"protocol"`
	RemoteAddr string `json:"remote_addr"`
	UserAgent  string `json:"user_agent"`
}

// StreamStatus holds producers and consumers for one named go2rtc stream.
type StreamStatus struct {
	Producers []StreamProducer `json:"producers"`
	Consumers []StreamConsumer `json:"consumers"`
}

// NewClient creates a go2rtc API client targeting baseURL (e.g. http://127.0.0.1:1984).
func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 22 * time.Second,
		},
		frameCache: make(map[string]cachedFrame),
		lastErr:    make(map[string]string),
		coolUntil:  make(map[string]time.Time),
		now:        time.Now,
	}
}

// BaseURL returns the configured go2rtc API base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health verifies that go2rtc's REST API is responding.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("go2rtc returned status %d", resp.StatusCode)
	}
	return nil
}

// GetStreams returns the raw streams map from /api/streams.
func (c *Client) GetStreams(ctx context.Context) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/streams", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("go2rtc /api/streams returned %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListStreamStatus queries /api/streams and returns structured producers and consumers per stream.
func (c *Client) ListStreamStatus(ctx context.Context) (map[string]StreamStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/streams", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("go2rtc /api/streams returned %d", resp.StatusCode)
	}
	var raw map[string]StreamStatus
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ListStreamConsumers queries /api/streams and returns active consumers keyed by stream name.
func (c *Client) ListStreamConsumers(ctx context.Context) (map[string][]StreamConsumer, error) {
	all, err := c.ListStreamStatus(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]StreamConsumer, len(all))
	for name, info := range all {
		if len(info.Consumers) > 0 {
			out[name] = info.Consumers
		}
	}
	return out, nil
}

// LastSnapshotError returns the most recent snapshot error recorded for streamName (or empty if healthy).
func (c *Client) LastSnapshotError(streamName string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr[streamName]
}

// PutStream registers or updates a stream in go2rtc via PUT /api/streams.
func (c *Client) PutStream(ctx context.Context, name, src string) error {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(src) == "" {
		return nil
	}
	q := url.Values{}
	q.Set("name", name)
	for _, part := range SplitSources(src) {
		q.Add("src", part)
	}
	u := fmt.Sprintf("%s/api/streams?%s", c.baseURL, q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("go2rtc put stream %q failed (%d): %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// DeleteStream unregisters a stream from go2rtc via DELETE /api/streams?src=<name>.
func (c *Client) DeleteStream(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	u := fmt.Sprintf("%s/api/streams?src=%s", c.baseURL, url.QueryEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("go2rtc delete stream %q failed (%d)", name, resp.StatusCode)
	}
	return nil
}

// SourceSeparator joins multiple go2rtc sources for one stream inside a single string.
// go2rtc merges the tracks of all sources of a stream; consumers pick tracks by codec.
const SourceSeparator = "\n"

// SplitSources splits a possibly multi-source stream value into its individual sources.
func SplitSources(src string) []string {
	parts := strings.Split(src, SourceSeparator)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// MainStreamQuery returns the RTSP query an NVR should use for a camera's main stream,
// or "" when go2rtc's default track selection is fine.
func MainStreamQuery(cam config.Camera) string {
	if cam.CodecMode == config.CodecPassthroughAAC && cam.AudioEnabled {
		return "?video&audio=aac"
	}
	return ""
}

// IsFFmpegNativeSource reports whether rawURL uses a scheme that ffmpeg can open directly with -i.
func IsFFmpegNativeSource(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	for _, prefix := range []string{"rtsp://", "rtsps://", "http://", "https://", "rtmp://", "rtmps://"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// BuildTranscodeStreamSource constructs a go2rtc ffmpeg: source that normalizes resolution,
// H.264 video (optionally bitrate-capped), and optional AAC 16kHz mono audio for UniFi Protect.
func BuildTranscodeStreamSource(inputRef string, audioEnabled bool, targetHeight int, bitrate string) string {
	var sb strings.Builder
	sb.WriteString("ffmpeg:")
	sb.WriteString(strings.TrimSpace(inputRef))
	if targetHeight > 0 {
		if targetHeight > 1080 {
			targetHeight = 1080
		}
		fmt.Fprintf(&sb, "#width=-2#height=%d", targetHeight)
	}
	sb.WriteString("#video=h264")
	if b := strings.TrimSpace(bitrate); b != "" {
		sb.WriteString("#bitrate=")
		sb.WriteString(b)
	}
	if audioEnabled {
		sb.WriteString("#audio=aac/16000")
	}
	return sb.String()
}

// BuildStreamSource applies optional H.264/AAC transcoding wrapper for UniFi Protect compatibility.
func BuildStreamSource(rawURL, codecMode string, audioEnabled bool) string {
	src := strings.TrimSpace(rawURL)
	if src == "" {
		return ""
	}
	if codecMode == config.CodecTranscodeH264 && !strings.HasPrefix(src, "ffmpeg:") && !strings.HasPrefix(src, "exec:") {
		return BuildTranscodeStreamSource(src, audioEnabled, 0, "")
	}
	return src
}

// BuildCameraStreams returns the go2rtc stream definitions for cam keyed by stream name.
// For non-FFmpeg-native schemes (nest:, webrtc:, wyze:) in transcode_h264 mode, it emits a
// two-stage pipeline: <slug>_main_raw -> ffmpeg:<slug>_main_raw#width=-2#height=...#video=h264...
// When no native SubStreamURL exists, it derives an on-demand low-res _sub stream sharing the upstream connection.
func BuildCameraStreams(cam config.Camera, rtspPort int) map[string]string {
	out := make(map[string]string)
	if !cam.Enabled {
		return out
	}
	_ = rtspPort

	addStream := func(streamKey, rawURL string, targetHeight int, bitrate string) {
		src := strings.TrimSpace(rawURL)
		if src == "" {
			return
		}
		if cam.CodecMode == config.CodecTranscodeH264 && !strings.HasPrefix(src, "ffmpeg:") && !strings.HasPrefix(src, "exec:") {
			if IsFFmpegNativeSource(src) {
				out[streamKey] = BuildTranscodeStreamSource(src, cam.AudioEnabled, targetHeight, bitrate)
				return
			}
			rawKey := streamKey + "_raw"
			out[rawKey] = src
			out[streamKey] = BuildTranscodeStreamSource(rawKey, cam.AudioEnabled, targetHeight, bitrate)
			return
		}
		if cam.CodecMode == config.CodecPassthroughAAC && cam.AudioEnabled &&
			!strings.HasPrefix(src, "ffmpeg:") && !strings.HasPrefix(src, "exec:") {
			// Video straight from the source; FFmpeg only builds an extra AAC audio track
			// from this same stream (go2rtc excludes the FFmpeg source itself from its input).
			out[streamKey] = src + SourceSeparator + "ffmpeg:" + streamKey + "#audio=aac/16000"
			return
		}
		out[streamKey] = src
	}

	mainTargetH := cam.Height
	if mainTargetH <= 0 || mainTargetH > 1080 {
		mainTargetH = 1080
	}
	addStream(cam.Slug+"_main", cam.MainStreamURL, mainTargetH, "2500k")

	if strings.TrimSpace(cam.SubStreamURL) != "" {
		subTargetH := cam.SubHeight
		if subTargetH <= 0 || subTargetH > 720 {
			subTargetH = 720
		}
		addStream(cam.Slug+"_sub", cam.SubStreamURL, subTargetH, "512k")
	} else if strings.TrimSpace(cam.MainStreamURL) != "" {
		// Always derive the low-res stream from the finished _main stream, never from
		// _main_raw. Reading _main_raw would put a second decoder on the upstream
		// connection; sources such as Google Nest WebRTC send keyframes rarely, so a
		// decoder that joins mid-GOP outputs gray frames. _main always starts on a
		// keyframe (transcoded) or is the upstream itself (passthrough), so only one
		// consumer ever reads the upstream source.
		subInputRef := cam.Slug + "_main"
		_, subTargetH := DerivedSubDimensions(cam)
		out[cam.Slug+"_sub"] = BuildTranscodeStreamSource(subInputRef, cam.AudioEnabled, subTargetH, "512k")
	}

	return out
}

// DimensionsFromJPEG returns the pixel size of a JPEG snapshot without decoding it fully.
func DimensionsFromJPEG(b []byte) (int, int, error) {
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, fmt.Errorf("read snapshot size: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0, fmt.Errorf("read snapshot size: invalid %dx%d", cfg.Width, cfg.Height)
	}
	return cfg.Width, cfg.Height, nil
}

// DerivedSubDimensions returns the size of the low-res _sub stream that BuildCameraStreams
// derives from _main when no SubStreamURL is set. The height comes from SubHeight
// (default 360, max 720); the width keeps the main stream's aspect ratio, matching
// FFmpeg's scale=-2:<height>. Without known main dimensions it falls back to 16:9.
func DerivedSubDimensions(cam config.Camera) (int, int) {
	h := cam.SubHeight
	if h <= 0 || h > 720 {
		h = 360
	}
	if cam.Width <= 0 || cam.Height <= 0 {
		return evenRound(float64(h) * 16 / 9), h
	}
	return evenRound(float64(h) * float64(cam.Width) / float64(cam.Height)), h
}

func evenRound(v float64) int {
	n := int(v/2+0.5) * 2
	if n < 2 {
		n = 2
	}
	return n
}

// SyncCamera pushes main and sub streams for a camera into go2rtc.
// When SubStreamURL is empty, a loopback RTSP alias to _main is registered for _sub
// so previously adopted NVRs continue receiving video without opening a second upstream session.
func (c *Client) SyncCamera(ctx context.Context, cam config.Camera, rtspPort int) error {
	if !cam.Enabled {
		return c.RemoveCamera(ctx, cam.Slug)
	}
	streams := BuildCameraStreams(cam, rtspPort)
	orderedKeys := []string{
		cam.Slug + "_main_raw",
		cam.Slug + "_main",
		cam.Slug + "_sub_raw",
		cam.Slug + "_sub",
	}
	for _, k := range orderedKeys {
		src, ok := streams[k]
		if !ok || src == "" {
			continue
		}
		if err := c.PutStream(ctx, k, src); err != nil {
			return err
		}
	}
	if _, hasSub := streams[cam.Slug+"_sub"]; !hasSub {
		_ = c.DeleteStream(ctx, cam.Slug+"_sub")
	}
	return nil
}

// RemoveCamera removes main and sub streams (including any _raw stage) for a camera from go2rtc.
func (c *Client) RemoveCamera(ctx context.Context, slug string) error {
	for _, suffix := range []string{"_main", "_main_raw", "_sub", "_sub_raw"} {
		if err := c.DeleteStream(ctx, slug+suffix); err != nil {
			return err
		}
	}
	return nil
}

// GetSnapshot returns a JPEG frame for streamName using a short-lived cache,
// a single retry if go2rtc returns a transient 0-byte frame during cold start,
// and last-known-good fallback if a live frame fetch temporarily fails.
func (c *Client) GetSnapshot(ctx context.Context, streamName string) ([]byte, error) {
	c.mu.RLock()
	cached, ok := c.frameCache[streamName]
	c.mu.RUnlock()
	if ok && time.Since(cached.fetchedAt) < 1200*time.Millisecond && len(cached.data) > 0 {
		return cached.data, nil
	}

	c.mu.RLock()
	until := c.coolUntil[streamName]
	c.mu.RUnlock()
	if c.now().Before(until) {
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		return nil, fmt.Errorf("upstream rate-limited (HTTP 429); snapshots paused until %s", until.Format(time.RFC3339))
	}

	data, status, err := c.fetchFrameOnce(ctx, streamName)
	if err == nil && status == http.StatusOK && len(data) == 0 && ctx.Err() == nil {
		select {
		case <-time.After(500 * time.Millisecond):
			data, status, err = c.fetchFrameOnce(ctx, streamName)
		case <-ctx.Done():
			err = ctx.Err()
		}
	}

	if err != nil {
		c.setLastSnapshotErr(streamName, err.Error())
		if IsRateLimitError(err.Error()) {
			c.mu.Lock()
			c.coolUntil[streamName] = c.now().Add(RateLimitCooldown)
			c.mu.Unlock()
		}
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		errMsg := "empty snapshot returned by go2rtc"
		c.setLastSnapshotErr(streamName, errMsg)
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		return nil, fmt.Errorf("%s", errMsg)
	}

	c.mu.Lock()
	c.frameCache[streamName] = cachedFrame{data: data, fetchedAt: time.Now()}
	delete(c.lastErr, streamName)
	c.mu.Unlock()
	return data, nil
}

func (c *Client) setLastSnapshotErr(streamName, msg string) {
	c.mu.Lock()
	c.lastErr[streamName] = msg
	c.mu.Unlock()
}

func (c *Client) fetchFrameOnce(ctx context.Context, streamName string) ([]byte, int, error) {
	u := fmt.Sprintf("%s/api/frame.jpeg?src=%s", c.baseURL, url.QueryEscape(streamName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, resp.StatusCode, fmt.Errorf("frame.jpeg status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

package go2rtc

import (
	"context"
	"encoding/json"
	"fmt"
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
}

// NewClient creates a go2rtc API client targeting baseURL (e.g. http://127.0.0.1:1984).
func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 18 * time.Second,
		},
		frameCache: make(map[string]cachedFrame),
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

// PutStream registers or updates a stream in go2rtc via PUT /api/streams.
func (c *Client) PutStream(ctx context.Context, name, src string) error {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(src) == "" {
		return nil
	}
	u := fmt.Sprintf("%s/api/streams?name=%s&src=%s", c.baseURL, url.QueryEscape(name), url.QueryEscape(src))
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

// DeleteStream unregisters a stream from go2rtc via DELETE /api/streams.
func (c *Client) DeleteStream(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	u := fmt.Sprintf("%s/api/streams?name=%s", c.baseURL, url.QueryEscape(name))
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

// BuildStreamSource applies optional H.264/AAC transcoding wrapper for UniFi Protect compatibility.
func BuildStreamSource(rawURL, codecMode string, audioEnabled bool) string {
	src := strings.TrimSpace(rawURL)
	if src == "" {
		return ""
	}
	if codecMode == config.CodecTranscodeH264 && !strings.HasPrefix(src, "ffmpeg:") && !strings.HasPrefix(src, "exec:") {
		if audioEnabled {
			return "ffmpeg:" + src + "#video=h264#audio=aac"
		}
		return "ffmpeg:" + src + "#video=h264"
	}
	return src
}

// SyncCamera pushes main and sub streams for a camera into go2rtc.
func (c *Client) SyncCamera(ctx context.Context, cam config.Camera) error {
	if !cam.Enabled {
		return c.RemoveCamera(ctx, cam.Slug)
	}
	mainSrc := BuildStreamSource(cam.MainStreamURL, cam.CodecMode, cam.AudioEnabled)
	if err := c.PutStream(ctx, cam.Slug+"_main", mainSrc); err != nil {
		return err
	}
	if cam.SubStreamURL != "" {
		subSrc := BuildStreamSource(cam.SubStreamURL, cam.CodecMode, cam.AudioEnabled)
		if err := c.PutStream(ctx, cam.Slug+"_sub", subSrc); err != nil {
			return err
		}
	} else {
		_ = c.DeleteStream(ctx, cam.Slug+"_sub")
	}
	return nil
}

// RemoveCamera removes main and sub streams for a camera from go2rtc.
func (c *Client) RemoveCamera(ctx context.Context, slug string) error {
	if err := c.DeleteStream(ctx, slug+"_main"); err != nil {
		return err
	}
	return c.DeleteStream(ctx, slug+"_sub")
}

// GetSnapshot returns a JPEG frame for streamName using a short-lived cache
// and last-known-good fallback if a live frame fetch temporarily fails.
func (c *Client) GetSnapshot(ctx context.Context, streamName string) ([]byte, error) {
	c.mu.RLock()
	cached, ok := c.frameCache[streamName]
	c.mu.RUnlock()
	if ok && time.Since(cached.fetchedAt) < 1200*time.Millisecond && len(cached.data) > 0 {
		return cached.data, nil
	}

	u := fmt.Sprintf("%s/api/frame.jpeg?src=%s", c.baseURL, url.QueryEscape(streamName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("frame.jpeg status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil || len(data) == 0 {
		if ok && len(cached.data) > 0 {
			return cached.data, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("empty snapshot returned by go2rtc")
	}

	c.mu.Lock()
	c.frameCache[streamName] = cachedFrame{data: data, fetchedAt: time.Now()}
	c.mu.Unlock()
	return data, nil
}

package onvif

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

// KeepAliveStatus reports runtime metrics for a camera's background keep-alive consumer.
type KeepAliveStatus struct {
	Enabled    bool   `json:"enabled"`
	Active     bool   `json:"active"`
	BytesRead  int64  `json:"bytes_read"`
	LastDataAt string `json:"last_data_at,omitempty"`
	Reconnects int    `json:"reconnects"`
	LastError  string `json:"last_error,omitempty"`
}

type keepAliveWorker struct {
	cameraID string
	name     string
	slug     string
	cancel   context.CancelFunc
	done     chan struct{}

	mu         sync.RWMutex
	active     bool
	bytesRead  int64
	lastDataAt time.Time
	reconnects int
	lastError  string
}

func (w *keepAliveWorker) snapshot() KeepAliveStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	lastData := ""
	if !w.lastDataAt.IsZero() {
		lastData = w.lastDataAt.UTC().Format(time.RFC3339)
	}
	return KeepAliveStatus{
		Enabled:    true,
		Active:     w.active,
		BytesRead:  w.bytesRead,
		LastDataAt: lastData,
		Reconnects: w.reconnects,
		LastError:  w.lastError,
	}
}

type streamKeepAlive struct {
	baseURLFunc    func() string
	logger         *slog.Logger
	staggerStep    time.Duration
	readTimeout    time.Duration
	initialBackoff time.Duration
	maxBackoff     time.Duration
	httpClient     *http.Client

	mu      sync.Mutex
	workers map[string]*keepAliveWorker
}

func newStreamKeepAlive(baseURLFunc func() string, logger *slog.Logger) *streamKeepAlive {
	return &streamKeepAlive{
		baseURLFunc:    baseURLFunc,
		logger:         logger,
		staggerStep:    4 * time.Second,
		readTimeout:    25 * time.Second,
		initialBackoff: 3 * time.Second,
		maxBackoff:     30 * time.Second,
		httpClient: &http.Client{
			Transport: &http.Transport{
				ResponseHeaderTimeout: 25 * time.Second,
				DisableKeepAlives:     false,
			},
		},
		workers: make(map[string]*keepAliveWorker),
	}
}

// Sync reconciles active keep-alive workers with the current camera list.
// Newly started workers stagger their initial connection so multiple cloud cameras
// do not hit Google SDM OAuth/GenerateWebRtcStream simultaneously.
func (k *streamKeepAlive) Sync(parentCtx context.Context, cams []config.Camera) {
	if parentCtx == nil || k.baseURLFunc == nil {
		return
	}

	desired := make(map[string]config.Camera, len(cams))
	orderedIDs := make([]string, 0, len(cams))
	for _, cam := range cams {
		if cam.Enabled && cam.KeepAlive && strings.TrimSpace(cam.Slug) != "" {
			desired[cam.ID] = cam
			orderedIDs = append(orderedIDs, cam.ID)
		}
	}

	var toWait []*keepAliveWorker
	var toStart []struct {
		worker *keepAliveWorker
		ctx    context.Context
		delay  time.Duration
	}

	k.mu.Lock()
	for id, w := range k.workers {
		cam, keep := desired[id]
		if !keep || w.slug != cam.Slug {
			w.cancel()
			delete(k.workers, id)
			toWait = append(toWait, w)
		}
	}

	startIdx := 0
	for _, id := range orderedIDs {
		cam := desired[id]
		if _, exists := k.workers[id]; exists {
			continue
		}
		wCtx, cancel := context.WithCancel(parentCtx)
		w := &keepAliveWorker{
			cameraID: cam.ID,
			name:     cam.Name,
			slug:     cam.Slug,
			cancel:   cancel,
			done:     make(chan struct{}),
		}
		k.workers[id] = w
		delay := time.Duration(startIdx) * k.staggerStep
		startIdx++
		toStart = append(toStart, struct {
			worker *keepAliveWorker
			ctx    context.Context
			delay  time.Duration
		}{worker: w, ctx: wCtx, delay: delay})
	}
	k.mu.Unlock()

	for _, w := range toWait {
		<-w.done
	}
	for _, item := range toStart {
		go k.runWorker(item.ctx, item.worker, item.delay)
	}
}

// StopAll cancels all keep-alive workers and waits for them to exit.
func (k *streamKeepAlive) StopAll() {
	k.mu.Lock()
	workers := make([]*keepAliveWorker, 0, len(k.workers))
	for id, w := range k.workers {
		w.cancel()
		workers = append(workers, w)
		delete(k.workers, id)
	}
	k.mu.Unlock()

	for _, w := range workers {
		<-w.done
	}
}

// Status returns the keep-alive status for cameraID.
func (k *streamKeepAlive) Status(cameraID string) KeepAliveStatus {
	k.mu.Lock()
	w := k.workers[cameraID]
	k.mu.Unlock()
	if w == nil {
		return KeepAliveStatus{}
	}
	return w.snapshot()
}

func (k *streamKeepAlive) runWorker(ctx context.Context, w *keepAliveWorker, initialDelay time.Duration) {
	defer close(w.done)

	if initialDelay > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(initialDelay):
		}
	}

	backoff := k.initialBackoff
	if backoff <= 0 {
		backoff = 3 * time.Second
	}
	maxBackoff := k.maxBackoff
	if maxBackoff < backoff {
		maxBackoff = 30 * time.Second
	}

	buf := make([]byte, 32*1024)
	for {
		if ctx.Err() != nil {
			return
		}

		streamName := w.slug + "_main"
		base := strings.TrimRight(strings.TrimSpace(k.baseURLFunc()), "/")
		var err error
		var bytesInConn int64
		connStart := time.Now()
		if base == "" {
			err = fmt.Errorf("go2rtc base URL not configured")
		} else {
			streamURL := fmt.Sprintf("%s/api/stream.mp4?src=%s", base, url.QueryEscape(streamName))
			bytesInConn, err = k.consumeOnce(ctx, w, streamURL, buf)
		}

		if ctx.Err() != nil {
			w.mu.Lock()
			w.active = false
			w.mu.Unlock()
			return
		}

		if bytesInConn >= 4096 || time.Since(connStart) >= 10*time.Second {
			backoff = k.initialBackoff
			if backoff <= 0 {
				backoff = 3 * time.Second
			}
		}

		errMsg := "stream ended"
		if err != nil {
			errMsg = err.Error()
		}
		w.mu.Lock()
		w.active = false
		w.reconnects++
		w.lastError = errMsg
		w.mu.Unlock()

		if k.logger != nil {
			k.logger.Debug("keep-alive stream disconnected; reconnecting",
				"camera", w.name,
				"stream", streamName,
				"bytes_conn", bytesInConn,
				"backoff", backoff,
				"error", errMsg,
			)
		}

		jitter := time.Duration(rand.Int64N(int64(backoff/4) + 1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff + jitter):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (k *streamKeepAlive) consumeOnce(ctx context.Context, w *keepAliveWorker, streamURL string, buf []byte) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := k.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	stopCancelWatch := context.AfterFunc(ctx, func() {
		_ = resp.Body.Close()
	})
	defer stopCancelWatch()

	readTimeout := k.readTimeout
	if readTimeout <= 0 {
		readTimeout = 25 * time.Second
	}
	readTimer := time.AfterFunc(readTimeout, func() {
		_ = resp.Body.Close()
	})
	defer readTimer.Stop()

	w.mu.Lock()
	w.active = true
	w.lastError = ""
	w.mu.Unlock()

	var connBytes int64
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			readTimer.Reset(readTimeout)
			connBytes += int64(n)
			w.mu.Lock()
			w.bytesRead += int64(n)
			w.lastDataAt = time.Now()
			w.active = true
			w.lastError = ""
			w.mu.Unlock()
		}
		if readErr != nil {
			if readErr == io.EOF {
				return connBytes, nil
			}
			if ctx.Err() != nil {
				return connBytes, ctx.Err()
			}
			return connBytes, readErr
		}
	}
}

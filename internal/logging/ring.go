package logging

import (
	"bytes"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// LogEntry represents one redacted log line stored in the in-memory ring buffer.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Source    string `json:"source"`
	Line      string `json:"line"`
}

var (
	secretQueryParams = map[string]bool{
		"client_secret":        true,
		"refresh_token":        true,
		"access_token":         true,
		"token":                true,
		"password":             true,
		"enr":                  true,
		"api_key":              true,
		"apikey":               true,
		"x-amz-signature":      true,
		"x-amz-security-token": true,
		"x-amz-credential":     true,
	}

	reKeyValSecret = regexp.MustCompile(`(?i)((?:refresh_token|access_token|token|client_secret|api_key|apikey|password|enr|x-amz-signature|x-amz-security-token)=)([^\s&"']+)`)
	reJSONSecret   = regexp.MustCompile(`(?i)("(?:refresh_token|access_token|client_secret|api_key|apikey|password|enr)"\s*:\s*")([^"]*)(")`)
	reBearerSecret = regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+|Bearer\s+)([^\s"']+)`)
)

// Manager manages dynamic slog verbosity and a thread-safe redacted log ring buffer.
type Manager struct {
	Level *slog.LevelVar

	mu         sync.RWMutex
	entries    []LogEntry
	maxEntries int
	startedAt  time.Time
}

// NewManager creates a logging Manager with optional initial debug level and ring buffer capacity.
func NewManager(debug bool, maxEntries int) *Manager {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	lvl := &slog.LevelVar{}
	if debug {
		lvl.Set(slog.LevelDebug)
	} else {
		lvl.Set(slog.LevelInfo)
	}
	return &Manager{
		Level:      lvl,
		entries:    make([]LogEntry, 0, maxEntries),
		maxEntries: maxEntries,
		startedAt:  time.Now().UTC(),
	}
}

// SetDebug updates the active log level at runtime.
func (m *Manager) SetDebug(enabled bool) {
	if enabled {
		m.Level.Set(slog.LevelDebug)
	} else {
		m.Level.Set(slog.LevelInfo)
	}
}

// IsDebug reports whether debug logging is currently active.
func (m *Manager) IsDebug() bool {
	return m.Level.Level() <= slog.LevelDebug
}

// UptimeSeconds returns elapsed uptime since Manager creation in whole seconds.
func (m *Manager) UptimeSeconds() int64 {
	return int64(time.Since(m.startedAt).Seconds())
}

// SlogWriter returns an io.Writer that forwards to dst and records lines under source "bridge".
func (m *Manager) SlogWriter(dst io.Writer) io.Writer {
	return m.SubprocessWriter("bridge", dst)
}

// SubprocessWriter returns an io.Writer that tees raw output to dst while storing
// secret-redacted complete lines under source in the ring buffer.
func (m *Manager) SubprocessWriter(source string, dst io.Writer) io.Writer {
	if source == "" {
		source = "bridge"
	}
	return &ringLineWriter{
		mgr:    m,
		source: source,
		dst:    dst,
	}
}

func (m *Manager) appendLine(source, rawLine string) {
	line := strings.TrimRight(rawLine, "\r\n")
	if strings.TrimSpace(line) == "" {
		return
	}
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Source:    source,
		Line:      RedactSecrets(line),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) >= m.maxEntries {
		copy(m.entries, m.entries[1:])
		m.entries[len(m.entries)-1] = entry
		return
	}
	m.entries = append(m.entries, entry)
}

// Lines returns up to limit newest log entries filtered by source ("", "all", "bridge", or "go2rtc").
func (m *Manager) Lines(source string, limit int) []LogEntry {
	src := strings.ToLower(strings.TrimSpace(source))
	if src == "all" {
		src = ""
	}
	if limit <= 0 {
		limit = 200
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	filtered := make([]LogEntry, 0, len(m.entries))
	for _, e := range m.entries {
		if src == "" || strings.EqualFold(e.Source, src) {
			filtered = append(filtered, e)
		}
	}
	if len(filtered) > limit {
		filtered = filtered[len(filtered)-limit:]
	}
	out := make([]LogEntry, len(filtered))
	copy(out, filtered)
	return out
}

// RedactSecrets masks credentials, tokens, passwords, and AWS signatures inside log strings.
func RedactSecrets(s string) string {
	out := reKeyValSecret.ReplaceAllString(s, "${1}REDACTED")
	out = reJSONSecret.ReplaceAllString(out, `${1}REDACTED${3}`)
	out = reBearerSecret.ReplaceAllString(out, "${1}REDACTED")
	return out
}

// RedactURL parses a stream or HTTP URL and replaces sensitive query values with REDACTED
// while leaving scheme, host, path, MAC, and protocol parameters readable.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	prefix := ""
	toParse := trimmed
	for _, p := range []string{"ffmpeg:", "webrtc:", "exec:"} {
		if strings.HasPrefix(toParse, p) {
			prefix += p
			toParse = strings.TrimPrefix(toParse, p)
			break
		}
	}
	basePart, fragPart, hasFrag := strings.Cut(toParse, "#")
	u, err := url.Parse(basePart)
	if err != nil {
		return RedactSecrets(trimmed)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
	}
	q := u.Query()
	changed := false
	for k := range q {
		if secretQueryParams[strings.ToLower(k)] {
			q.Set(k, "REDACTED")
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	out := prefix + u.String()
	if hasFrag {
		out += "#" + RedactSecrets(fragPart)
	}
	return RedactSecrets(out)
}

type ringLineWriter struct {
	mgr    *Manager
	source string
	dst    io.Writer
	mu     sync.Mutex
	buf    bytes.Buffer
}

func (w *ringLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	var writeErr error
	if w.dst != nil {
		if _, err := w.dst.Write(p); err != nil {
			writeErr = err
		}
	}

	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := string(data[:idx])
		w.mgr.appendLine(w.source, line)
		w.buf.Next(idx + 1)
	}
	if writeErr != nil {
		return len(p), writeErr
	}
	return len(p), nil
}

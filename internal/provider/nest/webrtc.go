package nest

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	defaultExtendLead     = 60 * time.Second
	defaultStreamDuration = 5 * time.Minute
	defaultMinExtendWait  = 20 * time.Second
	defaultMaxExtendWait  = 4 * time.Minute
	defaultStopTimeout    = 4 * time.Second
	defaultExtendRetry    = 3 * time.Second
)

// SessionStatus summarizes live Google SDM WebRTC session state for a single Nest device.
type SessionStatus struct {
	DeviceID        string `json:"device_id"`
	MediaSessionID  string `json:"media_session_id,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	ExtendCount     int    `json:"extend_count"`
	LastExtendedAt  string `json:"last_extended_at,omitempty"`
	LastExtendError string `json:"last_extend_error,omitempty"`
	Active          bool   `json:"active"`
}

type accountTokenEntry struct {
	mu           sync.Mutex
	accessToken  string
	refreshToken string
	expiresAt    time.Time
}

type activeSession struct {
	id           uint64
	deviceID     string
	projectID    string
	clientID     string
	clientSecret string
	refreshToken string

	cancel context.CancelFunc
	done   chan struct{}

	mu              sync.RWMutex
	mediaSessionID  string
	expiresAt       time.Time
	extendCount     int
	lastExtendedAt  time.Time
	lastExtendError string
	active          bool
}

func (s *activeSession) snapshot() SessionStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	exp := ""
	if !s.expiresAt.IsZero() {
		exp = s.expiresAt.UTC().Format(time.RFC3339)
	}
	lastExt := ""
	if !s.lastExtendedAt.IsZero() {
		lastExt = s.lastExtendedAt.UTC().Format(time.RFC3339)
	}
	return SessionStatus{
		DeviceID:        s.deviceID,
		MediaSessionID:  s.mediaSessionID,
		ExpiresAt:       exp,
		ExtendCount:     s.extendCount,
		LastExtendedAt:  lastExt,
		LastExtendError: s.lastExtendError,
		Active:          s.active,
	}
}

type sessionManager struct {
	client *Client

	extendLead      time.Duration
	defaultDuration time.Duration
	minExtendWait   time.Duration
	maxExtendWait   time.Duration
	extendRetryWait time.Duration
	genRetryDelays  []time.Duration
	nowFunc         func() time.Time

	mu              sync.Mutex
	nextID          uint64
	tokens          map[string]*accountTokenEntry
	sessions        map[string]*activeSession
	activityChecker func(deviceID string) bool
}

func newSessionManager(client *Client) *sessionManager {
	return &sessionManager{
		client:          client,
		extendLead:      defaultExtendLead,
		defaultDuration: defaultStreamDuration,
		minExtendWait:   defaultMinExtendWait,
		maxExtendWait:   defaultMaxExtendWait,
		extendRetryWait: defaultExtendRetry,
		genRetryDelays:  []time.Duration{2 * time.Second, 4 * time.Second},
		nowFunc:         time.Now,
		tokens:          make(map[string]*accountTokenEntry),
		sessions:        make(map[string]*activeSession),
	}
}

func (m *sessionManager) now() time.Time {
	if m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

func (m *sessionManager) setActivityChecker(fn func(deviceID string) bool) {
	m.mu.Lock()
	m.activityChecker = fn
	m.mu.Unlock()
}

func (m *sessionManager) getActivityChecker() func(deviceID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activityChecker
}

func accountTokenKey(projectID, clientID string) string {
	return StripWhitespace(projectID) + ":" + StripWhitespace(clientID)
}

func (m *sessionManager) tokenEntry(key string) *accountTokenEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.tokens[key]
	if !ok {
		ent = &accountTokenEntry{}
		m.tokens[key] = ent
	}
	return ent
}

func (m *sessionManager) cacheToken(key, accessToken, refreshToken string, expiresIn int) {
	ent := m.tokenEntry(key)
	ent.mu.Lock()
	defer ent.mu.Unlock()
	if accessToken != "" {
		ent.accessToken = accessToken
		dur := time.Duration(expiresIn) * time.Second
		if dur <= 2*time.Minute {
			dur = 50 * time.Minute
		} else {
			dur -= time.Minute
		}
		ent.expiresAt = m.now().Add(dur)
	}
	if refreshToken != "" {
		ent.refreshToken = refreshToken
	}
}

func (m *sessionManager) ensureAccessToken(
	ctx context.Context,
	projectID, clientID, clientSecret, refreshToken, providedAccess string,
	forceRefresh bool,
) (accessToken string, newRefreshToken string, updated bool, err error) {
	key := accountTokenKey(projectID, clientID)
	ent := m.tokenEntry(key)
	ent.mu.Lock()
	defer ent.mu.Unlock()

	if !forceRefresh {
		if ent.accessToken != "" && m.now().Before(ent.expiresAt) {
			return ent.accessToken, ent.refreshToken, false, nil
		}
		if providedAccess != "" && ent.accessToken == "" {
			// Seed unknown-expiry token tentatively; a 401 triggers an immediate forceRefresh.
			return providedAccess, refreshToken, false, nil
		}
	}

	ref := StripWhitespace(refreshToken)
	if ref == "" {
		ref = ent.refreshToken
	}
	if ref == "" {
		return "", "", false, ErrTokenExpired
	}

	tokRes, err := m.client.RefreshAccessToken(ctx, clientID, clientSecret, ref)
	if err != nil {
		return "", "", false, err
	}

	finalRef := tokRes.RefreshToken
	if finalRef == "" {
		finalRef = ref
	}
	dur := time.Duration(tokRes.ExpiresIn) * time.Second
	if dur <= 2*time.Minute {
		dur = 50 * time.Minute
	} else {
		dur -= time.Minute
	}
	ent.accessToken = tokRes.AccessToken
	ent.refreshToken = finalRef
	ent.expiresAt = m.now().Add(dur)
	return tokRes.AccessToken, finalRef, true, nil
}

func isTransientSDMError(err error) bool {
	var cmdErr *SDMCommandError
	if !errors.As(err, &cmdErr) {
		return false
	}
	code := cmdErr.EffectiveStatusCode()
	return code == 409 || code == 429 || code == 500 || code == 502 || code == 503 || code == 504
}

func isSessionGoneSDMError(err error) bool {
	var cmdErr *SDMCommandError
	if !errors.As(err, &cmdErr) {
		return false
	}
	code := cmdErr.EffectiveStatusCode()
	return code == 400 || code == 404
}

// StartWebRTCStream opens a new Google SDM WebRTC session for deviceID, closes any prior
// session for that device, and runs an independent repeating ExtendWebRtcStream loop.
func (p *Provider) StartWebRTCStream(ctx context.Context, creds, tokens map[string]string, deviceID, offerSDP string) (string, bool, error) {
	return p.sessions.start(ctx, creds, tokens, deviceID, offerSDP)
}

// SessionStatus returns the live WebRTC session status for deviceID, if tracked.
func (p *Provider) SessionStatus(deviceID string) (SessionStatus, bool) {
	return p.sessions.status(deviceID)
}

// StopDeviceStream cancels the renewal loop and calls StopWebRtcStream for deviceID.
func (p *Provider) StopDeviceStream(ctx context.Context, deviceID string) {
	p.sessions.stopDevice(ctx, deviceID)
}

// StopAllStreams cancels all renewal loops and calls StopWebRtcStream for all active devices.
func (p *Provider) StopAllStreams(ctx context.Context) {
	p.sessions.stopAll(ctx)
}

func (m *sessionManager) start(ctx context.Context, creds, tokens map[string]string, deviceID, offerSDP string) (string, bool, error) {
	projectID := StripWhitespace(creds["project_id"])
	clientID := StripWhitespace(creds["client_id"])
	clientSecret := StripWhitespace(creds["client_secret"])
	devID := StripWhitespace(deviceID)
	refreshTok := StripWhitespace(tokens["refresh_token"])
	if refreshTok == "" {
		refreshTok = StripWhitespace(creds["refresh_token"])
	}
	providedAccess := ""
	if tokens != nil {
		providedAccess = StripWhitespace(tokens["access_token"])
	}
	if projectID == "" || clientID == "" || clientSecret == "" || refreshTok == "" {
		return "", false, errors.New("google nest credentials incomplete (project_id, client_id, client_secret, and refresh_token required)")
	}
	if devID == "" {
		return "", false, errors.New("google nest device_id is required")
	}

	// Stop any prior session for this device first so SDM frees the slot immediately.
	m.stopDevice(ctx, devID)

	accessToken, finalRefresh, updated, err := m.ensureAccessToken(ctx, projectID, clientID, clientSecret, refreshTok, providedAccess, false)
	if err != nil {
		return "", false, err
	}
	tokensUpdated := updated
	if updated && tokens != nil {
		tokens["access_token"] = accessToken
		if finalRefresh != "" {
			tokens["refresh_token"] = finalRefresh
		}
	}

	var res *WebRTCSession
	refreshedFor401 := false
	maxAttempts := 1 + len(m.genRetryDelays)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err = m.client.GenerateWebRTCStream(ctx, accessToken, projectID, devID, offerSDP)
		if err == nil {
			break
		}
		if errors.Is(err, ErrTokenExpired) && !refreshedFor401 {
			refreshedFor401 = true
			var refErr error
			accessToken, finalRefresh, _, refErr = m.ensureAccessToken(ctx, projectID, clientID, clientSecret, refreshTok, "", true)
			if refErr != nil {
				return "", tokensUpdated, refErr
			}
			tokensUpdated = true
			if tokens != nil {
				tokens["access_token"] = accessToken
				if finalRefresh != "" {
					tokens["refresh_token"] = finalRefresh
				}
			}
			attempt--
			continue
		}
		if !isTransientSDMError(err) || attempt >= len(m.genRetryDelays) {
			return "", tokensUpdated, err
		}
		delay := m.genRetryDelays[attempt]
		select {
		case <-ctx.Done():
			return "", tokensUpdated, ctx.Err()
		case <-time.After(delay):
		}
	}
	if err != nil {
		return "", tokensUpdated, err
	}
	// If we succeeded using a caller-supplied access_token whose expiry wasn't cached yet,
	// remember it briefly so ExtendWebRtcStream / StopWebRtcStream reuse it (a 401 still force-refreshes).
	if !updated && !refreshedFor401 && accessToken != "" {
		ent := m.tokenEntry(accountTokenKey(projectID, clientID))
		ent.mu.Lock()
		if ent.accessToken == "" {
			ent.accessToken = accessToken
			ent.refreshToken = finalRefresh
			ent.expiresAt = m.now().Add(15 * time.Minute)
		}
		ent.mu.Unlock()
	}

	expiresAt := res.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = m.now().Add(m.defaultDuration)
	}

	sessCtx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.nextID++
	sess := &activeSession{
		id:             m.nextID,
		deviceID:       devID,
		projectID:      projectID,
		clientID:       clientID,
		clientSecret:   clientSecret,
		refreshToken:   finalRefresh,
		cancel:         cancel,
		done:           make(chan struct{}),
		mediaSessionID: res.MediaSessionID,
		expiresAt:      expiresAt,
		active:         true,
	}
	m.sessions[devID] = sess
	m.mu.Unlock()

	go m.runExtendLoop(sessCtx, sess)
	return res.AnswerSDP, tokensUpdated, nil
}

func (m *sessionManager) nextWait(expiresAt time.Time) time.Duration {
	if expiresAt.IsZero() {
		return m.maxExtendWait
	}
	wait := expiresAt.Sub(m.now()) - m.extendLead
	if wait < m.minExtendWait {
		return m.minExtendWait
	}
	if wait > m.maxExtendWait {
		return m.maxExtendWait
	}
	return wait
}

func (m *sessionManager) runExtendLoop(ctx context.Context, sess *activeSession) {
	defer close(sess.done)
	defer func() {
		sess.mu.Lock()
		sess.active = false
		sess.mu.Unlock()
	}()

	inactiveChecks := 0
	for {
		sess.mu.RLock()
		exp := sess.expiresAt
		sid := sess.mediaSessionID
		sess.mu.RUnlock()

		if sid == "" {
			return
		}

		wait := m.nextWait(exp)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if checker := m.getActivityChecker(); checker != nil {
			if !checker(sess.deviceID) {
				inactiveChecks++
				if inactiveChecks >= 2 {
					stopCtx, stopCancel := context.WithTimeout(context.Background(), defaultStopTimeout)
					m.callStopBestEffort(stopCtx, sess)
					stopCancel()
					return
				}
			} else {
				inactiveChecks = 0
			}
		}

		extRes, err := m.extendWithRetry(ctx, sess, sid)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			sess.mu.Lock()
			sess.lastExtendError = err.Error()
			sess.mu.Unlock()
			if isSessionGoneSDMError(err) {
				return
			}
			continue
		}

		nextExp := extRes.ExpiresAt
		if nextExp.IsZero() {
			nextExp = m.now().Add(m.defaultDuration)
		}
		sess.mu.Lock()
		if extRes.MediaSessionID != "" {
			sess.mediaSessionID = extRes.MediaSessionID
		}
		sess.expiresAt = nextExp
		sess.extendCount++
		sess.lastExtendedAt = m.now()
		sess.lastExtendError = ""
		sess.active = true
		sess.mu.Unlock()
	}
}

func (m *sessionManager) extendWithRetry(ctx context.Context, sess *activeSession, mediaSessionID string) (*WebRTCSession, error) {
	accessToken, _, _, err := m.ensureAccessToken(ctx, sess.projectID, sess.clientID, sess.clientSecret, sess.refreshToken, "", false)
	if err != nil {
		return nil, err
	}

	refreshedFor401 := false
	retriedTransient := false
	for {
		extRes, extErr := m.client.ExtendWebRTCStream(ctx, accessToken, sess.projectID, sess.deviceID, mediaSessionID)
		if extErr == nil {
			return extRes, nil
		}
		if errors.Is(extErr, ErrTokenExpired) && !refreshedFor401 {
			refreshedFor401 = true
			var refErr error
			accessToken, _, _, refErr = m.ensureAccessToken(ctx, sess.projectID, sess.clientID, sess.clientSecret, sess.refreshToken, "", true)
			if refErr != nil {
				return nil, refErr
			}
			continue
		}
		if isTransientSDMError(extErr) && !retriedTransient {
			retriedTransient = true
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(m.extendRetryWait):
			}
			continue
		}
		return nil, extErr
	}
}

func (m *sessionManager) callStopBestEffort(ctx context.Context, sess *activeSession) {
	sess.mu.RLock()
	sid := sess.mediaSessionID
	sess.mu.RUnlock()
	if sid == "" {
		return
	}
	accessToken, _, _, err := m.ensureAccessToken(ctx, sess.projectID, sess.clientID, sess.clientSecret, sess.refreshToken, "", false)
	if err != nil {
		return
	}
	err = m.client.StopWebRTCStream(ctx, accessToken, sess.projectID, sess.deviceID, sid)
	if errors.Is(err, ErrTokenExpired) {
		accessToken, _, _, err = m.ensureAccessToken(ctx, sess.projectID, sess.clientID, sess.clientSecret, sess.refreshToken, "", true)
		if err != nil {
			return
		}
		_ = m.client.StopWebRTCStream(ctx, accessToken, sess.projectID, sess.deviceID, sid)
	}
}

func (m *sessionManager) stopDevice(ctx context.Context, deviceID string) {
	devID := StripWhitespace(deviceID)
	m.mu.Lock()
	sess, ok := m.sessions[devID]
	if ok {
		delete(m.sessions, devID)
	}
	m.mu.Unlock()
	if !ok || sess == nil {
		return
	}
	sess.cancel()
	<-sess.done
	stopCtx, cancel := context.WithTimeout(ctx, defaultStopTimeout)
	defer cancel()
	m.callStopBestEffort(stopCtx, sess)
}

func (m *sessionManager) stopAll(ctx context.Context) {
	m.mu.Lock()
	all := make([]*activeSession, 0, len(m.sessions))
	for id, sess := range m.sessions {
		all = append(all, sess)
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, sess := range all {
		sess.cancel()
		wg.Add(1)
		go func(s *activeSession) {
			defer wg.Done()
			<-s.done
			stopCtx, cancel := context.WithTimeout(ctx, defaultStopTimeout)
			defer cancel()
			m.callStopBestEffort(stopCtx, s)
		}(sess)
	}
	wg.Wait()
}

func (m *sessionManager) status(deviceID string) (SessionStatus, bool) {
	devID := StripWhitespace(deviceID)
	m.mu.Lock()
	sess, ok := m.sessions[devID]
	m.mu.Unlock()
	if !ok || sess == nil {
		return SessionStatus{}, false
	}
	return sess.snapshot(), true
}

package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/logging"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/nest"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/rtsp"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

// Server exposes the Web UI and REST API on :8080.
type Server struct {
	store            *store.Store
	go2rtc           *go2rtc.Manager
	providers        *provider.Registry
	onvifMgr         *onvif.Manager
	logger           *slog.Logger
	logMgr           *logging.Manager
	mux              *http.ServeMux
	rtspProbeFn      func(ctx context.Context, cfg wyze.LocalRTSPConfig, host string) (*wyze.RTSPProbeResult, error)
	ffmpegSnapshotFn func(ctx context.Context, rawRTSPURL string) ([]byte, error)
}

// NewServer creates a configured web Server.
func NewServer(
	st *store.Store,
	g2r *go2rtc.Manager,
	reg *provider.Registry,
	om *onvif.Manager,
	logger *slog.Logger,
) *Server {
	s := &Server{
		store:            st,
		go2rtc:           g2r,
		providers:        reg,
		onvifMgr:         om,
		logger:           logger,
		mux:              http.NewServeMux(),
		rtspProbeFn:      wyze.ProbeLocalRTSP,
		ffmpegSnapshotFn: runFFmpegRTSPSnapshot,
	}
	if reg != nil {
		if prov, err := reg.Get("nest"); err == nil {
			if nsm, ok := prov.(nestSessionManager); ok {
				nsm.SetStreamActivityChecker(s.isNestDeviceActive)
			}
		}
	}
	s.routes()
	return s
}

// SetLogManager wires the runtime logging manager for /api/diagnostics, /api/logs, and live Debug Mode toggles.
func (s *Server) SetLogManager(lm *logging.Manager) {
	s.logMgr = lm
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/diagnostics", s.handleDiagnostics)
	s.mux.HandleFunc("GET /api/logs", s.handleLogs)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handlePutSettings)

	s.mux.HandleFunc("GET /api/accounts", s.handleListAccounts)
	s.mux.HandleFunc("POST /api/accounts", s.handleCreateAccount)
	s.mux.HandleFunc("POST /api/accounts/{id}/mfa", s.handleAccountMFA)
	s.mux.HandleFunc("POST /api/accounts/{id}/sync", s.handleAccountSync)
	s.mux.HandleFunc("PUT /api/accounts/{id}/stream-mode", s.handleAccountStreamMode)
	s.mux.HandleFunc("DELETE /api/accounts/{id}", s.handleDeleteAccount)
	s.mux.HandleFunc("GET /api/wyze/signaling/{mac}", s.handleWyzeSignaling)
	s.mux.HandleFunc("GET /api/websocket", s.handleNestWebSocket)

	s.mux.HandleFunc("GET /api/cameras", s.handleListCameras)
	s.mux.HandleFunc("POST /api/cameras", s.handleCreateCamera)
	s.mux.HandleFunc("POST /api/cameras/test-pattern", s.handleCreateTestPattern)
	s.mux.HandleFunc("PUT /api/cameras/{id}", s.handleUpdateCamera)
	s.mux.HandleFunc("DELETE /api/cameras/{id}", s.handleDeleteCamera)
	s.mux.HandleFunc("POST /api/cameras/{id}/selftest", s.handleCameraSelfTest)
	s.mux.HandleFunc("POST /api/cameras/{id}/probe-stream", s.handleCameraProbeStream)
	s.mux.HandleFunc("POST /api/cameras/{id}/reconnect", s.handleCameraReconnect)
	s.mux.HandleFunc("PUT /api/cameras/{id}/local-rtsp", s.handleCameraLocalRTSP)
	s.mux.HandleFunc("POST /api/cameras/{id}/rtsp-test", s.handleCameraRTSPTest)
	s.mux.HandleFunc("GET /api/cameras/{id}/snapshot", s.handleCameraSnapshot)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		s.mux.Handle("/", http.FileServer(http.FS(sub)))
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	healthy, running, g2rErr := s.go2rtc.Status(r.Context())
	settings := s.store.Settings()
	provs := make([]map[string]string, 0)
	for _, p := range s.providers.List() {
		provs = append(provs, map[string]string{
			"type":         p.Type(),
			"display_name": p.DisplayName(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"go2rtc_healthy": healthy,
		"go2rtc_running": running,
		"go2rtc_error":   g2rErr,
		"hardware":       s.go2rtc.HardwareStatus(settings.HWAccel),
		"settings":       settings,
		"providers":      provs,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Settings())
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AdvertiseIP         string `json:"advertise_ip"`
		NetworkMode         string `json:"network_mode"`
		BaseONVIFPort       int    `json:"base_onvif_port"`
		MacvlanParent       string `json:"macvlan_parent"`
		Go2RTCRTSPPort      int    `json:"go2rtc_rtsp_port"`
		DefaultONVIFUser    string `json:"default_onvif_user"`
		DefaultONVIFPass    string `json:"default_onvif_pass"`
		WSDiscoveryDisabled *bool  `json:"ws_discovery_disabled"`
		DebugMode           *bool  `json:"debug_mode"`
		HWAccel             string `json:"hw_accel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	prevSettings := s.store.Settings()
	prevDebug := prevSettings.DebugMode
	prevHW := config.NormalizeHWAccel(prevSettings.HWAccel)
	updated, err := s.store.UpdateSettings(func(cur *config.Settings) error {
		if strings.TrimSpace(in.AdvertiseIP) != "" {
			cur.AdvertiseIP = strings.TrimSpace(in.AdvertiseIP)
		}
		if in.NetworkMode != "" {
			cur.NetworkMode = in.NetworkMode
		}
		if in.BaseONVIFPort > 0 {
			cur.BaseONVIFPort = in.BaseONVIFPort
		}
		if strings.TrimSpace(in.MacvlanParent) != "" {
			cur.MacvlanParent = strings.TrimSpace(in.MacvlanParent)
		}
		if in.Go2RTCRTSPPort > 0 {
			cur.Go2RTCRTSPPort = in.Go2RTCRTSPPort
		}
		if strings.TrimSpace(in.DefaultONVIFUser) != "" {
			cur.DefaultONVIFUser = strings.TrimSpace(in.DefaultONVIFUser)
		}
		if strings.TrimSpace(in.DefaultONVIFPass) != "" {
			cur.DefaultONVIFPass = strings.TrimSpace(in.DefaultONVIFPass)
		}
		if in.WSDiscoveryDisabled != nil {
			cur.WSDiscoveryDisabled = *in.WSDiscoveryDisabled
		}
		if in.DebugMode != nil {
			cur.DebugMode = *in.DebugMode
		}
		if strings.TrimSpace(in.HWAccel) != "" {
			cur.HWAccel = config.NormalizeHWAccel(in.HWAccel)
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	debugChanged := updated.DebugMode != prevDebug
	hwChanged := config.NormalizeHWAccel(updated.HWAccel) != prevHW
	if s.logMgr != nil {
		s.logMgr.SetDebug(updated.DebugMode)
	}
	if debugChanged && s.logger != nil {
		s.logger.Info("debug mode updated", "enabled", updated.DebugMode)
	}
	if hwChanged && s.logger != nil {
		s.logger.Info("hardware acceleration updated", "hw_accel", updated.HWAccel)
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	if (debugChanged || hwChanged) && s.go2rtc != nil {
		_ = s.go2rtc.Reload(r.Context(), s.store.Snapshot())
	}
	writeJSON(w, http.StatusOK, updated)
}

type accountDTO struct {
	ID              string `json:"id"`
	Provider        string `json:"provider"`
	Name            string `json:"name"`
	Email           string `json:"email,omitempty"`
	LastSync        string `json:"last_sync,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	HasSession      bool   `json:"has_session"`
	StreamMode      string `json:"stream_mode,omitempty"`
	ProjectID       string `json:"project_id,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	RedirectURI     string `json:"redirect_uri,omitempty"`
	HasClientSecret bool   `json:"has_client_secret,omitempty"`
}

func toAccountDTO(a config.Account) accountDTO {
	ident := a.Credentials["email"]
	if ident == "" && a.Credentials["project_id"] != "" {
		ident = "Project " + a.Credentials["project_id"]
	}
	streamMode := ""
	if a.Provider == "wyze" {
		if strings.TrimSpace(a.Credentials["bridge_url"]) != "" {
			streamMode = "bridge"
		} else if strings.EqualFold(strings.TrimSpace(a.Credentials["stream_mode"]), "p2p") {
			streamMode = "p2p"
		} else {
			streamMode = "kvs"
		}
	}
	dto := accountDTO{
		ID:         a.ID,
		Provider:   a.Provider,
		Name:       a.Name,
		Email:      ident,
		LastSync:   a.LastSync,
		LastError:  a.LastError,
		HasSession: a.Tokens["access_token"] != "",
		StreamMode: streamMode,
	}
	if a.Provider == "nest" {
		dto.ProjectID = a.Credentials["project_id"]
		dto.ClientID = a.Credentials["client_id"]
		dto.RedirectURI = a.Credentials["redirect_uri"]
		dto.HasClientSecret = strings.TrimSpace(a.Credentials["client_secret"]) != ""
	}
	return dto
}

func sanitizeCameraForAPI(cam config.Camera) config.Camera {
	cam.MainStreamURL = logging.RedactURL(cam.MainStreamURL)
	cam.SubStreamURL = logging.RedactURL(cam.SubStreamURL)
	if cam.Metadata != nil {
		hasRTSPPass := strings.TrimSpace(cam.Metadata["rtsp_pass"]) != ""
		cleaned := make(map[string]string, len(cam.Metadata)+1)
		for k, v := range cam.Metadata {
			if strings.EqualFold(k, "enr") || strings.EqualFold(k, "rtsp_pass") {
				continue
			}
			cleaned[k] = v
		}
		if hasRTSPPass {
			cleaned["rtsp_has_pass"] = "true"
		} else {
			delete(cleaned, "rtsp_has_pass")
		}
		cam.Metadata = cleaned
	}
	return cam
}

func sanitizeCamerasForAPI(cams []config.Camera) []config.Camera {
	out := make([]config.Camera, len(cams))
	for i, c := range cams {
		out[i] = sanitizeCameraForAPI(c)
	}
	return out
}

func (s *Server) handleListAccounts(w http.ResponseWriter, _ *http.Request) {
	accs := s.store.ListAccounts()
	out := make([]accountDTO, 0, len(accs))
	for _, a := range accs {
		out = append(out, toAccountDTO(a))
	}
	writeJSON(w, http.StatusOK, out)
}

type createAccountReq struct {
	AccountID   string            `json:"account_id,omitempty"`
	Provider    string            `json:"provider"`
	Name        string            `json:"name"`
	Credentials map[string]string `json:"credentials"`
	MFACode     string            `json:"mfa_code,omitempty"`
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	var req createAccountReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Provider == "" {
		req.Provider = "wyze"
	}
	if req.Credentials == nil {
		req.Credentials = map[string]string{}
	}
	prov, err := s.providers.Get(req.Provider)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Reuse existing account ID on re-authorization so we update in place instead of duplicating.
	var existing *config.Account
	if id := strings.TrimSpace(req.AccountID); id != "" {
		if found, getErr := s.store.GetAccount(id); getErr == nil && found.Provider == req.Provider {
			cp := found
			existing = &cp
		}
	}
	if existing == nil {
		for _, cand := range s.store.ListAccounts() {
			if cand.Provider != req.Provider {
				continue
			}
			if req.Provider == "nest" {
				reqProj := nest.StripWhitespace(req.Credentials["project_id"])
				if reqProj != "" && strings.EqualFold(nest.StripWhitespace(cand.Credentials["project_id"]), reqProj) {
					cp := cand
					existing = &cp
					break
				}
			} else if req.Provider == "wyze" {
				reqEmail := strings.TrimSpace(req.Credentials["email"])
				if reqEmail != "" && strings.EqualFold(strings.TrimSpace(cand.Credentials["email"]), reqEmail) {
					cp := cand
					existing = &cp
					break
				}
			}
		}
	}

	if existing != nil && req.Provider == "nest" {
		if strings.TrimSpace(req.Credentials["client_secret"]) == "" && strings.TrimSpace(existing.Credentials["client_secret"]) != "" {
			req.Credentials["client_secret"] = existing.Credentials["client_secret"]
		}
		if strings.TrimSpace(req.Credentials["client_id"]) == "" && strings.TrimSpace(existing.Credentials["client_id"]) != "" {
			req.Credentials["client_id"] = existing.Credentials["client_id"]
		}
		if strings.TrimSpace(req.Credentials["project_id"]) == "" && strings.TrimSpace(existing.Credentials["project_id"]) != "" {
			req.Credentials["project_id"] = existing.Credentials["project_id"]
		}
		if strings.TrimSpace(req.Credentials["redirect_uri"]) == "" && strings.TrimSpace(existing.Credentials["redirect_uri"]) != "" {
			req.Credentials["redirect_uri"] = existing.Credentials["redirect_uri"]
		}
	}

	accountID := uuid.NewString()
	statusCode := http.StatusCreated
	if existing != nil {
		accountID = existing.ID
		statusCode = http.StatusOK
		if req.Name == "" {
			req.Name = existing.Name
		}
	}

	if req.Name == "" {
		req.Name = req.Credentials["email"]
		if req.Name == "" {
			req.Name = prov.DisplayName() + " Account"
		}
	}

	acc := config.Account{
		ID:          accountID,
		Provider:    req.Provider,
		Name:        req.Name,
		Credentials: req.Credentials,
		Tokens:      map[string]string{},
	}

	tokens, challenge, authErr := prov.Authenticate(r.Context(), acc.Credentials, req.MFACode)
	if authErr != nil {
		writeErr(w, http.StatusBadRequest, authErr.Error())
		return
	}
	if challenge != nil {
		for k, v := range tokens {
			acc.Credentials[k] = v
		}
		acc.LastError = "Awaiting 2FA verification"
		saved, err := s.store.UpsertAccount(acc)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"mfa_required": true,
			"challenge":    challenge,
			"account":      toAccountDTO(saved),
		})
		return
	}

	acc.Tokens = tokens
	acc.LastError = ""
	saved, err := s.store.UpsertAccount(acc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	syncedCams, syncErr := s.syncAccount(r.Context(), saved)
	if syncErr != nil {
		saved.LastError = syncErr.Error()
		saved, _ = s.store.UpsertAccount(saved)
		writeJSON(w, http.StatusOK, map[string]any{
			"account":    toAccountDTO(saved),
			"cameras":    []any{},
			"sync_error": syncErr.Error(),
		})
		return
	}

	saved, _ = s.store.GetAccount(saved.ID)
	writeJSON(w, statusCode, map[string]any{
		"account": toAccountDTO(saved),
		"cameras": sanitizeCamerasForAPI(syncedCams),
	})
}

func (s *Server) handleAccountMFA(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	acc, err := s.store.GetAccount(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Code) == "" {
		writeErr(w, http.StatusBadRequest, "MFA verification code is required")
		return
	}

	prov, err := s.providers.Get(acc.Provider)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tokens, challenge, authErr := prov.Authenticate(r.Context(), acc.Credentials, strings.TrimSpace(body.Code))
	if authErr != nil {
		acc.LastError = authErr.Error()
		_, _ = s.store.UpsertAccount(acc)
		writeErr(w, http.StatusBadRequest, authErr.Error())
		return
	}
	if challenge != nil {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"mfa_required": true,
			"challenge":    challenge,
			"account":      toAccountDTO(acc),
		})
		return
	}

	acc.Tokens = tokens
	acc.LastError = ""
	delete(acc.Credentials, "mfa_type")
	delete(acc.Credentials, "verification_id")
	saved, err := s.store.UpsertAccount(acc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	cams, syncErr := s.syncAccount(r.Context(), saved)
	if syncErr != nil {
		writeErr(w, http.StatusBadGateway, syncErr.Error())
		return
	}
	saved, _ = s.store.GetAccount(saved.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"account": toAccountDTO(saved),
		"cameras": sanitizeCamerasForAPI(cams),
	})
}

func (s *Server) handleAccountSync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	acc, err := s.store.GetAccount(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	cams, syncErr := s.syncAccount(r.Context(), acc)
	if syncErr != nil {
		writeErr(w, http.StatusBadGateway, syncErr.Error())
		return
	}
	acc, _ = s.store.GetAccount(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"account": toAccountDTO(acc),
		"cameras": sanitizeCamerasForAPI(cams),
	})
}

func (s *Server) handleAccountStreamMode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	acc, err := s.store.GetAccount(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	if acc.Provider != "wyze" {
		writeErr(w, http.StatusBadRequest, "stream mode switching is only supported for Wyze accounts")
		return
	}
	if strings.TrimSpace(acc.Credentials["bridge_url"]) != "" {
		writeErr(w, http.StatusBadRequest, "remove external Wyze Bridge Relay URL before switching stream mode")
		return
	}

	var body struct {
		StreamMode string `json:"stream_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.StreamMode))
	if mode != "kvs" && mode != "p2p" {
		writeErr(w, http.StatusBadRequest, "stream_mode must be 'kvs' or 'p2p'")
		return
	}

	if acc.Credentials == nil {
		acc.Credentials = map[string]string{}
	}
	acc.Credentials["stream_mode"] = mode
	saved, err := s.store.UpsertAccount(acc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	localPort := 8080
	if prov, perr := s.providers.Get("wyze"); perr == nil {
		if wp, ok := prov.(interface{ LocalWebPort() int }); ok {
			localPort = wp.LocalWebPort()
		}
		if inv, ok := prov.(signalingCacheInvalidator); ok {
			inv.InvalidateSignalingCache("")
		}
	}

	var accountCams []config.Camera
	for _, c := range s.store.ListCameras() {
		if c.Provider == "wyze" && (c.AccountID == saved.ID || c.AccountID == "") {
			if wyze.IsLocalRTSPEnabled(c.Metadata) {
				continue
			}
			accountCams = append(accountCams, c)
		}
	}

	if mode == "p2p" {
		needsSync := false
		for _, c := range accountCams {
			if _, _, ok := wyze.BuildLocalP2PStreamURLs(c); !ok {
				needsSync = true
				break
			}
		}
		if needsSync {
			synced, syncErr := s.syncAccount(r.Context(), saved)
			if syncErr != nil {
				writeErr(w, http.StatusBadGateway, "failed to sync P2P metadata from Wyze: "+syncErr.Error())
				return
			}
			accountCams = synced
		} else {
			for _, c := range accountCams {
				if _, _, ok := wyze.BuildLocalP2PStreamURLs(c); !ok {
					continue
				}
				_, _ = s.store.UpdateCamera(c.ID, func(cam *config.Camera) error {
					s.restoreWyzeAccountStream(cam, saved, true, localPort)
					return nil
				})
			}
		}
	} else {
		for _, c := range accountCams {
			if !wyze.SupportsKVSWebRTC(c.Model) {
				continue
			}
			mac := normalizeMAC(c.ProviderDeviceID)
			if mac == "" {
				mac = normalizeMAC(c.SerialNumber)
			}
			if mac == "" {
				continue
			}
			_, _ = s.store.UpdateCamera(c.ID, func(cam *config.Camera) error {
				s.restoreWyzeAccountStream(cam, saved, true, localPort)
				return nil
			})
		}
	}

	_ = s.onvifMgr.Reconcile(r.Context())
	if s.go2rtc != nil {
		_ = s.go2rtc.Reload(r.Context(), s.store.Snapshot())
	}

	updatedAcc, _ := s.store.GetAccount(saved.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"account": toAccountDTO(updatedAcc),
		"cameras": sanitizeCamerasForAPI(s.store.ListCameras()),
	})
}

func (s *Server) restoreWyzeAccountStream(cam *config.Camera, acc config.Account, hasAcc bool, localPort int) {
	if cam.Metadata == nil {
		cam.Metadata = map[string]string{}
	}
	mode := "kvs"
	if hasAcc && strings.EqualFold(strings.TrimSpace(acc.Credentials["stream_mode"]), "p2p") {
		mode = "p2p"
	}
	if mode == "p2p" || !wyze.SupportsKVSWebRTC(cam.Model) {
		if mainP2P, subP2P, ok := wyze.BuildLocalP2PStreamURLs(*cam); ok {
			cam.MainStreamURL = mainP2P
			cam.SubStreamURL = subP2P
			cam.Metadata["stream_backend"] = "go2rtc-p2p"
		}
		return
	}
	mac := normalizeMAC(cam.ProviderDeviceID)
	if mac == "" {
		mac = normalizeMAC(cam.SerialNumber)
	}
	if mac == "" {
		return
	}
	cam.MainStreamURL = wyze.NativeKVSStreamURL(localPort, mac)
	cam.SubStreamURL = ""
	cam.Metadata["stream_backend"] = "native-kvs"
}

func (s *Server) syncAccount(ctx context.Context, acc config.Account) ([]config.Camera, error) {
	prov, err := s.providers.Get(acc.Provider)
	if err != nil {
		return nil, err
	}
	discovered, err := prov.Discover(ctx, acc.Credentials, acc.Tokens)
	if err != nil {
		acc.LastError = err.Error()
		_, _ = s.store.UpsertAccount(acc)
		return nil, err
	}
	acc.LastSync = time.Now().UTC().Format(time.RFC3339)
	acc.LastError = ""
	if _, err := s.store.UpsertAccount(acc); err != nil {
		return nil, err
	}
	cams, err := s.store.UpsertDiscoveredCameras(acc.ID, acc.Provider, discovered)
	if err != nil {
		return nil, err
	}
	if acc.Provider == "wyze" {
		for i, c := range cams {
			if !wyze.IsLocalRTSPEnabled(c.Metadata) {
				continue
			}
			rebuilt, changed := wyze.RebuildLocalRTSPStream(c)
			if !changed {
				continue
			}
			if updated, uerr := s.store.UpdateCamera(c.ID, func(cur *config.Camera) error {
				cur.MainStreamURL = rebuilt.MainStreamURL
				cur.SubStreamURL = rebuilt.SubStreamURL
				if cur.Metadata == nil {
					cur.Metadata = map[string]string{}
				}
				cur.Metadata["stream_backend"] = wyze.LocalRTSPBackend
				return nil
			}); uerr == nil {
				cams[i] = updated
			}
		}
	}
	if err := s.onvifMgr.Reconcile(ctx); err != nil {
		return nil, err
	}
	return cams, nil
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removeCams := r.URL.Query().Get("remove_cameras") != "false"
	if err := s.store.DeleteAccount(id, removeCams); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "account not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type kvsSignaler interface {
	GetKVSSignaling(ctx context.Context, creds, tokens map[string]string, mac string) (*wyze.KVSSignalingResponse, bool, error)
}

type signalingCacheInvalidator interface {
	InvalidateSignalingCache(mac string)
}

type nestProber interface {
	ProbeDevice(ctx context.Context, creds, tokens map[string]string, deviceID string) (*nest.ProbeResult, bool)
}

type nestSessionManager interface {
	SetStreamActivityChecker(fn func(deviceID string) bool)
	StartWebRTCStream(ctx context.Context, creds, tokens map[string]string, deviceID, offerSDP string) (string, bool, error)
	SessionStatus(deviceID string) (nest.SessionStatus, bool)
	StopDeviceStream(ctx context.Context, deviceID string)
}

func (s *Server) getNestSessionManager() nestSessionManager {
	if s.providers == nil {
		return nil
	}
	prov, err := s.providers.Get("nest")
	if err != nil {
		return nil
	}
	nsm, ok := prov.(nestSessionManager)
	if !ok {
		return nil
	}
	return nsm
}

func (s *Server) isNestDeviceActive(deviceID string) bool {
	targetID := strings.TrimSpace(deviceID)
	var cam *config.Camera
	for _, c := range s.store.ListCameras() {
		if c.Provider == "nest" && strings.EqualFold(strings.TrimSpace(c.ProviderDeviceID), targetID) {
			cp := c
			cam = &cp
			break
		}
	}
	if cam == nil || !cam.Enabled {
		return false
	}
	if s.go2rtc == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	statusMap, err := s.go2rtc.Client().ListStreamStatus(ctx)
	if err != nil {
		// If go2rtc API is briefly unreachable, assume active to avoid tearing down a healthy session.
		return true
	}
	if raw, ok := statusMap[cam.Slug+"_main_raw"]; ok && len(raw.Producers) > 0 {
		return true
	}
	if main, ok := statusMap[cam.Slug+"_main"]; ok && len(main.Producers) > 0 {
		return true
	}
	return false
}

func isLoopbackRequest(r *http.Request) bool {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) findNestCameraAndAccount(deviceID string) (config.Camera, config.Account, bool, bool) {
	targetID := strings.TrimSpace(deviceID)
	for _, c := range s.store.ListCameras() {
		if c.Provider == "nest" && strings.EqualFold(strings.TrimSpace(c.ProviderDeviceID), targetID) {
			acc, ok := s.findAccountForCamera(c, "nest")
			return c, acc, true, ok
		}
	}
	return config.Camera{}, config.Account{}, false, false
}

func (s *Server) handleNestWebSocket(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRequest(r) {
		writeErr(w, http.StatusForbidden, "loopback access only")
		return
	}

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "websocket upgrade failed: "+err.Error())
		return
	}
	defer ws.Close()

	if err := ws.WriteJSON(map[string]any{"type": "auth_required"}, 5*time.Second); err != nil {
		return
	}

	var authMsg struct {
		Type        string `json:"type"`
		AccessToken string `json:"access_token"`
	}
	if err := ws.ReadJSON(&authMsg, 10*time.Second); err != nil {
		return
	}
	if authMsg.Type != "auth" || authMsg.AccessToken != nest.LoopbackWSAuthToken {
		_ = ws.WriteJSON(map[string]any{
			"type":    "auth_invalid",
			"message": "invalid loopback token",
		}, 5*time.Second)
		return
	}
	if err := ws.WriteJSON(map[string]any{"type": "auth_ok"}, 5*time.Second); err != nil {
		return
	}

	for {
		var msg struct {
			ID       int    `json:"id"`
			Type     string `json:"type"`
			EntityID string `json:"entity_id"`
			Offer    string `json:"offer"`
		}
		if err := ws.ReadJSON(&msg, 60*time.Second); err != nil {
			return
		}

		if msg.Type != "camera/web_rtc_offer" {
			_ = ws.WriteJSON(map[string]any{
				"id":      msg.ID,
				"type":    "result",
				"success": false,
				"error": map[string]string{
					"code":    "unsupported_type",
					"message": "unsupported websocket command: " + msg.Type,
				},
			}, 5*time.Second)
			continue
		}

		nsm := s.getNestSessionManager()
		if nsm == nil {
			_ = ws.WriteJSON(map[string]any{
				"id":      msg.ID,
				"type":    "result",
				"success": false,
				"error": map[string]string{
					"code":    "provider_unavailable",
					"message": "google nest provider does not support native WebRTC sessions",
				},
			}, 5*time.Second)
			continue
		}

		cam, acc, foundCam, foundAcc := s.findNestCameraAndAccount(msg.EntityID)
		if !foundCam {
			_ = ws.WriteJSON(map[string]any{
				"id":      msg.ID,
				"type":    "result",
				"success": false,
				"error": map[string]string{
					"code":    "camera_not_found",
					"message": "google nest camera not found for entity_id",
				},
			}, 5*time.Second)
			continue
		}
		if !foundAcc {
			_ = ws.WriteJSON(map[string]any{
				"id":      msg.ID,
				"type":    "result",
				"success": false,
				"error": map[string]string{
					"code":    "account_not_found",
					"message": "google nest account not found for camera " + cam.Name,
				},
			}, 5*time.Second)
			continue
		}

		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		answerSDP, updated, serr := nsm.StartWebRTCStream(ctx, acc.Credentials, acc.Tokens, cam.ProviderDeviceID, msg.Offer)
		cancel()

		shouldSave := updated
		if serr == nil && acc.LastError != "" {
			acc.LastError = ""
			shouldSave = true
		} else if serr != nil {
			acc.LastError = serr.Error()
			shouldSave = true
		}
		if shouldSave {
			if _, saveErr := s.store.UpsertAccount(acc); saveErr != nil && s.logger != nil {
				s.logger.Warn("failed to persist updated nest account state", "account_id", acc.ID, "error", saveErr)
			}
		}

		if serr != nil {
			if s.logger != nil {
				s.logger.Warn("nest WebRTC signaling failed",
					"camera", cam.Name,
					"elapsed_ms", time.Since(start).Milliseconds(),
					"error", serr,
				)
			}
			_ = ws.WriteJSON(map[string]any{
				"id":      msg.ID,
				"type":    "result",
				"success": false,
				"error": map[string]string{
					"code":    "nest_webrtc_failed",
					"message": serr.Error(),
				},
			}, 5*time.Second)
			continue
		}

		if s.logger != nil {
			s.logger.Info("served nest WebRTC answer for go2rtc",
				"camera", cam.Name,
				"tokens_updated", updated,
				"elapsed_ms", time.Since(start).Milliseconds(),
			)
		}
		_ = ws.WriteJSON(map[string]any{
			"id":      msg.ID,
			"type":    "result",
			"success": true,
			"result": map[string]string{
				"answer": answerSDP,
			},
		}, 5*time.Second)
	}
}

func (s *Server) findAccountForCamera(cam config.Camera, providerType string) (config.Account, bool) {
	if cam.AccountID != "" {
		if candidate, err := s.store.GetAccount(cam.AccountID); err == nil {
			return candidate, true
		}
	}
	for _, candidate := range s.store.ListAccounts() {
		if candidate.Provider == providerType {
			return candidate, true
		}
	}
	return config.Account{}, false
}

func countExternalConsumers(consumers []go2rtc.StreamConsumer) int {
	ext := 0
	for _, cons := range consumers {
		host := strings.TrimSpace(cons.RemoteAddr)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if host == "" || strings.EqualFold(host, "localhost") {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			continue
		}
		ext++
	}
	return ext
}

func normalizeMAC(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
}

func (s *Server) handleWyzeSignaling(w http.ResponseWriter, r *http.Request) {
	mac := normalizeMAC(r.PathValue("mac"))
	if mac == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"result": "camera MAC is required"})
		return
	}

	prov, err := s.providers.Get("wyze")
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"result": err.Error(), "cam": mac})
		return
	}
	signaler, ok := prov.(kvsSignaler)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"result": "wyze provider does not support KVS signaling", "cam": mac})
		return
	}

	var acc config.Account
	foundAcc := false
	for _, cam := range s.store.ListCameras() {
		if cam.Provider != "wyze" || cam.AccountID == "" {
			continue
		}
		if normalizeMAC(cam.ProviderDeviceID) == mac || normalizeMAC(cam.SerialNumber) == mac {
			if candidate, getErr := s.store.GetAccount(cam.AccountID); getErr == nil {
				acc = candidate
				foundAcc = true
				break
			}
		}
	}
	if !foundAcc {
		for _, candidate := range s.store.ListAccounts() {
			if candidate.Provider == "wyze" {
				acc = candidate
				foundAcc = true
				break
			}
		}
	}
	if !foundAcc {
		writeJSON(w, http.StatusNotFound, map[string]string{"result": "wyze account not found", "cam": mac})
		return
	}

	start := time.Now()
	if s.logger != nil {
		s.logger.Debug("handling wyze KVS signaling request", "mac", mac, "account_id", acc.ID)
	}
	sig, tokensUpdated, err := signaler.GetKVSSignaling(r.Context(), acc.Credentials, acc.Tokens, mac)
	shouldSave := tokensUpdated
	if err == nil && acc.LastError != "" {
		acc.LastError = ""
		shouldSave = true
	}
	if shouldSave {
		if _, saveErr := s.store.UpsertAccount(acc); saveErr != nil {
			s.logger.Warn("failed to persist updated wyze account state", "account_id", acc.ID, "error", saveErr)
		}
	}
	if err != nil {
		s.logger.Warn("wyze KVS signaling failed", "mac", mac, "elapsed_ms", time.Since(start).Milliseconds(), "error", err)
		status := http.StatusBadGateway
		var rlErr *wyze.RateLimitError
		switch {
		case errors.As(err, &rlErr):
			status = http.StatusTooManyRequests
		case errors.Is(err, wyze.ErrKVSNotSupported):
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"result": err.Error(), "cam": mac})
		return
	}
	if s.logger != nil {
		s.logger.Info("served wyze KVS signaling for go2rtc",
			"mac", mac,
			"tokens_updated", tokensUpdated,
			"ice_servers", len(sig.Servers),
			"elapsed_ms", time.Since(start).Milliseconds(),
		)
	}

	writeJSON(w, http.StatusOK, sig)
}

type cameraResponse struct {
	onvif.CameraRuntime
	EffectiveUser string `json:"effective_user"`
	EffectivePass string `json:"effective_pass"`
}

func (s *Server) handleListCameras(w http.ResponseWriter, _ *http.Request) {
	settings := s.store.Settings()
	rts := s.onvifMgr.RuntimeList()
	out := make([]cameraResponse, 0, len(rts))
	for _, rt := range rts {
		u, p := rt.Camera.EffectiveCredentials(settings)
		rt.Camera = sanitizeCameraForAPI(rt.Camera)
		out = append(out, cameraResponse{
			CameraRuntime: rt,
			EffectiveUser: u,
			EffectivePass: p,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateCamera(w http.ResponseWriter, r *http.Request) {
	var in config.Camera
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.MainStreamURL) == "" {
		writeErr(w, http.StatusBadRequest, "name and main_stream_url are required")
		return
	}
	in.Enabled = true
	in.Online = true
	cam, err := s.store.AddCamera(in)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusCreated, cam)
}

func (s *Server) handleCreateTestPattern(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Test Pattern Cam"
	}

	cam, err := s.store.AddCamera(config.Camera{
		Provider:      "rtsp",
		Name:          name,
		Manufacturer:  "ONVIF Bridge",
		Model:         "TestPattern-H264",
		MainStreamURL: rtsp.TestPatternSource,
		Width:         640,
		Height:        360,
		FPS:           15,
		AudioEnabled:  false,
		CodecMode:     config.CodecPassthrough,
		Enabled:       true,
		Online:        true,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusCreated, cam)
}

func (s *Server) handleUpdateCamera(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	updated, err := s.store.UpdateCamera(id, func(c *config.Camera) error {
		if v, ok := patch["name"].(string); ok && strings.TrimSpace(v) != "" {
			c.Name = strings.TrimSpace(v)
		}
		if v, ok := patch["enabled"].(bool); ok {
			c.Enabled = v
		}
		if v, ok := patch["keep_alive"].(bool); ok {
			c.KeepAlive = v
		}
		if v, ok := patch["discovery_hidden"].(bool); ok {
			c.DiscoveryHidden = v
			if !v {
				c.AdoptedBy = ""
			}
		}
		if v, ok := patch["audio_enabled"].(bool); ok {
			c.AudioEnabled = v
		}
		if v, ok := patch["codec_mode"].(string); ok && v != "" {
			c.CodecMode = v
		}
		if v, ok := patch["main_stream_url"].(string); ok && strings.TrimSpace(v) != "" && !strings.Contains(v, "REDACTED") {
			c.MainStreamURL = strings.TrimSpace(v)
		}
		if v, ok := patch["sub_stream_url"].(string); ok && !strings.Contains(v, "REDACTED") {
			c.SubStreamURL = strings.TrimSpace(v)
		}
		if v, ok := patch["assigned_ip"].(string); ok {
			c.AssignedIP = strings.TrimSpace(v)
		}
		if v, ok := patch["onvif_user"].(string); ok {
			c.ONVIFUser = strings.TrimSpace(v)
		}
		if v, ok := patch["onvif_pass"].(string); ok {
			c.ONVIFPass = strings.TrimSpace(v)
		}
		if v, ok := patch["onvif_port"].(float64); ok && int(v) > 0 {
			c.ONVIFPort = int(v)
		}
		dimsChanged := false
		if v, ok := patch["width"].(float64); ok && int(v) > 0 {
			if c.Width != int(v) {
				c.Width = int(v)
				dimsChanged = true
			}
		}
		if v, ok := patch["height"].(float64); ok && int(v) > 0 {
			if c.Height != int(v) {
				c.Height = int(v)
				dimsChanged = true
			}
		}
		subExplicit := false
		if v, ok := patch["sub_width"].(float64); ok && int(v) > 0 {
			c.SubWidth = int(v)
			subExplicit = true
		}
		if v, ok := patch["sub_height"].(float64); ok && int(v) > 0 {
			c.SubHeight = int(v)
			subExplicit = true
		}
		if dimsChanged && !subExplicit && strings.TrimSpace(c.SubStreamURL) == "" {
			c.SubWidth, c.SubHeight = store.ProportionalSubDimensions(c.Width, c.Height)
		}
		if dimsChanged {
			if c.Metadata == nil {
				c.Metadata = make(map[string]string)
			}
			c.Metadata["custom_dimensions"] = "true"
		}
		if v, ok := patch["fps"].(float64); ok && int(v) > 0 {
			c.FPS = int(v)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "camera not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated.Provider == "nest" && !updated.Enabled {
		if nsm := s.getNestSessionManager(); nsm != nil {
			go nsm.StopDeviceStream(context.Background(), updated.ProviderDeviceID)
		}
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, sanitizeCameraForAPI(updated))
}

func (s *Server) handleDeleteCamera(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, getErr := s.store.GetCamera(id)
	if err := s.store.DeleteCamera(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "camera not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if getErr == nil && cam.Provider == "nest" {
		if nsm := s.getNestSessionManager(); nsm != nil {
			go nsm.StopDeviceStream(context.Background(), cam.ProviderDeviceID)
		}
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleCameraSelfTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	settings := s.store.Settings()
	var target *onvif.CameraRuntime
	for _, rt := range s.onvifMgr.RuntimeList() {
		if rt.Camera.ID == id {
			cp := rt
			target = &cp
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}
	if !target.Running {
		writeErr(w, http.StatusBadRequest, "camera virtual ONVIF server is not running (enable the camera first)")
		return
	}

	host := "127.0.0.1"
	if target.Endpoint.BindIP != "" && target.Endpoint.BindIP != "0.0.0.0" {
		host = target.Endpoint.BindIP
	}
	probeURL := fmt.Sprintf("http://%s:%d/onvif/device_service", host, target.Endpoint.ONVIFPort)
	user, pass := target.Camera.EffectiveCredentials(settings)

	res := onvif.RunSelfTest(r.Context(), probeURL, user, pass)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCameraSnapshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, err := s.store.GetCamera(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}
	if !cam.Enabled {
		writeErr(w, http.StatusBadRequest, "camera is disabled")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	img, err := s.go2rtc.Client().GetSnapshot(ctx, cam.Slug+"_main")
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(img)
}

func parseBoundedInt(raw string, def, max int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func sanitizeStreamStatus(st go2rtc.StreamStatus) go2rtc.StreamStatus {
	out := go2rtc.StreamStatus{
		Producers: make([]go2rtc.StreamProducer, len(st.Producers)),
		Consumers: make([]go2rtc.StreamConsumer, len(st.Consumers)),
	}
	for i, p := range st.Producers {
		p.URL = logging.RedactURL(p.URL)
		p.Source = logging.RedactURL(p.Source)
		out.Producers[i] = p
	}
	copy(out.Consumers, st.Consumers)
	return out
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	lines := parseBoundedInt(r.URL.Query().Get("lines"), 100, 500)
	settings := s.store.Settings()
	redactedSettings := settings
	if redactedSettings.DefaultONVIFPass != "" {
		redactedSettings.DefaultONVIFPass = "***"
	}

	healthy, running, g2rErr := s.go2rtc.Status(r.Context())
	streamCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	rawStreams, streamErr := s.go2rtc.Client().ListStreamStatus(streamCtx)
	cancel()

	streamsErrMsg := ""
	if streamErr != nil {
		streamsErrMsg = streamErr.Error()
	}

	accsOut := make([]map[string]any, 0)
	for _, a := range s.store.ListAccounts() {
		ident := a.Credentials["email"]
		if ident == "" && a.Credentials["project_id"] != "" {
			ident = "Project " + a.Credentials["project_id"]
		}
		accsOut = append(accsOut, map[string]any{
			"id":                a.ID,
			"provider":          a.Provider,
			"name":              a.Name,
			"email":             ident,
			"has_access_token":  strings.TrimSpace(a.Tokens["access_token"]) != "",
			"has_refresh_token": strings.TrimSpace(a.Tokens["refresh_token"]) != "" || strings.TrimSpace(a.Credentials["refresh_token"]) != "",
			"last_sync":         a.LastSync,
			"last_error":        a.LastError,
			"stream_mode":       a.Credentials["stream_mode"],
			"proxy_configured":  strings.TrimSpace(a.Credentials["proxy_url"]) != "",
		})
	}

	camsOut := make([]map[string]any, 0)
	for _, rt := range s.onvifMgr.RuntimeList() {
		c := rt.Camera
		mainName := c.Slug + "_main"
		subName := c.Slug + "_sub"
		mainStat := rawStreams[mainName]
		subStat := rawStreams[subName]

		var bytesRecv, bytesSend int64
		mediaSet := make(map[string]struct{})
		medias := make([]string, 0)
		collectMedias := func(producers []go2rtc.StreamProducer) {
			for _, p := range producers {
				for _, m := range p.Medias {
					if _, seen := mediaSet[m]; !seen {
						mediaSet[m] = struct{}{}
						medias = append(medias, m)
					}
				}
			}
		}
		var remoteAddr string
		firstNonEmptyRemote := func(producers []go2rtc.StreamProducer) string {
			for _, p := range producers {
				if addr := strings.TrimSpace(p.RemoteAddr); addr != "" {
					return addr
				}
			}
			return ""
		}

		var mainBytesRecv, rawBytesRecv int64
		for _, p := range mainStat.Producers {
			bytesRecv += p.BytesRecv
			bytesSend += p.BytesSend
			mainBytesRecv += p.BytesRecv
		}
		collectMedias(mainStat.Producers)

		if rawStat, hasRaw := rawStreams[mainName+"_raw"]; hasRaw {
			remoteAddr = firstNonEmptyRemote(rawStat.Producers)
			for _, p := range rawStat.Producers {
				rawBytesRecv += p.BytesRecv
			}
			if bytesRecv == 0 {
				bytesRecv = rawBytesRecv
			}
			if bytesSend == 0 {
				for _, p := range rawStat.Producers {
					bytesSend += p.BytesSend
				}
			}
			if len(medias) == 0 {
				collectMedias(rawStat.Producers)
			}
		}
		if remoteAddr == "" {
			remoteAddr = firstNonEmptyRemote(mainStat.Producers)
		}

		subMode := "derived"
		if strings.TrimSpace(c.SubStreamURL) != "" {
			subMode = "native"
		}
		ka := s.onvifMgr.KeepAliveStatus(c.ID)
		extMainConsumers := countExternalConsumers(mainStat.Consumers)
		camDiag := map[string]any{
			"id":                      c.ID,
			"slug":                    c.Slug,
			"name":                    c.Name,
			"provider":                c.Provider,
			"model":                   c.Model,
			"codec_mode":              c.CodecMode,
			"enabled":                 c.Enabled,
			"keep_alive_enabled":      c.KeepAlive,
			"keep_alive_active":       ka.Active,
			"keep_alive_bytes":        ka.BytesRead,
			"keep_alive_reconnects":   ka.Reconnects,
			"keep_alive_error":        ka.LastError,
			"online":                  c.Online,
			"running":                 rt.Running,
			"error":                   rt.Error,
			"stream_backend":          c.Metadata["stream_backend"],
			"main_stream_redacted":    logging.RedactURL(c.MainStreamURL),
			"sub_stream_redacted":     logging.RedactURL(c.SubStreamURL),
			"sub_stream_mode":         subMode,
			"onvif_url":               rt.ONVIFURL,
			"rtsp_main_url":           rt.RTSPMainURL,
			"rtsp_sub_url":            rt.RTSPSubURL,
			"discovery_hidden":        c.DiscoveryHidden,
			"adopted_by":              c.AdoptedBy,
			"remote_addr":             remoteAddr,
			"main_producers":          len(mainStat.Producers),
			"main_consumers":          len(mainStat.Consumers),
			"external_main_consumers": extMainConsumers,
			"sub_consumers":           len(subStat.Consumers),
			"bytes_recv":              bytesRecv,
			"bytes_send":              bytesSend,
			"raw_bytes_recv":          rawBytesRecv,
			"main_bytes_recv":         mainBytesRecv,
			"active_medias":           medias,
			"last_snapshot_error":     s.go2rtc.Client().LastSnapshotError(mainName),
		}
		if c.Provider == "nest" {
			if nsm := s.getNestSessionManager(); nsm != nil {
				if sess, ok := nsm.SessionStatus(c.ProviderDeviceID); ok {
					camDiag["nest_session"] = sess
				}
			}
		}
		camsOut = append(camsOut, camDiag)
	}

	debugMode := settings.DebugMode
	var uptimeSec int64
	recentLogs := []logging.LogEntry{}
	if s.logMgr != nil {
		debugMode = s.logMgr.IsDebug()
		uptimeSec = s.logMgr.UptimeSeconds()
		recentLogs = s.logMgr.Lines("", lines)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
		"uptime_seconds": uptimeSec,
		"debug_mode":     debugMode,
		"go2rtc": map[string]any{
			"healthy":      healthy,
			"running":      running,
			"error":        g2rErr,
			"streams_err":  streamsErrMsg,
			"stream_count": len(rawStreams),
		},
		"hardware":    s.go2rtc.HardwareStatus(settings.HWAccel),
		"settings":    redactedSettings,
		"accounts":    accsOut,
		"cameras":     camsOut,
		"recent_logs": recentLogs,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines := parseBoundedInt(r.URL.Query().Get("lines"), 200, 500)
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))

	debugMode := s.store.Settings().DebugMode
	entries := []logging.LogEntry{}
	if s.logMgr != nil {
		debugMode = s.logMgr.IsDebug()
		entries = s.logMgr.Lines(source, lines)
	}

	if format == "text" || (format == "" && strings.Contains(r.Header.Get("Accept"), "text/plain")) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		for _, e := range entries {
			_, _ = fmt.Fprintf(w, "%s [%s] %s\n", e.Timestamp, e.Source, e.Line)
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"debug_mode": debugMode,
		"lines":      entries,
	})
}

func (s *Server) handleCameraProbeStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, err := s.store.GetCamera(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}

	probeCtx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()

	out := map[string]any{
		"camera_id":            cam.ID,
		"name":                 cam.Name,
		"slug":                 cam.Slug,
		"provider":             cam.Provider,
		"model":                cam.Model,
		"stream_backend":       cam.Metadata["stream_backend"],
		"main_stream_redacted": logging.RedactURL(cam.MainStreamURL),
	}

	if cam.Provider == "wyze" && wyze.IsLocalRTSPEnabled(cam.Metadata) {
		cfg, _ := wyze.LocalRTSPFromMetadata(cam.Metadata)
		knownIP := strings.TrimSpace(cam.Metadata["local_ip"])
		effectiveHost := cfg.HostOverride
		if effectiveHost == "" {
			effectiveHost = knownIP
		}
		out["local_rtsp"] = map[string]any{
			"enabled":     true,
			"scheme":      cfg.Scheme,
			"host":        effectiveHost,
			"port":        cfg.Port,
			"path":        cfg.Path,
			"display_url": wyze.BuildDisplayRTSPURL(cfg, knownIP),
		}
	} else if cam.Provider == "wyze" && (cam.Metadata["stream_backend"] == "native-kvs" || strings.Contains(cam.MainStreamURL, "/api/wyze/signaling/")) {
		mac := normalizeMAC(cam.ProviderDeviceID)
		if mac == "" {
			mac = normalizeMAC(cam.SerialNumber)
		}
		out["wyze_mac"] = mac
		sigStart := time.Now()
		acc, foundAcc := s.findAccountForCamera(cam, "wyze")
		if !foundAcc {
			out["signaling_ok"] = false
			out["signaling_error"] = "wyze account not found"
		} else if prov, perr := s.providers.Get("wyze"); perr != nil {
			out["signaling_ok"] = false
			out["signaling_error"] = perr.Error()
		} else if signaler, ok := prov.(kvsSignaler); !ok {
			out["signaling_ok"] = false
			out["signaling_error"] = "wyze provider does not support KVS signaling"
		} else {
			if inv, ok := prov.(signalingCacheInvalidator); ok {
				inv.InvalidateSignalingCache(mac)
			}
			sig, updated, serr := signaler.GetKVSSignaling(probeCtx, acc.Credentials, acc.Tokens, mac)
			out["signaling_elapsed_ms"] = time.Since(sigStart).Milliseconds()
			out["tokens_refreshed"] = updated
			shouldSave := updated
			if serr == nil && acc.LastError != "" {
				acc.LastError = ""
				shouldSave = true
			}
			if shouldSave {
				_, _ = s.store.UpsertAccount(acc)
			}
			if serr != nil {
				out["signaling_ok"] = false
				out["signaling_error"] = serr.Error()
			} else {
				sigHost := ""
				if u, uerr := url.Parse(sig.SignalingURL); uerr == nil {
					sigHost = u.Host
				}
				out["signaling_ok"] = true
				out["signaling_host"] = sigHost
				out["ice_servers"] = len(sig.Servers)
			}
		}
	}

	if cam.Provider == "nest" {
		nestStart := time.Now()
		acc, foundAcc := s.findAccountForCamera(cam, "nest")
		if !foundAcc {
			out["nest_probe"] = map[string]any{
				"oauth_ok":    false,
				"oauth_error": "google nest account not found",
			}
		} else if prov, perr := s.providers.Get("nest"); perr != nil {
			out["nest_probe"] = map[string]any{
				"oauth_ok":    false,
				"oauth_error": perr.Error(),
			}
		} else if prober, ok := prov.(nestProber); !ok {
			out["nest_probe"] = map[string]any{
				"oauth_ok":    false,
				"oauth_error": "nest provider does not support device probe",
			}
		} else {
			nRes, updated := prober.ProbeDevice(probeCtx, acc.Credentials, acc.Tokens, cam.ProviderDeviceID)
			if updated {
				_, _ = s.store.UpsertAccount(acc)
			}
			out["nest_probe"] = map[string]any{
				"oauth_ok":            nRes.OAuthOK,
				"oauth_error":         nRes.OAuthError,
				"oauth_hint":          nRes.OAuthHint,
				"sdm_ok":              nRes.SDMOK,
				"sdm_error":           nRes.SDMError,
				"device_found":        nRes.DeviceFound,
				"online":              nRes.Online,
				"model":               nRes.Model,
				"supported_protocols": nRes.SupportedProtocols,
				"max_resolution":      nRes.MaxResolution,
				"tokens_refreshed":    updated,
				"probe_elapsed_ms":    time.Since(nestStart).Milliseconds(),
			}
		}
		if nsm := s.getNestSessionManager(); nsm != nil {
			if sess, ok := nsm.SessionStatus(cam.ProviderDeviceID); ok {
				out["nest_session"] = sess
			}
		}
	}

	if cam.KeepAlive {
		ka := s.onvifMgr.KeepAliveStatus(cam.ID)
		ka.Enabled = true
		out["keep_alive"] = ka
	}

	snapStart := time.Now()
	img, snapErr := s.go2rtc.Client().GetSnapshot(probeCtx, cam.Slug+"_main")
	out["snapshot_elapsed_ms"] = time.Since(snapStart).Milliseconds()
	if snapErr != nil {
		out["snapshot_ok"] = false
		out["snapshot_error"] = snapErr.Error()
	} else {
		out["snapshot_ok"] = true
		out["snapshot_bytes"] = len(img)
	}

	stCtx, stCancel := context.WithTimeout(r.Context(), 3*time.Second)
	streamMap, stErr := s.go2rtc.Client().ListStreamStatus(stCtx)
	stCancel()
	if stErr != nil {
		out["go2rtc_streams_error"] = stErr.Error()
	} else {
		streamsOut := map[string]go2rtc.StreamStatus{}
		if stMainRaw, ok := streamMap[cam.Slug+"_main_raw"]; ok {
			streamsOut[cam.Slug+"_main_raw"] = sanitizeStreamStatus(stMainRaw)
		}
		if stMain, ok := streamMap[cam.Slug+"_main"]; ok {
			streamsOut[cam.Slug+"_main"] = sanitizeStreamStatus(stMain)
		}
		if stSubRaw, ok := streamMap[cam.Slug+"_sub_raw"]; ok {
			streamsOut[cam.Slug+"_sub_raw"] = sanitizeStreamStatus(stSubRaw)
		}
		if stSub, ok := streamMap[cam.Slug+"_sub"]; ok {
			streamsOut[cam.Slug+"_sub"] = sanitizeStreamStatus(stSub)
		}
		out["go2rtc_streams"] = streamsOut
	}

	writeJSON(w, http.StatusOK, out)
}

type localRTSPReq struct {
	Enabled      bool   `json:"enabled"`
	URL          string `json:"url,omitempty"`
	Scheme       string `json:"scheme,omitempty"`
	Port         int    `json:"port,omitempty"`
	Path         string `json:"path,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	HostOverride string `json:"host_override,omitempty"`
	Engine       string `json:"engine,omitempty"`
}

func runFFmpegRTSPSnapshot(ctx context.Context, rawRTSPURL string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ffmpeg",
		"-hide_banner", "-v", "error",
		"-rtsp_transport", "tcp",
		"-timeout", "8000000",
		"-i", rawRTSPURL,
		"-frames:v", "1",
		"-f", "image2",
		"-c:v", "mjpeg",
		"pipe:1",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("ffmpeg snapshot failed: %s", logging.RedactSecrets(msg))
	}
	if stdout.Len() == 0 {
		return nil, errors.New("ffmpeg returned empty snapshot")
	}
	return stdout.Bytes(), nil
}

func resolveLocalRTSPInput(cam config.Camera, req localRTSPReq) (wyze.LocalRTSPConfig, string, string, error) {
	savedPass := ""
	knownIP := ""
	if cam.Metadata != nil {
		savedPass = cam.Metadata["rtsp_pass"]
		knownIP = strings.TrimSpace(cam.Metadata["local_ip"])
	}

	var cfg wyze.LocalRTSPConfig
	if strings.TrimSpace(req.URL) != "" {
		parsedCfg, urlHost, err := wyze.ParseLocalRTSPURL(req.URL)
		if err != nil {
			return cfg, "", "", err
		}
		cfg = parsedCfg
		if cfg.Password == "" || cfg.Password == "REDACTED" {
			if strings.TrimSpace(req.Password) != "" && req.Password != "REDACTED" {
				cfg.Password = req.Password
			} else {
				cfg.Password = savedPass
			}
		}
		if strings.TrimSpace(req.HostOverride) != "" {
			cfg.HostOverride = strings.TrimSpace(req.HostOverride)
		} else if urlHost != "" && (knownIP == "" || !strings.EqualFold(urlHost, knownIP)) {
			cfg.HostOverride = urlHost
		}
		cfg.Engine = req.Engine
	} else {
		cfg = wyze.LocalRTSPConfig{
			Scheme:       req.Scheme,
			Port:         req.Port,
			Path:         req.Path,
			Username:     req.Username,
			Password:     req.Password,
			HostOverride: req.HostOverride,
			Engine:       req.Engine,
		}
		if (strings.TrimSpace(cfg.Password) == "" || cfg.Password == "REDACTED") && savedPass != "" {
			cfg.Password = savedPass
		}
	}

	var err error
	cfg, err = wyze.NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return cfg, "", "", err
	}
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return cfg, "", "", errors.New("RTSP username and password (configured in the Wyze app under Settings -> Advanced Settings -> RTSP) are required")
	}

	effectiveHost := cfg.HostOverride
	if effectiveHost == "" {
		effectiveHost = knownIP
	}
	if effectiveHost == "" {
		return cfg, "", "", errors.New("camera LAN IP is unknown — click Sync on your Wyze account or enter a Host / IP override")
	}

	builtURL, err := wyze.BuildLocalRTSPURL(cfg, knownIP)
	if err != nil {
		return cfg, "", "", err
	}
	return cfg, effectiveHost, builtURL, nil
}

func (s *Server) tryGo2RTCRTSPSnapshot(ctx context.Context, slug, go2rtcURL string) ([]byte, []string, error) {
	if s.go2rtc == nil || s.go2rtc.Client() == nil {
		return nil, nil, errors.New("go2rtc client is unavailable")
	}
	tempStream := slug + "_rtsptest"
	s.go2rtc.Client().ClearSnapshotCache(tempStream)
	if err := s.go2rtc.Client().PutStream(ctx, tempStream, go2rtcURL); err != nil {
		return nil, nil, err
	}
	defer func() {
		s.go2rtc.Client().ClearSnapshotCache(tempStream)
		cleanCtx, cCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cCancel()
		_ = s.go2rtc.Client().DeleteStream(cleanCtx, tempStream)
	}()

	img, snapErr := s.go2rtc.Client().GetSnapshot(ctx, tempStream)

	var medias []string
	mediaSeen := map[string]struct{}{}
	stCtx, stCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if statusMap, stErr := s.go2rtc.Client().ListStreamStatus(stCtx); stErr == nil {
		for _, p := range statusMap[tempStream].Producers {
			for _, m := range p.Medias {
				if _, seen := mediaSeen[m]; !seen {
					mediaSeen[m] = struct{}{}
					medias = append(medias, m)
				}
			}
		}
	}
	stCancel()
	if snapErr != nil {
		return nil, medias, snapErr
	}
	return img, medias, nil
}

func (s *Server) handleCameraLocalRTSP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, err := s.store.GetCamera(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}
	if cam.Provider != "wyze" {
		writeErr(w, http.StatusBadRequest, "local RTSP override is only supported for Wyze cameras")
		return
	}

	var req localRTSPReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if !req.Enabled {
		acc, hasAcc := s.findAccountForCamera(cam, "wyze")
		localPort := 8080
		if prov, perr := s.providers.Get("wyze"); perr == nil {
			if wp, ok := prov.(interface{ LocalWebPort() int }); ok {
				localPort = wp.LocalWebPort()
			}
		}
		updated, uerr := s.store.UpdateCamera(id, func(c *config.Camera) error {
			if c.Metadata == nil {
				c.Metadata = map[string]string{}
			}
			wyze.ClearLocalRTSPMetadata(c.Metadata)
			s.restoreWyzeAccountStream(c, acc, hasAcc, localPort)
			return nil
		})
		if uerr != nil {
			writeErr(w, http.StatusInternalServerError, uerr.Error())
			return
		}
		_ = s.onvifMgr.Reconcile(r.Context())
		if s.go2rtc != nil {
			_ = s.go2rtc.Reload(r.Context(), s.store.Snapshot())
		}
		writeJSON(w, http.StatusOK, sanitizeCameraForAPI(updated))
		return
	}

	cfg, effectiveHost, builtURL, rerr := resolveLocalRTSPInput(cam, req)
	if rerr != nil {
		writeErr(w, http.StatusBadRequest, rerr.Error())
		return
	}

	reqEngine := strings.ToLower(strings.TrimSpace(req.Engine))
	if reqEngine == "" || reqEngine == "auto" {
		if prevEngine := strings.ToLower(strings.TrimSpace(cam.Metadata["rtsp_engine"])); prevEngine == "ffmpeg" || prevEngine == "go2rtc" {
			cfg.Engine = prevEngine
		} else if s.go2rtc != nil && s.go2rtc.Client() != nil {
			hCtx, hCancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
			healthy := s.go2rtc.Client().Health(hCtx) == nil
			hCancel()
			if healthy {
				tCtx, tCancel := context.WithTimeout(r.Context(), 6*time.Second)
				_, _, gErr := s.tryGo2RTCRTSPSnapshot(tCtx, cam.Slug, builtURL)
				tCancel()
				if gErr != nil && s.ffmpegSnapshotFn != nil {
					if rawURL, rURLErr := wyze.BuildRawRTSPURL(cfg, effectiveHost); rURLErr == nil {
						fCtx, fCancel := context.WithTimeout(r.Context(), 9*time.Second)
						if img, fErr := s.ffmpegSnapshotFn(fCtx, rawURL); fErr == nil && len(img) > 0 {
							cfg.Engine = "ffmpeg"
						}
						fCancel()
					}
				}
			}
		}
		knownIP := ""
		if cam.Metadata != nil {
			knownIP = strings.TrimSpace(cam.Metadata["local_ip"])
		}
		if rebuilt, berr := wyze.BuildLocalRTSPURL(cfg, knownIP); berr == nil {
			builtURL = rebuilt
		}
	}

	updated, uerr := s.store.UpdateCamera(id, func(c *config.Camera) error {
		if c.Metadata == nil {
			c.Metadata = map[string]string{}
		}
		wyze.ApplyLocalRTSPMetadata(c.Metadata, cfg)
		c.MainStreamURL = builtURL
		c.SubStreamURL = ""
		return nil
	})
	if uerr != nil {
		writeErr(w, http.StatusInternalServerError, uerr.Error())
		return
	}
	if s.logger != nil {
		s.logger.Info("updated Wyze local RTSP stream",
			"camera", updated.Name,
			"engine", cfg.Engine,
			"display_url", wyze.BuildDisplayRTSPURL(cfg, effectiveHost),
		)
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	if s.go2rtc != nil {
		_ = s.go2rtc.Reload(r.Context(), s.store.Snapshot())
	}
	writeJSON(w, http.StatusOK, sanitizeCameraForAPI(updated))
}

func classifyRTSPCodecMode(medias []string) string {
	hasH264 := false
	hasNonH264Video := false
	hasNonAACAudio := false
	for _, m := range medias {
		upper := strings.ToUpper(m)
		if strings.Contains(upper, "VIDEO") {
			if strings.Contains(upper, "H264") || strings.Contains(upper, "AVC") {
				hasH264 = true
			} else if strings.Contains(upper, "H265") || strings.Contains(upper, "HEVC") || strings.Contains(upper, "VP8") || strings.Contains(upper, "VP9") || strings.Contains(upper, "AV1") || strings.Contains(upper, "JPEG") {
				hasNonH264Video = true
			}
		}
		if strings.Contains(upper, "AUDIO") {
			if strings.Contains(upper, "PCMA") || strings.Contains(upper, "PCMU") || strings.Contains(upper, "OPUS") || strings.Contains(upper, "ALAW") || strings.Contains(upper, "MULAW") || strings.Contains(upper, "G722") || strings.Contains(upper, "PCM") {
				hasNonAACAudio = true
			}
		}
	}
	if hasH264 && !hasNonH264Video && !hasNonAACAudio {
		return config.CodecPassthrough
	}
	return config.CodecTranscodeH264
}

func friendlyRTSPProbeError(probe *wyze.RTSPProbeResult, err error, cfg wyze.LocalRTSPConfig) string {
	if probe != nil {
		switch probe.Stage {
		case "tcp":
			return fmt.Sprintf("Could not reach TCP port %d — confirm RTSP is enabled in the Wyze app and that your firewall allows TCP %d from ONVIF Bridge to the camera IP.", cfg.Port, cfg.Port)
		case "tls":
			if cfg.Scheme == "rtsps" {
				return "TLS handshake failed — try switching protocol to RTSP (port 554), or confirm Secure RTSP is enabled in the Wyze app."
			}
			return "Protocol mismatch — try switching protocol to RTSPS (port 322) if Secure RTSP is enabled in the Wyze app."
		case "auth":
			return "Authentication failed — check the RTSP username and password set in the Wyze app (not your Wyze account login)."
		case "describe":
			if probe.StatusCode == 404 {
				return fmt.Sprintf("Stream path %q was not found — try /stream0 or /live (check the exact URL shown in the Wyze app).", cfg.Path)
			}
		case "play", "rtp":
			return "Camera accepted TCP/TLS login and SETUP, but did not send RTP video packets before timeout — try toggling RTSP off/on in the Wyze app or rebooting the camera."
		}
	}
	return friendlyRTSPTestError(err, cfg)
}

func friendlyRTSPTestError(err error, cfg wyze.LocalRTSPConfig) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "401") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "wrong user/pass"):
		return "Authentication failed — check the RTSP username and password set in the Wyze app (not your Wyze account login)."
	case strings.Contains(msg, "tls") || strings.Contains(msg, "certificate") || strings.Contains(msg, "handshake") || strings.Contains(msg, "record header"):
		if cfg.Scheme == "rtsps" {
			return "TLS handshake failed — try switching protocol to RTSP (port 554), or confirm Secure RTSP is enabled in the Wyze app."
		}
		return "Protocol mismatch — try switching protocol to RTSPS (port 322) if Secure RTSP is enabled in the Wyze app."
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "unreachable"):
		return fmt.Sprintf("Could not reach TCP port %d — confirm RTSP is enabled in the Wyze app and that your firewall allows TCP %d from ONVIF Bridge to the camera IP.", cfg.Port, cfg.Port)
	case strings.Contains(msg, "404") || strings.Contains(msg, "not found"):
		return fmt.Sprintf("Stream path %q was not found — try /stream0 or /live (check the exact URL shown in the Wyze app).", cfg.Path)
	default:
		return "Verify the URL, credentials, and path shown in Wyze app → Settings → Advanced Settings → RTSP."
	}
}

func (s *Server) handleCameraRTSPTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, err := s.store.GetCamera(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}
	if cam.Provider != "wyze" {
		writeErr(w, http.StatusBadRequest, "local RTSP test is only supported for Wyze cameras")
		return
	}
	if s.go2rtc == nil || s.go2rtc.Client() == nil {
		writeErr(w, http.StatusServiceUnavailable, "go2rtc client is unavailable")
		return
	}

	var req localRTSPReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cfg, effectiveHost, _, rerr := resolveLocalRTSPInput(cam, req)
	if rerr != nil {
		writeErr(w, http.StatusBadRequest, rerr.Error())
		return
	}
	displayURL := wyze.BuildDisplayRTSPURL(cfg, effectiveHost)

	// 1. Direct Go RTSP/RTSPS probe for accurate stage-by-stage diagnostics (TCP -> TLS -> Auth -> RTP).
	var probeRes *wyze.RTSPProbeResult
	if s.rtspProbeFn != nil {
		pCtx, pCancel := context.WithTimeout(r.Context(), 6*time.Second)
		var pErr error
		probeRes, pErr = s.rtspProbeFn(pCtx, cfg, effectiveHost)
		pCancel()
		if pErr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          false,
				"display_url": displayURL,
				"probe":       probeRes,
				"medias":      probeRes.Medias,
				"error":       pErr.Error(),
				"hint":        friendlyRTSPProbeError(probeRes, pErr, cfg),
			})
			return
		}
		// Give the camera's embedded RTSP server a moment to free the session slot after TEARDOWN.
		select {
		case <-time.After(250 * time.Millisecond):
		case <-r.Context().Done():
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          false,
				"display_url": displayURL,
				"error":       r.Context().Err().Error(),
			})
			return
		}
	}

	// 2. Try native go2rtc client (rtspx://...#backchannel=0#timeout=15).
	cfgGo2RTC := cfg
	cfgGo2RTC.Engine = "go2rtc"
	knownIP := ""
	if cam.Metadata != nil {
		knownIP = strings.TrimSpace(cam.Metadata["local_ip"])
	}
	go2rtcURL, err := wyze.BuildLocalRTSPURL(cfgGo2RTC, knownIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	gCtx, gCancel := context.WithTimeout(r.Context(), 8*time.Second)
	img, medias, snapErr := s.tryGo2RTCRTSPSnapshot(gCtx, cam.Slug, go2rtcURL)
	gCancel()
	if snapErr == nil && len(img) > 0 {
		if len(medias) == 0 && probeRes != nil {
			medias = probeRes.Medias
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                     true,
			"engine":                 "go2rtc",
			"display_url":            displayURL,
			"snapshot_bytes":         len(img),
			"snapshot_data_url":      "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(img),
			"medias":                 medias,
			"recommended_codec_mode": classifyRTSPCodecMode(medias),
			"probe":                  probeRes,
		})
		return
	}

	// 3. Automatic FFmpeg RTSPS fallback when go2rtc's native RTSP client times out or fails.
	if s.ffmpegSnapshotFn != nil {
		if rawURL, rawErr := wyze.BuildRawRTSPURL(cfg, effectiveHost); rawErr == nil {
			fCtx, fCancel := context.WithTimeout(r.Context(), 9*time.Second)
			ffImg, ffErr := s.ffmpegSnapshotFn(fCtx, rawURL)
			fCancel()
			if ffErr == nil && len(ffImg) > 0 {
				if len(medias) == 0 && probeRes != nil {
					medias = probeRes.Medias
				}
				if len(medias) == 0 {
					medias = []string{"video, recvonly, H264"}
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":                     true,
					"engine":                 "ffmpeg",
					"display_url":            displayURL,
					"snapshot_bytes":         len(ffImg),
					"snapshot_data_url":      "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(ffImg),
					"medias":                 medias,
					"recommended_codec_mode": classifyRTSPCodecMode(medias),
					"probe":                  probeRes,
				})
				return
			}
			if ffErr != nil && snapErr != nil {
				snapErr = fmt.Errorf("go2rtc: %v; ffmpeg fallback: %v", snapErr, ffErr)
			} else if ffErr != nil {
				snapErr = ffErr
			}
		}
	}

	if len(medias) == 0 && probeRes != nil {
		medias = probeRes.Medias
	}
	hint := friendlyRTSPTestError(snapErr, cfg)
	if probeRes != nil && probeRes.Stage == "ok" {
		hint = fmt.Sprintf("Direct RTSP/TLS handshake succeeded (%d-byte RTP packet), but frame decode failed — try saving with Transcode H.264 + AAC or rebooting the camera.", probeRes.FirstRTPBytes)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          false,
		"display_url": displayURL,
		"medias":      medias,
		"probe":       probeRes,
		"error":       snapErr.Error(),
		"hint":        hint,
	})
}

func (s *Server) handleCameraReconnect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cam, err := s.store.GetCamera(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "camera not found")
		return
	}
	fullReload := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("full")), "true")
	if cam.Provider == "wyze" {
		if prov, perr := s.providers.Get("wyze"); perr == nil {
			if inv, ok := prov.(signalingCacheInvalidator); ok {
				mac := normalizeMAC(cam.ProviderDeviceID)
				if mac == "" {
					mac = normalizeMAC(cam.SerialNumber)
				}
				inv.InvalidateSignalingCache(mac)
			}
		}
	}
	if s.logger != nil {
		s.logger.Info("manual stream reconnect requested", "camera", cam.Name, "slug", cam.Slug, "full_reload", fullReload)
	}
	mode, err := s.onvifMgr.ReconnectCamera(r.Context(), cam, fullReload)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    mode,
		"camera_id": cam.ID,
		"slug":      cam.Slug,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

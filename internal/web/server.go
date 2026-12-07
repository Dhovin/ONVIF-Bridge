package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/rtsp"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

// Server exposes the Web UI and REST API on :8080.
type Server struct {
	store     *store.Store
	go2rtc    *go2rtc.Manager
	providers *provider.Registry
	onvifMgr  *onvif.Manager
	logger    *slog.Logger
	mux       *http.ServeMux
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
		store:     st,
		go2rtc:    g2r,
		providers: reg,
		onvifMgr:  om,
		logger:    logger,
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handlePutSettings)

	s.mux.HandleFunc("GET /api/accounts", s.handleListAccounts)
	s.mux.HandleFunc("POST /api/accounts", s.handleCreateAccount)
	s.mux.HandleFunc("POST /api/accounts/{id}/mfa", s.handleAccountMFA)
	s.mux.HandleFunc("POST /api/accounts/{id}/sync", s.handleAccountSync)
	s.mux.HandleFunc("DELETE /api/accounts/{id}", s.handleDeleteAccount)
	s.mux.HandleFunc("GET /api/wyze/signaling/{mac}", s.handleWyzeSignaling)

	s.mux.HandleFunc("GET /api/cameras", s.handleListCameras)
	s.mux.HandleFunc("POST /api/cameras", s.handleCreateCamera)
	s.mux.HandleFunc("POST /api/cameras/test-pattern", s.handleCreateTestPattern)
	s.mux.HandleFunc("PUT /api/cameras/{id}", s.handleUpdateCamera)
	s.mux.HandleFunc("DELETE /api/cameras/{id}", s.handleDeleteCamera)
	s.mux.HandleFunc("POST /api/cameras/{id}/selftest", s.handleCameraSelfTest)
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
		"settings":       s.store.Settings(),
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
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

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
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, updated)
}

type accountDTO struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	Name       string `json:"name"`
	Email      string `json:"email,omitempty"`
	LastSync   string `json:"last_sync,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	HasSession bool   `json:"has_session"`
}

func toAccountDTO(a config.Account) accountDTO {
	ident := a.Credentials["email"]
	if ident == "" && a.Credentials["project_id"] != "" {
		ident = "Project " + a.Credentials["project_id"]
	}
	return accountDTO{
		ID:         a.ID,
		Provider:   a.Provider,
		Name:       a.Name,
		Email:      ident,
		LastSync:   a.LastSync,
		LastError:  a.LastError,
		HasSession: a.Tokens["access_token"] != "",
	}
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
	prov, err := s.providers.Get(req.Provider)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name == "" {
		req.Name = req.Credentials["email"]
		if req.Name == "" {
			req.Name = prov.DisplayName() + " Account"
		}
	}

	acc := config.Account{
		ID:          uuid.NewString(),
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
	writeJSON(w, http.StatusCreated, map[string]any{
		"account": toAccountDTO(saved),
		"cameras": syncedCams,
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
		"cameras": cams,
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
		"cameras": cams,
	})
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

	sig, tokensUpdated, err := signaler.GetKVSSignaling(r.Context(), acc.Credentials, acc.Tokens, mac)
	if tokensUpdated {
		if _, saveErr := s.store.UpsertAccount(acc); saveErr != nil {
			s.logger.Warn("failed to persist refreshed wyze tokens", "account_id", acc.ID, "error", saveErr)
		}
	}
	if err != nil {
		s.logger.Warn("wyze KVS signaling failed", "mac", mac, "error", err)
		status := http.StatusBadGateway
		if errors.Is(err, wyze.ErrKVSNotSupported) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"result": err.Error(), "cam": mac})
		return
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
		if v, ok := patch["main_stream_url"].(string); ok && strings.TrimSpace(v) != "" {
			c.MainStreamURL = strings.TrimSpace(v)
		}
		if v, ok := patch["sub_stream_url"].(string); ok {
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
		if v, ok := patch["width"].(float64); ok && int(v) > 0 {
			c.Width = int(v)
		}
		if v, ok := patch["height"].(float64); ok && int(v) > 0 {
			c.Height = int(v)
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
	_ = s.onvifMgr.Reconcile(r.Context())
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteCamera(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteCamera(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "camera not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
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
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

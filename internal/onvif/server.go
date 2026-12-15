package onvif

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
)

// SnapshotFetcher retrieves a JPEG snapshot for a go2rtc stream name.
type SnapshotFetcher interface {
	GetSnapshot(ctx context.Context, streamName string) ([]byte, error)
}

// VirtualCameraServer serves ONVIF SOAP and HTTP snapshot endpoints for one camera.
type VirtualCameraServer struct {
	Camera          config.Camera
	Settings        config.Settings
	Endpoint        netmgr.CameraEndpoint
	Fetcher         SnapshotFetcher
	Logger          *slog.Logger
	NowFunc         func() time.Time
	OnClientAdopted func(cameraID, remoteIP string)

	mu         sync.RWMutex
	httpServer *http.Server
	listener   net.Listener
}

// NewVirtualCameraServer creates a configured VirtualCameraServer (call Start to listen).
func NewVirtualCameraServer(
	cam config.Camera,
	settings config.Settings,
	ep netmgr.CameraEndpoint,
	fetcher SnapshotFetcher,
	logger *slog.Logger,
) *VirtualCameraServer {
	s := &VirtualCameraServer{
		Camera:   cam,
		Settings: settings,
		Endpoint: ep,
		Fetcher:  fetcher,
		Logger:   logger,
		NowFunc:  time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/onvif/device_service", s.handleSOAP)
	mux.HandleFunc("/onvif/media_service", s.handleSOAP)
	mux.HandleFunc("/onvif/event_service", s.handleSOAP)
	mux.HandleFunc("/onvif/snapshot/", s.handleSnapshot)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// Handler returns the HTTP handler (useful for httptest unit tests).
func (s *VirtualCameraServer) Handler() http.Handler {
	return s.httpServer.Handler
}

// Start binds the TCP listener and serves HTTP requests until Stop is called.
func (s *VirtualCameraServer) Start() error {
	addr := net.JoinHostPort(s.Endpoint.BindIP, fmt.Sprintf("%d", s.Endpoint.ONVIFPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.listener = ln
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && s.Endpoint.ONVIFPort == 0 {
		s.Endpoint.ONVIFPort = tcpAddr.Port
	}
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			if s.Logger != nil {
				s.Logger.Warn("ONVIF HTTP server stopped", "camera", s.Camera.Name, "error", err)
			}
		}
	}()
	return nil
}

// Stop gracefully shuts down the camera HTTP server.
func (s *VirtualCameraServer) Stop(ctx context.Context) error {
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Shutdown(ctx)
}

func (s *VirtualCameraServer) baseURL() string {
	return fmt.Sprintf("http://%s:%d", s.Endpoint.AdvertiseIP, s.Endpoint.ONVIFPort)
}

func (s *VirtualCameraServer) now() time.Time {
	if s.NowFunc != nil {
		return s.NowFunc()
	}
	return time.Now()
}

func (s *VirtualCameraServer) currentState() (config.Camera, config.Settings) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Camera, s.Settings
}

// SetState updates camera and settings metadata safely for an active virtual camera server.
func (s *VirtualCameraServer) SetState(cam config.Camera, settings config.Settings) {
	s.mu.Lock()
	s.Camera = cam
	s.Settings = settings
	s.mu.Unlock()
}

func isLoopbackRemote(remoteAddr string) (string, bool) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), ip.IsLoopback()
	}
	return host, strings.EqualFold(host, "localhost")
}

func (s *VirtualCameraServer) notifyAdoptedIfRemote(cam config.Camera, r *http.Request) {
	if s.OnClientAdopted == nil || cam.DiscoveryHidden || r.Header.Get("X-ONVIF-Bridge-SelfTest") != "" {
		return
	}
	if remoteIP, isLoop := isLoopbackRemote(r.RemoteAddr); !isLoop && remoteIP != "" {
		go s.OnClientAdopted(cam.ID, remoteIP)
	}
}

func (s *VirtualCameraServer) handleSOAP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		WriteSOAPFault(w, http.StatusBadRequest, "ter:InvalidArgVal", "failed to read request body")
		return
	}

	action, bodyParams := extractSOAPActionAndParams(r, body)
	if action == "" {
		WriteSOAPFault(w, http.StatusBadRequest, "ter:ActionNotSupported", "missing SOAP action")
		return
	}

	cam, settings := s.currentState()
	remoteIP, _ := isLoopbackRemote(r.RemoteAddr)
	user, pass := cam.EffectiveCredentials(settings)
	if !ValidateSOAPAuth(r, body, action, user, pass, s.now().UTC()) {
		if s.Logger != nil {
			s.Logger.Warn("ONVIF SOAP authentication failed", "camera", cam.Name, "action", action, "remote_ip", remoteIP)
		}
		WriteSOAPFault(w, http.StatusUnauthorized, "ter:NotAuthorized", "invalid or missing ONVIF credentials")
		return
	}

	respXML, status, ok := s.dispatchSOAP(cam, settings, action, bodyParams)
	if !ok {
		if s.Logger != nil {
			s.Logger.Warn("ONVIF unsupported SOAP action", "camera", cam.Name, "action", action, "remote_ip", remoteIP)
		}
		WriteSOAPFault(w, http.StatusBadRequest, "ter:ActionNotSupported", "unsupported ONVIF action: "+action)
		return
	}

	if s.Logger != nil {
		s.Logger.Debug("ONVIF SOAP request", "camera", cam.Name, "action", action, "remote_ip", remoteIP, "status", status)
	}

	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(respXML))

	if status == http.StatusOK && action != "GetSystemDateAndTime" {
		s.notifyAdoptedIfRemote(cam, r)
	}
}

func (s *VirtualCameraServer) dispatchSOAP(cam config.Camera, settings config.Settings, action string, params map[string]string) (string, int, bool) {
	switch action {
	case "GetSystemDateAndTime":
		return BuildGetSystemDateAndTimeResponse(s.now()), http.StatusOK, true
	case "GetCapabilities":
		return BuildGetCapabilitiesResponse(s.baseURL()), http.StatusOK, true
	case "GetWsdlUrl":
		return BuildGetWsdlUrlResponse(s.baseURL()), http.StatusOK, true
	case "GetServices":
		return BuildGetServicesResponse(s.baseURL()), http.StatusOK, true
	case "GetDeviceInformation":
		return BuildGetDeviceInformationResponse(cam), http.StatusOK, true
	case "GetNetworkInterfaces":
		return BuildGetNetworkInterfacesResponse(s.Endpoint), http.StatusOK, true
	case "GetNetworkDefaultGateway":
		return BuildGetNetworkDefaultGatewayResponse(), http.StatusOK, true
	case "GetScopes":
		return BuildGetScopesResponse(cam, s.Endpoint), http.StatusOK, true
	case "GetHostname":
		return BuildGetHostnameResponse(cam), http.StatusOK, true
	case "GetDNS":
		return BuildGetDNSResponse(), http.StatusOK, true
	case "GetNetworkProtocols":
		return BuildGetNetworkProtocolsResponse(s.Endpoint), http.StatusOK, true
	case "GetDiscoveryMode":
		return BuildGetDiscoveryModeResponse(!cam.DiscoveryHidden && !settings.WSDiscoveryDisabled), http.StatusOK, true
	case "GetProfiles":
		return BuildGetProfilesResponse(cam), http.StatusOK, true
	case "GetProfile":
		token := params["ProfileToken"]
		if xmlOut, found := BuildGetProfileResponse(cam, token); found {
			return xmlOut, http.StatusOK, true
		}
		return BuildSOAPFault("ter:NoProfile", "unknown profile token: "+token), http.StatusBadRequest, true
	case "GetVideoSources":
		return BuildGetVideoSourcesResponse(cam), http.StatusOK, true
	case "GetVideoSourceConfigurations":
		return BuildGetVideoSourceConfigurationsResponse(cam), http.StatusOK, true
	case "GetVideoSourceConfiguration":
		token := params["ConfigurationToken"]
		if xmlOut, found := BuildGetVideoSourceConfigurationResponse(cam, token); found {
			return xmlOut, http.StatusOK, true
		}
		return BuildSOAPFault("ter:NoConfig", "unknown video source configuration token: "+token), http.StatusBadRequest, true
	case "GetCompatibleVideoSourceConfigurations":
		return BuildGetCompatibleVideoSourceConfigurationsResponse(cam), http.StatusOK, true
	case "GetVideoSourceConfigurationOptions":
		return BuildGetVideoSourceConfigurationOptionsResponse(cam), http.StatusOK, true
	case "SetVideoSourceConfiguration":
		return BuildSetVideoSourceConfigurationResponse(), http.StatusOK, true
	case "GetVideoEncoderConfigurations":
		return BuildGetVideoEncoderConfigurationsResponse(cam), http.StatusOK, true
	case "GetVideoEncoderConfiguration":
		token := params["ConfigurationToken"]
		if xmlOut, found := BuildGetVideoEncoderConfigurationResponse(cam, token); found {
			return xmlOut, http.StatusOK, true
		}
		return BuildSOAPFault("ter:NoConfig", "unknown video encoder configuration token: "+token), http.StatusBadRequest, true
	case "GetCompatibleVideoEncoderConfigurations":
		return BuildGetCompatibleVideoEncoderConfigurationsResponse(cam), http.StatusOK, true
	case "GetGuaranteedNumberOfVideoEncoderInstances":
		return BuildGetGuaranteedNumberOfVideoEncoderInstancesResponse(cam), http.StatusOK, true
	case "SetVideoEncoderConfiguration":
		return BuildSetVideoEncoderConfigurationResponse(), http.StatusOK, true
	case "GetVideoEncoderConfigurationOptions":
		return BuildGetVideoEncoderConfigurationOptionsResponse(cam), http.StatusOK, true
	case "GetAudioSources":
		return BuildGetAudioSourcesResponse(cam), http.StatusOK, true
	case "GetAudioSourceConfigurations":
		return BuildGetAudioSourceConfigurationsResponse(cam), http.StatusOK, true
	case "GetAudioSourceConfiguration":
		token := params["ConfigurationToken"]
		if xmlOut, found := BuildGetAudioSourceConfigurationResponse(cam, token); found {
			return xmlOut, http.StatusOK, true
		}
		return BuildSOAPFault("ter:NoConfig", "unknown audio source configuration token: "+token), http.StatusBadRequest, true
	case "GetCompatibleAudioSourceConfigurations":
		return BuildGetCompatibleAudioSourceConfigurationsResponse(cam), http.StatusOK, true
	case "GetAudioSourceConfigurationOptions":
		return BuildGetAudioSourceConfigurationOptionsResponse(cam), http.StatusOK, true
	case "SetAudioSourceConfiguration":
		return BuildSetAudioSourceConfigurationResponse(), http.StatusOK, true
	case "GetAudioEncoderConfigurations":
		return BuildGetAudioEncoderConfigurationsResponse(cam), http.StatusOK, true
	case "GetAudioEncoderConfiguration":
		token := params["ConfigurationToken"]
		if xmlOut, found := BuildGetAudioEncoderConfigurationResponse(cam, token); found {
			return xmlOut, http.StatusOK, true
		}
		return BuildSOAPFault("ter:NoConfig", "unknown audio encoder configuration token: "+token), http.StatusBadRequest, true
	case "GetCompatibleAudioEncoderConfigurations":
		return BuildGetCompatibleAudioEncoderConfigurationsResponse(cam), http.StatusOK, true
	case "SetAudioEncoderConfiguration":
		return BuildSetAudioEncoderConfigurationResponse(), http.StatusOK, true
	case "GetAudioEncoderConfigurationOptions":
		return BuildGetAudioEncoderConfigurationOptionsResponse(cam), http.StatusOK, true
	case "SetSynchronizationPoint":
		token := params["ProfileToken"]
		if token != "" && token != "profile_1" && (token != "profile_2" || !HasSubProfile(cam)) {
			return BuildSOAPFault("ter:NoProfile", "unknown profile token: "+token), http.StatusBadRequest, true
		}
		return BuildSetSynchronizationPointResponse(), http.StatusOK, true
	case "GetStreamUri":
		token := params["ProfileToken"]
		if token == "profile_2" && !HasSubProfile(cam) {
			return BuildSOAPFault("ter:NoProfile", "unknown profile token: "+token), http.StatusBadRequest, true
		}
		streamSuffix := "_main"
		if token == "profile_2" {
			streamSuffix = "_sub"
		}
		rtspURI := fmt.Sprintf("rtsp://%s:%d/%s%s", s.Endpoint.RTSPHost, s.Endpoint.RTSPPort, cam.Slug, streamSuffix)
		return BuildGetStreamUriResponse(rtspURI), http.StatusOK, true
	case "GetSnapshotUri":
		token := params["ProfileToken"]
		if token == "" {
			token = "profile_1"
		}
		if token == "profile_2" && !HasSubProfile(cam) {
			return BuildSOAPFault("ter:NoProfile", "unknown profile token: "+token), http.StatusBadRequest, true
		}
		snapURI := fmt.Sprintf("%s/onvif/snapshot/%s", s.baseURL(), token)
		return BuildGetSnapshotUriResponse(snapURI), http.StatusOK, true
	case "GetEventProperties":
		return BuildGetEventPropertiesResponse(), http.StatusOK, true
	default:
		return "", http.StatusBadRequest, false
	}
}

func (s *VirtualCameraServer) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	cam, settings := s.currentState()
	remoteIP, _ := isLoopbackRemote(r.RemoteAddr)
	user, pass := cam.EffectiveCredentials(settings)
	if ok, scheme, reason := ValidateHTTPAuthWithReason(r, user, pass); !ok {
		if s.Logger != nil {
			if scheme == "none" {
				s.Logger.Debug("ONVIF snapshot auth challenge sent", "camera", cam.Name, "remote_ip", remoteIP)
			} else {
				s.Logger.Warn("ONVIF snapshot authentication failed",
					"camera", cam.Name,
					"remote_ip", remoteIP,
					"auth_scheme", scheme,
					"reason", reason,
				)
			}
		}
		WriteHTTPAuthChallenge(w, "ONVIF Snapshot")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.notifyAdoptedIfRemote(cam, r)

	if s.Fetcher == nil {
		http.Error(w, "snapshot fetcher unavailable", http.StatusServiceUnavailable)
		return
	}

	profile := strings.TrimPrefix(r.URL.Path, "/onvif/snapshot/")
	streamName := cam.Slug + "_main"
	if profile == "profile_2" && strings.TrimSpace(cam.SubStreamURL) != "" {
		streamName = cam.Slug + "_sub"
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	jpegBytes, err := s.Fetcher.GetSnapshot(ctx, streamName)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Warn("ONVIF snapshot fetch failed",
				"camera", cam.Name,
				"stream", streamName,
				"remote_ip", remoteIP,
				"elapsed_ms", time.Since(start).Milliseconds(),
				"error", err,
			)
		}
		http.Error(w, "snapshot unavailable: "+err.Error(), http.StatusBadGateway)
		return
	}
	if s.Logger != nil {
		s.Logger.Debug("ONVIF snapshot served",
			"camera", cam.Name,
			"stream", streamName,
			"remote_ip", remoteIP,
			"bytes", len(jpegBytes),
			"elapsed_ms", time.Since(start).Milliseconds(),
		)
	}

	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jpegBytes)
}

func extractSOAPActionAndParams(r *http.Request, body []byte) (string, map[string]string) {
	params := make(map[string]string)
	var bodyAction string

	dec := xml.NewDecoder(bytes.NewReader(body))
	depth := 0
	inBody := false
	bodyDepth := 0

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
			if el.Name.Local == "Body" {
				inBody = true
				bodyDepth = depth
				continue
			}
			if inBody && depth == bodyDepth+1 {
				bodyAction = el.Name.Local
			} else if inBody && depth == bodyDepth+2 && bodyAction != "" {
				var val string
				if err := dec.DecodeElement(&val, &el); err == nil {
					params[el.Name.Local] = strings.TrimSpace(val)
					depth--
				}
			}
		case xml.EndElement:
			if inBody && el.Name.Local == "Body" && depth == bodyDepth {
				inBody = false
			}
			depth--
		}
	}

	if bodyAction != "" {
		return bodyAction, params
	}

	// Fallback to HTTP headers if Body element wasn't parsed.
	if sa := strings.Trim(r.Header.Get("SOAPAction"), "\" "); sa != "" {
		parts := strings.Split(sa, "/")
		return parts[len(parts)-1], params
	}
	if ct := r.Header.Get("Content-Type"); strings.Contains(ct, "action=") {
		for _, seg := range strings.Split(ct, ";") {
			seg = strings.TrimSpace(seg)
			if strings.HasPrefix(seg, "action=") {
				v := strings.Trim(strings.TrimPrefix(seg, "action="), "\" ")
				parts := strings.Split(v, "/")
				return parts[len(parts)-1], params
			}
		}
	}

	return "", params
}

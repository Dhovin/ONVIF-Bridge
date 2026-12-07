package onvif

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

// CameraRuntime describes the active ONVIF/RTSP endpoints for a camera.
type CameraRuntime struct {
	Camera      config.Camera         `json:"camera"`
	Endpoint    netmgr.CameraEndpoint `json:"endpoint"`
	Running     bool                  `json:"running"`
	Error       string                `json:"error,omitempty"`
	ONVIFURL    string                `json:"onvif_url"`
	RTSPMainURL string                `json:"rtsp_main_url"`
	RTSPSubURL  string                `json:"rtsp_sub_url,omitempty"`
	SnapshotURL string                `json:"snapshot_url"`
}

type runningCam struct {
	server *VirtualCameraServer
	target DiscoveryTarget
}

// Manager coordinates VirtualCameraServer instances, WS-Discovery, netmgr, and go2rtc stream sync.
type Manager struct {
	store     *store.Store
	go2rtc    *go2rtc.Manager
	netmgr    *netmgr.Manager
	discovery *DiscoveryResponder
	logger    *slog.Logger

	mu      sync.Mutex
	running map[string]runningCam
	errors  map[string]string
}

// NewManager constructs an ONVIF Manager.
func NewManager(st *store.Store, g2r *go2rtc.Manager, nm *netmgr.Manager, logger *slog.Logger) *Manager {
	return &Manager{
		store:     st,
		go2rtc:    g2r,
		netmgr:    nm,
		discovery: NewDiscoveryResponder(logger),
		logger:    logger,
		running:   make(map[string]runningCam),
		errors:    make(map[string]string),
	}
}

// Start launches WS-Discovery, polls active RTSP consumers for adoption detection,
// and reconciles all enabled cameras.
func (m *Manager) Start(ctx context.Context) error {
	go m.discovery.Start(ctx)
	if err := m.Reconcile(ctx); err != nil {
		return err
	}
	go m.watchActiveConsumers(ctx)
	return nil
}

// Reconcile synchronizes running VirtualCameraServer instances, go2rtc streams,
// and network endpoints with the current persistent state in Store.
func (m *Manager) Reconcile(ctx context.Context) error {
	st := m.store.Snapshot()
	_, cfgChanged, err := m.go2rtc.SyncConfig(st)
	if err != nil {
		m.logger.Warn("failed to update go2rtc.yaml", "error", err)
	}

	anyNeedsReload := false
	for _, c := range st.Cameras {
		if c.Enabled && go2rtc.NeedsYAMLReload(c) {
			anyNeedsReload = true
			break
		}
	}

	reloaded := false
	if anyNeedsReload && cfgChanged {
		if err := m.go2rtc.Reload(ctx, st); err != nil {
			m.logger.Warn("go2rtc reload failed", "error", err)
		} else {
			reloaded = true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[string]config.Camera, len(st.Cameras))
	for _, c := range st.Cameras {
		if c.Enabled {
			desired[c.ID] = c
		}
	}

	// Stop cameras that were disabled or deleted.
	for id, rc := range m.running {
		if _, keep := desired[id]; !keep {
			m.stopCameraLocked(rc)
			delete(m.running, id)
			delete(m.errors, id)
			_ = m.go2rtc.Client().RemoveCamera(ctx, rc.target.Camera.Slug)
		}
	}

	// Start or restart enabled cameras whose configuration changed.
	for _, cam := range st.Cameras {
		if !cam.Enabled {
			_ = m.go2rtc.Client().RemoveCamera(ctx, cam.Slug)
			continue
		}

		if !reloaded && !go2rtc.NeedsYAMLReload(cam) {
			if err := m.go2rtc.Client().SyncCamera(ctx, cam, st.Settings.Go2RTCRTSPPort); err != nil {
				m.logger.Warn("go2rtc stream sync failed", "camera", cam.Name, "error", err)
			}
		}

		existing, isRunning := m.running[cam.ID]
		_, prevSettings := func() (config.Camera, config.Settings) {
			if !isRunning {
				return config.Camera{}, config.Settings{}
			}
			return existing.server.currentState()
		}()
		if isRunning && !needsRestart(existing.target.Camera, prevSettings, cam, st.Settings) {
			wasDiscoverable := !prevSettings.WSDiscoveryDisabled && !existing.target.Camera.DiscoveryHidden
			nowDiscoverable := !st.Settings.WSDiscoveryDisabled && !cam.DiscoveryHidden

			existing.server.SetState(cam, st.Settings)
			existing.target.Camera = cam
			m.running[cam.ID] = existing
			delete(m.errors, cam.ID)

			if wasDiscoverable && !nowDiscoverable {
				m.discovery.AnnounceBye(existing.target)
			} else if !wasDiscoverable && nowDiscoverable {
				m.discovery.AnnounceHello(existing.target)
			}
			continue
		}

		if isRunning {
			m.stopCameraLocked(existing)
			delete(m.running, cam.ID)
		}

		ep, err := m.netmgr.Provision(ctx, cam, st.Settings)
		if err != nil {
			m.errors[cam.ID] = err.Error()
			m.logger.Error("network provisioning failed", "camera", cam.Name, "error", err)
			continue
		}

		srv := NewVirtualCameraServer(cam, st.Settings, ep, m.go2rtc.Client(), m.logger)
		srv.OnClientAdopted = m.handleCameraAdopted
		if err := srv.Start(); err != nil {
			m.netmgr.Release(cam.ID)
			m.errors[cam.ID] = err.Error()
			m.logger.Error("failed to start ONVIF server", "camera", cam.Name, "port", ep.ONVIFPort, "error", err)
			continue
		}

		t := DiscoveryTarget{Camera: cam, Endpoint: ep}
		m.running[cam.ID] = runningCam{server: srv, target: t}
		delete(m.errors, cam.ID)
		if !st.Settings.WSDiscoveryDisabled && !cam.DiscoveryHidden {
			m.discovery.AnnounceHello(t)
		}
		m.logger.Info("virtual ONVIF camera started",
			"name", cam.Name,
			"ip", ep.AdvertiseIP,
			"port", ep.ONVIFPort,
			"mac", ep.VirtualMAC,
		)
	}

	m.syncDiscoveryTargetsLocked(st.Settings)
	return nil
}

func (m *Manager) syncDiscoveryTargetsLocked(settings config.Settings) {
	if settings.WSDiscoveryDisabled {
		m.discovery.SetTargets(nil)
		return
	}
	targets := make([]DiscoveryTarget, 0, len(m.running))
	for _, rc := range m.running {
		if rc.target.Camera.DiscoveryHidden {
			continue
		}
		targets = append(targets, rc.target)
	}
	m.discovery.SetTargets(targets)
}

func (m *Manager) watchActiveConsumers(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pollActiveConsumers(ctx)
		}
	}
}

func (m *Manager) pollActiveConsumers(ctx context.Context) {
	pollCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	consumers, err := m.go2rtc.Client().ListStreamConsumers(pollCtx)
	if err != nil || len(consumers) == 0 {
		return
	}

	for _, cam := range m.store.ListCameras() {
		if !cam.Enabled || cam.DiscoveryHidden {
			continue
		}
		for _, streamName := range []string{cam.Slug + "_main", cam.Slug + "_sub"} {
			detected := false
			for _, cons := range consumers[streamName] {
				if remoteIP, isLoop := isLoopbackRemote(cons.RemoteAddr); !isLoop && remoteIP != "" {
					m.handleCameraAdopted(cam.ID, remoteIP)
					detected = true
					break
				}
			}
			if detected {
				break
			}
		}
	}
}

func (m *Manager) handleCameraAdopted(cameraID, remoteIP string) {
	cam, err := m.store.GetCamera(cameraID)
	if err != nil || cam.DiscoveryHidden {
		return
	}
	if _, err := m.store.UpdateCamera(cameraID, func(c *config.Camera) error {
		c.DiscoveryHidden = true
		if remoteIP != "" {
			c.AdoptedBy = remoteIP
		}
		return nil
	}); err != nil {
		m.logger.Warn("failed to mark camera discovery hidden", "camera_id", cameraID, "error", err)
		return
	}

	settings := m.store.Settings()

	m.mu.Lock()
	defer m.mu.Unlock()

	rc, ok := m.running[cameraID]
	if !ok {
		return
	}
	rc.target.Camera.DiscoveryHidden = true
	rc.target.Camera.AdoptedBy = remoteIP
	rc.server.SetState(rc.target.Camera, settings)
	m.running[cameraID] = rc

	m.discovery.AnnounceBye(rc.target)
	m.syncDiscoveryTargetsLocked(settings)
	m.logger.Info("camera adopted by remote ONVIF/RTSP client; pausing WS-Discovery",
		"camera", rc.target.Camera.Name,
		"remote_ip", remoteIP,
	)
}

// Stop shuts down all virtual camera servers and releases virtual network interfaces.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, rc := range m.running {
		m.stopCameraLocked(rc)
		delete(m.running, id)
	}
	m.discovery.SetTargets(nil)
}

func (m *Manager) stopCameraLocked(rc runningCam) {
	m.discovery.AnnounceBye(rc.target)
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = rc.server.Stop(stopCtx)
	m.netmgr.Release(rc.target.Camera.ID)
}

// RuntimeList returns runtime status and UniFi adoption URLs for all configured cameras.
func (m *Manager) RuntimeList() []CameraRuntime {
	st := m.store.Snapshot()
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]CameraRuntime, 0, len(st.Cameras))
	for _, cam := range st.Cameras {
		rt := CameraRuntime{
			Camera: cam,
			Error:  m.errors[cam.ID],
		}
		if rc, ok := m.running[cam.ID]; ok {
			rt.Running = true
			rt.Endpoint = rc.target.Endpoint
		} else {
			rt.Endpoint = netmgr.CameraEndpoint{
				AdvertiseIP: st.Settings.AdvertiseIP,
				ONVIFPort:   cam.EffectivePort(st.Settings),
				RTSPHost:    st.Settings.AdvertiseIP,
				RTSPPort:    st.Settings.Go2RTCRTSPPort,
				VirtualMAC:  cam.VirtualMAC,
			}
			if st.Settings.NetworkMode == config.NetworkModeMacvlan && cam.AssignedIP != "" {
				rt.Endpoint.AdvertiseIP = cam.AssignedIP
				rt.Endpoint.RTSPHost = cam.AssignedIP
				rt.Endpoint.RTSPPort = 554
			}
		}

		rt.ONVIFURL = "http://" + rt.Endpoint.AdvertiseIP + ":" + itoa(rt.Endpoint.ONVIFPort) + "/onvif/device_service"
		rt.RTSPMainURL = "rtsp://" + rt.Endpoint.RTSPHost + ":" + itoa(rt.Endpoint.RTSPPort) + "/" + cam.Slug + "_main"
		if cam.SubStreamURL != "" {
			rt.RTSPSubURL = "rtsp://" + rt.Endpoint.RTSPHost + ":" + itoa(rt.Endpoint.RTSPPort) + "/" + cam.Slug + "_sub"
		}
		rt.SnapshotURL = "http://" + rt.Endpoint.AdvertiseIP + ":" + itoa(rt.Endpoint.ONVIFPort) + "/onvif/snapshot/profile_1"
		out = append(out, rt)
	}
	return out
}

func needsRestart(prevCam config.Camera, prevSet config.Settings, nextCam config.Camera, nextSet config.Settings) bool {
	return prevCam.ONVIFPort != nextCam.ONVIFPort ||
		prevCam.AssignedIP != nextCam.AssignedIP ||
		prevCam.VirtualMAC != nextCam.VirtualMAC ||
		prevCam.Slug != nextCam.Slug ||
		prevSet.NetworkMode != nextSet.NetworkMode ||
		prevSet.AdvertiseIP != nextSet.AdvertiseIP ||
		prevSet.MacvlanParent != nextSet.MacvlanParent ||
		prevSet.Go2RTCRTSPPort != nextSet.Go2RTCRTSPPort
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

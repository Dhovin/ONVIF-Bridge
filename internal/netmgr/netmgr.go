package netmgr

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

// CameraEndpoint describes how a virtual ONVIF camera binds and advertises itself.
type CameraEndpoint struct {
	BindIP      string
	AdvertiseIP string
	ONVIFPort   int
	RTSPHost    string
	RTSPPort    int
	VirtualMAC  string
	Interface   string
}

type allocatedMacvlan struct {
	ifaceName  string
	proxyClose context.CancelFunc
}

// Manager manages network endpoints for virtual cameras in either "ports" or "macvlan" mode.
type Manager struct {
	logger *slog.Logger
	mu     sync.Mutex
	active map[string]allocatedMacvlan
}

// NewManager creates a network manager.
func NewManager(logger *slog.Logger) *Manager {
	return &Manager{
		logger: logger,
		active: make(map[string]allocatedMacvlan),
	}
}

// Provision prepares the network binding for a camera and returns its ONVIF/RTSP endpoint info.
func (m *Manager) Provision(ctx context.Context, cam config.Camera, settings config.Settings) (CameraEndpoint, error) {
	if settings.NetworkMode == config.NetworkModeMacvlan && cam.AssignedIP != "" {
		return m.provisionMacvlan(ctx, cam, settings)
	}

	port := cam.ONVIFPort
	if port <= 0 {
		port = settings.BaseONVIFPort
	}
	advIP := settings.AdvertiseIP
	if advIP == "" {
		advIP = "127.0.0.1"
	}
	return CameraEndpoint{
		BindIP:      "0.0.0.0",
		AdvertiseIP: advIP,
		ONVIFPort:   port,
		RTSPHost:    advIP,
		RTSPPort:    settings.Go2RTCRTSPPort,
		VirtualMAC:  cam.VirtualMAC,
	}, nil
}

func (m *Manager) provisionMacvlan(ctx context.Context, cam config.Camera, settings config.Settings) (CameraEndpoint, error) {
	ipOnly := strings.Split(cam.AssignedIP, "/")[0]
	ifaceName := "ov_" + safeIfSuffix(cam.ID)

	m.Release(cam.ID)

	warnings, err := ensureMacvlanInterface(settings.MacvlanParent, ifaceName, cam.AssignedIP, cam.VirtualMAC)
	if err != nil {
		return CameraEndpoint{}, fmt.Errorf("macvlan interface setup failed for %s: %w", cam.Name, err)
	}
	for _, w := range warnings {
		m.logger.Warn("macvlan camera network", "camera", cam.Name, "warning", w)
	}

	proxyCtx, cancel := context.WithCancel(ctx)
	target := fmt.Sprintf("127.0.0.1:%d", settings.Go2RTCRTSPPort)
	listenAddr := net.JoinHostPort(ipOnly, "554")
	if err := StartRTSPProxy(proxyCtx, listenAddr, target, m.logger); err != nil {
		cancel()
		_ = removeMacvlanInterface(ifaceName)
		return CameraEndpoint{}, fmt.Errorf("start RTSP proxy on %s: %w", listenAddr, err)
	}

	m.mu.Lock()
	m.active[cam.ID] = allocatedMacvlan{
		ifaceName:  ifaceName,
		proxyClose: cancel,
	}
	m.mu.Unlock()

	return CameraEndpoint{
		BindIP:      ipOnly,
		AdvertiseIP: ipOnly,
		ONVIFPort:   8000,
		RTSPHost:    ipOnly,
		RTSPPort:    554,
		VirtualMAC:  cam.VirtualMAC,
		Interface:   ifaceName,
	}, nil
}

// Release tears down any virtual interface and RTSP proxy created for camID.
func (m *Manager) Release(camID string) {
	m.mu.Lock()
	alloc, ok := m.active[camID]
	if ok {
		delete(m.active, camID)
	}
	m.mu.Unlock()

	if !ok {
		return
	}
	if alloc.proxyClose != nil {
		alloc.proxyClose()
	}
	if alloc.ifaceName != "" {
		if err := removeMacvlanInterface(alloc.ifaceName); err != nil {
			m.logger.Warn("failed to remove macvlan interface", "iface", alloc.ifaceName, "error", err)
		}
	}
}

// ReleaseAll cleans up all provisioned virtual interfaces on shutdown.
func (m *Manager) ReleaseAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.active))
	for id := range m.active {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	for _, id := range ids {
		m.Release(id)
	}
}

// StartRTSPProxy starts a lightweight TCP forwarder from listenAddr to targetAddr until ctx is cancelled.
func StartRTSPProxy(ctx context.Context, listenAddr, targetAddr string, logger *slog.Logger) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if logger != nil {
					logger.Warn("rtsp proxy accept error", "addr", listenAddr, "error", err)
				}
				return
			}
			go forwardConn(ctx, conn, targetAddr)
		}
	}()

	return nil
}

func forwardConn(ctx context.Context, src net.Conn, targetAddr string) {
	defer src.Close()
	dst, err := (&net.Dialer{}).DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return
	}
	defer dst.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(src, dst)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func safeIfSuffix(id string) string {
	clean := strings.ReplaceAll(id, "-", "")
	if len(clean) > 10 {
		clean = clean[:10]
	}
	if clean == "" {
		return "cam0"
	}
	return clean
}

package onvif

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
)

const wsDiscoveryMulticastAddr = "239.255.255.250:3702"

// DiscoveryTarget represents a live virtual camera advertised over WS-Discovery.
type DiscoveryTarget struct {
	Camera   config.Camera
	Endpoint netmgr.CameraEndpoint
}

// DiscoveryResponder listens on UDP 239.255.255.250:3702 and responds to WS-Discovery Probes.
type DiscoveryResponder struct {
	logger *slog.Logger

	mu      sync.RWMutex
	targets map[string]DiscoveryTarget
	conn    *net.UDPConn
}

// NewDiscoveryResponder creates a WS-Discovery responder.
func NewDiscoveryResponder(logger *slog.Logger) *DiscoveryResponder {
	return &DiscoveryResponder{
		logger:  logger,
		targets: make(map[string]DiscoveryTarget),
	}
}

// SetTargets replaces the active set of cameras advertised by WS-Discovery.
func (d *DiscoveryResponder) SetTargets(list []DiscoveryTarget) {
	d.mu.Lock()
	next := make(map[string]DiscoveryTarget, len(list))
	for _, t := range list {
		next[t.Camera.ID] = t
	}
	d.targets = next
	d.mu.Unlock()
}

// AnnounceHello broadcasts a WS-Discovery Hello packet for a virtual camera.
func (d *DiscoveryResponder) AnnounceHello(t DiscoveryTarget) {
	if d.logger != nil {
		d.logger.Debug("WS-Discovery Hello broadcast",
			"camera", t.Camera.Name,
			"uuid", t.Camera.UUID,
			"xaddr", fmt.Sprintf("http://%s:%d/onvif/device_service", t.Endpoint.AdvertiseIP, t.Endpoint.ONVIFPort),
		)
	}
	d.sendMulticast(BuildHelloXML(t.Camera, t.Endpoint))
}

// AnnounceBye broadcasts a WS-Discovery Bye packet when a virtual camera stops.
func (d *DiscoveryResponder) AnnounceBye(t DiscoveryTarget) {
	if d.logger != nil {
		d.logger.Debug("WS-Discovery Bye broadcast",
			"camera", t.Camera.Name,
			"uuid", t.Camera.UUID,
			"xaddr", fmt.Sprintf("http://%s:%d/onvif/device_service", t.Endpoint.AdvertiseIP, t.Endpoint.ONVIFPort),
		)
	}
	d.sendMulticast(BuildByeXML(t.Camera, t.Endpoint))
}

func (d *DiscoveryResponder) sendMulticast(payload string) {
	addr, err := net.ResolveUDPAddr("udp4", wsDiscoveryMulticastAddr)
	if err != nil {
		return
	}
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(payload))
}

// Start joins the WS-Discovery multicast group and responds to incoming Probes until ctx is cancelled.
func (d *DiscoveryResponder) Start(ctx context.Context) {
	maddr, err := net.ResolveUDPAddr("udp4", wsDiscoveryMulticastAddr)
	if err != nil {
		d.logger.Warn("WS-Discovery resolve multicast failed", "error", err)
		return
	}

	conn, err := net.ListenMulticastUDP("udp4", nil, maddr)
	if err != nil {
		d.logger.Warn("WS-Discovery multicast listener unavailable (manual IP:PORT adoption still works)", "error", err)
		return
	}
	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	d.logger.Info("WS-Discovery responder listening", "addr", wsDiscoveryMulticastAddr)

	buf := make([]byte, 8192)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d.logger.Warn("WS-Discovery read error", "error", err)
			return
		}
		packet := append([]byte(nil), buf[:n]...)
		go d.handleProbePacket(conn, src, packet)
	}
}

func (d *DiscoveryResponder) handleProbePacket(conn *net.UDPConn, src *net.UDPAddr, packet []byte) {
	msgID, types, isProbe := ParseProbeXML(packet)
	if !isProbe {
		return
	}
	if types != "" &&
		!strings.Contains(types, "NetworkVideoTransmitter") &&
		!strings.Contains(types, "Device") {
		return
	}

	d.mu.RLock()
	targets := make([]DiscoveryTarget, 0, len(d.targets))
	for _, t := range d.targets {
		targets = append(targets, t)
	}
	d.mu.RUnlock()

	if d.logger != nil {
		d.logger.Debug("WS-Discovery Probe received", "src", src.String(), "types", types, "targets", len(targets))
	}

	for i, t := range targets {
		if i > 0 {
			time.Sleep(15 * time.Millisecond)
		}
		resp := BuildProbeMatchesXML(msgID, t.Camera, t.Endpoint)
		_, _ = conn.WriteToUDP([]byte(resp), src)
	}
}

// ParseProbeXML inspects an incoming UDP WS-Discovery XML payload.
func ParseProbeXML(data []byte) (messageID string, types string, isProbe bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch el.Name.Local {
		case "Probe":
			isProbe = true
		case "MessageID":
			var v string
			if err := dec.DecodeElement(&v, &el); err == nil {
				messageID = strings.TrimSpace(v)
			}
		case "Types":
			var v string
			if err := dec.DecodeElement(&v, &el); err == nil {
				types = strings.TrimSpace(v)
			}
		}
	}
	return messageID, types, isProbe
}

// BuildProbeMatchesXML builds a WS-Discovery ProbeMatches SOAP response for one camera.
func BuildProbeMatchesXML(relatesTo string, cam config.Camera, ep netmgr.CameraEndpoint) string {
	msgID := "urn:uuid:" + uuid.NewString()
	scopes := strings.Join(CameraScopes(cam, ep), " ")
	xaddr := fmt.Sprintf("http://%s:%d/onvif/device_service", ep.AdvertiseIP, ep.ONVIFPort)

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl"
            xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <s:Header>
    <a:MessageID>%s</a:MessageID>
    <a:RelatesTo>%s</a:RelatesTo>
    <a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
    <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action>
  </s:Header>
  <s:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <a:EndpointReference>
          <a:Address>urn:uuid:%s</a:Address>
        </a:EndpointReference>
        <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
        <d:Scopes>%s</d:Scopes>
        <d:XAddrs>%s</d:XAddrs>
        <d:MetadataVersion>1</d:MetadataVersion>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </s:Body>
</s:Envelope>`, esc(msgID), esc(relatesTo), esc(cam.UUID), esc(scopes), esc(xaddr))
}

// BuildHelloXML builds a WS-Discovery Hello multicast packet.
func BuildHelloXML(cam config.Camera, ep netmgr.CameraEndpoint) string {
	msgID := "urn:uuid:" + uuid.NewString()
	scopes := strings.Join(CameraScopes(cam, ep), " ")
	xaddr := fmt.Sprintf("http://%s:%d/onvif/device_service", ep.AdvertiseIP, ep.ONVIFPort)

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl"
            xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <s:Header>
    <a:MessageID>%s</a:MessageID>
    <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>
    <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</a:Action>
  </s:Header>
  <s:Body>
    <d:Hello>
      <a:EndpointReference>
        <a:Address>urn:uuid:%s</a:Address>
      </a:EndpointReference>
      <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
      <d:Scopes>%s</d:Scopes>
      <d:XAddrs>%s</d:XAddrs>
      <d:MetadataVersion>1</d:MetadataVersion>
    </d:Hello>
  </s:Body>
</s:Envelope>`, esc(msgID), esc(cam.UUID), esc(scopes), esc(xaddr))
}

// BuildByeXML builds a WS-Discovery Bye multicast packet.
func BuildByeXML(cam config.Camera, ep netmgr.CameraEndpoint) string {
	msgID := "urn:uuid:" + uuid.NewString()
	xaddr := fmt.Sprintf("http://%s:%d/onvif/device_service", ep.AdvertiseIP, ep.ONVIFPort)

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <s:Header>
    <a:MessageID>%s</a:MessageID>
    <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>
    <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye</a:Action>
  </s:Header>
  <s:Body>
    <d:Bye>
      <a:EndpointReference>
        <a:Address>urn:uuid:%s</a:Address>
      </a:EndpointReference>
      <d:XAddrs>%s</d:XAddrs>
    </d:Bye>
  </s:Body>
</s:Envelope>`, esc(msgID), esc(cam.UUID), esc(xaddr))
}

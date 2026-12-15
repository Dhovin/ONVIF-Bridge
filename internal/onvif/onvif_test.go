package onvif

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

type fakeSnapshotFetcher struct{}

func (f fakeSnapshotFetcher) GetSnapshot(_ context.Context, _ string) ([]byte, error) {
	// Minimal valid JPEG SOI + payload > 100 bytes for test validation.
	buf := make([]byte, 256)
	buf[0] = 0xff
	buf[1] = 0xd8
	buf[2] = 0xff
	buf[3] = 0xe0
	return buf, nil
}

func testCamera(id, slug, mac string, port int) config.Camera {
	return config.Camera{
		ID:              id,
		Slug:            slug,
		Provider:        "wyze",
		Name:            "Test Cam " + slug,
		Manufacturer:    "Wyze",
		Model:           "HL_CAM4",
		FirmwareVersion: "4.52.8.100",
		SerialNumber:    "2CAA8E112233",
		UUID:            "11111111-1111-1111-1111-11111111111" + id,
		VirtualMAC:      mac,
		ONVIFPort:       port,
		MainStreamURL:   "wyze://192.168.1.10?uid=U1",
		SubStreamURL:    "wyze://192.168.1.10?uid=U1&subtype=sd",
		Width:           1920,
		Height:          1080,
		SubWidth:        640,
		SubHeight:       360,
		FPS:             20,
		AudioEnabled:    true,
		Enabled:         true,
	}
}

func testSettings() config.Settings {
	return config.Settings{
		AdvertiseIP:      "192.168.1.50",
		NetworkMode:      config.NetworkModePorts,
		BaseONVIFPort:    8001,
		Go2RTCRTSPPort:   8554,
		DefaultONVIFUser: "onvif",
		DefaultONVIFPass: "secretpass",
	}
}

func TestWSSecurityValidation(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nonce := base64.StdEncoding.EncodeToString([]byte("random-nonce-123"))
	created := now.Format(time.RFC3339)
	digest, err := ComputePasswordDigest(nonce, created, "secretpass")
	if err != nil {
		t.Fatal(err)
	}

	makeEnv := func(user, pass, ts string) []byte {
		return []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
			<s:Header>
				<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
				               xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
					<wsse:UsernameToken>
						<wsse:Username>` + user + `</wsse:Username>
						<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">` + pass + `</wsse:Password>
						<wsse:Nonce>` + nonce + `</wsse:Nonce>
						<wsu:Created>` + ts + `</wsu:Created>
					</wsse:UsernameToken>
				</wsse:Security>
			</s:Header>
			<s:Body><tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/></s:Body>
		</s:Envelope>`)
	}

	req := httptest.NewRequest(http.MethodPost, "/onvif/device_service", nil)

	if !ValidateSOAPAuth(req, makeEnv("onvif", digest, created), "GetDeviceInformation", "onvif", "secretpass", now) {
		t.Fatalf("expected valid PasswordDigest to pass")
	}
	if ValidateSOAPAuth(req, makeEnv("onvif", "wrong-digest", created), "GetDeviceInformation", "onvif", "secretpass", now) {
		t.Fatalf("expected invalid PasswordDigest to fail")
	}
	if ValidateSOAPAuth(req, makeEnv("wronguser", digest, created), "GetDeviceInformation", "onvif", "secretpass", now) {
		t.Fatalf("expected wrong username to fail")
	}
	expired := now.Add(-10 * time.Minute).Format(time.RFC3339)
	expDigest, _ := ComputePasswordDigest(nonce, expired, "secretpass")
	if ValidateSOAPAuth(req, makeEnv("onvif", expDigest, expired), "GetDeviceInformation", "onvif", "secretpass", now) {
		t.Fatalf("expected expired WS-Security timestamp to fail")
	}
	if !ValidateSOAPAuth(req, []byte(`<s:Envelope><s:Body><GetSystemDateAndTime/></s:Body></s:Envelope>`), "GetSystemDateAndTime", "onvif", "secretpass", now) {
		t.Fatalf("expected GetSystemDateAndTime to be allowed without auth")
	}
}

func TestVirtualCameraSOAPHandshakeAndDistinctMACs(t *testing.T) {
	settings := testSettings()
	cam1 := testCamera("1", "front", "02:aa:bb:cc:dd:01", 8001)
	cam2 := testCamera("2", "back", "02:aa:bb:cc:dd:02", 8002)

	ep1 := netmgr.CameraEndpoint{BindIP: "127.0.0.1", AdvertiseIP: "127.0.0.1", ONVIFPort: 0, RTSPHost: "127.0.0.1", RTSPPort: 8554, VirtualMAC: cam1.VirtualMAC}
	srv1 := NewVirtualCameraServer(cam1, settings, ep1, fakeSnapshotFetcher{}, nil)
	if err := srv1.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv1.Stop(context.Background())

	srv1.Endpoint.AdvertiseIP = "127.0.0.1"
	deviceURL := srv1.baseURL() + "/onvif/device_service"

	res := RunSelfTest(context.Background(), deviceURL, "onvif", "secretpass")
	if !res.Passed {
		t.Fatalf("RunSelfTest failed: %+v", res)
	}
	if res.MACAddress != cam1.VirtualMAC {
		t.Fatalf("expected MAC %s, got %s", cam1.VirtualMAC, res.MACAddress)
	}
	if !strings.Contains(res.StreamURI, "rtsp://127.0.0.1:8554/front_main") {
		t.Fatalf("unexpected StreamURI: %s", res.StreamURI)
	}
	if !strings.Contains(res.SubStreamURI, "rtsp://127.0.0.1:8554/front_sub") {
		t.Fatalf("expected SubStreamURI ending in /front_sub, got %q", res.SubStreamURI)
	}
	hasSubStep := false
	for _, stp := range res.Steps {
		if stp.Name == "GetStreamUri (Sub / profile_2)" && stp.Passed {
			hasSubStep = true
			break
		}
	}
	if !hasSubStep {
		t.Fatalf("expected passing 'GetStreamUri (Sub / profile_2)' selftest step, got %+v", res.Steps)
	}

	// Verify unknown profile returns ter:NoProfile fault instead of 500
	badProf, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetProfile xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_99</trt:ProfileToken></trt:GetProfile>`)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusBadRequest || !strings.Contains(string(badProf), "ter:NoProfile") {
		t.Fatalf("expected ter:NoProfile fault, got status=%d body=%s", status, string(badProf))
	}

	// Verify second virtual camera returns distinct MAC
	ep2 := netmgr.CameraEndpoint{BindIP: "127.0.0.1", AdvertiseIP: "127.0.0.1", ONVIFPort: 0, RTSPHost: "127.0.0.1", RTSPPort: 8554, VirtualMAC: cam2.VirtualMAC}
	srv2 := NewVirtualCameraServer(cam2, settings, ep2, fakeSnapshotFetcher{}, nil)
	if err := srv2.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop(context.Background())
	srv2.Endpoint.AdvertiseIP = "127.0.0.1"

	res2 := RunSelfTest(context.Background(), srv2.baseURL()+"/onvif/device_service", "onvif", "secretpass")
	if !res2.Passed || res2.MACAddress != cam2.VirtualMAC || res2.MACAddress == res.MACAddress {
		t.Fatalf("expected distinct second camera MAC, got %s vs %s", res2.MACAddress, res.MACAddress)
	}
}

func TestWSDiscoveryProbeParsingAndMatch(t *testing.T) {
	probe := []byte(`<?xml version="1.0" encoding="utf-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <w:MessageID>uuid:12345678-1234-1234-1234-1234567890ab</w:MessageID>
    <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
  </e:Body>
</e:Envelope>`)

	msgID, types, isProbe := ParseProbeXML(probe)
	if !isProbe || msgID != "uuid:12345678-1234-1234-1234-1234567890ab" || !strings.Contains(types, "NetworkVideoTransmitter") {
		t.Fatalf("unexpected Probe parse result: isProbe=%v msgID=%q types=%q", isProbe, msgID, types)
	}

	cam := testCamera("1", "porch", "02:11:22:33:44:55", 8001)
	ep := netmgr.CameraEndpoint{AdvertiseIP: "192.168.1.50", ONVIFPort: 8001, VirtualMAC: cam.VirtualMAC}
	matchXML := BuildProbeMatchesXML(msgID, cam, ep)
	if !strings.Contains(matchXML, "urn:uuid:"+cam.UUID) ||
		!strings.Contains(matchXML, "http://192.168.1.50:8001/onvif/device_service") ||
		!strings.Contains(matchXML, "<a:RelatesTo>"+msgID+"</a:RelatesTo>") {
		t.Fatalf("ProbeMatches missing expected fields:\n%s", matchXML)
	}
	if !strings.Contains(matchXML, "onvif://www.onvif.org/MAC/"+cam.VirtualMAC) {
		t.Fatalf("expected ProbeMatches MAC scope with colons matching VirtualMAC:\n%s", matchXML)
	}
}

func TestRemoteAdoptionTriggersDiscoveryCallback(t *testing.T) {
	settings := testSettings()
	cam := testCamera("cam-adopt-1", "back_yard", "02:72:cc:76:4d:9a", 8001)
	ep := netmgr.CameraEndpoint{
		BindIP:      "127.0.0.1",
		AdvertiseIP: "127.0.0.1",
		ONVIFPort:   0,
		RTSPHost:    "127.0.0.1",
		RTSPPort:    8554,
		VirtualMAC:  cam.VirtualMAC,
	}

	srv := NewVirtualCameraServer(cam, settings, ep, fakeSnapshotFetcher{}, nil)
	adoptedCh := make(chan [2]string, 4)
	srv.OnClientAdopted = func(cameraID, remoteIP string) {
		adoptedCh <- [2]string{cameraID, remoteIP}
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop(context.Background())
	srv.Endpoint.AdvertiseIP = "127.0.0.1"

	// 1. Loopback RunSelfTest must NOT trigger OnClientAdopted.
	res := RunSelfTest(context.Background(), srv.baseURL()+"/onvif/device_service", "onvif", "secretpass")
	if !res.Passed {
		t.Fatalf("RunSelfTest failed: %+v", res)
	}
	select {
	case got := <-adoptedCh:
		t.Fatalf("expected loopback self-test not to trigger OnClientAdopted, got %+v", got)
	case <-time.After(80 * time.Millisecond):
	}

	makeSignedSOAP := func(actionBody string) *http.Request {
		nonce := base64.StdEncoding.EncodeToString([]byte("nonce-remote-1"))
		created := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
		digest, err := ComputePasswordDigest(nonce, created, "secretpass")
		if err != nil {
			t.Fatal(err)
		}
		xmlBody := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
                   xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
      <wsse:UsernameToken>
        <wsse:Username>onvif</wsse:Username>
        <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">%s</wsse:Password>
        <wsse:Nonce>%s</wsse:Nonce>
        <wsu:Created>%s</wsu:Created>
      </wsse:UsernameToken>
    </wsse:Security>
  </s:Header>
  <s:Body>%s</s:Body>
</s:Envelope>`, digest, nonce, created, actionBody)
		req := httptest.NewRequest(http.MethodPost, "/onvif/media_service", strings.NewReader(xmlBody))
		req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
		return req
	}

	// 2. Unauthenticated GetSystemDateAndTime from a remote IP must NOT trigger OnClientAdopted.
	dtReq := httptest.NewRequest(http.MethodPost, "/onvif/device_service", strings.NewReader(`<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetSystemDateAndTime xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`))
	dtReq.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	dtReq.RemoteAddr = "192.168.10.1:54321"
	dtRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dtRec, dtReq)
	if dtRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GetSystemDateAndTime, got %d", dtRec.Code)
	}
	select {
	case got := <-adoptedCh:
		t.Fatalf("expected GetSystemDateAndTime not to trigger OnClientAdopted, got %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// 3. Even from non-loopback IP, X-ONVIF-Bridge-SelfTest header suppresses callback on SOAP and Snapshot.
	selfReq := makeSignedSOAP(`<trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetStreamUri>`)
	selfReq.RemoteAddr = "192.168.10.1:54321"
	selfReq.Header.Set("X-ONVIF-Bridge-SelfTest", "1")
	selfRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(selfRec, selfReq)
	if selfRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on signed GetStreamUri, got %d", selfRec.Code)
	}

	selfSnap := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	selfSnap.SetBasicAuth("onvif", "secretpass")
	selfSnap.RemoteAddr = "192.168.10.1:54321"
	selfSnap.Header.Set("X-ONVIF-Bridge-SelfTest", "1")
	selfSnapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(selfSnapRec, selfSnap)
	if selfSnapRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on self-test snapshot, got %d", selfSnapRec.Code)
	}

	select {
	case got := <-adoptedCh:
		t.Fatalf("expected self-test header to suppress OnClientAdopted, got %+v", got)
	case <-time.After(60 * time.Millisecond):
	}

	// 4. Authenticated GetDeviceInformation from remote NVR triggers OnClientAdopted.
	infoReq := makeSignedSOAP(`<tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	infoReq.RemoteAddr = "192.168.10.1:54321"
	infoRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(infoRec, infoReq)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on remote GetDeviceInformation, got %d", infoRec.Code)
	}
	select {
	case got := <-adoptedCh:
		if got[0] != cam.ID || got[1] != "192.168.10.1" {
			t.Fatalf("unexpected GetDeviceInformation callback args: %+v", got)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("expected OnClientAdopted to fire for remote GetDeviceInformation")
	}

	// 5. Authenticated /onvif/snapshot/profile_1 from remote NVR triggers OnClientAdopted.
	snapReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	snapReq.SetBasicAuth("onvif", "secretpass")
	snapReq.RemoteAddr = "192.168.10.1:54321"
	snapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(snapRec, snapReq)
	if snapRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on remote snapshot, got %d", snapRec.Code)
	}
	select {
	case got := <-adoptedCh:
		if got[0] != cam.ID || got[1] != "192.168.10.1" {
			t.Fatalf("unexpected snapshot callback args: %+v", got)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("expected OnClientAdopted to fire for remote snapshot")
	}

	// 6. GetDiscoveryMode initially returns Discoverable, and remote GetStreamUri triggers OnClientAdopted.
	discReq := makeSignedSOAP(`<tds:GetDiscoveryMode xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	discReq.RemoteAddr = "192.168.10.1:54321"
	discRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(discRec, discReq)
	if discRec.Code != http.StatusOK || !strings.Contains(discRec.Body.String(), "<tds:DiscoveryMode>Discoverable</tds:DiscoveryMode>") {
		t.Fatalf("expected Discoverable mode, got status=%d body=%s", discRec.Code, discRec.Body.String())
	}
	<-adoptedCh

	adoptReq := makeSignedSOAP(`<trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetStreamUri>`)
	adoptReq.RemoteAddr = "192.168.10.1:54321"
	adoptRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(adoptRec, adoptReq)
	if adoptRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on remote GetStreamUri, got %d", adoptRec.Code)
	}
	select {
	case got := <-adoptedCh:
		if got[0] != cam.ID || got[1] != "192.168.10.1" {
			t.Fatalf("unexpected callback args: %+v", got)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("expected OnClientAdopted to fire for remote GetStreamUri")
	}

	// 7. After marking DiscoveryHidden=true, GetDiscoveryMode returns NonDiscoverable.
	cam.DiscoveryHidden = true
	srv.SetState(cam, settings)
	discReq2 := makeSignedSOAP(`<tds:GetDiscoveryMode xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	discReq2.RemoteAddr = "192.168.10.1:54321"
	discRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(discRec2, discReq2)
	if discRec2.Code != http.StatusOK || !strings.Contains(discRec2.Body.String(), "<tds:DiscoveryMode>NonDiscoverable</tds:DiscoveryMode>") {
		t.Fatalf("expected NonDiscoverable mode after adoption, got status=%d body=%s", discRec2.Code, discRec2.Body.String())
	}
}

func TestSnapshotHTTPDigestAndBasicAuth(t *testing.T) {
	settings := testSettings()
	cam := testCamera("1", "office", "02:aa:bb:cc:dd:09", 8004)
	ep := netmgr.CameraEndpoint{BindIP: "127.0.0.1", AdvertiseIP: "127.0.0.1", ONVIFPort: 8004, RTSPHost: "127.0.0.1", RTSPPort: 8554, VirtualMAC: cam.VirtualMAC}
	srv := NewVirtualCameraServer(cam, settings, ep, fakeSnapshotFetcher{}, nil)

	// 1. Unauthenticated request returns 401 with BOTH Digest and Basic WWW-Authenticate headers.
	unauthReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated snapshot, got %d", unauthRec.Code)
	}
	challenges := unauthRec.Header().Values("WWW-Authenticate")
	var digestChallenge string
	hasBasic := false
	for _, ch := range challenges {
		if strings.HasPrefix(ch, "Digest ") {
			digestChallenge = ch
		}
		if strings.HasPrefix(ch, "Basic ") {
			hasBasic = true
		}
	}
	if digestChallenge == "" || !hasBasic {
		t.Fatalf("expected both Digest and Basic challenges, got %+v", challenges)
	}

	params := parseDigestParams(strings.TrimPrefix(digestChallenge, "Digest "))
	digestSum := func(s string) string {
		h := md5.Sum([]byte(s))
		return hex.EncodeToString(h[:])
	}

	ha1 := digestSum("onvif:" + params["realm"] + ":secretpass")
	ha2 := digestSum("GET:/onvif/snapshot/profile_1")

	// 2. Valid HTTP Digest with qop="auth".
	nc := "00000001"
	cnonce := "abc123cnonce"
	respAuth := digestSum(ha1 + ":" + params["nonce"] + ":" + nc + ":" + cnonce + ":auth:" + ha2)
	authReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	authReq.Header.Set("Authorization", fmt.Sprintf(
		`Digest username="onvif", realm="%s", nonce="%s", uri="/onvif/snapshot/profile_1", response="%s", qop=auth, nc=%s, cnonce="%s", algorithm=MD5`,
		params["realm"], params["nonce"], respAuth, nc, cnonce,
	))
	authRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Digest qop=auth, got %d", authRec.Code)
	}

	// 3. Valid HTTP Digest without qop (RFC 2069 compatibility).
	respLegacy := digestSum(ha1 + ":" + params["nonce"] + ":" + ha2)
	legacyReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	legacyReq.Header.Set("Authorization", fmt.Sprintf(
		`Digest username="onvif", realm="%s", nonce="%s", uri="/onvif/snapshot/profile_1", response="%s"`,
		params["realm"], params["nonce"], respLegacy,
	))
	legacyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legacyRec, legacyReq)
	if legacyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Digest without qop, got %d", legacyRec.Code)
	}

	// 4. Wrong password fails Digest auth.
	badHA1 := digestSum("onvif:" + params["realm"] + ":wrongpass")
	badResp := digestSum(badHA1 + ":" + params["nonce"] + ":" + nc + ":" + cnonce + ":auth:" + ha2)
	badReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	badReq.Header.Set("Authorization", fmt.Sprintf(
		`Digest username="onvif", realm="%s", nonce="%s", uri="/onvif/snapshot/profile_1", response="%s", qop=auth, nc=%s, cnonce="%s"`,
		params["realm"], params["nonce"], badResp, nc, cnonce,
	))
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong Digest password, got %d", badRec.Code)
	}

	// 5. HTTP Basic still works cleanly.
	basicReq := httptest.NewRequest(http.MethodGet, "/onvif/snapshot/profile_1", nil)
	basicReq.SetBasicAuth("onvif", "secretpass")
	basicRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(basicRec, basicReq)
	if basicRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid Basic auth, got %d", basicRec.Code)
	}
}

func TestDualProfilesAndProviderAudioMetadata(t *testing.T) {
	settings := testSettings()

	// 1. Single-source Nest camera (SubStreamURL == "") must still advertise profile_1 & profile_2 with AAC 16000.
	nestCam := config.Camera{
		ID:            "nest-1",
		Slug:          "office_camera",
		Provider:      "nest",
		Name:          "Office Camera",
		Manufacturer:  "Google Nest",
		Model:         "Nest Camera",
		VirtualMAC:    "02:d9:cf:fc:ae:61",
		ONVIFPort:     8004,
		MainStreamURL: "nest:?device_id=1",
		SubStreamURL:  "",
		Width:         1920,
		Height:        1080,
		SubWidth:      640,
		SubHeight:     360,
		FPS:           20,
		AudioEnabled:  true,
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	}
	ep1 := netmgr.CameraEndpoint{BindIP: "127.0.0.1", AdvertiseIP: "127.0.0.1", ONVIFPort: 0, RTSPHost: "127.0.0.1", RTSPPort: 8554, VirtualMAC: nestCam.VirtualMAC}
	srv1 := NewVirtualCameraServer(nestCam, settings, ep1, fakeSnapshotFetcher{}, nil)
	if err := srv1.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv1.Stop(context.Background())
	srv1.Endpoint.AdvertiseIP = "127.0.0.1"

	profsResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetProfiles xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GetProfiles failed: status=%d err=%v", status, err)
	}
	profsStr := string(profsResp)
	if !strings.Contains(profsStr, `token="profile_1"`) || !strings.Contains(profsStr, `token="profile_2"`) {
		t.Fatalf("expected both profile_1 and profile_2 for single-source Nest camera, got:\n%s", profsStr)
	}
	if !strings.Contains(profsStr, "<tt:Encoding>AAC</tt:Encoding>") || !strings.Contains(profsStr, "<tt:SampleRate>16000</tt:SampleRate>") {
		t.Fatalf("expected AAC 16000 audio metadata for transcoded Nest camera, got:\n%s", profsStr)
	}
	if strings.Contains(profsStr, `token="audio_enc_2"`) || strings.Count(profsStr, `token="audio_enc_1"`) != 2 {
		t.Fatalf("expected both Nest profiles to share audio_enc_1, got:\n%s", profsStr)
	}
	if !strings.Contains(profsStr, "<tt:Multicast>") || strings.Count(profsStr, "<tt:SessionTimeout>PT60S</tt:SessionTimeout>") != 4 {
		t.Fatalf("expected Multicast and SessionTimeout inside both VideoEncoderConfiguration and AudioEncoderConfiguration, got:\n%s", profsStr)
	}
	audioSrcIdx := strings.Index(profsStr, "<tt:AudioSourceConfiguration")
	videoEncIdx := strings.Index(profsStr, "<tt:VideoEncoderConfiguration")
	if audioSrcIdx < 0 || videoEncIdx < 0 || audioSrcIdx > videoEncIdx {
		t.Fatalf("expected AudioSourceConfiguration before VideoEncoderConfiguration in tt:Profile XSD order, got:\n%s", profsStr)
	}

	uriResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_2</trt:ProfileToken></trt:GetStreamUri>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(uriResp), "rtsp://127.0.0.1:8554/office_camera_sub") {
		t.Fatalf("expected rtsp://127.0.0.1:8554/office_camera_sub for profile_2, status=%d err=%v body=%s", status, err, string(uriResp))
	}

	// Verify audio source/encoder SOAP endpoints on Nest camera.
	audioSrcsResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioSourceConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(audioSrcsResp), `token="audio_src_1"`) {
		t.Fatalf("GetAudioSourceConfigurations failed: status=%d err=%v body=%s", status, err, string(audioSrcsResp))
	}
	audioSrcResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>audio_src_1</trt:ConfigurationToken></trt:GetAudioSourceConfiguration>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(audioSrcResp), `token="audio_src_1"`) {
		t.Fatalf("GetAudioSourceConfiguration failed: status=%d err=%v body=%s", status, err, string(audioSrcResp))
	}
	badAudioSrcResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>audio_src_99</trt:ConfigurationToken></trt:GetAudioSourceConfiguration>`)
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(badAudioSrcResp), "ter:NoConfig") {
		t.Fatalf("expected ter:NoConfig for unknown audio source config, got status=%d err=%v body=%s", status, err, string(badAudioSrcResp))
	}

	audioEncsResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioEncoderConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(audioEncsResp), `token="audio_enc_1"`) || !strings.Contains(string(audioEncsResp), "<tt:Multicast>") || !strings.Contains(string(audioEncsResp), "<tt:SessionTimeout>PT60S</tt:SessionTimeout>") {
		t.Fatalf("GetAudioEncoderConfigurations failed: status=%d err=%v body=%s", status, err, string(audioEncsResp))
	}
	audioEncResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>audio_enc_1</trt:ConfigurationToken></trt:GetAudioEncoderConfiguration>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(audioEncResp), `token="audio_enc_1"`) {
		t.Fatalf("GetAudioEncoderConfiguration failed: status=%d err=%v body=%s", status, err, string(audioEncResp))
	}
	badAudioEncResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>audio_enc_99</trt:ConfigurationToken></trt:GetAudioEncoderConfiguration>`)
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(badAudioEncResp), "ter:NoConfig") {
		t.Fatalf("expected ter:NoConfig for unknown audio encoder config, got status=%d err=%v body=%s", status, err, string(badAudioEncResp))
	}

	audioOptsResp, status, err := postSOAP(context.Background(), &http.Client{}, srv1.baseURL()+"/onvif/media_service", "onvif", "secretpass",
		`<trt:GetAudioEncoderConfigurationOptions xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK || !strings.Contains(string(audioOptsResp), "<tt:Encoding>G711</tt:Encoding>") || !strings.Contains(string(audioOptsResp), "<tt:Encoding>AAC</tt:Encoding>") {
		t.Fatalf("GetAudioEncoderConfigurationOptions failed: status=%d err=%v body=%s", status, err, string(audioOptsResp))
	}

	// 2. Single-source Wyze KVS passthrough camera advertises G711 8000 for both profile_1 and derived profile_2 sharing audio_enc_1.
	wyzeCam := config.Camera{
		ID:            "wyze-1",
		Slug:          "back_yard_cam",
		Provider:      "wyze",
		Name:          "Back Yard Cam",
		Manufacturer:  "Wyze",
		Model:         "HL_CAM4",
		VirtualMAC:    "02:72:cc:76:4d:9a",
		ONVIFPort:     8001,
		MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		SubStreamURL:  "",
		Width:         2560,
		Height:        1440,
		SubWidth:      640,
		SubHeight:     360,
		FPS:           20,
		AudioEnabled:  true,
		CodecMode:     config.CodecPassthrough,
		Enabled:       true,
	}
	wyzeProfs := BuildGetProfilesResponse(wyzeCam)
	if !strings.Contains(wyzeProfs, `token="profile_1"`) || !strings.Contains(wyzeProfs, `token="profile_2"`) {
		t.Fatalf("expected both profile_1 and profile_2 for Wyze KVS camera")
	}
	if strings.Count(wyzeProfs, "<tt:Encoding>G711</tt:Encoding>") != 2 || strings.Count(wyzeProfs, "<tt:SampleRate>8000</tt:SampleRate>") != 2 {
		t.Fatalf("expected G711 8000 on both profiles for Wyze KVS passthrough, got:\n%s", wyzeProfs)
	}
	if strings.Contains(wyzeProfs, `token="audio_enc_2"`) || strings.Count(wyzeProfs, `token="audio_enc_1"`) != 2 {
		t.Fatalf("expected Wyze KVS profiles to share audio_enc_1, got:\n%s", wyzeProfs)
	}

	// 3. 1440x1440 transcoded Nest Doorbell reports 1080x1080 (BitrateLimit 2000) on profile_1
	// and proportional 360x360 (BitrateLimit 512) on derived profile_2.
	doorbellCam := config.Camera{
		ID:            "nest-db",
		Slug:          "front_door_doorbell",
		Provider:      "nest",
		Name:          "Front Door doorbell",
		Model:         "Nest Doorbell",
		MainStreamURL: "nest:?device_id=db1",
		Width:         1440,
		Height:        1440,
		FPS:           20,
		AudioEnabled:  true,
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	}
	dbProfs := BuildGetProfilesResponse(doorbellCam)
	for _, want := range []string{
		"<tt:Width>1080</tt:Width>",
		"<tt:Height>1080</tt:Height>",
		"<tt:BitrateLimit>2000</tt:BitrateLimit>",
		"<tt:Width>360</tt:Width>",
		"<tt:Height>360</tt:Height>",
		"<tt:BitrateLimit>512</tt:BitrateLimit>",
	} {
		if !strings.Contains(dbProfs, want) {
			t.Fatalf("expected %s in transcoded doorbell GetProfiles response, got:\n%s", want, dbProfs)
		}
	}
}

func TestStalledWebRTCWatchdog(t *testing.T) {
	st, err := store.New(t.TempDir(), config.BootstrapConfig{
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	wyzeCam, err := st.AddCamera(config.Camera{
		Name:          "Back Yard Cam",
		Slug:          "back_yard_cam",
		Provider:      "wyze",
		MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("AddCamera wyze failed: %v", err)
	}
	_, err = st.AddCamera(config.Camera{
		Name:          "Front Yard RTSP",
		Slug:          "front_yard_rtsp",
		Provider:      "rtsp",
		MainStreamURL: "rtsp://192.168.1.90/stream1",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("AddCamera rtsp failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(st, nil, nil, logger)

	current := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	mgr.nowFunc = func() time.Time { return current }

	reloads := 0
	mgr.reloadFn = func(_ context.Context, _ config.State) error {
		reloads++
		return nil
	}

	activeCons := []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "192.168.10.1:40000"}}

	// 1. Advancing bytes_recv must never trigger a reload.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 1, FormatName: "webrtc/wyze", BytesRecv: 1000}},
			Consumers: activeCons,
		},
	})
	current = current.Add(30 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 1, FormatName: "webrtc/wyze", BytesRecv: 2000}},
			Consumers: activeCons,
		},
	})
	if reloads != 0 {
		t.Fatalf("expected 0 reloads while bytes advance, got %d", reloads)
	}

	// 2. Non-WebRTC (rtsp) stalled at 0 bytes and idle WebRTC stream (consumers == 0) never trigger reload.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 2, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: nil,
		},
		"front_yard_rtsp_main": {
			Producers: []go2rtc.StreamProducer{{ID: 3, FormatName: "rtsp", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	current = current.Add(120 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 2, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: nil,
		},
		"front_yard_rtsp_main": {
			Producers: []go2rtc.StreamProducer{{ID: 3, FormatName: "rtsp", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 0 {
		t.Fatalf("expected 0 reloads for idle WebRTC or non-WebRTC RTSP stream, got %d", reloads)
	}

	// 3. bytes_recv == 0 with active consumer triggers reload once >= 45s elapses.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 10, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	current = current.Add(40 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 10, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 0 {
		t.Fatalf("expected 0 reloads at 40s (<45s threshold), got %d", reloads)
	}
	current = current.Add(5 * time.Second) // 45s total
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 10, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 1 {
		t.Fatalf("expected 1 reload at 45s zero-byte stall, got %d", reloads)
	}

	// 4. Exponential backoff: 2m cooldown after reload #1 suppresses re-trigger before 2m elapses.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 11, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	current = current.Add(90 * time.Second) // >=45s stall, but only 1.5m since reload #1 (<2m cooldown)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 11, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 1 {
		t.Fatalf("expected 2m cooldown to suppress reload at +90s, got %d reloads", reloads)
	}
	current = current.Add(30 * time.Second) // +2m since reload #1 -> allowed, sets next cooldown to 5m
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 11, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 2 {
		t.Fatalf("expected reload #2 after 2m cooldown, got %d reloads", reloads)
	}

	// Verify 5m cooldown suppresses trigger at +3m after reload #2.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 12, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	current = current.Add(3 * time.Minute)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 12, FormatName: "webrtc/wyze", BytesRecv: 0}},
			Consumers: activeCons,
		},
	})
	if reloads != 2 {
		t.Fatalf("expected 5m cooldown to suppress reload #3 at +3m, got %d reloads", reloads)
	}

	// Wait through 5m cooldown, and also verify frozen non-zero bytes_recv triggers only once >= 90s elapses
	// and backoff resets after healthy byte progress.
	current = current.Add(2 * time.Minute) // now +5m past reload #2
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 13, FormatName: "webrtc/wyze", BytesRecv: 500}},
			Consumers: activeCons,
		},
	})
	// Advancing bytes resets cooldown index back to 0.
	current = current.Add(5 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 13, FormatName: "webrtc/wyze", BytesRecv: 5000}},
			Consumers: activeCons,
		},
	})
	if mgr.watchdogCooldownIdx != 0 {
		t.Fatalf("expected healthy progress to reset watchdogCooldownIdx to 0, got %d", mgr.watchdogCooldownIdx)
	}

	// Freeze non-zero bytes_recv: must NOT fire at 45s, MUST fire at 60s.
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 13, FormatName: "webrtc/wyze", BytesRecv: 5000}},
			Consumers: activeCons,
		},
	})
	if reloads != 2 {
		t.Fatalf("expected 0 reloads at 45s frozen non-zero bytes (<60s), got %d", reloads)
	}
	current = current.Add(15 * time.Second) // 60s frozen at 5000 bytes
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"back_yard_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 13, FormatName: "webrtc/wyze", BytesRecv: 5000}},
			Consumers: activeCons,
		},
	})
	if reloads != 3 {
		t.Fatalf("expected reload #3 at 60s frozen non-zero bytes for camera %s, got %d", wyzeCam.ID, reloads)
	}
	if mgr.watchdogCooldownIdx != 1 {
		t.Fatalf("expected backoff to restart from step 0 -> idx 1 after reset, got %d", mgr.watchdogCooldownIdx)
	}
}

func TestWatchdogOrphanedTwoStagePipeline(t *testing.T) {
	st, err := store.New(t.TempDir(), config.BootstrapConfig{
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	_, err = st.AddCamera(config.Camera{
		Name:          "Office Camera",
		Slug:          "office_camera",
		Provider:      "nest",
		MainStreamURL: "nest:?device_id=1",
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("AddCamera nest failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(st, nil, nil, logger)

	current := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	mgr.nowFunc = func() time.Time { return current }

	reloads := 0
	mgr.reloadFn = func(_ context.Context, _ config.State) error {
		reloads++
		return nil
	}

	orphanedStatus := map[string]go2rtc.StreamStatus{
		"office_camera_main": {
			Producers: []go2rtc.StreamProducer{{ID: 24, FormatName: "rtsp", BytesRecv: 3000000}},
			Consumers: []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "192.168.10.1:37148"}},
		},
		"office_camera_main_raw": {
			Producers: []go2rtc.StreamProducer{{ID: 0, FormatName: "", BytesRecv: 0}},
			Consumers: nil,
		},
	}

	mgr.checkStalledStreams(context.Background(), orphanedStatus)
	current = current.Add(40 * time.Second)
	mgr.checkStalledStreams(context.Background(), orphanedStatus)
	if reloads != 0 {
		t.Fatalf("expected 0 reloads before 45s orphaned threshold, got %d", reloads)
	}

	current = current.Add(5 * time.Second)
	mgr.checkStalledStreams(context.Background(), orphanedStatus)
	if reloads != 1 {
		t.Fatalf("expected 1 reload after 45s orphaned _main_raw state, got %d", reloads)
	}
}

func TestWatchdogTier1SoftResetAndTier2Escalation(t *testing.T) {
	st, err := store.New(t.TempDir(), config.BootstrapConfig{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.AddCamera(config.Camera{
		Name:          "Front Doorbell",
		Slug:          "front_doorbell",
		Provider:      "nest",
		MainStreamURL: "nest:?device_id=db1",
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(st, nil, nil, logger)
	current := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mgr.nowFunc = func() time.Time { return current }

	var softTargets []string
	reloads := 0
	mgr.resetStreamFn = func(_ context.Context, name, _ string) error {
		softTargets = append(softTargets, name)
		return nil
	}
	mgr.reloadFn = func(_ context.Context, _ config.State) error {
		reloads++
		return nil
	}

	stalled := map[string]go2rtc.StreamStatus{
		"front_doorbell_main": {
			Producers: []go2rtc.StreamProducer{{ID: 2, FormatName: "rtsp", BytesRecv: 5000}},
			Consumers: []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "192.168.10.1:41000"}},
		},
		"front_doorbell_main_raw": {
			Producers: []go2rtc.StreamProducer{{ID: 1, FormatName: "nest/webrtc", BytesRecv: 0}},
			Consumers: []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "127.0.0.1:42000"}},
		},
	}

	// Attempt 1: 45s stall triggers Tier 1 soft reset of _main_raw without killing go2rtc.
	mgr.checkStalledStreams(context.Background(), stalled)
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), stalled)
	if len(softTargets) != 1 || softTargets[0] != "front_doorbell_main_raw" || reloads != 0 {
		t.Fatalf("expected 1 soft reset on front_doorbell_main_raw and 0 reloads, got soft=%v reloads=%d", softTargets, reloads)
	}

	// Attempt 2: after 45s soft cooldown, second stall triggers soft reset #2.
	stalled["front_doorbell_main_raw"].Producers[0].ID = 2
	mgr.checkStalledStreams(context.Background(), stalled)
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), stalled)
	if len(softTargets) != 2 || reloads != 0 {
		t.Fatalf("expected 2 soft resets and 0 reloads, got soft=%v reloads=%d", softTargets, reloads)
	}

	// Attempt 3: consecutiveSoft == 2 -> escalates to Tier 2 full reload.
	stalled["front_doorbell_main_raw"].Producers[0].ID = 3
	mgr.checkStalledStreams(context.Background(), stalled)
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), stalled)
	if len(softTargets) != 2 || reloads != 1 {
		t.Fatalf("expected Tier 2 escalation to full reload on 3rd consecutive stall, got soft=%v reloads=%d", softTargets, reloads)
	}
}

func TestWatchdogDownstreamFFmpegStall(t *testing.T) {
	st, err := store.New(t.TempDir(), config.BootstrapConfig{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.AddCamera(config.Camera{
		Name:          "Indoor Cam",
		Slug:          "indoor_cam",
		Provider:      "nest",
		MainStreamURL: "nest:?device_id=cam1",
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(st, nil, nil, logger)
	current := time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC)
	mgr.nowFunc = func() time.Time { return current }

	var softTargets []string
	mgr.resetStreamFn = func(_ context.Context, name, _ string) error {
		softTargets = append(softTargets, name)
		return nil
	}

	// Raw Nest WebRTC bytes keep advancing, but downstream FFmpeg on _main is frozen at 1024 bytes.
	status := map[string]go2rtc.StreamStatus{
		"indoor_cam_main": {
			Producers: []go2rtc.StreamProducer{{ID: 20, FormatName: "rtsp", BytesRecv: 1024}},
			Consumers: []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "192.168.10.1:41001"}},
		},
		"indoor_cam_main_raw": {
			Producers: []go2rtc.StreamProducer{{ID: 10, FormatName: "nest/webrtc", BytesRecv: 50000}},
			Consumers: []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "127.0.0.1:42001"}},
		},
	}
	mgr.checkStalledStreams(context.Background(), status)

	current = current.Add(45 * time.Second)
	status["indoor_cam_main_raw"].Producers[0].BytesRecv = 90000
	mgr.checkStalledStreams(context.Background(), status)
	if len(softTargets) != 0 {
		t.Fatalf("expected no reset before 60s frozen FFmpeg threshold, got %v", softTargets)
	}

	current = current.Add(15 * time.Second) // 60s frozen on _main
	status["indoor_cam_main_raw"].Producers[0].BytesRecv = 130000
	mgr.checkStalledStreams(context.Background(), status)
	if len(softTargets) != 1 || softTargets[0] != "indoor_cam_main_raw" {
		t.Fatalf("expected surgical reset of indoor_cam_main_raw when downstream FFmpeg freezes, got %v", softTargets)
	}
}

func TestWatchdogPerCameraIndependentCooldown(t *testing.T) {
	st, err := store.New(t.TempDir(), config.BootstrapConfig{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.AddCamera(config.Camera{
		Name: "Cam A", Slug: "cam_a", Provider: "nest", MainStreamURL: "nest:?device_id=a", CodecMode: config.CodecTranscodeH264, Enabled: true,
	})
	_, _ = st.AddCamera(config.Camera{
		Name: "Cam B", Slug: "cam_b", Provider: "nest", MainStreamURL: "nest:?device_id=b", CodecMode: config.CodecTranscodeH264, Enabled: true,
	})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewManager(st, nil, nil, logger)
	current := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	mgr.nowFunc = func() time.Time { return current }

	var resets []string
	mgr.resetStreamFn = func(_ context.Context, name, _ string) error {
		resets = append(resets, name)
		return nil
	}

	cons := []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "192.168.10.1:41000"}}
	rawCons := []go2rtc.StreamConsumer{{FormatName: "rtsp", RemoteAddr: "127.0.0.1:42000"}}

	// Cam A stalls first; Cam B is healthy initially.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"cam_a_main":     {Producers: []go2rtc.StreamProducer{{ID: 2, BytesRecv: 500}}, Consumers: cons},
		"cam_a_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 1, FormatName: "nest/webrtc", BytesRecv: 0}}, Consumers: rawCons},
		"cam_b_main":     {Producers: []go2rtc.StreamProducer{{ID: 4, BytesRecv: 1000}}, Consumers: cons},
		"cam_b_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 3, FormatName: "nest/webrtc", BytesRecv: 1000}}, Consumers: rawCons},
	})
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"cam_a_main":     {Producers: []go2rtc.StreamProducer{{ID: 2, BytesRecv: 500}}, Consumers: cons},
		"cam_a_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 1, FormatName: "nest/webrtc", BytesRecv: 0}}, Consumers: rawCons},
		"cam_b_main":     {Producers: []go2rtc.StreamProducer{{ID: 4, BytesRecv: 2000}}, Consumers: cons},
		"cam_b_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 3, FormatName: "nest/webrtc", BytesRecv: 2000}}, Consumers: rawCons},
	})
	if len(resets) != 1 || resets[0] != "cam_a_main_raw" {
		t.Fatalf("expected only cam_a_main_raw reset, got %v", resets)
	}

	// 10s later Cam B stalls for 45s (within Cam A's cooldown) -> Cam B must still recover independently.
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"cam_b_main":     {Producers: []go2rtc.StreamProducer{{ID: 4, BytesRecv: 2000}}, Consumers: cons},
		"cam_b_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 5, FormatName: "nest/webrtc", BytesRecv: 0}}, Consumers: rawCons},
	})
	current = current.Add(45 * time.Second)
	mgr.checkStalledStreams(context.Background(), map[string]go2rtc.StreamStatus{
		"cam_b_main":     {Producers: []go2rtc.StreamProducer{{ID: 4, BytesRecv: 2000}}, Consumers: cons},
		"cam_b_main_raw": {Producers: []go2rtc.StreamProducer{{ID: 5, FormatName: "nest/webrtc", BytesRecv: 0}}, Consumers: rawCons},
	})
	if len(resets) != 2 || resets[1] != "cam_b_main_raw" {
		t.Fatalf("expected independent cam_b_main_raw reset, got %v", resets)
	}
}

func TestStreamKeepAliveLifecycle(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/stream.mp4" || r.URL.Query().Get("src") != "doorbell_main" {
			http.NotFound(w, r)
			return
		}
		n := hits.Add(1)
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 512))
		if flusher != nil {
			flusher.Flush()
		}
		if n == 1 {
			// Force first connection to drop cleanly so reconnect counter increments.
			return
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	ka := newStreamKeepAlive(func() string { return srv.URL }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ka.staggerStep = 5 * time.Millisecond
	ka.initialBackoff = 20 * time.Millisecond
	ka.maxBackoff = 50 * time.Millisecond
	ka.readTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cams := []config.Camera{
		{ID: "cam-1", Name: "Doorbell", Slug: "doorbell", Enabled: true, KeepAlive: true},
		{ID: "cam-2", Name: "Disabled KA", Slug: "other", Enabled: true, KeepAlive: false},
	}
	ka.Sync(ctx, cams)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := ka.Status("cam-1")
		if st.Active && st.BytesRead >= 1024 && st.Reconnects >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	st1 := ka.Status("cam-1")
	if !st1.Enabled || !st1.Active || st1.BytesRead < 1024 || st1.Reconnects < 1 {
		t.Fatalf("unexpected keep-alive status for cam-1: %+v", st1)
	}
	if st2 := ka.Status("cam-2"); st2.Enabled || st2.Active {
		t.Fatalf("expected cam-2 without KeepAlive to remain inactive, got %+v", st2)
	}

	ka.StopAll()
	if after := ka.Status("cam-1"); after.Enabled || after.Active {
		t.Fatalf("expected cam-1 worker removed after StopAll, got %+v", after)
	}
}

func TestProfileSComplianceEndpoints(t *testing.T) {
	settings := testSettings()
	cam := config.Camera{
		ID:            "nest-db",
		Slug:          "front_door_doorbell",
		Provider:      "nest",
		Name:          "Front Door doorbell",
		Manufacturer:  "Google Nest",
		Model:         "Nest Doorbell",
		VirtualMAC:    "02:f5:ec:d2:7a:c4",
		ONVIFPort:     8003,
		MainStreamURL: "nest:?device_id=db1",
		Width:         1080,
		Height:        1080,
		SubWidth:      360,
		SubHeight:     360,
		FPS:           20,
		AudioEnabled:  true,
		CodecMode:     config.CodecTranscodeH264,
		Enabled:       true,
	}
	ep := netmgr.CameraEndpoint{BindIP: "127.0.0.1", AdvertiseIP: "127.0.0.1", ONVIFPort: 0, RTSPHost: "127.0.0.1", RTSPPort: 8554, VirtualMAC: cam.VirtualMAC}
	srv := NewVirtualCameraServer(cam, settings, ep, fakeSnapshotFetcher{}, nil)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop(context.Background())
	srv.Endpoint.AdvertiseIP = "127.0.0.1"

	client := &http.Client{}
	deviceURL := srv.baseURL() + "/onvif/device_service"
	mediaURL := srv.baseURL() + "/onvif/media_service"

	// 1. GetProfiles & GetVideoEncoderConfigurations include <tt:Multicast> in VideoEncoderConfiguration.
	profsBody, status, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:GetProfiles xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GetProfiles failed: status=%d err=%v", status, err)
	}
	if strings.Count(string(profsBody), "<tt:Multicast>") != 4 {
		t.Fatalf("expected 4 <tt:Multicast> blocks (2 video + 2 audio), got %d:\n%s", strings.Count(string(profsBody), "<tt:Multicast>"), string(profsBody))
	}

	vecBody, status, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:GetVideoEncoderConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GetVideoEncoderConfigurations failed: status=%d err=%v", status, err)
	}
	if strings.Count(string(vecBody), "<tt:Multicast>") != 2 {
		t.Fatalf("expected 2 <tt:Multicast> blocks in GetVideoEncoderConfigurations, got:\n%s", string(vecBody))
	}

	// 2. GetVideoEncoderConfiguration singular + unknown fault.
	for _, tok := range []string{"video_enc_profile_1", "video_enc_profile_2"} {
		body, st, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
			`<trt:GetVideoEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>`+tok+`</trt:ConfigurationToken></trt:GetVideoEncoderConfiguration>`)
		if err != nil || st != http.StatusOK || !strings.Contains(string(body), `token="`+tok+`"`) || !strings.Contains(string(body), "<tt:Multicast>") {
			t.Fatalf("GetVideoEncoderConfiguration(%s) failed: status=%d err=%v body=%s", tok, st, err, string(body))
		}
	}
	badVec, st, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:GetVideoEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>video_enc_99</trt:ConfigurationToken></trt:GetVideoEncoderConfiguration>`)
	if err != nil || st != http.StatusBadRequest || !strings.Contains(string(badVec), "ter:NoConfig") {
		t.Fatalf("expected ter:NoConfig for video_enc_99, got status=%d err=%v body=%s", st, err, string(badVec))
	}

	// 3. GetVideoSourceConfiguration singular + unknown fault.
	vscBody, st, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:GetVideoSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>video_src_1</trt:ConfigurationToken></trt:GetVideoSourceConfiguration>`)
	if err != nil || st != http.StatusOK || !strings.Contains(string(vscBody), `token="video_src_1"`) {
		t.Fatalf("GetVideoSourceConfiguration failed: status=%d err=%v body=%s", st, err, string(vscBody))
	}
	badVsc, st, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:GetVideoSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>video_src_99</trt:ConfigurationToken></trt:GetVideoSourceConfiguration>`)
	if err != nil || st != http.StatusBadRequest || !strings.Contains(string(badVsc), "ter:NoConfig") {
		t.Fatalf("expected ter:NoConfig for video_src_99, got status=%d err=%v body=%s", st, err, string(badVsc))
	}

	// 4. Compatible / Options / GuaranteedNumber / Sync / Setters / Device getters.
	for _, tc := range []struct {
		url    string
		action string
		want   string
	}{
		{mediaURL, `<trt:GetCompatibleVideoEncoderConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetCompatibleVideoEncoderConfigurations>`, `token="video_enc_profile_1"`},
		{mediaURL, `<trt:GetCompatibleVideoSourceConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetCompatibleVideoSourceConfigurations>`, `token="video_src_1"`},
		{mediaURL, `<trt:GetVideoSourceConfigurationOptions xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetVideoSourceConfigurationOptions>`, `<tt:VideoSourceTokensAvailable>video_1</tt:VideoSourceTokensAvailable>`},
		{mediaURL, `<trt:GetGuaranteedNumberOfVideoEncoderInstances xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ConfigurationToken>video_src_1</trt:ConfigurationToken></trt:GetGuaranteedNumberOfVideoEncoderInstances>`, `<trt:TotalNumber>2</trt:TotalNumber>`},
		{mediaURL, `<trt:GetCompatibleAudioSourceConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetCompatibleAudioSourceConfigurations>`, `token="audio_src_1"`},
		{mediaURL, `<trt:GetAudioSourceConfigurationOptions xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetAudioSourceConfigurationOptions>`, `<tt:InputTokensAvailable>audio_1</tt:InputTokensAvailable>`},
		{mediaURL, `<trt:GetCompatibleAudioEncoderConfigurations xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:GetCompatibleAudioEncoderConfigurations>`, `token="audio_enc_1"`},
		{mediaURL, `<trt:SetSynchronizationPoint xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_1</trt:ProfileToken></trt:SetSynchronizationPoint>`, `SetSynchronizationPointResponse`},
		{mediaURL, `<trt:SetVideoEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`, `SetVideoEncoderConfigurationResponse`},
		{mediaURL, `<trt:SetVideoSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`, `SetVideoSourceConfigurationResponse`},
		{mediaURL, `<trt:SetAudioSourceConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`, `SetAudioSourceConfigurationResponse`},
		{mediaURL, `<trt:SetAudioEncoderConfiguration xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`, `SetAudioEncoderConfigurationResponse`},
		{deviceURL, `<tds:GetWsdlUrl xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`, `/onvif/device_service?wsdl`},
		{deviceURL, `<tds:GetNetworkDefaultGateway xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`, `GetNetworkDefaultGatewayResponse`},
	} {
		body, st, err := postSOAP(context.Background(), client, tc.url, "onvif", "secretpass", tc.action)
		if err != nil || st != http.StatusOK || !strings.Contains(string(body), tc.want) {
			t.Fatalf("action %s failed: status=%d err=%v want=%q body=%s", tc.action, st, err, tc.want, string(body))
		}
	}

	badSync, st, err := postSOAP(context.Background(), client, mediaURL, "onvif", "secretpass",
		`<trt:SetSynchronizationPoint xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><trt:ProfileToken>profile_99</trt:ProfileToken></trt:SetSynchronizationPoint>`)
	if err != nil || st != http.StatusBadRequest || !strings.Contains(string(badSync), "ter:NoProfile") {
		t.Fatalf("expected ter:NoProfile for SetSynchronizationPoint(profile_99), got status=%d err=%v body=%s", st, err, string(badSync))
	}
}

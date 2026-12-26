package web

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/nest"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
)

func dialTestWS(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req := fmt.Sprintf(
		"GET /api/websocket HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
		addr,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	return conn, br
}

func writeMaskedWSJSON(t *testing.T, conn net.Conn, v any) {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var hdr bytes.Buffer
	hdr.WriteByte(0x81) // FIN + text frame
	n := len(payload)
	switch {
	case n < 126:
		hdr.WriteByte(0x80 | byte(n))
	case n <= 65535:
		hdr.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr.Write(ext[:])
	default:
		t.Fatalf("unexpected huge test payload: %d", n)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr.Write(mask[:])
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if _, err := conn.Write(append(hdr.Bytes(), masked...)); err != nil {
		t.Fatal(err)
	}
}

func readWSJSON(t *testing.T, br *bufio.Reader) map[string]any {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatal(err)
	}
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatal(err)
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatal(err)
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("decode ws json %q: %v", string(payload), err)
	}
	return out
}

func TestNestWebSocketSignalingAndAccountReauthAndCustomDims(t *testing.T) {
	const projID = "11111111-2222-3333-4444-555555555555"
	var failInvalidGrant atomic.Bool
	var lastAuthSecret atomic.Value

	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v4/token":
			_ = r.ParseForm()
			lastAuthSecret.Store(r.FormValue("client_secret"))
			if failInvalidGrant.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "invalid_grant",
					"error_description": "Token has been expired or revoked.",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "ya29.fresh",
				"refresh_token": "1//fresh-ref",
				"expires_in":    3600,
			})
		case "/v1/enterprises/" + projID + "/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + projID + "/devices/AVPHwEuDoorbell1",
						"type": "sdm.devices.types.DOORBELL",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Front Doorbell"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"maxVideoResolution": map[string]any{"width": 1920, "height": 1080},
								"supportedProtocols": []string{"WEB_RTC"},
							},
						},
					},
				},
			})
		case "/v1/enterprises/" + projID + "/devices/AVPHwEuDoorbell1:executeCommand":
			var body struct {
				Command string         `json:"command"`
				Params  map[string]any `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch body.Command {
			case "sdm.devices.commands.CameraLiveStream.GenerateWebRtcStream":
				offer, _ := body.Params["offerSdp"].(string)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]any{
						"answerSdp":      "v=0\r\nanswer-len=" + fmt.Sprint(len(offer)) + "\r\n" + strings.Repeat("a=cand\r\n", 600),
						"mediaSessionId": "sess-ws-1",
						"expiresAt":      time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
					},
				})
			case "sdm.devices.commands.CameraLiveStream.StopWebRtcStream":
				_ = json.NewEncoder(w).Encode(map[string]any{})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGoogle.Close()

	dataDir := t.TempDir()
	boot := config.BootstrapConfig{
		DataDir:          dataDir,
		WebPort:          8100,
		Go2RTCAPIPort:    1984,
		Go2RTCRTSPPort:   8554,
		NetworkMode:      config.NetworkModePorts,
		BaseONVIFPort:    8001,
		DefaultONVIFUser: "onvif",
		DefaultONVIFPass: "onvif1234",
	}
	st, err := store.New(dataDir, boot)
	if err != nil {
		t.Fatal(err)
	}

	nc := nest.NewClient()
	nc.OAuthTokenURL = mockGoogle.URL + "/oauth2/v4/token"
	nc.SDMBaseURL = mockGoogle.URL
	nestProv := nest.NewProviderWithClient(nc)
	defer nestProv.StopAllStreams(t.Context())

	reg := provider.NewRegistry()
	reg.Register(nestProv)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	g2rMgr := go2rtc.NewManager(boot, logger)
	nm := netmgr.NewManager(logger)
	om := onvif.NewManager(st, g2rMgr, nm, logger)
	srv := NewServer(st, g2rMgr, reg, om, logger)

	// 1. Non-loopback request must be rejected with 403.
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/websocket", nil)
	req.RemoteAddr = "192.168.10.99:55555"
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback websocket request, got %d", rr.Code)
	}

	// 2. Connect Nest account via POST /api/accounts.
	createBody := fmt.Sprintf(`{"provider":"nest","name":"Google Home","credentials":{"project_id":%q,"client_id":"cid.apps.googleusercontent.com","client_secret":"SAVED_SECRET","auth_code":"4/code1"}}`, projID)
	rrCreate := httptest.NewRecorder()
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/accounts", strings.NewReader(createBody))
	srv.Handler().ServeHTTP(rrCreate, reqCreate)
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("create account failed (%d): %s", rrCreate.Code, rrCreate.Body.String())
	}
	var createResp struct {
		Account accountDTO      `json:"account"`
		Cameras []config.Camera `json:"cameras"`
	}
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	accID := createResp.Account.ID
	if createResp.Account.ProjectID != projID || !createResp.Account.HasClientSecret || len(createResp.Cameras) != 1 {
		t.Fatalf("unexpected create account response: %+v", createResp)
	}
	camID := createResp.Cameras[0].ID

	// 3. Edit camera dimensions to 1080x1080 and confirm Sync does NOT clobber them.
	rrEdit := httptest.NewRecorder()
	reqEdit := httptest.NewRequest(http.MethodPut, "/api/cameras/"+camID, strings.NewReader(`{"width":1080,"height":1080}`))
	srv.Handler().ServeHTTP(rrEdit, reqEdit)
	if rrEdit.Code != http.StatusOK {
		t.Fatalf("edit camera failed (%d): %s", rrEdit.Code, rrEdit.Body.String())
	}
	rrSync := httptest.NewRecorder()
	reqSync := httptest.NewRequest(http.MethodPost, "/api/accounts/"+accID+"/sync", nil)
	srv.Handler().ServeHTTP(rrSync, reqSync)
	if rrSync.Code != http.StatusOK {
		t.Fatalf("sync failed (%d): %s", rrSync.Code, rrSync.Body.String())
	}
	gotCam, _ := st.GetCamera(camID)
	if gotCam.Width != 1080 || gotCam.Height != 1080 {
		t.Fatalf("expected custom dimensions 1080x1080 preserved across sync, got %dx%d", gotCam.Width, gotCam.Height)
	}

	// 4. In-place re-authorization with blank client_secret must reuse Account ID and secret.
	reauthBody := fmt.Sprintf(`{"account_id":%q,"provider":"nest","name":"Google Home","credentials":{"project_id":%q,"client_id":"cid.apps.googleusercontent.com","client_secret":"","auth_code":"4/code2"}}`, accID, projID)
	rrReauth := httptest.NewRecorder()
	reqReauth := httptest.NewRequest(http.MethodPost, "/api/accounts", strings.NewReader(reauthBody))
	srv.Handler().ServeHTTP(rrReauth, reqReauth)
	if rrReauth.Code != http.StatusOK {
		t.Fatalf("reauth failed (%d): %s", rrReauth.Code, rrReauth.Body.String())
	}
	if len(st.ListAccounts()) != 1 {
		t.Fatalf("expected in-place update without duplicate account, got %d accounts", len(st.ListAccounts()))
	}
	if gotSecret, _ := lastAuthSecret.Load().(string); gotSecret != "SAVED_SECRET" {
		t.Fatalf("expected saved client_secret carried forward, got %q", gotSecret)
	}

	// 5. Real loopback TCP WebSocket handshake & >4 KB masked SDP exchange.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsAddr := strings.TrimPrefix(ts.URL, "http://")

	// Bad token rejected
	badConn, badBR := dialTestWS(t, wsAddr)
	if msg := readWSJSON(t, badBR); msg["type"] != "auth_required" {
		badConn.Close()
		t.Fatalf("expected auth_required, got %v", msg)
	}
	writeMaskedWSJSON(t, badConn, map[string]any{"type": "auth", "access_token": "wrong"})
	if msg := readWSJSON(t, badBR); msg["type"] != "auth_invalid" {
		badConn.Close()
		t.Fatalf("expected auth_invalid, got %v", msg)
	}
	badConn.Close()

	// Valid handshake + >4 KB SDP offer/answer
	conn, br := dialTestWS(t, wsAddr)
	defer conn.Close()
	if msg := readWSJSON(t, br); msg["type"] != "auth_required" {
		t.Fatalf("expected auth_required, got %v", msg)
	}
	writeMaskedWSJSON(t, conn, map[string]any{"type": "auth", "access_token": nest.LoopbackWSAuthToken})
	if msg := readWSJSON(t, br); msg["type"] != "auth_ok" {
		t.Fatalf("expected auth_ok, got %v", msg)
	}

	largeOffer := "v=0\r\n" + strings.Repeat("a=candidate:1 1 udp 2122260223 192.168.10.51 50000 typ host\r\n", 80)
	if len(largeOffer) <= 4096 {
		t.Fatalf("expected largeOffer > 4096 bytes, got %d", len(largeOffer))
	}
	writeMaskedWSJSON(t, conn, map[string]any{
		"id":        1,
		"type":      "camera/web_rtc_offer",
		"entity_id": "AVPHwEuDoorbell1",
		"offer":     largeOffer,
	})
	res := readWSJSON(t, br)
	if res["type"] != "result" || res["success"] != true {
		t.Fatalf("expected successful WebRTC offer result, got %v", res)
	}
	resultObj, _ := res["result"].(map[string]any)
	answer, _ := resultObj["answer"].(string)
	if !strings.Contains(answer, fmt.Sprintf("answer-len=%d", len(largeOffer))) {
		t.Fatalf("unexpected answer SDP: %q", answer[:min(80, len(answer))])
	}

	// 6. invalid_grant during WebRTC signaling records Account.LastError cleanly.
	failInvalidGrant.Store(true)
	acc, _ := st.GetAccount(accID)
	acc.Tokens["access_token"] = ""
	_, _ = st.UpsertAccount(acc)
	// Force fresh token attempt by clearing the provider's cached token via Stop + new invalid_grant call
	// Simulate an uncached account ID so ensureAccessToken calls Google OAuth:
	acc2 := acc
	acc2.Credentials = map[string]string{
		"project_id":    projID,
		"client_id":     "cid-expired.apps.googleusercontent.com",
		"client_secret": "SAVED_SECRET",
		"refresh_token": "1//expired-ref",
	}
	_, _ = st.UpsertAccount(acc2)
	writeMaskedWSJSON(t, conn, map[string]any{
		"id":        2,
		"type":      "camera/web_rtc_offer",
		"entity_id": "AVPHwEuDoorbell1",
		"offer":     "v=0\r\noffer2",
	})
	errRes := readWSJSON(t, br)
	if errRes["success"] != false {
		t.Fatalf("expected failure result on invalid_grant, got %v", errRes)
	}
	afterAcc, _ := st.GetAccount(accID)
	if !strings.Contains(afterAcc.LastError, "invalid_grant") {
		t.Fatalf("expected invalid_grant persisted in account.LastError, got %q", afterAcc.LastError)
	}
}

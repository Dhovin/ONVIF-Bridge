package nest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testProjectUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestExtractAuthCodeAndValidate(t *testing.T) {
	fullURL := "https://www.google.com/?code=4%2F0AeanS0abc%2Bdef_123&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fsdm.service"
	if got := ExtractAuthCode(fullURL); got != "4/0AeanS0abc+def_123" {
		t.Fatalf("ExtractAuthCode(fullURL) = %q", got)
	}
	if got := ExtractAuthCode("code=4%2F0ArawCode&scope=foo"); got != "4/0ArawCode" {
		t.Fatalf("ExtractAuthCode(code=...) = %q", got)
	}
	if got := ExtractAuthCode("  4/0AplainCode \n"); got != "4/0AplainCode" {
		t.Fatalf("ExtractAuthCode(plain) = %q", got)
	}

	// Invalid UUID project ID
	if _, _, _, _, _, _, err := SanitizeAndValidateInputs("not-a-uuid", "cid", "csec", "", "4/code", ""); err == nil || !strings.Contains(err.Error(), "36-character UUID") {
		t.Fatalf("expected invalid Project ID UUID error, got %v", err)
	}

	// Missing auth_code and refresh_token
	if _, _, _, _, _, _, err := SanitizeAndValidateInputs(testProjectUUID, "cid", "csec", "", "", ""); err == nil || !strings.Contains(err.Error(), "Authorization Code") {
		t.Fatalf("expected missing auth code / refresh token error, got %v", err)
	}

	// Default redirect URI applied cleanly
	pid, cid, csec, redir, code, ref, err := SanitizeAndValidateInputs(" "+testProjectUUID+" ", " my-cid ", " my-sec ", "", fullURL, "")
	if err != nil {
		t.Fatalf("expected valid inputs, got %v", err)
	}
	if pid != testProjectUUID || cid != "my-cid" || csec != "my-sec" || redir != DefaultRedirectURI || code != "4/0AeanS0abc+def_123" || ref != "" {
		t.Fatalf("unexpected sanitized outputs: %q %q %q %q %q %q", pid, cid, csec, redir, code, ref)
	}
}

func TestAuthenticateAndDiscoverMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v4/token":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.FormValue("grant_type") != "authorization_code" {
				t.Fatalf("expected grant_type=authorization_code, got %q", r.FormValue("grant_type"))
			}
			if r.FormValue("code") != "4/0AdecodedCode" {
				t.Fatalf("expected decoded auth code, got %q", r.FormValue("code"))
			}
			if r.FormValue("client_id") != "cid-1.apps.googleusercontent.com" || r.FormValue("client_secret") != "csec-1" {
				t.Fatalf("unexpected client credentials: %+v", r.Form)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "ya29.access-1",
				"refresh_token": "1//refresh-1",
				"expires_in":    3599,
				"token_type":    "Bearer",
			})

		case "/v1/enterprises/" + testProjectUUID + "/devices":
			if r.Header.Get("Authorization") != "Bearer ya29.access-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + testProjectUUID + "/devices/AVPHwEuDoorbell1",
						"type": "sdm.devices.types.DOORBELL",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Front Doorbell"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"maxVideoResolution": map[string]any{"width": 1600, "height": 1200},
								"supportedProtocols": []string{"WEB_RTC"},
							},
						},
						"parentRelations": []map[string]any{{"displayName": "Front Porch"}},
					},
					{
						"name": "enterprises/" + testProjectUUID + "/devices/AVPHwEuIndoor2",
						"type": "sdm.devices.types.CAMERA",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": ""},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"maxVideoResolution": map[string]any{"width": 1920, "height": 1080},
								"supportedProtocols": []string{"RTSP"},
							},
							"sdm.devices.traits.Connectivity": map[string]any{"status": "OFFLINE"},
						},
						"parentRelations": []map[string]any{{"displayName": "Living Room"}},
					},
					{
						"name": "enterprises/" + testProjectUUID + "/devices/AVPHwEuThermostat",
						"type": "sdm.devices.types.THERMOSTAT",
						"traits": map[string]any{
							"sdm.devices.traits.Temperature": map[string]any{"ambientTemperatureCelsius": 21.5},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.OAuthTokenURL = srv.URL + "/oauth2/v4/token"
	client.SDMBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	creds := map[string]string{
		"project_id":    testProjectUUID,
		"client_id":     "cid-1.apps.googleusercontent.com",
		"client_secret": "csec-1",
		"auth_code":     "https://www.google.com/?code=4%2F0AdecodedCode&scope=sdm",
	}

	tokens, ch, err := prov.Authenticate(context.Background(), creds, "")
	if err != nil || ch != nil {
		t.Fatalf("Authenticate failed: ch=%v err=%v", ch, err)
	}
	if tokens["access_token"] != "ya29.access-1" || tokens["refresh_token"] != "1//refresh-1" {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}
	if creds["refresh_token"] != "1//refresh-1" {
		t.Fatalf("expected refresh_token saved into creds, got %+v", creds)
	}
	if _, stillHasCode := creds["auth_code"]; stillHasCode {
		t.Fatalf("expected single-use auth_code to be deleted from creds")
	}

	cams, err := prov.Discover(context.Background(), creds, tokens)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(cams) != 2 {
		t.Fatalf("expected 2 streaming cameras (filtering out thermostat), got %d", len(cams))
	}

	// Doorbell (WebRTC -> native loopback hass:// session manager)
	c0 := cams[0]
	if c0.DeviceID != "AVPHwEuDoorbell1" || c0.Name != "Front Doorbell" || c0.Model != "Nest Doorbell" || c0.Width != 1600 || c0.Height != 1200 || !c0.Online {
		t.Fatalf("unexpected doorbell metadata: %+v", c0)
	}
	if c0.Metadata["stream_backend"] != "native-nest-webrtc" {
		t.Fatalf("expected native-nest-webrtc backend, got %+v", c0.Metadata)
	}
	u0, err := url.Parse(c0.MainStreamURL)
	if err != nil {
		t.Fatal(err)
	}
	if u0.Scheme != "hass" || u0.Host != "127.0.0.1:8080" || u0.Query().Get("entity_id") != "AVPHwEuDoorbell1" || u0.Query().Get("token") != LoopbackWSAuthToken {
		t.Fatalf("unexpected native nest WebRTC stream URL: %s", c0.MainStreamURL)
	}

	// Legacy camera (RTSP, empty customName -> Room + Model fallback, offline)
	c1 := cams[1]
	if c1.Name != "Living Room Nest Camera" || c1.Online || c1.Metadata["protocol"] != "RTSP" || c1.Metadata["stream_backend"] != "go2rtc-nest" {
		t.Fatalf("unexpected second camera metadata: %+v", c1)
	}
	if !strings.Contains(c1.MainStreamURL, "protocols=RTSP") || !strings.Contains(c1.MainStreamURL, "device_id=AVPHwEuIndoor2") {
		t.Fatalf("unexpected nest RTSP stream URL: %s", c1.MainStreamURL)
	}
}

func TestDiscoverTokenRefreshOn401(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enterprises/" + testProjectUUID + "/devices":
			attempts.Add(1)
			if r.Header.Get("Authorization") == "Bearer expired-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer refreshed-tok" {
				t.Fatalf("unexpected bearer token: %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + testProjectUUID + "/devices/CAM123",
						"type": "sdm.devices.types.CAMERA",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Driveway Cam"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"supportedProtocols": []string{"WEB_RTC"},
							},
						},
					},
				},
			})

		case "/oauth2/v4/token":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != "1//perm-refresh" {
				t.Fatalf("unexpected refresh payload: %+v", r.Form)
			}
			// Omit refresh_token from response (normal Google behavior) to verify preservation.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "refreshed-tok",
				"expires_in":   3600,
				"token_type":   "Bearer",
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.OAuthTokenURL = srv.URL + "/oauth2/v4/token"
	client.SDMBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	creds := map[string]string{
		"project_id":    testProjectUUID,
		"client_id":     "cid-1",
		"client_secret": "csec-1",
		"refresh_token": "1//perm-refresh",
	}
	tokens := map[string]string{
		"access_token":  "expired-tok",
		"refresh_token": "1//perm-refresh",
	}

	cams, err := prov.Discover(context.Background(), creds, tokens)
	if err != nil {
		t.Fatalf("Discover with 401 refresh failed: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 SDM attempts (initial 401 + retry), got %d", attempts.Load())
	}
	if tokens["access_token"] != "refreshed-tok" || tokens["refresh_token"] != "1//perm-refresh" {
		t.Fatalf("expected refreshed access_token and preserved refresh_token, got %+v", tokens)
	}
	if len(cams) != 1 || cams[0].Name != "Driveway Cam" {
		t.Fatalf("unexpected cameras after refresh: %+v", cams)
	}
}

func TestProbeDeviceSuccessAndInvalidGrantHint(t *testing.T) {
	var failInvalidGrant atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v4/token":
			if failInvalidGrant.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "invalid_grant",
					"error_description": "Token has been expired or revoked.",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.fresh",
				"expires_in":   3600,
				"token_type":   "Bearer",
			})
		case "/v1/enterprises/" + testProjectUUID + "/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + testProjectUUID + "/devices/AVPHwEuDoorbell1",
						"type": "sdm.devices.types.DOORBELL",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Front Doorbell"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"maxVideoResolution": map[string]any{"width": 1600, "height": 1200},
								"supportedProtocols": []string{"WEB_RTC"},
							},
							"sdm.devices.traits.Connectivity": map[string]any{"status": "ONLINE"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.OAuthTokenURL = srv.URL + "/oauth2/v4/token"
	client.SDMBaseURL = srv.URL
	prov := NewProviderWithClient(client)

	creds := map[string]string{
		"project_id":    testProjectUUID,
		"client_id":     "cid-1",
		"client_secret": "csec-1",
		"refresh_token": "1//perm-refresh",
	}
	tokens := map[string]string{
		"access_token":  "ya29.old",
		"refresh_token": "1//perm-refresh",
	}

	res, updated := prov.ProbeDevice(context.Background(), creds, tokens, "AVPHwEuDoorbell1")
	if !updated || !res.OAuthOK || !res.SDMOK || !res.DeviceFound || !res.Online || res.MaxResolution != "1600x1200" {
		t.Fatalf("unexpected healthy probe result (updated=%v): %+v", updated, res)
	}

	failInvalidGrant.Store(true)
	resErr, updatedErr := prov.ProbeDevice(context.Background(), creds, tokens, "AVPHwEuDoorbell1")
	if updatedErr || resErr.OAuthOK || !strings.Contains(resErr.OAuthError, "invalid_grant") || !strings.Contains(resErr.OAuthError, "In production") || !strings.Contains(resErr.OAuthHint, "Testing") {
		t.Fatalf("expected invalid_grant OAuthHint, got updated=%v res=%+v", updatedErr, resErr)
	}
}

func TestSDMWebRTCCommandsAndOmittedResolution(t *testing.T) {
	var seenCommands []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enterprises/" + testProjectUUID + "/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": []map[string]any{
					{
						"name": "enterprises/" + testProjectUUID + "/devices/DB_NO_RES",
						"type": "sdm.devices.types.DOORBELL",
						"traits": map[string]any{
							"sdm.devices.traits.Info": map[string]any{"customName": "Wired Doorbell"},
							"sdm.devices.traits.CameraLiveStream": map[string]any{
								"supportedProtocols": []string{"WEB_RTC"},
							},
						},
					},
				},
			})
		case "/v1/enterprises/" + testProjectUUID + "/devices/DB_NO_RES:executeCommand":
			var body struct {
				Command string         `json:"command"`
				Params  map[string]any `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			seenCommands = append(seenCommands, body.Command)
			if r.Header.Get("Authorization") == "Bearer expired" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			switch body.Command {
			case "sdm.devices.commands.CameraLiveStream.GenerateWebRtcStream":
				if body.Params["offerSdp"] != "v=0\r\noffer" {
					t.Fatalf("unexpected offerSdp: %v", body.Params["offerSdp"])
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]any{
						"answerSdp":      "v=0\r\nanswer",
						"mediaSessionId": "sess-1",
						"expiresAt":      "2030-01-01T00:05:00Z",
					},
				})
			case "sdm.devices.commands.CameraLiveStream.ExtendWebRtcStream":
				if body.Params["mediaSessionId"] != "sess-1" {
					t.Fatalf("unexpected mediaSessionId: %v", body.Params["mediaSessionId"])
				}
				// Omit mediaSessionId to verify fallback preserves sess-1.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]any{
						"expiresAt": "2030-01-01T00:10:00Z",
					},
				})
			case "sdm.devices.commands.CameraLiveStream.StopWebRtcStream":
				if body.Params["mediaSessionId"] != "sess-1" {
					t.Fatalf("unexpected stop mediaSessionId: %v", body.Params["mediaSessionId"])
				}
				_ = json.NewEncoder(w).Encode(map[string]any{})
			default:
				t.Fatalf("unexpected command: %s", body.Command)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient()
	client.SDMBaseURL = srv.URL

	devs, err := client.ListCameras(context.Background(), "tok", testProjectUUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].Width != 0 || devs[0].Height != 0 || devs[0].HasExplicitResolution {
		t.Fatalf("expected omitted maxVideoResolution to keep Width=0 Height=0, got %+v", devs)
	}

	if _, err := client.GenerateWebRTCStream(context.Background(), "expired", testProjectUUID, "DB_NO_RES", "v=0\r\noffer"); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired on 401, got %v", err)
	}

	gen, err := client.GenerateWebRTCStream(context.Background(), "tok", testProjectUUID, "DB_NO_RES", "v=0\r\noffer")
	if err != nil {
		t.Fatal(err)
	}
	if gen.AnswerSDP != "v=0\r\nanswer" || gen.MediaSessionID != "sess-1" || gen.ExpiresAt.Year() != 2030 {
		t.Fatalf("unexpected GenerateWebRTCStream result: %+v", gen)
	}

	ext, err := client.ExtendWebRTCStream(context.Background(), "tok", testProjectUUID, "DB_NO_RES", gen.MediaSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if ext.MediaSessionID != "sess-1" || ext.ExpiresAt.Minute() != 10 {
		t.Fatalf("unexpected ExtendWebRTCStream result: %+v", ext)
	}

	if err := client.StopWebRTCStream(context.Background(), "tok", testProjectUUID, "DB_NO_RES", ext.MediaSessionID); err != nil {
		t.Fatal(err)
	}
	if len(seenCommands) != 4 {
		t.Fatalf("expected 4 commands executed, got %v", seenCommands)
	}
	_ = time.Second
}

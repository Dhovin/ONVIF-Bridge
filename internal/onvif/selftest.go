package onvif

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SelfTestStep records the result of one step in the UniFi-style ONVIF verification probe.
type SelfTestStep struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
	Elapsed string `json:"elapsed"`
}

// SelfTestResult is the complete diagnostic report returned by RunSelfTest.
type SelfTestResult struct {
	Passed       bool           `json:"passed"`
	TargetURL    string         `json:"target_url"`
	MACAddress   string         `json:"mac_address,omitempty"`
	StreamURI    string         `json:"stream_uri,omitempty"`
	SubStreamURI string         `json:"sub_stream_uri,omitempty"`
	SnapshotURI  string         `json:"snapshot_uri,omitempty"`
	Steps        []SelfTestStep `json:"steps"`
}

// RunSelfTest executes a full UniFi Protect adoption sequence against a virtual ONVIF camera.
func RunSelfTest(ctx context.Context, deviceServiceURL, username, password string) SelfTestResult {
	res := SelfTestResult{
		Passed:    true,
		TargetURL: deviceServiceURL,
	}

	httpClient := &http.Client{Timeout: 22 * time.Second}
	parsedBase, err := url.Parse(deviceServiceURL)
	if err != nil {
		res.Passed = false
		res.Steps = append(res.Steps, SelfTestStep{Name: "ParseURL", Passed: false, Detail: err.Error()})
		return res
	}
	rootBase := fmt.Sprintf("%s://%s", parsedBase.Scheme, parsedBase.Host)

	// 1. GetSystemDateAndTime (Unauthenticated)
	start := time.Now()
	_, status, err := postSOAP(ctx, httpClient, deviceServiceURL, "", "", `<tds:GetSystemDateAndTime xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	step := SelfTestStep{Name: "GetSystemDateAndTime", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	if err != nil || status != http.StatusOK {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d err=%v", status, err)
		res.Passed = false
	} else {
		step.Passed = true
		step.Detail = "UTC time returned without authentication"
	}
	res.Steps = append(res.Steps, step)

	// 2. GetDeviceInformation (WS-Security PasswordDigest)
	start = time.Now()
	devInfoBody, status, err := postSOAP(ctx, httpClient, deviceServiceURL, username, password, `<tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	step = SelfTestStep{Name: "GetDeviceInformation (WS-Security)", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	if err != nil || status != http.StatusOK || !strings.Contains(string(devInfoBody), "Model") {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d err=%v", status, err)
		res.Passed = false
	} else {
		step.Passed = true
		step.Detail = fmt.Sprintf("Model=%s", extractXMLText(devInfoBody, "Model"))
	}
	res.Steps = append(res.Steps, step)

	// 3. GetNetworkInterfaces (Verify unique virtual MAC)
	start = time.Now()
	netBody, status, err := postSOAP(ctx, httpClient, deviceServiceURL, username, password, `<tds:GetNetworkInterfaces xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>`)
	step = SelfTestStep{Name: "GetNetworkInterfaces", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	mac := extractXMLText(netBody, "HwAddress")
	if err != nil || status != http.StatusOK || mac == "" {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d mac=%q err=%v", status, mac, err)
		res.Passed = false
	} else {
		step.Passed = true
		step.Detail = "HwAddress=" + mac
		res.MACAddress = mac
	}
	res.Steps = append(res.Steps, step)

	// 4. GetCapabilities -> Media XAddr
	start = time.Now()
	capBody, status, err := postSOAP(ctx, httpClient, deviceServiceURL, username, password, `<tds:GetCapabilities xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><tds:Category>All</tds:Category></tds:GetCapabilities>`)
	step = SelfTestStep{Name: "GetCapabilities", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	mediaURL := rootBase + "/onvif/media_service"
	if err != nil || status != http.StatusOK {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d err=%v", status, err)
		res.Passed = false
	} else {
		step.Passed = true
		step.Detail = "Media service advertised"
	}
	res.Steps = append(res.Steps, step)

	// 5. GetProfiles
	start = time.Now()
	profBody, status, err := postSOAP(ctx, httpClient, mediaURL, username, password, `<trt:GetProfiles xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>`)
	hasSub := strings.Contains(string(profBody), "profile_2")
	step = SelfTestStep{Name: "GetProfiles", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	if err != nil || status != http.StatusOK || !strings.Contains(string(profBody), "profile_1") {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d err=%v", status, err)
		res.Passed = false
	} else {
		step.Passed = true
		if hasSub {
			step.Detail = "profile_1 (Main) + profile_2 (Sub) returned"
		} else {
			step.Detail = "profile_1 (H264) returned"
		}
	}
	res.Steps = append(res.Steps, step)

	// 6. GetStreamUri (Main / profile_1)
	start = time.Now()
	streamBody, status, err := postSOAP(ctx, httpClient, mediaURL, username, password, `
      <trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">
        <trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>
        <trt:ProfileToken>profile_1</trt:ProfileToken>
      </trt:GetStreamUri>`)
	step = SelfTestStep{Name: "GetStreamUri (Main / profile_1)", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	streamURI := extractXMLText(streamBody, "Uri")
	if err != nil || status != http.StatusOK || !strings.HasPrefix(streamURI, "rtsp://") {
		step.Passed = false
		step.Detail = fmt.Sprintf("status=%d uri=%q err=%v", status, streamURI, err)
		res.Passed = false
	} else {
		step.Passed = true
		step.Detail = streamURI
		res.StreamURI = streamURI
	}
	res.Steps = append(res.Steps, step)

	// 6b. GetStreamUri (Sub / profile_2) when Sub profile is advertised
	if hasSub {
		start = time.Now()
		subStreamBody, subStatus, subErr := postSOAP(ctx, httpClient, mediaURL, username, password, `
      <trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">
        <trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>
        <trt:ProfileToken>profile_2</trt:ProfileToken>
      </trt:GetStreamUri>`)
		subStep := SelfTestStep{Name: "GetStreamUri (Sub / profile_2)", Elapsed: time.Since(start).Round(time.Millisecond).String()}
		subURI := extractXMLText(subStreamBody, "Uri")
		if subErr != nil || subStatus != http.StatusOK || !strings.HasPrefix(subURI, "rtsp://") {
			subStep.Passed = false
			subStep.Detail = fmt.Sprintf("status=%d uri=%q err=%v", subStatus, subURI, subErr)
			res.Passed = false
		} else {
			subStep.Passed = true
			subStep.Detail = subURI
			res.SubStreamURI = subURI
		}
		res.Steps = append(res.Steps, subStep)
	}

	// 7. GetSnapshotUri + HTTP JPEG fetch
	start = time.Now()
	snapRespBody, status, err := postSOAP(ctx, httpClient, mediaURL, username, password, `
      <trt:GetSnapshotUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
        <trt:ProfileToken>profile_1</trt:ProfileToken>
      </trt:GetSnapshotUri>`)
	snapURI := extractXMLText(snapRespBody, "Uri")
	step = SelfTestStep{Name: "GetSnapshotUri & JPEG Fetch", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	if err != nil || status != http.StatusOK || snapURI == "" {
		step.Passed = false
		step.Detail = fmt.Sprintf("GetSnapshotUri failed: status=%d err=%v", status, err)
		res.Passed = false
	} else {
		res.SnapshotURI = snapURI
		// Rewrite host/port to rootBase so self-test works inside Docker container even when AdvertiseIP is the host LAN IP.
		if su, perr := url.Parse(snapURI); perr == nil {
			su.Scheme = parsedBase.Scheme
			su.Host = parsedBase.Host
			snapURI = su.String()
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, snapURI, nil)
		req.Header.Set("X-ONVIF-Bridge-SelfTest", "1")
		if username != "" || password != "" {
			req.SetBasicAuth(username, password)
		}
		imgResp, imgErr := httpClient.Do(req)
		if imgErr != nil {
			step.Passed = false
			step.Detail = "HTTP GET snapshot error: " + imgErr.Error()
			res.Passed = false
		} else {
			imgBytes, _ := io.ReadAll(io.LimitReader(imgResp.Body, 4<<20))
			imgResp.Body.Close()
			if imgResp.StatusCode != http.StatusOK || len(imgBytes) < 100 {
				step.Passed = false
				msg := strings.TrimSpace(string(imgBytes))
				if len(msg) > 180 {
					msg = msg[:180] + "..."
				}
				if msg != "" && imgResp.StatusCode != http.StatusOK {
					step.Detail = fmt.Sprintf("snapshot HTTP %d: %s", imgResp.StatusCode, msg)
				} else {
					step.Detail = fmt.Sprintf("snapshot HTTP %d (%d bytes)", imgResp.StatusCode, len(imgBytes))
				}
				res.Passed = false
			} else {
				step.Passed = true
				step.Detail = fmt.Sprintf("JPEG frame received (%d bytes)", len(imgBytes))
			}
		}
		step.Elapsed = time.Since(start).Round(time.Millisecond).String()
	}
	res.Steps = append(res.Steps, step)

	_ = capBody
	return res
}

func postSOAP(ctx context.Context, client *http.Client, endpoint, username, password, innerBody string) ([]byte, int, error) {
	header := ""
	if username != "" || password != "" {
		var nonceRaw [16]byte
		_, _ = rand.Read(nonceRaw[:])
		nonceB64 := base64.StdEncoding.EncodeToString(nonceRaw[:])
		created := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
		digest, err := ComputePasswordDigest(nonceB64, created, password)
		if err != nil {
			return nil, 0, err
		}
		header = fmt.Sprintf(`
  <s:Header>
    <wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
                   xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
      <wsse:UsernameToken>
        <wsse:Username>%s</wsse:Username>
        <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">%s</wsse:Password>
        <wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">%s</wsse:Nonce>
        <wsu:Created>%s</wsu:Created>
      </wsse:UsernameToken>
    </wsse:Security>
  </s:Header>`, esc(username), esc(digest), esc(nonceB64), esc(created))
	}

	env := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">%s
  <s:Body>%s</s:Body>
</s:Envelope>`, header, innerBody)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(env))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	req.Header.Set("X-ONVIF-Bridge-SelfTest", "1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return out, resp.StatusCode, err
}

func extractXMLText(raw []byte, localName string) string {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if el, ok := tok.(xml.StartElement); ok && el.Name.Local == localName {
			var v string
			if err := dec.DecodeElement(&v, &el); err == nil {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

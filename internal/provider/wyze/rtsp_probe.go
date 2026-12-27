package wyze

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RTSPProbeResult reports stage-by-stage results from a direct RTSP/RTSPS handshake and RTP probe.
type RTSPProbeResult struct {
	Stage            string   `json:"stage"`
	TCPConnected     bool     `json:"tcp_connected"`
	TLSHandshakeOK   bool     `json:"tls_handshake_ok,omitempty"`
	TLSServerSubject string   `json:"tls_server_subject,omitempty"`
	StatusCode       int      `json:"status_code,omitempty"`
	StatusLine       string   `json:"status_line,omitempty"`
	Medias           []string `json:"medias,omitempty"`
	FirstRTPBytes    int      `json:"first_rtp_bytes,omitempty"`
}

type rtspAuthState struct {
	user   string
	pass   string
	scheme string // "", "Basic", "Digest"
	realm  string
	nonce  string
	qop    string
	opaque string
	nc     uint32
}

func (a *rtspAuthState) updateFromChallenge(header string) bool {
	h := strings.TrimSpace(header)
	if len(h) < 5 {
		return false
	}
	if strings.HasPrefix(strings.ToLower(h), "basic ") {
		a.scheme = "Basic"
		a.realm = parseQuotedParam(h, "realm")
		return true
	}
	if strings.HasPrefix(strings.ToLower(h), "digest ") {
		a.scheme = "Digest"
		a.realm = parseQuotedParam(h, "realm")
		a.nonce = parseQuotedParam(h, "nonce")
		a.qop = parseQuotedParam(h, "qop")
		a.opaque = parseQuotedParam(h, "opaque")
		a.nc = 0
		return a.realm != "" && a.nonce != ""
	}
	return false
}

func (a *rtspAuthState) headerFor(method, uri string) string {
	if a.user == "" && a.pass == "" {
		return ""
	}
	switch a.scheme {
	case "Basic":
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.user+":"+a.pass))
	case "Digest":
		ha1 := md5Hex(a.user + ":" + a.realm + ":" + a.pass)
		ha2 := md5Hex(method + ":" + uri)
		var resp string
		parts := []string{
			fmt.Sprintf(`username="%s"`, a.user),
			fmt.Sprintf(`realm="%s"`, a.realm),
			fmt.Sprintf(`nonce="%s"`, a.nonce),
			fmt.Sprintf(`uri="%s"`, uri),
		}
		if a.qop != "" && strings.Contains(strings.ToLower(a.qop), "auth") {
			a.nc++
			ncStr := fmt.Sprintf("%08x", a.nc)
			var rb [4]byte
			_, _ = rand.Read(rb[:])
			cnonce := hex.EncodeToString(rb[:])
			resp = md5Hex(ha1 + ":" + a.nonce + ":" + ncStr + ":" + cnonce + ":auth:" + ha2)
			parts = append(parts, `qop=auth`, "nc="+ncStr, fmt.Sprintf(`cnonce="%s"`, cnonce))
		} else {
			resp = md5Hex(ha1 + ":" + a.nonce + ":" + ha2)
		}
		parts = append(parts, fmt.Sprintf(`response="%s"`, resp))
		if a.opaque != "" {
			parts = append(parts, fmt.Sprintf(`opaque="%s"`, a.opaque))
		}
		return "Digest " + strings.Join(parts, ", ")
	default:
		return ""
	}
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func parseQuotedParam(hdr, key string) string {
	lowerHdr := strings.ToLower(hdr)
	target := strings.ToLower(key) + "="
	idx := strings.Index(lowerHdr, target)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(hdr[idx+len(target):])
	if len(rest) == 0 {
		return ""
	}
	if rest[0] == '"' {
		rest = rest[1:]
		if end := strings.IndexByte(rest, '"'); end >= 0 {
			return rest[:end]
		}
		return rest
	}
	for i, ch := range rest {
		if ch == ',' || ch == ' ' || ch == '\t' || ch == ';' {
			return rest[:i]
		}
	}
	return rest
}

type rtspResponse struct {
	statusCode int
	statusLine string
	header     textproto.MIMEHeader
	body       []byte
}

func readRTSPResponse(br *bufio.Reader, skipInterleaved bool) (*rtspResponse, error) {
	for {
		if skipInterleaved {
			b, err := br.Peek(1)
			if err != nil {
				return nil, err
			}
			if b[0] == '$' {
				var hdr [4]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return nil, err
				}
				pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
				if pktLen > 0 {
					if _, err := io.CopyN(io.Discard, br, int64(pktLen)); err != nil {
						return nil, err
					}
				}
				continue
			}
		}

		tp := textproto.NewReader(br)
		statusLine, err := tp.ReadLine()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(statusLine) == "" {
			continue
		}
		parts := strings.SplitN(statusLine, " ", 3)
		if len(parts) < 2 {
			return nil, fmt.Errorf("malformed RTSP response: %q", statusLine)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid RTSP status code in %q", statusLine)
		}
		hdr, err := tp.ReadMIMEHeader()
		if err != nil {
			return nil, err
		}
		var body []byte
		if clStr := strings.TrimSpace(hdr.Get("Content-Length")); clStr != "" {
			cl, cerr := strconv.Atoi(clStr)
			if cerr == nil && cl > 0 {
				if cl > 1<<20 {
					return nil, fmt.Errorf("RTSP response body too large: %d", cl)
				}
				body = make([]byte, cl)
				if _, err := io.ReadFull(br, body); err != nil {
					return nil, err
				}
			}
		}
		return &rtspResponse{
			statusCode: code,
			statusLine: statusLine,
			header:     hdr,
			body:       body,
		}, nil
	}
}

func parseSDPMediasAndVideoControl(sdp string) (medias []string, videoControl string) {
	var curKind string
	var curControl string
	var curCodecs []string
	var curPTMap = map[string]string{}

	flush := func() {
		if curKind == "" {
			return
		}
		if len(curCodecs) > 0 {
			medias = append(medias, fmt.Sprintf("%s, recvonly, %s", curKind, strings.Join(curCodecs, ", ")))
		}
		if curKind == "video" && videoControl == "" && curControl != "" && curControl != "*" {
			videoControl = curControl
		}
		curKind = ""
		curControl = ""
		curCodecs = nil
		curPTMap = map[string]string{}
	}

	for _, rawLine := range strings.Split(sdp, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "m=") {
			flush()
			fields := strings.Fields(line[2:])
			if len(fields) >= 1 {
				curKind = strings.ToLower(fields[0])
			}
			continue
		}
		if curKind == "" {
			continue
		}
		if strings.HasPrefix(line, "a=control:") {
			curControl = strings.TrimSpace(strings.TrimPrefix(line, "a=control:"))
		} else if strings.HasPrefix(line, "a=rtpmap:") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "a=rtpmap:"))
			pt, enc, ok := strings.Cut(rest, " ")
			if ok {
				enc = strings.TrimSpace(enc)
				curPTMap[pt] = enc
				// Normalize "H264/90000" -> "H264" to match go2rtc medias format.
				if strings.HasPrefix(strings.ToUpper(enc), "H264/") {
					curCodecs = append(curCodecs, "H264")
				} else if strings.HasPrefix(strings.ToUpper(enc), "H265/") || strings.HasPrefix(strings.ToUpper(enc), "HEVC/") {
					curCodecs = append(curCodecs, "H265")
				} else {
					curCodecs = append(curCodecs, enc)
				}
			}
		}
	}
	flush()
	return medias, videoControl
}

func resolveTrackURI(baseURI, control, scheme string) string {
	ctrl := strings.TrimSpace(control)
	if ctrl == "" || ctrl == "*" {
		return baseURI
	}
	if strings.Contains(ctrl, "://") {
		if u, err := url.Parse(ctrl); err == nil {
			if scheme == "rtsps" && strings.EqualFold(u.Scheme, "rtsp") {
				u.Scheme = "rtsps"
			}
			return u.String()
		}
		return ctrl
	}
	if strings.HasPrefix(ctrl, "/") {
		if u, err := url.Parse(baseURI); err == nil {
			u.Path = ctrl
			u.RawQuery = ""
			return u.String()
		}
	}
	return strings.TrimRight(baseURI, "/") + "/" + ctrl
}

// ProbeLocalRTSP performs a direct RTSP/RTSPS handshake (TCP -> TLS -> OPTIONS ->
// DESCRIBE -> Digest/Basic Auth -> SETUP -> PLAY -> first interleaved RTP packet -> TEARDOWN)
// without sending ONVIF backchannel Require headers.
func ProbeLocalRTSP(ctx context.Context, cfg LocalRTSPConfig, host string) (*RTSPProbeResult, error) {
	res := &RTSPProbeResult{Stage: "tcp"}
	norm, err := NormalizeLocalRTSPConfig(cfg)
	if err != nil {
		return res, err
	}
	targetHost := norm.HostOverride
	if targetHost == "" {
		targetHost = strings.TrimSpace(host)
	}
	if targetHost == "" {
		return res, errors.New("camera LAN IP is unknown")
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(norm.Port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return res, fmt.Errorf("TCP connect to %s failed: %w", addr, err)
	}
	defer rawConn.Close()
	res.TCPConnected = true

	var conn net.Conn = rawConn
	if norm.Scheme == "rtsps" {
		res.Stage = "tls"
		tlsConn := tls.Client(rawConn, &tls.Config{
			InsecureSkipVerify: true, // Wyze RTSPS uses a self-signed certificate
			ServerName:         targetHost,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return res, fmt.Errorf("TLS handshake with %s failed: %w", addr, err)
		}
		res.TLSHandshakeOK = true
		if st := tlsConn.ConnectionState(); len(st.PeerCertificates) > 0 {
			res.TLSServerSubject = st.PeerCertificates[0].Subject.String()
		}
		conn = tlsConn
	}

	setDeadline := func(maxWait time.Duration) {
		dl := time.Now().Add(maxWait)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = conn.SetDeadline(dl)
	}

	br := bufio.NewReaderSize(conn, 16*1024)
	auth := &rtspAuthState{user: norm.Username, pass: norm.Password}
	cseq := 0
	sessionID := ""
	baseURI := fmt.Sprintf("%s://%s%s", norm.Scheme, addr, norm.Path)

	doReq := func(method, reqURI string, extra [][2]string, skipInterleaved bool) (*rtspResponse, error) {
		for attempt := 0; attempt < 2; attempt++ {
			cseq++
			var sb strings.Builder
			fmt.Fprintf(&sb, "%s %s RTSP/1.0\r\n", method, reqURI)
			fmt.Fprintf(&sb, "CSeq: %d\r\n", cseq)
			sb.WriteString("User-Agent: Lavf60.16.100\r\n")
			if authHdr := auth.headerFor(method, reqURI); authHdr != "" {
				fmt.Fprintf(&sb, "Authorization: %s\r\n", authHdr)
			}
			if sessionID != "" {
				fmt.Fprintf(&sb, "Session: %s\r\n", sessionID)
			}
			for _, kv := range extra {
				fmt.Fprintf(&sb, "%s: %s\r\n", kv[0], kv[1])
			}
			sb.WriteString("\r\n")

			setDeadline(4 * time.Second)
			if _, err := io.WriteString(conn, sb.String()); err != nil {
				return nil, err
			}
			resp, err := readRTSPResponse(br, skipInterleaved)
			if err != nil {
				return nil, err
			}
			res.StatusCode = resp.statusCode
			res.StatusLine = resp.statusLine

			if resp.statusCode == 401 && attempt == 0 {
				if auth.updateFromChallenge(resp.header.Get("WWW-Authenticate")) && (auth.user != "" || auth.pass != "") {
					continue
				}
			}
			return resp, nil
		}
		return nil, errors.New("RTSP authentication retry exhausted")
	}

	// 1. OPTIONS
	res.Stage = "options"
	optResp, err := doReq("OPTIONS", baseURI, nil, false)
	if err != nil {
		return res, fmt.Errorf("RTSP OPTIONS failed: %w", err)
	}
	if optResp.statusCode == 401 {
		res.Stage = "auth"
		return res, fmt.Errorf("RTSP OPTIONS rejected (401 Unauthorized)")
	}

	// 2. DESCRIBE (no ONVIF backchannel Require header)
	res.Stage = "describe"
	descResp, err := doReq("DESCRIBE", baseURI, [][2]string{{"Accept", "application/sdp"}}, false)
	if err != nil {
		return res, fmt.Errorf("RTSP DESCRIBE failed: %w", err)
	}
	if descResp.statusCode == 401 {
		res.Stage = "auth"
		return res, fmt.Errorf("RTSP DESCRIBE returned %s", descResp.statusLine)
	}
	if descResp.statusCode != 200 {
		return res, fmt.Errorf("RTSP DESCRIBE returned %s", descResp.statusLine)
	}

	if cb := strings.TrimSpace(descResp.header.Get("Content-Base")); cb != "" {
		if u, uerr := url.Parse(cb); uerr == nil {
			if norm.Scheme == "rtsps" && strings.EqualFold(u.Scheme, "rtsp") {
				u.Scheme = "rtsps"
			}
			baseURI = u.String()
		}
	}

	medias, videoControl := parseSDPMediasAndVideoControl(string(descResp.body))
	res.Medias = medias

	// 3. SETUP video track over TCP interleaved 0-1
	res.Stage = "setup"
	trackURI := resolveTrackURI(baseURI, videoControl, norm.Scheme)
	setupResp, err := doReq("SETUP", trackURI, [][2]string{{"Transport", "RTP/AVP/TCP;unicast;interleaved=0-1"}}, false)
	if err != nil {
		return res, fmt.Errorf("RTSP SETUP failed: %w", err)
	}
	if setupResp.statusCode == 401 {
		res.Stage = "auth"
		return res, fmt.Errorf("RTSP SETUP returned %s", setupResp.statusLine)
	}
	if setupResp.statusCode != 200 {
		return res, fmt.Errorf("RTSP SETUP returned %s", setupResp.statusLine)
	}
	if sessHdr := strings.TrimSpace(setupResp.header.Get("Session")); sessHdr != "" {
		sessionID, _, _ = strings.Cut(sessHdr, ";")
		sessionID = strings.TrimSpace(sessionID)
	}

	// 4. PLAY
	res.Stage = "play"
	playResp, err := doReq("PLAY", baseURI, [][2]string{{"Range", "npt=0.000-"}}, true)
	if err != nil {
		return res, fmt.Errorf("RTSP PLAY failed: %w", err)
	}
	if playResp.statusCode != 200 {
		return res, fmt.Errorf("RTSP PLAY returned %s", playResp.statusLine)
	}

	// 5. Read first interleaved RTP packet ($ + channel + 2-byte length + payload)
	res.Stage = "rtp"
	setDeadline(4 * time.Second)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return res, fmt.Errorf("no RTP data received after PLAY: %w", err)
		}
		if b != '$' {
			continue
		}
		var rtpHdr [3]byte
		if _, err := io.ReadFull(br, rtpHdr[:]); err != nil {
			return res, fmt.Errorf("truncated RTP header after PLAY: %w", err)
		}
		pktLen := int(binary.BigEndian.Uint16(rtpHdr[1:3]))
		if pktLen > 0 {
			if _, err := io.CopyN(io.Discard, br, int64(pktLen)); err != nil {
				return res, fmt.Errorf("truncated RTP payload after PLAY: %w", err)
			}
			res.FirstRTPBytes = pktLen
			break
		}
	}

	// Best-effort TEARDOWN to release the camera's session slot promptly.
	if sessionID != "" {
		_, _ = doReq("TEARDOWN", baseURI, nil, true)
	}
	res.Stage = "ok"
	return res, nil
}

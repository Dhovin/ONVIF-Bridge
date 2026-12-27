package wyze

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "RTSP Server", Organization: []string{"Wyze Labs"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
}

func startMockWyzeRTSPSServer(t *testing.T, wantUser, wantPass, wantPath string) (int, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	const realm = "Wyze_Cam"
	const nonce = "mocknonce123"
	sdp := strings.Join([]string{
		"v=0",
		"o=- 0 0 IN IP4 127.0.0.1",
		"s=Wyze",
		"t=0 0",
		"m=video 0 RTP/AVP 96",
		"a=rtpmap:96 H264/90000",
		"a=control:track0",
		"m=audio 0 RTP/AVP 8",
		"a=rtpmap:8 PCMA/8000",
		"a=control:track1",
		"",
	}, "\r\n")

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					tp := textproto.NewReader(br)
					line, err := tp.ReadLine()
					if err != nil {
						return
					}
					if strings.TrimSpace(line) == "" {
						continue
					}
					hdr, err := tp.ReadMIMEHeader()
					if err != nil {
						return
					}
					// Reject any ONVIF backchannel Require header just like Wyze firmware.
					if strings.Contains(strings.ToLower(hdr.Get("Require")), "backchannel") {
						_, _ = io.WriteString(c, "RTSP/1.0 551 Option not supported\r\nCSeq: "+hdr.Get("CSeq")+"\r\n\r\n")
						return
					}
					parts := strings.SplitN(line, " ", 3)
					if len(parts) < 2 {
						return
					}
					method, reqURI := parts[0], parts[1]
					cseq := hdr.Get("CSeq")

					checkDigest := func() bool {
						auth := hdr.Get("Authorization")
						if !strings.HasPrefix(auth, "Digest ") {
							return false
						}
						ha1 := md5Hex(wantUser + ":" + realm + ":" + wantPass)
						ha2 := md5Hex(method + ":" + reqURI)
						wantResp := md5Hex(ha1 + ":" + nonce + ":" + ha2)
						return parseQuotedParam(auth, "response") == wantResp && parseQuotedParam(auth, "username") == wantUser
					}

					switch method {
					case "OPTIONS":
						_, _ = fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nPublic: DESCRIBE, SETUP, TEARDOWN, PLAY\r\n\r\n", cseq)
					case "DESCRIBE":
						if !checkDigest() {
							_, _ = fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Digest realm=%q, nonce=%q, algorithm=\"MD5\"\r\n\r\n", cseq, realm, nonce)
							continue
						}
						if !strings.HasSuffix(reqURI, wantPath) {
							_, _ = fmt.Fprintf(c, "RTSP/1.0 404 Not Found\r\nCSeq: %s\r\n\r\n", cseq)
							continue
						}
						_, _ = fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", cseq, len(sdp), sdp)
					case "SETUP":
						if !checkDigest() {
							_, _ = fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Digest realm=%q, nonce=%q, algorithm=\"MD5\"\r\n\r\n", cseq, realm, nonce)
							continue
						}
						_, _ = fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nSession: SESS42;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n", cseq)
					case "PLAY":
						if !checkDigest() {
							_, _ = fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Digest realm=%q, nonce=%q, algorithm=\"MD5\"\r\n\r\n", cseq, realm, nonce)
							continue
						}
						_, _ = fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nSession: SESS42\r\n\r\n", cseq)
						// Emit one fake interleaved RTP packet on channel 0.
						payload := []byte{0x80, 0x60, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0x65, 0x88}
						var hdr4 [4]byte
						hdr4[0] = '$'
						hdr4[1] = 0
						binary.BigEndian.PutUint16(hdr4[2:4], uint16(len(payload)))
						_, _ = c.Write(append(hdr4[:], payload...))
					case "TEARDOWN":
						_, _ = fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq)
						return
					default:
						return
					}
				}
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, func() {
		_ = ln.Close()
		<-done
	}
}

func TestProbeLocalRTSP_TLS13DigestAndRTP(t *testing.T) {
	port, stop := startMockWyzeRTSPSServer(t, "dhovin", "secret123", "/stream0")
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Success path
	res, err := ProbeLocalRTSP(ctx, LocalRTSPConfig{
		Scheme:   "rtsps",
		Port:     port,
		Path:     "/stream0",
		Username: "dhovin",
		Password: "secret123",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("expected ProbeLocalRTSP success, got err=%v res=%+v", err, res)
	}
	if res.Stage != "ok" || !res.TCPConnected || !res.TLSHandshakeOK || res.FirstRTPBytes != 14 {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	if !strings.Contains(res.TLSServerSubject, "RTSP Server") {
		t.Fatalf("expected peer cert subject, got %q", res.TLSServerSubject)
	}
	if len(res.Medias) != 2 || !strings.Contains(res.Medias[0], "H264") || !strings.Contains(res.Medias[1], "PCMA/8000") {
		t.Fatalf("unexpected parsed SDP medias: %+v", res.Medias)
	}

	// 2. Wrong password -> Stage == "auth", 401
	badAuthRes, badAuthErr := ProbeLocalRTSP(ctx, LocalRTSPConfig{
		Scheme:   "rtsps",
		Port:     port,
		Path:     "/stream0",
		Username: "dhovin",
		Password: "wrongpassword",
	}, "127.0.0.1")
	if badAuthErr == nil || badAuthRes.Stage != "auth" || badAuthRes.StatusCode != 401 {
		t.Fatalf("expected Stage=auth 401, got err=%v res=%+v", badAuthErr, badAuthRes)
	}

	// 3. Wrong path -> Stage == "describe", 404
	badPathRes, badPathErr := ProbeLocalRTSP(ctx, LocalRTSPConfig{
		Scheme:   "rtsps",
		Port:     port,
		Path:     "/wrong",
		Username: "dhovin",
		Password: "secret123",
	}, "127.0.0.1")
	if badPathErr == nil || badPathRes.Stage != "describe" || badPathRes.StatusCode != 404 {
		t.Fatalf("expected Stage=describe 404, got err=%v res=%+v", badPathErr, badPathRes)
	}
}

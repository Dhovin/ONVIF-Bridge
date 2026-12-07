package onvif

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const MaxClockSkew = 5 * time.Minute

// PreAuthActions are ONVIF operations allowed without WS-Security authentication
// so clients can sync time and discover service endpoints before authenticating.
var PreAuthActions = map[string]bool{
	"GetSystemDateAndTime": true,
	"GetCapabilities":      true,
	"GetServices":          true,
	"GetWsdlUrl":           true,
}

type wsseCredentials struct {
	Username     string
	Password     string
	PasswordType string
	Nonce        string
	Created      string
}

// ExtractWSSE scans a SOAP envelope for a UsernameToken regardless of namespace prefix.
func ExtractWSSE(soapBody []byte) (*wsseCredentials, bool) {
	dec := xml.NewDecoder(bytes.NewReader(soapBody))
	inSecurity := false
	inToken := false
	var creds wsseCredentials

	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, false
		}
		switch el := tok.(type) {
		case xml.StartElement:
			local := el.Name.Local
			if local == "Security" {
				inSecurity = true
			} else if inSecurity && local == "UsernameToken" {
				inToken = true
			} else if inToken {
				switch local {
				case "Username":
					var v string
					if err := dec.DecodeElement(&v, &el); err == nil {
						creds.Username = strings.TrimSpace(v)
					}
				case "Password":
					for _, attr := range el.Attr {
						if attr.Name.Local == "Type" {
							creds.PasswordType = strings.TrimSpace(attr.Value)
						}
					}
					var v string
					if err := dec.DecodeElement(&v, &el); err == nil {
						creds.Password = strings.TrimSpace(v)
					}
				case "Nonce":
					var v string
					if err := dec.DecodeElement(&v, &el); err == nil {
						creds.Nonce = strings.TrimSpace(v)
					}
				case "Created":
					var v string
					if err := dec.DecodeElement(&v, &el); err == nil {
						creds.Created = strings.TrimSpace(v)
					}
				}
			}
		case xml.EndElement:
			switch el.Name.Local {
			case "UsernameToken":
				if inToken && creds.Username != "" {
					return &creds, true
				}
				inToken = false
			case "Security":
				inSecurity = false
			}
		}
	}
	return nil, false
}

// ComputePasswordDigest calculates Base64(SHA1(Base64Decode(nonceB64) + created + password)).
func ComputePasswordDigest(nonceB64, created, password string) (string, error) {
	nonceBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(nonceB64))
	if err != nil {
		return "", err
	}
	h := sha1.New()
	h.Write(nonceBytes)
	h.Write([]byte(strings.TrimSpace(created)))
	h.Write([]byte(password))
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// ValidateSOAPAuth validates WS-Security or HTTP Basic credentials for a SOAP action.
func ValidateSOAPAuth(r *http.Request, body []byte, action, expectedUser, expectedPass string, now time.Time) bool {
	if expectedUser == "" && expectedPass == "" {
		return true
	}
	if PreAuthActions[action] {
		return true
	}

	if creds, ok := ExtractWSSE(body); ok {
		if subtle.ConstantTimeCompare([]byte(creds.Username), []byte(expectedUser)) != 1 {
			return false
		}
		if strings.HasSuffix(creds.PasswordType, "#PasswordDigest") || (creds.PasswordType == "" && creds.Nonce != "" && creds.Created != "") {
			if creds.Created != "" {
				ts, err := parseONVIFTime(creds.Created)
				if err != nil {
					return false
				}
				diff := now.Sub(ts)
				if diff < 0 {
					diff = -diff
				}
				if diff > MaxClockSkew {
					return false
				}
			}
			expectedDigest, err := ComputePasswordDigest(creds.Nonce, creds.Created, expectedPass)
			if err != nil {
				return false
			}
			return subtle.ConstantTimeCompare([]byte(creds.Password), []byte(expectedDigest)) == 1
		}
		return subtle.ConstantTimeCompare([]byte(creds.Password), []byte(expectedPass)) == 1
	}

	// Fallback to HTTP Basic authentication if provided.
	if u, p, ok := r.BasicAuth(); ok {
		return subtle.ConstantTimeCompare([]byte(u), []byte(expectedUser)) == 1 &&
			subtle.ConstantTimeCompare([]byte(p), []byte(expectedPass)) == 1
	}

	return false
}

// ValidateHTTPAuth checks HTTP Basic or Digest authentication (used for snapshot endpoint).
func ValidateHTTPAuth(r *http.Request, expectedUser, expectedPass string) bool {
	ok, _, _ := ValidateHTTPAuthWithReason(r, expectedUser, expectedPass)
	return ok
}

// ValidateHTTPAuthWithReason validates HTTP Basic or RFC 2617 Digest credentials and returns
// the detected auth scheme and failure reason (without exposing secrets).
func ValidateHTTPAuthWithReason(r *http.Request, expectedUser, expectedPass string) (bool, string, string) {
	if expectedUser == "" && expectedPass == "" {
		return true, "none", ""
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		return false, "none", "missing Authorization header"
	}

	lower := strings.ToLower(authHeader)
	if strings.HasPrefix(lower, "basic ") {
		u, p, ok := r.BasicAuth()
		if !ok {
			return false, "basic", "malformed Basic Authorization header"
		}
		if subtle.ConstantTimeCompare([]byte(u), []byte(expectedUser)) == 1 &&
			subtle.ConstantTimeCompare([]byte(p), []byte(expectedPass)) == 1 {
			return true, "basic", ""
		}
		return false, "basic", "invalid username or password"
	}

	if strings.HasPrefix(lower, "digest ") {
		params := parseDigestParams(strings.TrimSpace(authHeader[len("digest "):]))
		username := params["username"]
		realm := params["realm"]
		nonce := params["nonce"]
		uri := params["uri"]
		response := strings.ToLower(strings.TrimSpace(params["response"]))
		qop := strings.ToLower(strings.TrimSpace(params["qop"]))
		nc := params["nc"]
		cnonce := params["cnonce"]
		alg := strings.TrimSpace(params["algorithm"])

		if username == "" || realm == "" || nonce == "" || uri == "" || response == "" {
			return false, "digest", "missing required digest parameter"
		}
		if subtle.ConstantTimeCompare([]byte(username), []byte(expectedUser)) != 1 {
			return false, "digest", "invalid username"
		}
		if uri != r.URL.RequestURI() && uri != r.URL.Path {
			return false, "digest", "digest uri mismatch"
		}

		ha1 := md5Hex(username + ":" + realm + ":" + expectedPass)
		switch {
		case alg == "" || strings.EqualFold(alg, "MD5"):
		case strings.EqualFold(alg, "MD5-sess"):
			if cnonce == "" {
				return false, "digest", "missing cnonce for MD5-sess"
			}
			ha1 = md5Hex(ha1 + ":" + nonce + ":" + cnonce)
		default:
			return false, "digest", "unsupported digest algorithm"
		}

		ha2 := md5Hex(r.Method + ":" + uri)
		var expected string
		if qop != "" {
			if qop != "auth" {
				return false, "digest", "unsupported digest qop"
			}
			if nc == "" || cnonce == "" {
				return false, "digest", "missing nc or cnonce for qop=auth"
			}
			expected = md5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
		} else {
			expected = md5Hex(ha1 + ":" + nonce + ":" + ha2)
		}

		if subtle.ConstantTimeCompare([]byte(response), []byte(expected)) != 1 {
			return false, "digest", "invalid digest response"
		}
		return true, "digest", ""
	}

	scheme := authHeader
	if idx := strings.IndexAny(authHeader, " \t"); idx > 0 {
		scheme = authHeader[:idx]
	}
	return false, strings.ToLower(scheme), "unsupported Authorization scheme"
}

// WriteHTTPAuthChallenge adds RFC 2617 Digest and Basic WWW-Authenticate headers.
func WriteHTTPAuthChallenge(w http.ResponseWriter, realm string) {
	nonceBuf := make([]byte, 16)
	var nonce string
	if _, err := rand.Read(nonceBuf); err == nil {
		nonce = hex.EncodeToString(nonceBuf)
	} else {
		nonce = md5Hex(fmt.Sprintf("%d", time.Now().UnixNano()))
	}
	opaque := md5Hex("onvif-bridge:" + realm)
	w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", qop="auth", nonce="%s", opaque="%s", algorithm=MD5`, realm, nonce, opaque))
	w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func parseDigestParams(raw string) map[string]string {
	out := make(map[string]string)
	n := len(raw)
	i := 0
	for i < n {
		for i < n && (raw[i] == ',' || raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(raw[i : i+eq]))
		i += eq + 1
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		var val string
		if i < n && raw[i] == '"' {
			i++
			var sb strings.Builder
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i++
					sb.WriteByte(raw[i])
					i++
					continue
				}
				if raw[i] == '"' {
					i++
					break
				}
				sb.WriteByte(raw[i])
				i++
			}
			val = sb.String()
		} else {
			comma := strings.IndexByte(raw[i:], ',')
			if comma < 0 {
				val = strings.TrimSpace(raw[i:])
				i = n
			} else {
				val = strings.TrimSpace(raw[i : i+comma])
				i += comma + 1
			}
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func parseONVIFTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05Z",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, xml.UnmarshalError("invalid timestamp")
}

// WriteSOAPFault writes a SOAP 1.2 Fault response.
func WriteSOAPFault(w http.ResponseWriter, status int, subcode, reason string) {
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="ONVIF"`)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(BuildSOAPFault(subcode, reason)))
}

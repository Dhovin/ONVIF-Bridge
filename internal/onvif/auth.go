package onvif

import (
	"bytes"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/xml"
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

// ValidateHTTPAuth checks HTTP Basic authentication (used for snapshot endpoint).
func ValidateHTTPAuth(r *http.Request, expectedUser, expectedPass string) bool {
	if expectedUser == "" && expectedPass == "" {
		return true
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(u), []byte(expectedUser)) == 1 &&
		subtle.ConstantTimeCompare([]byte(p), []byte(expectedPass)) == 1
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

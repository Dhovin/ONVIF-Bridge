package web

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsHandshakeGUID = "258EAFA5-E914-47DA-95CA-C5AB0C85B11"
	wsMaxMsgSize    = 1 << 20 // 1 MiB

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

var errWSClosed = errors.New("websocket closed")

// wsConn is a minimal RFC 6455 server WebSocket connection for loopback signaling.
type wsConn struct {
	conn net.Conn
	br   *bufio.Reader

	readMu  sync.Mutex
	writeMu sync.Mutex
	closed  bool
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !headerHasToken(r.Header, "Connection", "upgrade") {
		return nil, errors.New("missing websocket upgrade headers")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errors.New("unsupported Sec-WebSocket-Version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	sum := sha1.Sum([]byte(key + wsHandshakeGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	_, err = fmt.Fprintf(rw,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &wsConn{
		conn: conn,
		br:   rw.Reader,
	}, nil
}

func headerHasToken(h http.Header, name, want string) bool {
	for _, val := range h.Values(name) {
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func (c *wsConn) Close() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.conn.Close()
}

func (c *wsConn) ReadJSON(v any, timeout time.Duration) error {
	if timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = c.conn.SetReadDeadline(time.Time{})
	}
	_, payload, err := c.readMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

func (c *wsConn) WriteJSON(v any, timeout time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(wsOpText, b, timeout)
}

func (c *wsConn) readMessage() (byte, []byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var msgOp byte
	var msgBuf []byte

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}

		fin := hdr[0]&0x80 != 0
		if hdr[0]&0x70 != 0 {
			return 0, nil, errors.New("websocket reserved bits set")
		}
		op := hdr[0] & 0x0F
		masked := hdr[1]&0x80 != 0
		length := uint64(hdr[1] & 0x7F)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}

		if length > wsMaxMsgSize {
			_ = c.writeFrame(wsOpClose, nil, 2*time.Second)
			return 0, nil, fmt.Errorf("websocket frame too large: %d", length)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}

		payload := make([]byte, int(length))
		if length > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		switch op {
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, nil, 2*time.Second)
			return 0, nil, errWSClosed
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload, 2*time.Second)
			continue
		case wsOpPong:
			continue
		case wsOpContinuation:
			if msgOp == 0 {
				return 0, nil, errors.New("unexpected continuation frame")
			}
		case wsOpText, wsOpBinary:
			if msgOp != 0 {
				return 0, nil, errors.New("interleaved data frame")
			}
			msgOp = op
		default:
			return 0, nil, fmt.Errorf("unsupported websocket opcode %d", op)
		}

		if len(msgBuf)+len(payload) > wsMaxMsgSize {
			_ = c.writeFrame(wsOpClose, nil, 2*time.Second)
			return 0, nil, errors.New("websocket message too large")
		}
		msgBuf = append(msgBuf, payload...)
		if fin {
			return msgOp, msgBuf, nil
		}
	}
}

func (c *wsConn) writeFrame(opcode byte, payload []byte, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return errWSClosed
	}

	if timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
	} else {
		_ = c.conn.SetWriteDeadline(time.Time{})
	}

	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	hdrLen := 2
	n := len(payload)
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	buffers := net.Buffers{hdr[:hdrLen]}
	if n > 0 {
		buffers = append(buffers, payload)
	}
	_, err := buffers.WriteTo(c.conn)
	return err
}

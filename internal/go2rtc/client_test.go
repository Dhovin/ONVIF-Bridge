package go2rtc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
)

func TestDeleteStreamSyncAliasConsumersAndSnapshotRetry(t *testing.T) {
	putStreams := make(map[string]string)
	var deletedQuery string
	var frameCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/streams":
			switch r.Method {
			case http.MethodPut:
				putStreams[r.URL.Query().Get("name")] = r.URL.Query().Get("src")
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				deletedQuery = r.URL.RawQuery
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"back_yard_cam_main": map[string]any{
						"consumers": []map[string]any{
							{"format_name": "rtsp", "protocol": "rtsp+tcp", "remote_addr": "192.168.10.1:41234", "user_agent": "unifi"},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}

		case "/api/frame.jpeg":
			n := frameCalls.Add(1)
			if n == 1 {
				// Simulate transient cold-start empty body (200 OK, 0 bytes).
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write([]byte("JPEGDATA"))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL)

	// 1. DeleteStream must use ?src=<name> (not ?name=).
	if err := client.DeleteStream(context.Background(), "old_sub"); err != nil {
		t.Fatalf("DeleteStream failed: %v", err)
	}
	if deletedQuery != "src=old_sub" {
		t.Fatalf("expected DELETE query 'src=old_sub', got %q", deletedQuery)
	}

	// 2. SyncCamera with empty SubStreamURL registers _sub loopback alias to _main.
	cam := config.Camera{
		Slug:          "back_yard_cam",
		Enabled:       true,
		MainStreamURL: "webrtc:http://127.0.0.1:8100/api/wyze/signaling/80482C28CE69?kvs#format=wyze",
		SubStreamURL:  "",
		CodecMode:     config.CodecPassthrough,
	}
	if err := client.SyncCamera(context.Background(), cam, 8554); err != nil {
		t.Fatalf("SyncCamera failed: %v", err)
	}
	if putStreams["back_yard_cam_main"] != cam.MainStreamURL {
		t.Fatalf("unexpected _main src: %q", putStreams["back_yard_cam_main"])
	}
	if putStreams["back_yard_cam_sub"] != "rtsp://127.0.0.1:8554/back_yard_cam_main" {
		t.Fatalf("expected _sub loopback alias, got %q", putStreams["back_yard_cam_sub"])
	}

	// 3. ListStreamConsumers parses active remote_addr.
	cons, err := client.ListStreamConsumers(context.Background())
	if err != nil {
		t.Fatalf("ListStreamConsumers failed: %v", err)
	}
	if len(cons["back_yard_cam_main"]) != 1 || cons["back_yard_cam_main"][0].RemoteAddr != "192.168.10.1:41234" {
		t.Fatalf("unexpected consumers map: %+v", cons)
	}

	// 4. GetSnapshot retries once on empty HTTP 200 frame.
	jpegBytes, err := client.GetSnapshot(context.Background(), "back_yard_cam_main")
	if err != nil {
		t.Fatalf("GetSnapshot retry failed: %v", err)
	}
	if string(jpegBytes) != "JPEGDATA" || frameCalls.Load() != 2 {
		t.Fatalf("expected retried JPEGDATA in 2 calls, got %q (%d calls)", string(jpegBytes), frameCalls.Load())
	}
}

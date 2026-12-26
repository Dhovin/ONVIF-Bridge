package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/go2rtc"
	"github.com/onvif-bridge/onvif-bridge/internal/logging"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
	"github.com/onvif-bridge/onvif-bridge/internal/onvif"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/nest"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/rtsp"
	"github.com/onvif-bridge/onvif-bridge/internal/provider/wyze"
	"github.com/onvif-bridge/onvif-bridge/internal/store"
	"github.com/onvif-bridge/onvif-bridge/internal/web"
)

func main() {
	boot := config.LoadBootstrap()
	logMgr := logging.NewManager(boot.DebugMode, 500)
	logger := slog.New(slog.NewTextHandler(logMgr.SlogWriter(os.Stdout), &slog.HandlerOptions{Level: logMgr.Level}))

	st, err := store.New(boot.DataDir, boot)
	if err != nil {
		logger.Error("failed to initialize state store", "error", err)
		os.Exit(1)
	}

	if boot.DebugMode && !st.Settings().DebugMode {
		_, _ = st.UpdateSettings(func(cur *config.Settings) error {
			cur.DebugMode = true
			return nil
		})
	} else {
		logMgr.SetDebug(st.Settings().DebugMode)
	}

	migrateLegacyWyzeCameras(st, boot.WebPort, logger)
	migrateNestCameras(st, boot.WebPort, logger)

	logger.Info("ONVIF Bridge starting",
		"accounts", len(st.ListAccounts()),
		"cameras", len(st.ListCameras()),
		"debug_mode", logMgr.IsDebug(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	nestProv := nest.NewProviderWithPort(boot.WebPort)
	reg := provider.NewRegistry()
	reg.Register(wyze.NewProviderWithPort(boot.WebPort))
	reg.Register(nestProv)
	reg.Register(rtsp.NewProvider())

	g2rMgr := go2rtc.NewManager(boot, logger)
	g2rMgr.SetOutputWriters(
		logMgr.SubprocessWriter("go2rtc", os.Stdout),
		logMgr.SubprocessWriter("go2rtc", os.Stderr),
	)

	netMgr := netmgr.NewManager(logger)
	onvifMgr := onvif.NewManager(st, g2rMgr, netMgr, logger)

	webSrv := web.NewServer(st, g2rMgr, reg, onvifMgr, logger)
	webSrv.SetLogManager(logMgr)
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", boot.WebPort),
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Bind the loopback signaling/Web UI listener BEFORE starting go2rtc or ONVIF keep-alive
	// so /api/websocket (Nest) and /api/wyze/signaling/{mac} are ready on the first request.
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", boot.WebPort))
	if err != nil {
		logger.Error("failed to bind web server port", "port", boot.WebPort, "error", err)
		os.Exit(1)
	}
	go func() {
		logger.Info("ONVIF Bridge Web UI listening",
			"port", boot.WebPort,
			"advertise_ip", st.Settings().AdvertiseIP,
			"network_mode", st.Settings().NetworkMode,
		)
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			logger.Error("web server failed", "error", err)
			stop()
		}
	}()

	if err := g2rMgr.Start(ctx, st.Snapshot()); err != nil {
		logger.Error("failed to start go2rtc", "error", err)
		os.Exit(1)
	}

	if err := onvifMgr.Start(ctx); err != nil {
		logger.Error("failed to start ONVIF manager", "error", err)
		os.Exit(1)
	}

	<-ctx.Done()
	logger.Info("shutting down ONVIF Bridge...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	onvifMgr.Stop()
	nestProv.StopAllStreams(shutdownCtx)
	netMgr.ReleaseAll()
}

func migrateLegacyWyzeCameras(st *store.Store, webPort int, logger *slog.Logger) {
	accsByID := make(map[string]map[string]string)
	for _, acc := range st.ListAccounts() {
		accsByID[acc.ID] = acc.Credentials
	}
	for _, cam := range st.ListCameras() {
		if cam.Provider != "wyze" {
			continue
		}
		migrated, changed := wyze.MigrateLegacyCamera(cam, accsByID[cam.AccountID], webPort)
		if !changed {
			continue
		}
		if _, err := st.UpdateCamera(cam.ID, func(c *config.Camera) error {
			*c = migrated
			return nil
		}); err != nil {
			logger.Warn("failed to migrate legacy Wyze camera", "camera", cam.Name, "error", err)
			continue
		}
		logger.Info("migrated Wyze camera to built-in KVS WebRTC", "camera", migrated.Name, "model", migrated.Model)
	}
}

func migrateNestCameras(st *store.Store, webPort int, logger *slog.Logger) {
	for _, cam := range st.ListCameras() {
		if cam.Provider != "nest" {
			continue
		}
		updatedCam, backendChanged := nest.MigrateLegacyCamera(cam, webPort)
		needsTranscode := updatedCam.CodecMode == config.CodecPassthrough &&
			(updatedCam.Metadata == nil || updatedCam.Metadata["nest_transcode_migrated"] != "true")
		needsKeepAlive := !updatedCam.KeepAlive &&
			(updatedCam.Metadata == nil || updatedCam.Metadata["nest_keepalive_migrated"] != "true")
		if !backendChanged && !needsTranscode && !needsKeepAlive {
			continue
		}
		if _, err := st.UpdateCamera(cam.ID, func(c *config.Camera) error {
			*c = updatedCam
			if c.Metadata == nil {
				c.Metadata = make(map[string]string)
			}
			if needsTranscode {
				c.CodecMode = config.CodecTranscodeH264
				c.Metadata["nest_transcode_migrated"] = "true"
			}
			if needsKeepAlive {
				c.KeepAlive = true
				c.Metadata["nest_keepalive_migrated"] = "true"
			}
			return nil
		}); err != nil {
			logger.Warn("failed to migrate Google Nest camera settings", "camera", cam.Name, "error", err)
			continue
		}
		logger.Info("migrated Google Nest camera settings",
			"camera", updatedCam.Name,
			"model", updatedCam.Model,
			"backend_migrated", backendChanged,
			"transcode_migrated", needsTranscode,
			"keepalive_migrated", needsKeepAlive,
		)
	}
}

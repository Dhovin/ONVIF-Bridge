package main

import (
	"context"
	"fmt"
	"log/slog"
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
	migrateNestCameras(st, logger)

	logger.Info("ONVIF Bridge starting",
		"accounts", len(st.ListAccounts()),
		"cameras", len(st.ListCameras()),
		"debug_mode", logMgr.IsDebug(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	g2rMgr := go2rtc.NewManager(boot, logger)
	g2rMgr.SetOutputWriters(
		logMgr.SubprocessWriter("go2rtc", os.Stdout),
		logMgr.SubprocessWriter("go2rtc", os.Stderr),
	)
	if err := g2rMgr.Start(ctx, st.Snapshot()); err != nil {
		logger.Error("failed to start go2rtc", "error", err)
		os.Exit(1)
	}

	reg := provider.NewRegistry()
	reg.Register(wyze.NewProviderWithPort(boot.WebPort))
	reg.Register(nest.NewProvider())
	reg.Register(rtsp.NewProvider())

	netMgr := netmgr.NewManager(logger)
	onvifMgr := onvif.NewManager(st, g2rMgr, netMgr, logger)
	if err := onvifMgr.Start(ctx); err != nil {
		logger.Error("failed to start ONVIF manager", "error", err)
		os.Exit(1)
	}

	webSrv := web.NewServer(st, g2rMgr, reg, onvifMgr, logger)
	webSrv.SetLogManager(logMgr)
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", boot.WebPort),
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("ONVIF Bridge Web UI listening",
			"port", boot.WebPort,
			"advertise_ip", st.Settings().AdvertiseIP,
			"network_mode", st.Settings().NetworkMode,
		)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("web server failed", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down ONVIF Bridge...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	onvifMgr.Stop()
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

func migrateNestCameras(st *store.Store, logger *slog.Logger) {
	for _, cam := range st.ListCameras() {
		if cam.Provider != "nest" {
			continue
		}
		needsTranscode := cam.CodecMode == config.CodecPassthrough &&
			(cam.Metadata == nil || cam.Metadata["nest_transcode_migrated"] != "true")
		needsKeepAlive := !cam.KeepAlive &&
			(cam.Metadata == nil || cam.Metadata["nest_keepalive_migrated"] != "true")
		if !needsTranscode && !needsKeepAlive {
			continue
		}
		if _, err := st.UpdateCamera(cam.ID, func(c *config.Camera) error {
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
			"camera", cam.Name,
			"model", cam.Model,
			"transcode_migrated", needsTranscode,
			"keepalive_migrated", needsKeepAlive,
		)
	}
}

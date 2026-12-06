package rtsp

import (
	"context"
	"errors"

	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

// TestPatternSource generates an H.264 synthetic video stream via ffmpeg inside go2rtc.
const TestPatternSource = "exec:ffmpeg -re -f lavfi -i testsrc2=size=640x360:rate=15 -vcodec libx264 -preset ultrafast -tune zerolatency -pix_fmt yuv420p -g 15 -f rtsp {output}"

// Provider represents manual RTSP / go2rtc stream sources.
type Provider struct{}

func NewProvider() *Provider { return &Provider{} }

func (p *Provider) Type() string        { return "rtsp" }
func (p *Provider) DisplayName() string { return "Generic RTSP / go2rtc" }

func (p *Provider) Authenticate(_ context.Context, _ map[string]string, _ string) (map[string]string, *provider.AuthChallenge, error) {
	return map[string]string{}, nil, nil
}

func (p *Provider) Discover(_ context.Context, _ map[string]string, _ map[string]string) ([]provider.DiscoveredCamera, error) {
	return nil, errors.New("manual RTSP cameras are added individually rather than discovered by account")
}

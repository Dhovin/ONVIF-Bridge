package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/provider"
)

var (
	ErrNotFound = errors.New("not found")
	slugRegex   = regexp.MustCompile(`[^a-z0-9]+`)
	nsUUID      = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
)

// Store provides thread-safe atomic persistence for bridge state in config.json.
type Store struct {
	mu       sync.RWMutex
	filePath string
	state    config.State
}

// New initializes a Store at <dataDir>/config.json, loading existing state or creating defaults.
func New(dataDir string, boot config.BootstrapConfig) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	s := &Store{
		filePath: filepath.Join(dataDir, "config.json"),
		state: config.State{
			Settings: boot.DefaultSettings(),
			Accounts: []config.Account{},
			Cameras:  []config.Camera{},
		},
	}

	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if saveErr := s.saveLocked(); saveErr != nil {
				return nil, saveErr
			}
			return s, nil
		}
		return nil, fmt.Errorf("read state file: %w", err)
	}

	var loaded config.State
	if err := json.Unmarshal(data, &loaded); err != nil {
		return nil, fmt.Errorf("parse state file: %w", err)
	}

	s.applyDefaults(&loaded, boot)
	s.state = loaded
	return s, nil
}

func (s *Store) applyDefaults(st *config.State, boot config.BootstrapConfig) {
	def := boot.DefaultSettings()
	if st.Settings.AdvertiseIP == "" {
		st.Settings.AdvertiseIP = def.AdvertiseIP
	}
	if st.Settings.NetworkMode == "" {
		st.Settings.NetworkMode = def.NetworkMode
	}
	if st.Settings.BaseONVIFPort <= 0 {
		st.Settings.BaseONVIFPort = def.BaseONVIFPort
	}
	if st.Settings.MacvlanParent == "" {
		st.Settings.MacvlanParent = def.MacvlanParent
	}
	if st.Settings.Go2RTCRTSPPort <= 0 {
		st.Settings.Go2RTCRTSPPort = def.Go2RTCRTSPPort
	}
	if st.Settings.DefaultONVIFUser == "" {
		st.Settings.DefaultONVIFUser = def.DefaultONVIFUser
	}
	if st.Settings.DefaultONVIFPass == "" {
		st.Settings.DefaultONVIFPass = def.DefaultONVIFPass
	}
	if st.Accounts == nil {
		st.Accounts = []config.Account{}
	}
	if st.Cameras == nil {
		st.Cameras = []config.Camera{}
	}
}

// Snapshot returns a deep copy of the current persistent state.
func (s *Store) Snapshot() config.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// Settings returns a copy of current settings.
func (s *Store) Settings() config.Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Settings
}

// UpdateSettings updates settings and writes config.json atomically.
func (s *Store) UpdateSettings(fn func(*config.Settings) error) (config.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.state.Settings
	if err := fn(&next); err != nil {
		return config.Settings{}, err
	}
	if next.NetworkMode != config.NetworkModeMacvlan {
		next.NetworkMode = config.NetworkModePorts
	}
	if next.BaseONVIFPort <= 0 {
		next.BaseONVIFPort = 8001
	}
	if next.Go2RTCRTSPPort <= 0 {
		next.Go2RTCRTSPPort = 8554
	}
	s.state.Settings = next
	if err := s.saveLocked(); err != nil {
		return config.Settings{}, err
	}
	return next, nil
}

// ListAccounts returns all stored accounts.
func (s *Store) ListAccounts() []config.Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]config.Account, len(s.state.Accounts))
	for i, a := range s.state.Accounts {
		out[i] = cloneAccount(a)
	}
	return out
}

// GetAccount fetches an account by ID.
func (s *Store) GetAccount(id string) (config.Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.Accounts {
		if a.ID == id {
			return cloneAccount(a), nil
		}
	}
	return config.Account{}, ErrNotFound
}

// UpsertAccount inserts or updates an account.
func (s *Store) UpsertAccount(acc config.Account) (config.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if acc.ID == "" {
		acc.ID = uuid.NewString()
	}
	acc = cloneAccount(acc)

	found := false
	for i := range s.state.Accounts {
		if s.state.Accounts[i].ID == acc.ID {
			s.state.Accounts[i] = acc
			found = true
			break
		}
	}
	if !found {
		s.state.Accounts = append(s.state.Accounts, acc)
	}
	if err := s.saveLocked(); err != nil {
		return config.Account{}, err
	}
	return cloneAccount(acc), nil
}

// DeleteAccount removes an account and optionally its discovered cameras.
func (s *Store) DeleteAccount(id string, removeCameras bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, a := range s.state.Accounts {
		if a.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ErrNotFound
	}
	s.state.Accounts = append(s.state.Accounts[:idx], s.state.Accounts[idx+1:]...)

	if removeCameras {
		kept := s.state.Cameras[:0]
		for _, c := range s.state.Cameras {
			if c.AccountID != id {
				kept = append(kept, c)
			}
		}
		s.state.Cameras = kept
	}
	return s.saveLocked()
}

// ListCameras returns a copy of all cameras.
func (s *Store) ListCameras() []config.Camera {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]config.Camera, len(s.state.Cameras))
	for i, c := range s.state.Cameras {
		out[i] = cloneCamera(c)
	}
	return out
}

// GetCamera retrieves a camera by ID.
func (s *Store) GetCamera(id string) (config.Camera, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.state.Cameras {
		if c.ID == id {
			return cloneCamera(c), nil
		}
	}
	return config.Camera{}, ErrNotFound
}

// AddCamera adds a new manually configured camera with deterministic ONVIF identity and allocated port.
func (s *Store) AddCamera(cam config.Camera) (config.Camera, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cam.Provider == "" {
		cam.Provider = "rtsp"
	}
	if cam.ProviderDeviceID == "" {
		cam.ProviderDeviceID = uuid.NewString()
	}
	if cam.ID == "" {
		cam.ID = uuid.NewString()
	}
	if cam.UUID == "" {
		cam.UUID = DeterministicUUID(cam.Provider, cam.ProviderDeviceID)
	}
	if cam.VirtualMAC == "" {
		cam.VirtualMAC = DeterministicMAC(cam.Provider, cam.ProviderDeviceID)
	}
	if cam.ONVIFPort <= 0 {
		cam.ONVIFPort = s.nextFreePortLocked()
	}
	if cam.Slug == "" {
		cam.Slug = s.uniqueSlugLocked(cam.Name, cam.ID)
	}
	if cam.Manufacturer == "" {
		cam.Manufacturer = "ONVIF Bridge"
	}
	if cam.Model == "" {
		cam.Model = "Virtual ONVIF Cam"
	}
	if cam.FirmwareVersion == "" {
		cam.FirmwareVersion = "1.0.0"
	}
	if cam.SerialNumber == "" {
		cam.SerialNumber = strings.ToUpper(strings.ReplaceAll(cam.VirtualMAC, ":", ""))
	}
	if cam.Width <= 0 {
		cam.Width = 1920
	}
	if cam.Height <= 0 {
		cam.Height = 1080
	}
	if cam.SubWidth <= 0 {
		cam.SubWidth = 640
	}
	if cam.SubHeight <= 0 {
		cam.SubHeight = 360
	}
	if cam.FPS <= 0 {
		cam.FPS = 20
	}
	if cam.CodecMode == "" {
		cam.CodecMode = config.CodecPassthrough
	}

	cam = cloneCamera(cam)
	s.state.Cameras = append(s.state.Cameras, cam)
	if err := s.saveLocked(); err != nil {
		return config.Camera{}, err
	}
	return cloneCamera(cam), nil
}

// UpdateCamera mutates an existing camera atomically.
func (s *Store) UpdateCamera(id string, fn func(*config.Camera) error) (config.Camera, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.Cameras {
		if s.state.Cameras[i].ID == id {
			next := cloneCamera(s.state.Cameras[i])
			if err := fn(&next); err != nil {
				return config.Camera{}, err
			}
			s.state.Cameras[i] = next
			if err := s.saveLocked(); err != nil {
				return config.Camera{}, err
			}
			return cloneCamera(next), nil
		}
	}
	return config.Camera{}, ErrNotFound
}

// DeleteCamera removes a camera by ID.
func (s *Store) DeleteCamera(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, c := range s.state.Cameras {
		if c.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ErrNotFound
	}
	s.state.Cameras = append(s.state.Cameras[:idx], s.state.Cameras[idx+1:]...)
	return s.saveLocked()
}

// UpsertDiscoveredCameras merges discovered provider cameras into store state,
// updating volatile fields (stream URLs, IP, firmware, online status) while
// preserving stable virtual ONVIF identities (UUID, VirtualMAC, ONVIFPort, AssignedIP, Enabled).
func (s *Store) UpsertDiscoveredCameras(accountID, providerType string, discovered []provider.DiscoveredCamera) ([]config.Camera, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	results := make([]config.Camera, 0, len(discovered))

	for _, d := range discovered {
		existingIdx := -1
		for i, c := range s.state.Cameras {
			if c.Provider == providerType && c.ProviderDeviceID == d.DeviceID {
				existingIdx = i
				break
			}
		}

		if existingIdx >= 0 {
			cam := cloneCamera(s.state.Cameras[existingIdx])
			cam.AccountID = accountID
			if d.Name != "" {
				cam.Name = d.Name
			}
			if d.Manufacturer != "" {
				cam.Manufacturer = d.Manufacturer
			}
			if d.Model != "" {
				cam.Model = d.Model
			}
			if d.FirmwareVersion != "" {
				cam.FirmwareVersion = d.FirmwareVersion
			}
			isLocalRTSP := strings.EqualFold(strings.TrimSpace(cam.Metadata["local_rtsp"]), "true")
			var preservedRTSP map[string]string
			if isLocalRTSP {
				preservedRTSP = make(map[string]string, 8)
				for _, k := range []string{
					"local_rtsp",
					"rtsp_scheme",
					"rtsp_port",
					"rtsp_path",
					"rtsp_user",
					"rtsp_pass",
					"rtsp_host_override",
					"rtsp_engine",
				} {
					if v, ok := cam.Metadata[k]; ok {
						preservedRTSP[k] = v
					}
				}
			} else {
				cam.MainStreamURL = d.MainStreamURL
				if strings.TrimSpace(d.SubStreamURL) != "" {
					cam.SubStreamURL = d.SubStreamURL
				} else if strings.HasPrefix(cam.SubStreamURL, "wyze://") {
					cam.SubStreamURL = ""
				}
			}
			prevCustomDims := cam.Metadata["custom_dimensions"]
			if d.Width > 0 && d.Height > 0 && prevCustomDims != "true" {
				cam.Width = d.Width
				cam.Height = d.Height
				cam.SubWidth, cam.SubHeight = ProportionalSubDimensions(d.Width, d.Height)
			}
			prevMigrated := cam.Metadata["nest_transcode_migrated"]
			prevKeepAliveMigrated := cam.Metadata["nest_keepalive_migrated"]
			cam.Online = d.Online
			cam.Metadata = cloneMap(d.Metadata)
			if isLocalRTSP {
				if cam.Metadata == nil {
					cam.Metadata = make(map[string]string)
				}
				for k, v := range preservedRTSP {
					cam.Metadata[k] = v
				}
				cam.Metadata["stream_backend"] = "wyze-local-rtsp"
			}
			if prevMigrated != "" {
				if cam.Metadata == nil {
					cam.Metadata = make(map[string]string)
				}
				cam.Metadata["nest_transcode_migrated"] = prevMigrated
			}
			if prevKeepAliveMigrated != "" {
				if cam.Metadata == nil {
					cam.Metadata = make(map[string]string)
				}
				cam.Metadata["nest_keepalive_migrated"] = prevKeepAliveMigrated
			}
			if prevCustomDims != "" {
				if cam.Metadata == nil {
					cam.Metadata = make(map[string]string)
				}
				cam.Metadata["custom_dimensions"] = prevCustomDims
			}
			s.state.Cameras[existingIdx] = cam
			results = append(results, cloneCamera(cam))
			continue
		}

		id := uuid.NewString()
		vMAC := DeterministicMAC(providerType, d.DeviceID)
		serial := strings.ToUpper(strings.ReplaceAll(d.HardwareMAC, ":", ""))
		if serial == "" {
			serial = strings.ToUpper(strings.ReplaceAll(vMAC, ":", ""))
		}
		codecMode := config.CodecPassthrough
		keepAlive := false
		meta := cloneMap(d.Metadata)
		if providerType == "nest" {
			codecMode = config.CodecTranscodeH264
			keepAlive = true
			if meta == nil {
				meta = make(map[string]string)
			}
			meta["nest_transcode_migrated"] = "true"
			meta["nest_keepalive_migrated"] = "true"
		}
		w := intOrDefault(d.Width, 1920)
		h := intOrDefault(d.Height, 1080)
		sw, sh := ProportionalSubDimensions(w, h)
		cam := config.Camera{
			ID:               id,
			Slug:             s.uniqueSlugLocked(d.Name, id),
			AccountID:        accountID,
			Provider:         providerType,
			ProviderDeviceID: d.DeviceID,
			Name:             d.Name,
			Manufacturer:     nonEmpty(d.Manufacturer, strings.ToUpper(providerType)),
			Model:            nonEmpty(d.Model, "Virtual ONVIF Cam"),
			FirmwareVersion:  nonEmpty(d.FirmwareVersion, "1.0.0"),
			SerialNumber:     serial,
			UUID:             DeterministicUUID(providerType, d.DeviceID),
			VirtualMAC:       vMAC,
			ONVIFPort:        s.nextFreePortLocked(),
			MainStreamURL:    d.MainStreamURL,
			SubStreamURL:     d.SubStreamURL,
			Width:            w,
			Height:           h,
			SubWidth:         sw,
			SubHeight:        sh,
			FPS:              20,
			AudioEnabled:     true,
			CodecMode:        codecMode,
			Enabled:          true,
			KeepAlive:        keepAlive,
			Online:           d.Online,
			Metadata:         meta,
		}
		s.state.Cameras = append(s.state.Cameras, cam)
		results = append(results, cloneCamera(cam))
	}

	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return results, nil
}

// ProportionalSubDimensions computes a 360p-height proportional sub-stream resolution rounded to even pixels.
func ProportionalSubDimensions(w, h int) (int, int) {
	if w <= 0 || h <= 0 {
		return 640, 360
	}
	sh := 360
	sw := int(math.Round(float64(w) * float64(sh) / float64(h)))
	sw = (sw + 1) &^ 1
	if sw < 160 {
		sw = 160
	}
	return sw, sh
}

// DeterministicUUID generates a stable UUIDv5 from provider and device ID.
func DeterministicUUID(providerType, deviceID string) string {
	return uuid.NewSHA1(nsUUID, []byte(providerType+":"+strings.ToLower(strings.TrimSpace(deviceID)))).String()
}

// DeterministicMAC generates a stable locally-administered unicast MAC address (02:xx:xx:xx:xx:xx).
func DeterministicMAC(providerType, deviceID string) string {
	sum := sha256.Sum256([]byte("onvif-bridge-mac:" + providerType + ":" + strings.ToLower(strings.TrimSpace(deviceID))))
	b := sum[:6]
	b[0] = 0x02
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func (s *Store) nextFreePortLocked() int {
	used := make(map[int]bool, len(s.state.Cameras))
	for _, c := range s.state.Cameras {
		if c.ONVIFPort > 0 {
			used[c.ONVIFPort] = true
		}
	}
	port := s.state.Settings.BaseONVIFPort
	if port <= 0 {
		port = 8001
	}
	for used[port] {
		port++
	}
	return port
}

func (s *Store) uniqueSlugLocked(name, fallbackID string) string {
	base := strings.ToLower(strings.TrimSpace(name))
	base = slugRegex.ReplaceAllString(base, "_")
	base = strings.Trim(base, "_")
	if base == "" {
		short := fallbackID
		if len(short) > 8 {
			short = short[:8]
		}
		base = "cam_" + short
	}

	used := make(map[string]bool, len(s.state.Cameras))
	for _, c := range s.state.Cameras {
		used[c.Slug] = true
	}
	candidate := base
	n := 2
	for used[candidate] {
		candidate = fmt.Sprintf("%s_%d", base, n)
		n++
	}
	return candidate
}

func (s *Store) saveLocked() error {
	payload, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmpPath := s.filePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp state file: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.filePath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename temp state file: %w", err)
	}
	return nil
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func intOrDefault(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

func cloneMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneAccount(a config.Account) config.Account {
	a.Credentials = cloneMap(a.Credentials)
	a.Tokens = cloneMap(a.Tokens)
	return a
}

func cloneCamera(c config.Camera) config.Camera {
	c.Metadata = cloneMap(c.Metadata)
	return c
}

func cloneState(st config.State) config.State {
	out := config.State{
		Settings: st.Settings,
		Accounts: make([]config.Account, len(st.Accounts)),
		Cameras:  make([]config.Camera, len(st.Cameras)),
	}
	for i, a := range st.Accounts {
		out.Accounts[i] = cloneAccount(a)
	}
	for i, c := range st.Cameras {
		out.Cameras[i] = cloneCamera(c)
	}
	return out
}

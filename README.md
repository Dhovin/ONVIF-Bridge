# ONVIF Bridge

Single-container **Go + embedded `go2rtc`** gateway that connects to **Wyze**, **Google Nest / Google Home**, and any RTSP/`go2rtc` camera stream and exposes each camera as an independent, **UniFi Protect-compatible virtual ONVIF camera**.

## Features

- **Wyze Account Auto-Discovery**: Authenticate with Wyze Email/Password + Wyze Developer API keys (including 2FA TOTP/SMS support, built-in native AWS KVS WebRTC signaling for single-container cross-VLAN streaming, optional cloud API proxy, and optional external `wyze-bridge` relay) to automatically discover cameras and expose them as ONVIF + RTSP streams.
- **Google Nest / Google Home Auto-Discovery**: Connect Google Device Access (Smart Device Management API) credentials with built-in OAuth authorization, automatic refresh token exchange, and one-click **Re-authorize** to auto-discover Nest cameras, doorbells, and Nest Hub Max displays. WebRTC cameras run through ONVIF Bridge's native per-camera session manager (loopback `hass://` signaling with continuous repeating `ExtendWebRtcStream` renewal and clean `StopWebRtcStream` teardown), avoiding `go2rtc`'s multi-camera/one-shot renewal bug. Legacy RTSP-only Nest cameras fall back to `go2rtc`'s `nest:` producer.
- **UniFi Protect ONVIF Compatibility**:
  - Unique deterministic **UUID** and **Virtual MAC (`02:xx:...`)** per camera (preserved across restarts and IP changes).
  - Full Profile S/T SOAP 1.2 endpoints (`GetSystemDateAndTime`, `GetCapabilities`, `GetServices`, `GetDeviceInformation`, `GetNetworkInterfaces`, `GetProfiles`, `GetStreamUri`, `GetSnapshotUri`).
  - WS-Security `UsernameToken` `PasswordDigest` validation + HTTP Basic snapshot authentication.
  - UDP `3702` WS-Discovery responder (`Probe` / `ProbeMatches` / `Hello` / `Bye`).
- **Dual Network Modes**:
  - `ports` (default): Works everywhere (Linux, macOS, Windows, Unraid, Synology). Assigns each camera its own port (`8001`, `8002`, ...) and unique virtual MAC.
  - `macvlan` (Linux optional): Creates a `macvlan` sub-interface per camera with a dedicated LAN IP, MAC, ONVIF `:8000`, and RTSP `:554`.
- **Embedded Web UI (`:8080`)**: Live snapshot previews, copyable UniFi adoption info, camera toggles, and a built-in **Test ONVIF** probe.

## Prebuilt Docker Image

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry:

```bash
docker pull ghcr.io/dhovin/onvif-bridge:latest
```

## Quick Start

1. Copy `.env.example` to `.env` and set `ADVERTISE_IP` to your Docker host's LAN IP (e.g., `192.168.1.50`).
2. Start the container:
   - **Linux (`network_mode: host`, auto WS-Discovery + direct local P2P):**
     ```bash
     docker compose up -d
     ```
   - **Windows/macOS or Cross-VLAN IoT Setup (`docker-compose.relay.yml`):**
     Pairs `onvif-bridge` with `mrlt8/wyze-bridge` (supporting KVS WebRTC for Wyze Cam v4 / isolated VLANs):
     ```bash
     docker compose -f docker-compose.relay.yml up -d
     ```
   - **Linux `macvlan` (unique LAN IP per camera):**
     ```bash
     docker compose -f docker-compose.macvlan.yml up -d
     ```
3. Open `http://<your-host-ip>:8080` (or `http://localhost:8081` when using `docker-compose.relay.yml`).

## Wyze Setup

1. Create a free API key pair at the [Wyze Developer API Console](https://developer-api-console.wyze.com) (`Key ID` and `API Key`).
2. In the ONVIF Bridge Web UI, go to **Accounts → Connect Wyze Account**, enter your Wyze email, password, `Key ID`, and `API Key`, and complete 2FA if prompted.
   - **Native KVS WebRTC** is selected by default so supported cameras (Cam v2/v3/v4, OG, Pan v2/v3, Floodlight v2/Pro) stream in a single container even across isolated VLANs without needing `wyze-bridge` or UDP `32761` LAN discovery. *(Existing accounts should click **Sync** in the **Accounts** tab after updating to switch to native KVS WebRTC.)*
   - **Stream Mode Switcher & Rate-Limit Protection**: Connected Wyze accounts include a dropdown (**Cloud KVS WebRTC** ↔ **Local P2P (`wyze://`)**) in the **Accounts** tab. Switch to **Local P2P (`wyze://`)** when your bridge host can initiate UDP connections to your camera subnet (same LAN or stateful cross-VLAN firewall) to stream with zero ongoing Wyze cloud API calls. Token refreshes use `/app/user/refresh_token` with per-account singleflight locking, a `25s` signaling cache, and an automatic `HTTP 429` (`X-RateLimit-Reset-By` / `Retry-After`) cooldown circuit breaker.
   - Expand **Advanced** if you want to route Wyze cloud auth/discovery through an HTTP/SOCKS5 proxy (`WYZE_PROXY_URL`), specify an external `wyze-bridge` relay URL (`WYZE_BRIDGE_URL`), or paste an existing `access_token`.
3. Your Wyze cameras will appear automatically under **Cameras**. Click **Test ONVIF** to verify SOAP, WS-Security, RTSP, and JPEG snapshot delivery.

### Wyze Cam v3 Local RTSP / RTSPS (Per-Camera Override)
For Wyze cameras running RTSP/RTSPS firmware (such as **Wyze Cam v3** `WYZE_CAKP2JFUS`, Cam v2 `WYZEC1-JZ`, or Pan v1 `WYZECP1_JEF`), you can stream directly from the camera with zero Wyze cloud API calls during streaming:

1. In the **Wyze app**, open the camera → **Settings → Advanced Settings → RTSP**, enable RTSP or Secure RTSP (RTSPS), create a per-camera username and password *(not your Wyze account login)*, and copy the generated URL.
2. In ONVIF Bridge, click **Edit** on the camera, check **Use camera's local RTSP / RTSPS stream**, and paste the URL (e.g. `rtsps://user:pass@10.1.20.x:322/stream0` or `rtsp://user:pass@10.1.20.x:554/live`).
3. Click **Test RTSP** to preview a live snapshot, inspect detected audio/video codecs, and optionally apply the recommended **Codec Mode** (`Passthrough` for H.264 + AAC/no audio, or `Transcode H.264 + AAC` otherwise), then click **Save Changes**.

- **TLS & Self-Signed Certs:** For `go2rtc`, `rtsps://` URLs map internally to `rtspx://...#backchannel=0#timeout=15` (TLS without cert verification, ONVIF backchannel disabled for Wyze firmware compatibility, 15s read timeout). **Test RTSP** also runs a direct TCP → TLS → Digest Auth → RTP probe for exact stage-by-stage diagnostics and automatically falls back to the **FFmpeg RTSPS** engine (`ffmpeg:rtsps://...#video=copy` in Passthrough mode) if `go2rtc`'s native RTSP client times out. Your bridge host must be able to open TCP port `322` (RTSPS) or `554` (RTSP) to the camera IP.
- **Sync & Stream Mode Behavior:** The camera's `local_rtsp` override and credentials persist across Wyze account **Sync** (and automatically update the URL host IP if DHCP changes the camera's IP, unless **Host / IP Override** is set). Account-level **Stream Mode** switches (**Cloud KVS WebRTC** ↔ **Local P2P**) skip overridden cameras; unchecking **Use camera's local RTSP / RTSPS stream** restores the account's active stream mode.
- **Credential Safety:** `rtsp_pass` is stripped from API responses and redacted from URLs in logs and diagnostics.

## Google Nest / Google Home Setup

1. **Create a Device Access Project**: Open the [Google Device Access Console](https://console.nest.google.com/device-access), register (Google charges a one-time \$5 developer fee), and create a project to get your **`Project ID`**.
2. **Create OAuth Credentials & Enable SDM API**:
   - In the [Google Cloud Console](https://console.cloud.google.com/), enable the **Smart Device Management API**.
   - Configure the OAuth consent screen (External + add your Google account as a Test User while in testing mode, then click **Publish App** to move it to **In production** so refresh tokens do not expire every 7 days).
   - Under **APIs & Services → Credentials**, create an **OAuth client ID** of type **Web application**, add `https://www.google.com` as an **Authorized redirect URI**, and copy the **`Client ID`** and **`Client Secret`**.
   - Back in the Google Device Access Console, link that **`Client ID`** to your Device Access project.
3. **Connect in ONVIF Bridge**:
   - Go to **Accounts → Google Nest**, paste your `Project ID`, `Client ID`, and `Client Secret`, then click **1. Open Google Authorization** and grant camera access to your home.
   - Google will redirect your browser to `https://www.google.com/?code=...`. Copy the full URL from the address bar, paste it into **2. Authorization Code or Redirected URL**, and click **Connect & Discover Nest Cameras**.
   - If a token ever expires (`invalid_grant`), click **Re-authorize** on the connected Google Nest account card — your `Project ID`, `Client ID`, `Redirect URI`, and saved `Client Secret` are preserved automatically so you only need to paste a new authorization URL/code.

> **Nest Notes:** WebRTC Nest cameras automatically migrate on startup to ONVIF Bridge's native per-camera session manager (`hass://127.0.0.1:<WEB_PORT>`), giving every camera an independent, continuously renewed SDM `mediaSessionId` (with no OAuth secrets written to `go2rtc.yaml`) and clean `StopWebRtcStream` teardown when disabled or restarted. Wired Nest cameras/doorbells work best with UniFi Protect's continuous RTSP recording; battery-only cameras will drain quickly if streamed 24/7. Newer WebRTC Google Home/Nest cameras stream H.264 + Opus audio — ONVIF Bridge defaults them to **Transcode to H.264 + AAC** with **Keep-Alive** enabled. Custom `Width` / `Height` edits (e.g., `1080x1080` for square doorbells) are preserved across account syncs.

## Adding Cameras to UniFi Protect

1. In UniFi Protect, go to **Settings → System** and enable **Discover Third-Party Cameras**.
2. Cameras on the same subnet with `network_mode: host` appear automatically via WS-Discovery.
3. For cross-VLAN deployments or Windows/macOS Docker Desktop, open the **UniFi Protect web UI**, go to **Devices → `?` (top-right) → Try Advanced Adoption**, and enter:
   - **IP / Port**: `<ADVERTISE_IP>:<ONVIF_PORT>` (shown on each camera card, e.g., `192.168.10.19:8001`)
   - **Username / Password**: `onvif` / `onvif1234` (or your configured credentials)

> **Note:** UniFi Protect provides live view, continuous recording, and audio (Protect 7.1+) for third-party ONVIF cameras. Native smart AI detections require a Ubiquiti AI Port.

## Unraid Setup

### Prerequisite: GHCR Package Visibility
On GitHub, open your **ONVIF-Bridge** repository → **Packages** → `onvif-bridge` → **Package settings** and set visibility to **Public** (or run `docker login ghcr.io` on Unraid with a GitHub PAT that has `read:packages`).

### Option A: Unraid Docker GUI (Single Container — Recommended)
Works for both same-LAN cameras and cross-VLAN IoT cameras out of the box via built-in native KVS WebRTC signaling (no `wyze-bridge` sidecar needed). After updating an existing container, open the Web UI **Accounts** tab and click **Sync** on your Wyze account so cameras switch to native KVS WebRTC.

1. Open **Docker → Add Container** (toggle **Advanced View** in the top-right).
2. Fill in the container settings:
   - **Name:** `onvif-bridge`
   - **Repository:** `ghcr.io/dhovin/onvif-bridge:latest`
   - **Network Type:** `Host` *(recommended for automatic UniFi WS-Discovery; or `Custom: br0` with a dedicated static LAN IP)*
   - **WebUI:** `http://[IP]:[PORT:8080]/` *(update `8080` if you change `WEB_PORT`)*
3. Add a **Path** mapping:
   - **Container Path:** `/data`
   - **Host Path:** `/mnt/user/appdata/onvif-bridge`
4. Add **Variables** (as needed):
   - `ADVERTISE_IP`: Your Unraid server IP (or the `Custom: br0` static IP if using `br0`)
   - `WEB_PORT`: `8080` *(change to e.g. `8081` in `Host` mode if `8080` is already used by another container)*
   - `NETWORK_MODE`: `ports`
   - `BASE_ONVIF_PORT`: `8001`
   - `DEFAULT_ONVIF_USER`: `onvif`
   - `DEFAULT_ONVIF_PASS`: `onvif1234`
   - *(Optional)* `WYZE_PROXY_URL`: e.g., `http://192.168.10.51:8118`
5. Click **Apply**.

### Option B: Unraid Compose Manager (With `wyze-bridge` Cross-VLAN Relay)
Recommended if your Wyze cameras live on an isolated IoT VLAN (or use Cam v4 KVS WebRTC) and direct LAN P2P times out. Install the **Docker Compose Manager** plugin from Community Applications, create a new stack, and paste:

```yaml
services:
  wyze-bridge:
    image: docker.io/mrlt8/wyze-bridge:latest
    container_name: wyze-bridge
    restart: unless-stopped
    environment:
      - WYZE_EMAIL=you@example.com
      - WYZE_PASSWORD=your-wyze-password
      - API_ID=your-wyze-key-id
      - API_KEY=your-wyze-api-key
      - NET_MODE=ANY
      - WB_AUTH=false
      - ON_DEMAND=true
      - SNAPSHOT=RTSP
      # Optional proxy for Wyze cloud login only:
      # - HTTPS_PROXY=http://192.168.10.51:8118
      # - NO_PROXY=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost,127.0.0.1,wyze-bridge,onvif-bridge
    volumes:
      - /mnt/user/appdata/wyze-bridge/tokens:/tokens

  onvif-bridge:
    image: ghcr.io/dhovin/onvif-bridge:latest
    container_name: onvif-bridge
    restart: unless-stopped
    depends_on:
      - wyze-bridge
    ports:
      - "8081:8080"
      - "8554:8554"
      - "8001-8020:8001-8020"
      - "3702:3702/udp"
    environment:
      - DATA_DIR=/data
      - WEB_PORT=8080
      - NETWORK_MODE=ports
      - BASE_ONVIF_PORT=8001
      - DEFAULT_ONVIF_USER=onvif
      - DEFAULT_ONVIF_PASS=onvif1234
      - ADVERTISE_IP=192.168.1.50 # Set to your Unraid server's LAN IP
      - WYZE_BRIDGE_URL=http://wyze-bridge:5000
    volumes:
      - /mnt/user/appdata/onvif-bridge:/data
```

### Option C: Unique LAN IP Per Camera (`macvlan` Mode on Unraid)
If you want each virtual ONVIF camera to appear on your LAN with its own dedicated IP + virtual MAC (so UniFi Protect auto-discovers every camera on port `8000`/`554` without port numbers):

1. In **Docker → Add Container** (Advanced View), set:
   - **Network Type:** `Host`
   - **Extra Parameters:** `--cap-add=NET_ADMIN`
2. Set environment variables:
   - `NETWORK_MODE`: `macvlan`
   - `MACVLAN_PARENT`: `br0` *(or your Unraid VLAN bridge, e.g. `br0.20` — check `ip link` in the Unraid terminal)*
3. In the ONVIF Bridge Web UI, click **Edit** on each camera, enter a free static LAN IP/CIDR (e.g. `192.168.1.210/24`) in **Assigned IP**, and click **Save Changes**.

> **Unraid Note:** Unraid does not allow host-to-`macvlan` traffic unless **Host access to custom networks** is enabled under **Settings → Docker** (with Docker stopped), which only affects Unraid itself—your UniFi Protect console/NVR on the LAN can reach `macvlan` camera IPs normally.

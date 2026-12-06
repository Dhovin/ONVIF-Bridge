# ONVIF Bridge

Single-container **Go + embedded `go2rtc`** gateway that connects to **Wyze** accounts (plus any RTSP/`go2rtc` camera stream) and exposes each camera as an independent, **UniFi Protect-compatible virtual ONVIF camera**.

## Features

- **Wyze Account Auto-Discovery**: Authenticate with Wyze Email/Password + Wyze Developer API keys (including 2FA TOTP/SMS support, optional cloud API proxy, and cross-VLAN `wyze-bridge` KVS WebRTC relay) to automatically discover cameras and expose them as ONVIF + RTSP streams.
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
   - Expand **Advanced** if you want to route Wyze cloud auth/discovery through an HTTP/SOCKS5 proxy (`WYZE_PROXY_URL`), specify a `wyze-bridge` relay URL (`WYZE_BRIDGE_URL`), or paste an existing `access_token`.
3. Your Wyze cameras will appear automatically under **Cameras**. Click **Test ONVIF** to verify SOAP, WS-Security, RTSP, and JPEG snapshot delivery.

## Adding Cameras to UniFi Protect

1. In UniFi Protect, go to **Settings → System** and enable **Discover Third-Party Cameras**.
2. Cameras on the same subnet with `network_mode: host` appear automatically via WS-Discovery.
3. For cross-VLAN deployments or Windows/macOS Docker Desktop, open the **UniFi Protect web UI**, go to **Devices → `?` (top-right) → Try Advanced Adoption**, and enter:
   - **IP / Port**: `<ADVERTISE_IP>:<ONVIF_PORT>` (shown on each camera card, e.g., `192.168.10.19:8001`)
   - **Username / Password**: `onvif` / `onvif1234` (or your configured credentials)

> **Note:** UniFi Protect provides live view, continuous recording, and audio (Protect 7.1+) for third-party ONVIF cameras. Native smart AI detections require a Ubiquiti AI Port.

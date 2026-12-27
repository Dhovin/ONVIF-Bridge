const $ = (id) => document.getElementById(id);

let camerasCache = [];
let accountsCache = [];

function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "var(--err)" : "var(--accent)";
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 3600);
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

let diagCache = null;
let diagTimer = null;

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "diagnostics") {
      loadDiagnostics();
    }
  });
});

// Close modals
document.querySelectorAll("[data-close]").forEach((btn) => {
  btn.addEventListener("click", () => $(btn.dataset.close).classList.add("hidden"));
});

async function refreshAll() {
  try {
    const [status, cams, accs] = await Promise.all([
      api("/api/status"),
      api("/api/cameras"),
      api("/api/accounts"),
    ]);
    camerasCache = cams;
    accountsCache = accs;
    renderStatus(status, cams);
    renderCameras(cams);
    renderAccounts(accs);
    fillSettings(status.settings);
  } catch (err) {
    toast("Failed to load status: " + err.message, true);
  }
}

function renderStatus(status, cams) {
  const g = $("pillGo2rtc");
  g.textContent = status.go2rtc_healthy ? "go2rtc: healthy" : "go2rtc: unavailable";
  g.className = "pill " + (status.go2rtc_healthy ? "ok" : "err");

  const s = status.settings;
  $("pillNet").textContent = `${s.network_mode} @ ${s.advertise_ip}`;
  const active = cams.filter((c) => c.running).length;
  $("pillCams").textContent = `${active}/${cams.length} ONVIF Active`;
}

function renderCameras(cams) {
  const grid = $("camerasGrid");
  const empty = $("camerasEmpty");
  grid.innerHTML = "";
  if (!cams.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const rt of cams) {
    const c = rt.camera;
    const ep = rt.endpoint;
    const addr = `${ep.AdvertiseIP}:${ep.ONVIFPort}`;
    const isLocalRtsp = c.provider === "wyze" && c.metadata && c.metadata.local_rtsp === "true";
    const localRtspDisplay = isLocalRtsp ? formatLocalRtspDisplay(c.metadata) : "";
    const card = document.createElement("div");
    card.className = "cam-card";
    card.innerHTML = `
      <div class="cam-thumb-wrap">
        <img src="/api/cameras/${c.id}/snapshot?t=${Date.now()}" alt="${esc(c.name)}"
             onerror="this.style.display='none';this.nextElementSibling.classList.remove('hidden');">
        <div class="cam-thumb-fallback hidden">No live snapshot yet</div>
        <div class="cam-badges">
          <span class="badge ${rt.running ? "ok" : "err"}">${rt.running ? "ONVIF Active" : "Stopped"}</span>
          <span class="badge">${esc(c.provider.toUpperCase())}</span>
          ${isLocalRtsp ? `<span class="badge ok">LOCAL RTSP</span>` : ""}
          ${c.discovery_hidden ? `<span class="badge ok">${c.adopted_by ? "Adopted &middot; " + esc(c.adopted_by) : "Adopted"}</span>` : ""}
        </div>
      </div>
      <div class="cam-body">
        <div class="cam-title-row">
          <div>
            <h3>${esc(c.name)}</h3>
            <div class="cam-meta">${esc(c.manufacturer)} ${esc(c.model)} &bull; Main ${c.width}x${c.height}${rt.rtsp_sub_url ? ` &bull; Sub ${c.sub_width || 640}x${c.sub_height || 360}` : ""}${localRtspDisplay ? ` &bull; <code>${esc(localRtspDisplay)}</code>` : ""}</div>
          </div>
          <button class="btn sm ${c.enabled ? "secondary" : "primary"}" data-toggle="${c.id}">
            ${c.enabled ? "Disable" : "Enable"}
          </button>
        </div>
        ${rt.error ? `<div class="muted" style="color:var(--err)">${esc(rt.error)}</div>` : ""}
        <div class="adopt-box">
          <div class="adopt-row"><span>UniFi IP:Port</span><div><code>${esc(addr)}</code> <button class="copy-btn" data-copy="${esc(addr)}">Copy</button></div></div>
          <div class="adopt-row"><span>Credentials</span><div><code>${esc(rt.effective_user)} / ${esc(rt.effective_pass)}</code> <button class="copy-btn" data-copy="${esc(rt.effective_pass)}">Copy Pass</button></div></div>
          <div class="adopt-row"><span>Virtual MAC</span><div><code>${esc(ep.VirtualMAC)}</code> <button class="copy-btn" data-copy="${esc(ep.VirtualMAC)}">Copy</button></div></div>
          <div class="adopt-row"><span>RTSP Main</span><div><code>${esc(rt.rtsp_main_url)}</code> <button class="copy-btn" data-copy="${esc(rt.rtsp_main_url)}">Copy</button></div></div>
          ${rt.rtsp_sub_url ? `<div class="adopt-row"><span>RTSP Sub (${c.sub_stream_url ? "native" : "auto"})</span><div><code>${esc(rt.rtsp_sub_url)}</code> <button class="copy-btn" data-copy="${esc(rt.rtsp_sub_url)}">Copy</button></div></div>` : ""}
        </div>
        <div class="cam-actions">
          <button class="btn sm primary" data-test="${c.id}">Test ONVIF</button>
          <button class="btn sm secondary" data-edit="${c.id}">Edit</button>
          ${c.discovery_hidden ? `<button class="btn sm secondary" data-readvertise="${c.id}">Re-advertise</button>` : ""}
          <button class="btn sm danger" data-delcam="${c.id}">Delete</button>
        </div>
      </div>
    `;
    grid.appendChild(card);
  }

  grid.querySelectorAll("[data-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await copyText(b.dataset.copy);
        toast("Copied: " + b.dataset.copy);
      } catch (err) {
        toast("Copy failed: " + err.message, true);
      }
    });
  });

  grid.querySelectorAll("[data-toggle]").forEach((b) => {
    b.addEventListener("click", async () => {
      const rt = camerasCache.find((x) => x.camera.id === b.dataset.toggle);
      if (!rt) return;
      await api(`/api/cameras/${rt.camera.id}`, {
        method: "PUT",
        body: JSON.stringify({ enabled: !rt.camera.enabled }),
      });
      toast(`Camera ${rt.camera.enabled ? "disabled" : "enabled"}`);
      refreshAll();
    });
  });

  grid.querySelectorAll("[data-test]").forEach((b) => {
    b.addEventListener("click", () => runSelfTest(b.dataset.test));
  });

  grid.querySelectorAll("[data-edit]").forEach((b) => {
    b.addEventListener("click", () => openEditModal(b.dataset.edit));
  });

  grid.querySelectorAll("[data-readvertise]").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/api/cameras/${b.dataset.readvertise}`, {
        method: "PUT",
        body: JSON.stringify({ discovery_hidden: false }),
      });
      toast("WS-Discovery re-advertised (Hello sent)");
      refreshAll();
    });
  });

  grid.querySelectorAll("[data-delcam]").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("Delete this virtual ONVIF camera?")) return;
      await api(`/api/cameras/${b.dataset.delcam}`, { method: "DELETE" });
      toast("Camera deleted");
      refreshAll();
    });
  });
}

function renderAccounts(accs) {
  const list = $("accountsList");
  const empty = $("accountsEmpty");
  list.innerHTML = "";
  if (!accs.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const a of accs) {
    const row = document.createElement("div");
    row.className = "account-item";
    const modeSelect =
      a.provider === "wyze" && a.stream_mode !== "bridge"
        ? `<select class="stream-mode-select" data-streammode="${a.id}" data-prev="${esc(a.stream_mode || "kvs")}" title="Switch Wyze streaming transport">
            <option value="kvs" ${(a.stream_mode || "kvs") === "kvs" ? "selected" : ""}>Cloud KVS WebRTC</option>
            <option value="p2p" ${a.stream_mode === "p2p" ? "selected" : ""}>Local P2P (wyze://)</option>
          </select>`
        : "";
    const reauthBtn =
      a.provider === "nest"
        ? `<button class="btn sm secondary" data-reauth="${a.id}">Re-authorize</button>`
        : "";
    row.innerHTML = `
      <div>
        <strong>${esc(a.name)}</strong> <span class="badge">${esc(a.provider.toUpperCase())}</span>
        <div class="muted">${esc(a.email || "")} ${a.last_sync ? "&bull; Synced " + esc(a.last_sync) : ""}</div>
        ${a.last_error ? `<div class="muted" style="color:var(--warn)">${esc(a.last_error)}</div>` : ""}
      </div>
      <div class="actions">
        ${modeSelect}
        ${reauthBtn}
        <button class="btn sm primary" data-sync="${a.id}">Sync</button>
        <button class="btn sm danger" data-delacc="${a.id}">Remove</button>
      </div>
    `;
    list.appendChild(row);
  }

  list.querySelectorAll("[data-reauth]").forEach((b) => {
    b.addEventListener("click", () => {
      const a = accountsCache.find((x) => x.id === b.dataset.reauth);
      if (!a) return;
      switchAccountProvider("nest");
      $("nestAccountId").value = a.id;
      $("nestName").value = a.name || "";
      $("nestProjectId").value = a.project_id || "";
      $("nestClientId").value = a.client_id || "";
      $("nestRedirectUri").value = a.redirect_uri || "https://www.google.com";
      $("nestClientSecret").value = "";
      $("nestClientSecret").required = !a.has_client_secret;
      $("nestClientSecret").placeholder = a.has_client_secret
        ? "Saved — leave blank to keep existing secret"
        : "GOCSPX-...";
      $("nestAuthCode").value = "";
      $("nestRefreshToken").value = "";
      $("nestError").classList.add("hidden");
      validateNestHints();
      $("nestPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
      $("btnNestAuthUrl").focus();
      toast("Pre-filled Google Nest credentials — click '1. Open Google Authorization' to re-authorize");
    });
  });

  list.querySelectorAll("[data-streammode]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      const id = sel.dataset.streammode;
      const next = sel.value;
      const prev = sel.dataset.prev || "kvs";
      sel.disabled = true;
      try {
        await api(`/api/accounts/${id}/stream-mode`, {
          method: "PUT",
          body: JSON.stringify({ stream_mode: next }),
        });
        sel.dataset.prev = next;
        toast(`Switched Wyze to ${next.toUpperCase()} mode`);
        refreshAll();
      } catch (err) {
        sel.value = prev;
        toast("Stream mode switch failed: " + err.message, true);
      } finally {
        sel.disabled = false;
      }
    });
  });

  list.querySelectorAll("[data-sync]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        const res = await api(`/api/accounts/${b.dataset.sync}/sync`, { method: "POST" });
        toast(`Synced ${res.cameras.length} camera(s)`);
        refreshAll();
      } catch (err) {
        toast("Sync failed: " + err.message, true);
      }
    });
  });

  list.querySelectorAll("[data-delacc]").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("Remove account and its discovered cameras?")) return;
      await api(`/api/accounts/${b.dataset.delacc}`, { method: "DELETE" });
      toast("Account removed");
      refreshAll();
    });
  });
}

function fillSettings(s) {
  $("setAdvertiseIP").value = s.advertise_ip || "";
  $("setNetworkMode").value = s.network_mode || "ports";
  $("setBasePort").value = s.base_onvif_port || 8001;
  $("setRtspPort").value = s.go2rtc_rtsp_port || 8554;
  $("setMacvlanParent").value = s.macvlan_parent || "eth0";
  $("setOnvifUser").value = s.default_onvif_user || "onvif";
  $("setOnvifPass").value = s.default_onvif_pass || "onvif1234";
  $("setWsDiscovery").checked = !s.ws_discovery_disabled;
  $("setDebugMode").checked = !!s.debug_mode;
  if ($("setHwAccel")) $("setHwAccel").value = s.hw_accel || "auto";
  if ($("diagDebugToggle")) $("diagDebugToggle").checked = !!s.debug_mode;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function stripAllSpaces(v) {
  return String(v ?? "").replace(/\s+/g, "");
}

// Show/hide password & API key toggles
document.querySelectorAll(".toggle-vis").forEach((btn) => {
  btn.addEventListener("click", () => {
    const inp = $(btn.dataset.target);
    if (!inp) return;
    const isHidden = inp.type === "password";
    inp.type = isHidden ? "text" : "password";
    btn.textContent = isHidden ? "Hide" : "Show";
  });
});

// Auto-strip spaces on non-password Wyze fields & trim leading/trailing spaces on password
["wyzeEmail", "wyzeApiId", "wyzeApiKey", "wyzeProxyUrl", "wyzeBridgeUrl", "wyzeAccessToken", "wyzeRefreshToken"].forEach((id) => {
  const el = $(id);
  if (!el) return;
  const clean = () => {
    const cleaned = stripAllSpaces(el.value);
    if (el.value !== cleaned) el.value = cleaned;
    validateWyzeHints();
  };
  el.addEventListener("input", clean);
  el.addEventListener("blur", clean);
});

$("wyzePassword").addEventListener("blur", () => {
  const trimmed = $("wyzePassword").value.trim();
  if ($("wyzePassword").value !== trimmed) $("wyzePassword").value = trimmed;
  validateWyzeHints();
});
$("wyzePassword").addEventListener("input", validateWyzeHints);

function setHint(id, text, cls) {
  const el = $(id);
  if (!el) return;
  el.textContent = text || "";
  el.className = "field-hint " + (cls || "muted");
}

function validateWyzeHints() {
  const email = stripAllSpaces($("wyzeEmail").value);
  const pw = $("wyzePassword").value.trim();
  const apiId = stripAllSpaces($("wyzeApiId").value);
  const apiKey = stripAllSpaces($("wyzeApiKey").value);

  if (!email) setHint("hintEmail", "", "muted");
  else if (EMAIL_RE.test(email)) setHint("hintEmail", "Valid email", "ok");
  else setHint("hintEmail", "Invalid email format", "err");

  if (!pw) setHint("hintPassword", "", "muted");
  else setHint("hintPassword", `${pw.length} chars`, "muted");

  if (!apiId) setHint("hintApiId", "", "muted");
  else if (UUID_RE.test(apiId)) setHint("hintApiId", "36/36 UUID ✓", "ok");
  else if (apiId.length > 36) setHint("hintApiId", `${apiId.length}/36 chars (too long or looks like API Key?)`, "err");
  else setHint("hintApiId", `${apiId.length}/36 chars — must be a full UUID`, "err");

  if (!apiKey) setHint("hintApiKey", "", "muted");
  else if (UUID_RE.test(apiKey)) setHint("hintApiKey", "Looks like a UUID — did you swap Key ID and API Key?", "err");
  else if (apiKey.length < 20) setHint("hintApiKey", `${apiKey.length} chars (looks truncated; expected ~60)`, "err");
  else setHint("hintApiKey", `${apiKey.length} chars ✓`, "ok");
}

// Wyze connect form
$("wyzeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnConnectWyze");
  const errBox = $("wyzeError");
  errBox.classList.add("hidden");
  errBox.textContent = "";

  const email = stripAllSpaces($("wyzeEmail").value);
  const password = $("wyzePassword").value.trim();
  const apiId = stripAllSpaces($("wyzeApiId").value);
  const apiKey = stripAllSpaces($("wyzeApiKey").value);
  const proxyUrl = stripAllSpaces($("wyzeProxyUrl").value);
  const bridgeUrl = stripAllSpaces($("wyzeBridgeUrl").value);
  const accessToken = stripAllSpaces($("wyzeAccessToken").value);
  const refreshToken = stripAllSpaces($("wyzeRefreshToken").value);

  $("wyzeEmail").value = email;
  $("wyzePassword").value = password;
  $("wyzeApiId").value = apiId;
  $("wyzeApiKey").value = apiKey;
  $("wyzeProxyUrl").value = proxyUrl;
  $("wyzeBridgeUrl").value = bridgeUrl;
  $("wyzeAccessToken").value = accessToken;
  $("wyzeRefreshToken").value = refreshToken;
  validateWyzeHints();

  const showErr = (msg) => {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  };

  if (!EMAIL_RE.test(email)) {
    return showErr("Please enter a valid Wyze email address.");
  }
  if (!accessToken) {
    if (!password || !apiId || !apiKey) {
      return showErr("Enter Password, Key ID, and API Key (or provide an existing Access Token under Advanced).");
    }
    if (!UUID_RE.test(apiId)) {
      if (UUID_RE.test(apiKey)) {
        return showErr("Key ID and API Key appear to be swapped (Key ID must be the 36-character UUID).");
      }
      return showErr(`Key ID must be a 36-character UUID (currently ${apiId.length} characters).`);
    }
    if (UUID_RE.test(apiKey)) {
      return showErr("API Key looks like a UUID; paste the 60-character API Key from the Wyze Developer Console.");
    }
    if (apiKey.length < 20) {
      return showErr(`API Key looks truncated (${apiKey.length} characters; Wyze API Keys are typically 60 characters).`);
    }
  }

  btn.disabled = true;
  try {
    const payload = {
      provider: "wyze",
      name: $("wyzeName").value.trim(),
      credentials: {
        email,
        password,
        api_id: apiId,
        api_key: apiKey,
        stream_mode: $("wyzeStreamMode").value,
        proxy_url: proxyUrl,
        bridge_url: bridgeUrl,
        access_token: accessToken,
        refresh_token: refreshToken,
        dtls: $("wyzeDtls").checked ? "true" : "false",
      },
    };
    const res = await api("/api/accounts", { method: "POST", body: JSON.stringify(payload) });
    if (res.mfa_required) {
      $("mfaAccountId").value = res.account.id;
      $("mfaPrompt").textContent = res.challenge.prompt_text || "Enter your 2FA verification code.";
      $("mfaCode").value = "";
      $("modalMfa").classList.remove("hidden");
    } else if (res.sync_error) {
      showErr("Connected account, but camera discovery failed: " + res.sync_error);
      refreshAll();
    } else {
      toast(`Connected Wyze & discovered ${(res.cameras || []).length} camera(s)`);
      $("wyzeForm").reset();
      $("wyzeStreamMode").value = "kvs";
      $("wyzeDtls").checked = true;
      validateWyzeHints();
      refreshAll();
    }
  } catch (err) {
    showErr("Wyze login failed: " + err.message);
    toast("Wyze login failed: " + err.message, true);
  } finally {
    btn.disabled = false;
  }
});

// Account provider switcher (Wyze / Google Nest)
function switchAccountProvider(which) {
  const isNest = which === "nest";
  $("provTabWyze").classList.toggle("active", !isNest);
  $("provTabNest").classList.toggle("active", isNest);
  $("wyzePanel").classList.toggle("hidden", isNest);
  $("nestPanel").classList.toggle("hidden", !isNest);
}
$("provTabWyze").addEventListener("click", () => switchAccountProvider("wyze"));
$("provTabNest").addEventListener("click", () => switchAccountProvider("nest"));

function extractNestAuthCode(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return "";
  if (trimmed.includes("://")) {
    try {
      const u = new URL(trimmed);
      const c = u.searchParams.get("code");
      if (c && c.trim()) return stripAllSpaces(c);
    } catch (_) {}
  }
  if (trimmed.startsWith("code=") || trimmed.includes("&code=")) {
    try {
      const params = new URLSearchParams(trimmed.replace(/^\?/, ""));
      const c = params.get("code");
      if (c && c.trim()) return stripAllSpaces(c);
    } catch (_) {}
  }
  return stripAllSpaces(trimmed);
}

["nestProjectId", "nestClientId", "nestClientSecret", "nestRedirectUri", "nestRefreshToken"].forEach((id) => {
  const el = $(id);
  if (!el) return;
  const clean = () => {
    const cleaned = stripAllSpaces(el.value);
    if (el.value !== cleaned) el.value = cleaned;
    validateNestHints();
  };
  el.addEventListener("input", clean);
  el.addEventListener("blur", clean);
});
$("nestAuthCode").addEventListener("input", validateNestHints);
$("nestAuthCode").addEventListener("blur", () => {
  const trimmed = $("nestAuthCode").value.trim();
  if ($("nestAuthCode").value !== trimmed) $("nestAuthCode").value = trimmed;
  validateNestHints();
});

function validateNestHints() {
  const projectId = stripAllSpaces($("nestProjectId").value);
  const clientId = stripAllSpaces($("nestClientId").value);
  const clientSecret = stripAllSpaces($("nestClientSecret").value);
  const authCode = extractNestAuthCode($("nestAuthCode").value);

  if (!projectId) setHint("hintNestProjectId", "", "muted");
  else if (UUID_RE.test(projectId)) setHint("hintNestProjectId", "36/36 UUID ✓", "ok");
  else setHint("hintNestProjectId", `${projectId.length}/36 chars — must be a full UUID`, "err");

  if (!clientId) setHint("hintNestClientId", "", "muted");
  else if (clientId.includes(".apps.googleusercontent.com")) setHint("hintNestClientId", "OAuth Client ID ✓", "ok");
  else setHint("hintNestClientId", "Expected *.apps.googleusercontent.com", "muted");

  if (!clientSecret) {
    if ($("nestAccountId").value.trim() && !$("nestClientSecret").required) {
      setHint("hintNestClientSecret", "Keeping saved OAuth Client Secret", "ok");
    } else {
      setHint("hintNestClientSecret", "", "muted");
    }
  } else setHint("hintNestClientSecret", `${clientSecret.length} chars ✓`, "muted");

  if (!$("nestAuthCode").value.trim()) setHint("hintNestAuthCode", "", "muted");
  else if (authCode) setHint("hintNestAuthCode", "Authorization code detected ✓", "ok");
  else setHint("hintNestAuthCode", "Could not detect code parameter", "err");
}

$("btnNestAuthUrl").addEventListener("click", () => {
  const errBox = $("nestError");
  errBox.classList.add("hidden");
  const projectId = stripAllSpaces($("nestProjectId").value);
  const clientId = stripAllSpaces($("nestClientId").value);
  const redirectUri = stripAllSpaces($("nestRedirectUri").value) || "https://www.google.com";
  $("nestProjectId").value = projectId;
  $("nestClientId").value = clientId;
  $("nestRedirectUri").value = redirectUri;
  validateNestHints();

  if (!UUID_RE.test(projectId)) {
    errBox.textContent = "Enter your 36-character Device Access Project ID before opening Google Authorization.";
    errBox.classList.remove("hidden");
    return;
  }
  if (!clientId) {
    errBox.textContent = "Enter your Google OAuth Client ID before opening Google Authorization.";
    errBox.classList.remove("hidden");
    return;
  }

  const params = new URLSearchParams({
    redirect_uri: redirectUri,
    access_type: "offline",
    prompt: "consent",
    client_id: clientId,
    response_type: "code",
    scope: "https://www.googleapis.com/auth/sdm.service",
  });
  const authUrl = `https://nestservices.google.com/partnerconnections/${encodeURIComponent(projectId)}/auth?${params.toString()}`;
  window.open(authUrl, "_blank", "noopener");
});

$("nestForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnConnectNest");
  const errBox = $("nestError");
  errBox.classList.add("hidden");
  errBox.textContent = "";

  const accountId = $("nestAccountId").value.trim();
  const projectId = stripAllSpaces($("nestProjectId").value);
  const clientId = stripAllSpaces($("nestClientId").value);
  const clientSecret = stripAllSpaces($("nestClientSecret").value);
  const redirectUri = stripAllSpaces($("nestRedirectUri").value) || "https://www.google.com";
  const authCode = extractNestAuthCode($("nestAuthCode").value);
  const refreshToken = stripAllSpaces($("nestRefreshToken").value);

  $("nestProjectId").value = projectId;
  $("nestClientId").value = clientId;
  $("nestClientSecret").value = clientSecret;
  $("nestRedirectUri").value = redirectUri;
  $("nestRefreshToken").value = refreshToken;
  validateNestHints();

  const showErr = (msg) => {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  };
  if (!UUID_RE.test(projectId)) {
    return showErr(`Device Access Project ID must be a 36-character UUID (currently ${projectId.length} characters).`);
  }
  const hasSavedSecret = !!accountId && !$("nestClientSecret").required;
  if (!clientId || (!clientSecret && !hasSavedSecret)) {
    return showErr("Enter your OAuth Client ID and OAuth Client Secret.");
  }
  if (!authCode && !refreshToken) {
    return showErr("Paste the redirected Google URL / Authorization Code (or an existing Refresh Token).");
  }

  btn.disabled = true;
  try {
    const payload = {
      provider: "nest",
      name: $("nestName").value.trim(),
      credentials: {
        project_id: projectId,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        auth_code: authCode,
        refresh_token: refreshToken,
      },
    };
    if (accountId) payload.account_id = accountId;
    const res = await api("/api/accounts", { method: "POST", body: JSON.stringify(payload) });
    if (res.sync_error) {
      showErr("Connected Google Nest account, but camera discovery failed: " + res.sync_error);
      refreshAll();
    } else {
      toast(`${accountId ? "Re-authorized" : "Connected"} Google Nest & discovered ${(res.cameras || []).length} camera(s)`);
      $("nestForm").reset();
      $("nestAccountId").value = "";
      $("nestClientSecret").required = true;
      $("nestClientSecret").placeholder = "GOCSPX-...";
      $("nestRedirectUri").value = "https://www.google.com";
      validateNestHints();
      refreshAll();
    }
  } catch (err) {
    showErr("Google Nest connection failed: " + err.message);
    toast("Google Nest connection failed: " + err.message, true);
  } finally {
    btn.disabled = false;
  }
});

// MFA submit
$("mfaForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const id = $("mfaAccountId").value;
    const res = await api(`/api/accounts/${id}/mfa`, {
      method: "POST",
      body: JSON.stringify({ code: $("mfaCode").value.trim() }),
    });
    $("modalMfa").classList.add("hidden");
    $("wyzeForm").reset();
    toast(`Verified & synced ${(res.cameras || []).length} camera(s)`);
    refreshAll();
  } catch (err) {
    toast("MFA failed: " + err.message, true);
  }
});

// Add custom stream
$("btnAddStream").addEventListener("click", () => $("modalStream").classList.remove("hidden"));
$("streamForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/cameras", {
      method: "POST",
      body: JSON.stringify({
        provider: "rtsp",
        name: $("camName").value.trim(),
        main_stream_url: $("camMainUrl").value.trim(),
        sub_stream_url: $("camSubUrl").value.trim(),
        codec_mode: $("camCodec").value,
        width: parseInt($("camWidth").value, 10) || 1920,
        height: parseInt($("camHeight").value, 10) || 1080,
        audio_enabled: true,
      }),
    });
    $("modalStream").classList.add("hidden");
    $("streamForm").reset();
    toast("Custom ONVIF camera added");
    refreshAll();
  } catch (err) {
    toast(err.message, true);
  }
});

// Add synthetic test pattern camera
$("btnAddTestCam").addEventListener("click", async () => {
  try {
    await api("/api/cameras/test-pattern", { method: "POST", body: JSON.stringify({}) });
    toast("Test pattern camera added");
    refreshAll();
  } catch (err) {
    toast(err.message, true);
  }
});

// Wyze Local RTSP helpers
const WYZE_LOCAL_RTSP_MODELS = new Set(["WYZE_CAKP2JFUS", "HL_CAM3", "WYZEC1-JZ", "WYZECP1_JEF"]);

function formatLocalRtspDisplay(meta) {
  if (!meta) return "";
  const scheme = (meta.rtsp_scheme || "rtsps").toLowerCase() === "rtsp" ? "rtsp" : "rtsps";
  const host = (meta.rtsp_host_override || meta.local_ip || "").trim();
  const port = meta.rtsp_port || (scheme === "rtsps" ? "322" : "554");
  const path = meta.rtsp_path || "/live";
  if (!host) return "";
  return `${scheme}://${host}:${port}${path.startsWith("/") ? path : "/" + path}`;
}

function parseWyzeRtspUrlInput(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  let u;
  try { u = new URL(s); } catch { return null; }
  const proto = u.protocol.replace(":", "").toLowerCase();
  if (proto !== "rtsp" && proto !== "rtsps" && proto !== "rtspx") return null;
  const scheme = proto === "rtsp" ? "rtsp" : "rtsps";
  const host = u.hostname || "";
  if (!host) return null;
  const port = u.port ? parseInt(u.port, 10) : (scheme === "rtsps" ? 322 : 554);
  if (!port || port < 1 || port > 65535) return null;
  let path = u.pathname || "/live";
  if (path === "/") path = "/live";
  if (u.search) path += u.search;
  return {
    scheme,
    port,
    path,
    host,
    username: decodeURIComponent(u.username || ""),
    password: decodeURIComponent(u.password || ""),
  };
}

let editCamState = { provider: "", localIp: "", wasLocalRtsp: false, hasSavedRtspPass: false, rtspEngine: "" };

function syncLocalRtspUiVisibility() {
  const isWyze = editCamState.provider === "wyze";
  const enabled = isWyze && $("editLocalRtspEnabled").checked;
  $("editLocalRtspFields").classList.toggle("hidden", !enabled);
  $("editCamMainUrl").disabled = enabled;
  $("editCamMainUrlHint").classList.toggle("hidden", !enabled);
}

$("editLocalRtspEnabled").addEventListener("change", syncLocalRtspUiVisibility);

$("editLocalRtspScheme").addEventListener("change", () => {
  editCamState.rtspEngine = "";
  const scheme = $("editLocalRtspScheme").value;
  const curPort = parseInt($("editLocalRtspPort").value, 10);
  if (scheme === "rtsps" && (!curPort || curPort === 554)) {
    $("editLocalRtspPort").value = "322";
  } else if (scheme === "rtsp" && (!curPort || curPort === 322)) {
    $("editLocalRtspPort").value = "554";
  }
});

["editLocalRtspPort", "editLocalRtspPath", "editLocalRtspHost"].forEach((id) => {
  $(id).addEventListener("input", () => { editCamState.rtspEngine = ""; });
});

function applyParsedLocalRtspPaste() {
  const raw = $("editLocalRtspPasteUrl").value.trim();
  if (!raw) {
    setHint("hintLocalRtspPaste", "", "muted");
    return;
  }
  const parsed = parseWyzeRtspUrlInput(raw);
  if (!parsed) {
    setHint("hintLocalRtspPaste", "Expected rtsp://user:pass@ip:554/live or rtsps://user:pass@ip:322/stream0", "err");
    return;
  }
  $("editLocalRtspScheme").value = parsed.scheme;
  $("editLocalRtspPort").value = String(parsed.port);
  $("editLocalRtspPath").value = parsed.path;
  editCamState.rtspEngine = "";
  if (parsed.username) $("editLocalRtspUser").value = parsed.username;
  if (parsed.password && parsed.password !== "REDACTED") $("editLocalRtspPass").value = parsed.password;
  if (parsed.host && editCamState.localIp && parsed.host.toLowerCase() === editCamState.localIp.toLowerCase()) {
    $("editLocalRtspHost").value = "";
  } else if (parsed.host) {
    $("editLocalRtspHost").value = parsed.host;
  }
  setHint("hintLocalRtspPaste", `Parsed ${parsed.scheme.toUpperCase()} (${parsed.host}:${parsed.port}${parsed.path})`, "ok");
}

["input", "blur"].forEach((ev) => {
  $("editLocalRtspPasteUrl").addEventListener(ev, applyParsedLocalRtspPaste);
});

function buildLocalRtspPayload() {
  const payload = {
    enabled: $("editLocalRtspEnabled").checked,
    scheme: $("editLocalRtspScheme").value,
    port: parseInt($("editLocalRtspPort").value, 10) || ($("editLocalRtspScheme").value === "rtsps" ? 322 : 554),
    path: $("editLocalRtspPath").value.trim() || "/live",
    username: $("editLocalRtspUser").value.trim(),
    password: $("editLocalRtspPass").value,
    host_override: $("editLocalRtspHost").value.trim(),
  };
  if (editCamState.rtspEngine) payload.engine = editCamState.rtspEngine;
  return payload;
}

$("btnTestLocalRtsp").addEventListener("click", async () => {
  const id = $("editCamId").value;
  const btn = $("btnTestLocalRtsp");
  const box = $("editLocalRtspTestResult");
  box.classList.remove("hidden");
  box.innerHTML = `<div class="muted">Testing RTSP/TLS handshake &amp; fetching snapshot (up to 18s)...</div>`;
  btn.disabled = true;
  try {
    const payload = buildLocalRtspPayload();
    payload.enabled = true;
    payload.engine = "auto";
    const res = await api(`/api/cameras/${id}/rtsp-test`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const stageBadge = res.probe && res.probe.stage ? ` <span class="badge err">Stage: ${esc(res.probe.stage.toUpperCase())}</span>` : "";
      box.innerHTML = `
        <div style="color:var(--err)"><strong>Test failed:</strong> ${esc(res.error || "Unknown error")}${stageBadge}</div>
        ${res.hint ? `<div class="muted" style="margin-top:4px;">${esc(res.hint)}</div>` : ""}
        ${res.display_url ? `<div class="muted" style="margin-top:4px;"><code>${esc(res.display_url)}</code></div>` : ""}
      `;
      return;
    }
    editCamState.rtspEngine = res.engine || "go2rtc";
    const engLabel = editCamState.rtspEngine === "ffmpeg" ? "FFmpeg RTSPS" : "go2rtc";
    const mediasText = (res.medias || []).length ? res.medias.map((m) => esc(m)).join(" &bull; ") : "Connected";
    const rec = res.recommended_codec_mode || "";
    const recLabel = rec === "passthrough" ? "Passthrough (lowest CPU/GPU)" : "Transcode H.264 + AAC";
    box.innerHTML = `
      <div class="rtsp-test-preview">
        ${res.snapshot_data_url ? `<img src="${res.snapshot_data_url}" alt="RTSP test preview">` : ""}
        <div class="stack" style="gap:4px;">
          <div style="color:var(--ok)"><strong>Stream OK via ${esc(engLabel)}</strong> (${esc(res.snapshot_bytes)} bytes)</div>
          <div class="muted"><code>${esc(res.display_url || "")}</code></div>
          <div class="muted">Codecs: ${mediasText}</div>
          ${rec ? `<div style="margin-top:4px;"><span class="muted">Recommended Codec Mode: <strong>${esc(recLabel)}</strong></span> <button type="button" class="btn sm secondary" id="btnApplyRecCodec">Apply</button></div>` : ""}
        </div>
      </div>
    `;
    const applyBtn = $("btnApplyRecCodec");
    if (applyBtn && rec) {
      applyBtn.addEventListener("click", () => {
        $("editCamCodec").value = rec;
        toast(`Codec Mode set to ${rec === "passthrough" ? "Passthrough" : "Transcode H.264 + AAC"} (click Save Changes to apply)`);
      });
    }
  } catch (err) {
    box.innerHTML = `<div style="color:var(--err)"><strong>Test error:</strong> ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

// Edit camera
function openEditModal(id) {
  const rt = camerasCache.find((x) => x.camera.id === id);
  if (!rt) return;
  const c = rt.camera;
  const meta = c.metadata || {};
  $("editCamId").value = c.id;
  $("editCamName").value = c.name;
  $("editCamPort").value = c.onvif_port;
  $("editCamIP").value = c.assigned_ip || "";
  $("editCamWidth").value = c.width || 1920;
  $("editCamHeight").value = c.height || 1080;
  $("editCamCodec").value = c.codec_mode || "passthrough";
  $("editCamAudio").checked = !!c.audio_enabled;
  $("editCamKeepAlive").checked = !!c.keep_alive;
  $("editCamMainUrl").value = c.main_stream_url;
  $("editCamSubUrl").value = c.sub_stream_url || "";

  const isWyze = c.provider === "wyze";
  const isLocalRtsp = isWyze && meta.local_rtsp === "true";
  const hasSavedPass = isWyze && meta.rtsp_has_pass === "true";
  editCamState = {
    provider: c.provider,
    localIp: (meta.local_ip || "").trim(),
    wasLocalRtsp: isLocalRtsp,
    hasSavedRtspPass: hasSavedPass,
    rtspEngine: isLocalRtsp ? (meta.rtsp_engine || "") : "",
  };
  $("editWyzeLocalRtspBox").classList.toggle("hidden", !isWyze);
  if (isWyze) {
    const supported = WYZE_LOCAL_RTSP_MODELS.has(String(c.model || "").toUpperCase());
    const badge = $("editLocalRtspModelBadge");
    badge.textContent = supported ? "Supported model" : "Requires Wyze RTSP firmware";
    badge.className = "badge " + (supported ? "ok" : "");
    $("editLocalRtspEnabled").checked = isLocalRtsp;
    $("editLocalRtspPasteUrl").value = "";
    setHint("hintLocalRtspPaste", "", "muted");
    const scheme = (meta.rtsp_scheme || "rtsps").toLowerCase() === "rtsp" ? "rtsp" : "rtsps";
    $("editLocalRtspScheme").value = scheme;
    $("editLocalRtspPort").value = meta.rtsp_port || (scheme === "rtsps" ? "322" : "554");
    $("editLocalRtspPath").value = meta.rtsp_path || "/live";
    $("editLocalRtspHost").value = meta.rtsp_host_override || "";
    $("editLocalRtspHost").placeholder = editCamState.localIp ? `Auto (${editCamState.localIp})` : "Auto from Wyze Sync";
    $("editLocalRtspUser").value = meta.rtsp_user || "";
    $("editLocalRtspPass").value = "";
    $("editLocalRtspPass").placeholder = hasSavedPass ? "Saved — leave blank to keep" : "Camera RTSP password";
    $("editLocalRtspTestResult").classList.add("hidden");
    $("editLocalRtspTestResult").innerHTML = "";
  }
  syncLocalRtspUiVisibility();
  $("modalEditCam").classList.remove("hidden");
}

$("editCamForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = $("editCamId").value;
  const isWyze = editCamState.provider === "wyze";
  const nowLocalRtsp = isWyze && $("editLocalRtspEnabled").checked;
  const manageLocalRtsp = isWyze && (editCamState.wasLocalRtsp || nowLocalRtsp);
  try {
    if (manageLocalRtsp) {
      await api(`/api/cameras/${id}/local-rtsp`, {
        method: "PUT",
        body: JSON.stringify(buildLocalRtspPayload()),
      });
    }
    const camPatch = {
      name: $("editCamName").value.trim(),
      onvif_port: parseInt($("editCamPort").value, 10),
      assigned_ip: $("editCamIP").value.trim(),
      width: parseInt($("editCamWidth").value, 10) || 1920,
      height: parseInt($("editCamHeight").value, 10) || 1080,
      codec_mode: $("editCamCodec").value,
      audio_enabled: $("editCamAudio").checked,
      keep_alive: $("editCamKeepAlive").checked,
    };
    if (!manageLocalRtsp) {
      camPatch.main_stream_url = $("editCamMainUrl").value.trim();
      camPatch.sub_stream_url = $("editCamSubUrl").value.trim();
    }
    await api(`/api/cameras/${id}`, {
      method: "PUT",
      body: JSON.stringify(camPatch),
    });
    $("modalEditCam").classList.add("hidden");
    toast("Camera updated");
    refreshAll();
  } catch (err) {
    toast(err.message, true);
  }
});

// Settings
$("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify({
        advertise_ip: $("setAdvertiseIP").value.trim(),
        network_mode: $("setNetworkMode").value,
        base_onvif_port: parseInt($("setBasePort").value, 10),
        go2rtc_rtsp_port: parseInt($("setRtspPort").value, 10),
        macvlan_parent: $("setMacvlanParent").value.trim(),
        default_onvif_user: $("setOnvifUser").value.trim(),
        default_onvif_pass: $("setOnvifPass").value.trim(),
        ws_discovery_disabled: !$("setWsDiscovery").checked,
        debug_mode: $("setDebugMode").checked,
        hw_accel: $("setHwAccel") ? $("setHwAccel").value : "auto",
      }),
    });
    toast("Settings saved & cameras reconciled");
    refreshAll();
  } catch (err) {
    toast(err.message, true);
  }
});

// Self-test
async function runSelfTest(id) {
  const box = $("testResults");
  box.innerHTML = `<div class="muted">Running UniFi ONVIF handshake probe...</div>`;
  $("modalTest").classList.remove("hidden");
  try {
    const res = await api(`/api/cameras/${id}/selftest`, { method: "POST" });
    box.innerHTML = res.steps.map((st) => `
      <div class="test-step ${st.passed ? "pass" : "fail"}">
        <div>
          <strong>${esc(st.name)}</strong>
          <div class="muted">${esc(st.detail)}</div>
        </div>
        <span class="badge ${st.passed ? "ok" : "err"}">${st.passed ? "PASS" : "FAIL"} (${esc(st.elapsed)})</span>
      </div>
    `).join("");
  } catch (err) {
    box.innerHTML = `<div class="test-step fail"><div><strong>Self-test error</strong><div class="muted">${esc(err.message)}</div></div></div>`;
  }
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

async function copyText(text) {
  const val = String(text ?? "");
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(val);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = val;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, val.length);
  const ok = document.execCommand("copy");
  document.body.removeChild(ta);
  if (!ok) {
    throw new Error("clipboard copy blocked by browser");
  }
}

// Diagnostics & Debug Mode
async function loadDiagnostics() {
  const feedsEl = $("diagFeeds");
  const logsEl = $("diagLogs");
  const source = $("diagLogSource") ? $("diagLogSource").value : "all";
  try {
    const [diag, logsData] = await Promise.all([
      api("/api/diagnostics?lines=200"),
      api(`/api/logs?lines=250&source=${encodeURIComponent(source)}`),
    ]);
    diagCache = diag;
    if ($("diagDebugToggle")) $("diagDebugToggle").checked = !!diag.debug_mode;
    if ($("setDebugMode")) $("setDebugMode").checked = !!diag.debug_mode;
    if ($("diagHardwareBadge")) {
      const hw = diag.hardware;
      if (hw && hw.active === "nvenc") {
        $("diagHardwareBadge").className = hw.nvenc_available ? "badge ok" : "badge warn";
        $("diagHardwareBadge").textContent = hw.nvenc_available ? "Encoder: NVIDIA NVENC GPU" : "Encoder: NVENC (probe failed)";
      } else if (hw) {
        $("diagHardwareBadge").className = "badge";
        $("diagHardwareBadge").textContent = "Encoder: CPU libx264";
      } else {
        $("diagHardwareBadge").textContent = "";
      }
    }

    const cams = diag.cameras || [];
    if (!cams.length) {
      feedsEl.innerHTML = `<div class="muted">No cameras configured yet.</div>`;
    } else {
      feedsEl.innerHTML = `
        <table class="diag-table">
          <thead>
            <tr>
              <th>Camera</th>
              <th>Backend</th>
              <th>Producers / Consumers</th>
              <th>RX / TX Bytes</th>
              <th>Status / Last Error</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${cams.map((c) => {
              const errText = c.last_snapshot_error || c.keep_alive_error || c.error || "";
              const medias = (c.active_medias || []).join(", ");
              const kaBadge = !c.keep_alive_enabled
                ? `<span class="badge">Keep-Alive: Off</span>`
                : c.keep_alive_active
                  ? `<span class="badge ok">Keep-Alive: Warm</span>`
                  : `<span class="badge warn">Keep-Alive: Reconnecting${c.keep_alive_reconnects ? ` (${c.keep_alive_reconnects})` : ""}</span>`;
              const extMain = Number.isFinite(c.external_main_consumers) ? c.external_main_consumers : c.main_consumers;
              return `
                <tr>
                  <td><strong>${esc(c.name)}</strong><div class="muted">${esc(c.provider.toUpperCase())} ${esc(c.model || "")}</div><div style="margin-top:4px;">${kaBadge}</div></td>
                  <td><code>${esc(c.stream_backend || "--")}</code></td>
                  <td>Main: ${c.main_producers}P / ${extMain} Ext (${c.main_consumers} Total)<br>Sub: ${c.sub_consumers}C${medias ? `<div class="muted">${esc(medias)}</div>` : ""}</td>
                  <td>${c.bytes_recv || 0} / ${c.bytes_send || 0}</td>
                  <td>${errText ? `<span style="color:var(--err)">${esc(errText)}</span>` : `<span class="badge ok">${c.running ? "Healthy" : "Stopped"}</span>`}</td>
                  <td style="white-space:nowrap;">
                    <button class="btn sm primary" data-probe="${esc(c.id)}">Probe Feed</button>
                    <button class="btn sm secondary" data-reconnect="${esc(c.id)}">Reconnect</button>
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
      feedsEl.querySelectorAll("[data-probe]").forEach((btn) => {
        btn.addEventListener("click", () => probeFeed(btn.dataset.probe, btn));
      });
      feedsEl.querySelectorAll("[data-reconnect]").forEach((btn) => {
        btn.addEventListener("click", () => reconnectFeed(btn.dataset.reconnect, btn));
      });
    }

    const entries = logsData.lines || [];
    logsEl.textContent = entries.length
      ? entries.map((e) => `${e.timestamp} [${e.source}] ${e.line}`).join("\n")
      : "(No buffered logs yet)";
    logsEl.scrollTop = logsEl.scrollHeight;
  } catch (err) {
    toast("Failed to load diagnostics: " + err.message, true);
  }
}

async function probeFeed(id, btn) {
  const outEl = $("diagProbeOutput");
  btn.disabled = true;
  outEl.classList.remove("hidden");
  outEl.textContent = "Running live signaling + go2rtc snapshot probe (up to ~20s)...";
  try {
    const res = await api(`/api/cameras/${id}/probe-stream`, { method: "POST" });
    outEl.textContent = JSON.stringify(res, null, 2);
    await loadDiagnostics();
  } catch (err) {
    outEl.textContent = "Probe failed: " + err.message;
  } finally {
    btn.disabled = false;
  }
}

async function reconnectFeed(id, btn) {
  btn.disabled = true;
  try {
    const res = await api(`/api/cameras/${id}/reconnect`, { method: "POST" });
    const msg = res.status === "stream_reset" ? "Stream soft-reset triggered" : "Full go2rtc reload triggered";
    toast(msg);
    await loadDiagnostics();
  } catch (err) {
    toast("Reconnect failed: " + err.message, true);
  } finally {
    btn.disabled = false;
  }
}

$("btnDiagRefresh").addEventListener("click", loadDiagnostics);
$("diagLogSource").addEventListener("change", loadDiagnostics);
$("diagDebugToggle").addEventListener("change", async () => {
  const enabled = $("diagDebugToggle").checked;
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify({ debug_mode: enabled }) });
    toast(`Debug mode ${enabled ? "enabled" : "disabled"}`);
    await loadDiagnostics();
  } catch (err) {
    toast("Failed to toggle debug mode: " + err.message, true);
  }
});
$("btnCopyDiag").addEventListener("click", async () => {
  try {
    const data = diagCache || await api("/api/diagnostics?lines=200");
    await copyText(JSON.stringify(data, null, 2));
    toast("Copied redacted diagnostics JSON");
  } catch (err) {
    toast("Copy failed: " + err.message, true);
  }
});
$("btnCopyLogs").addEventListener("click", async () => {
  try {
    await copyText($("diagLogs").textContent || "");
    toast("Copied recent logs");
  } catch (err) {
    toast("Copy failed: " + err.message, true);
  }
});
$("diagAutoRefresh").addEventListener("change", () => {
  if (diagTimer) {
    clearInterval(diagTimer);
    diagTimer = null;
  }
  if ($("diagAutoRefresh").checked) {
    diagTimer = setInterval(() => {
      if ($("tab-diagnostics").classList.contains("active")) {
        loadDiagnostics();
      }
    }, 5000);
  }
});

refreshAll();

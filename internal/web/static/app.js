const $ = (id) => document.getElementById(id);

let camerasCache = [];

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

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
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
        </div>
      </div>
      <div class="cam-body">
        <div class="cam-title-row">
          <div>
            <h3>${esc(c.name)}</h3>
            <div class="cam-meta">${esc(c.manufacturer)} ${esc(c.model)} &bull; ${c.width}x${c.height}</div>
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
          <div class="adopt-row"><span>RTSP</span><div><code>${esc(rt.rtsp_main_url)}</code> <button class="copy-btn" data-copy="${esc(rt.rtsp_main_url)}">Copy</button></div></div>
        </div>
        <div class="cam-actions">
          <button class="btn sm primary" data-test="${c.id}">Test ONVIF</button>
          <button class="btn sm secondary" data-edit="${c.id}">Edit</button>
          <button class="btn sm danger" data-delcam="${c.id}">Delete</button>
        </div>
      </div>
    `;
    grid.appendChild(card);
  }

  grid.querySelectorAll("[data-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      await navigator.clipboard.writeText(b.dataset.copy);
      toast("Copied: " + b.dataset.copy);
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
    row.innerHTML = `
      <div>
        <strong>${esc(a.name)}</strong> <span class="badge">${esc(a.provider.toUpperCase())}</span>
        <div class="muted">${esc(a.email || "")} ${a.last_sync ? "&bull; Synced " + esc(a.last_sync) : ""}</div>
        ${a.last_error ? `<div class="muted" style="color:var(--warn)">${esc(a.last_error)}</div>` : ""}
      </div>
      <div class="actions">
        <button class="btn sm primary" data-sync="${a.id}">Sync</button>
        <button class="btn sm danger" data-delacc="${a.id}">Remove</button>
      </div>
    `;
    list.appendChild(row);
  }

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
}

// Wyze connect form
$("wyzeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnConnectWyze");
  const errBox = $("wyzeError");
  errBox.classList.add("hidden");
  errBox.textContent = "";

  const accessToken = $("wyzeAccessToken").value.trim();
  const password = $("wyzePassword").value;
  const apiId = $("wyzeApiId").value.trim();
  const apiKey = $("wyzeApiKey").value.trim();

  if (!accessToken && (!password || !apiId || !apiKey)) {
    errBox.textContent = "Enter Password, Key ID, and API Key (or provide an existing Access Token under Advanced).";
    errBox.classList.remove("hidden");
    return;
  }

  btn.disabled = true;
  try {
    const payload = {
      provider: "wyze",
      name: $("wyzeName").value.trim(),
      credentials: {
        email: $("wyzeEmail").value.trim(),
        password,
        api_id: apiId,
        api_key: apiKey,
        proxy_url: $("wyzeProxyUrl").value.trim(),
        bridge_url: $("wyzeBridgeUrl").value.trim(),
        access_token: accessToken,
        refresh_token: $("wyzeRefreshToken").value.trim(),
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
      errBox.textContent = "Connected account, but camera discovery failed: " + res.sync_error;
      errBox.classList.remove("hidden");
      refreshAll();
    } else {
      toast(`Connected Wyze & discovered ${(res.cameras || []).length} camera(s)`);
      $("wyzeForm").reset();
      $("wyzeDtls").checked = true;
      refreshAll();
    }
  } catch (err) {
    errBox.textContent = "Wyze login failed: " + err.message;
    errBox.classList.remove("hidden");
    toast("Wyze login failed: " + err.message, true);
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

// Edit camera
function openEditModal(id) {
  const rt = camerasCache.find((x) => x.camera.id === id);
  if (!rt) return;
  const c = rt.camera;
  $("editCamId").value = c.id;
  $("editCamName").value = c.name;
  $("editCamPort").value = c.onvif_port;
  $("editCamIP").value = c.assigned_ip || "";
  $("editCamCodec").value = c.codec_mode || "passthrough";
  $("editCamAudio").checked = !!c.audio_enabled;
  $("editCamMainUrl").value = c.main_stream_url;
  $("editCamSubUrl").value = c.sub_stream_url || "";
  $("modalEditCam").classList.remove("hidden");
}

$("editCamForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = $("editCamId").value;
  try {
    await api(`/api/cameras/${id}`, {
      method: "PUT",
      body: JSON.stringify({
        name: $("editCamName").value.trim(),
        onvif_port: parseInt($("editCamPort").value, 10),
        assigned_ip: $("editCamIP").value.trim(),
        codec_mode: $("editCamCodec").value,
        audio_enabled: $("editCamAudio").checked,
        main_stream_url: $("editCamMainUrl").value.trim(),
        sub_stream_url: $("editCamSubUrl").value.trim(),
      }),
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

refreshAll();

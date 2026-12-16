const ALL_PERMS = [
  "voice_access",
  "camera_access",
  "memory_sync",
  "file_access",
  "research_access",
  "automation_access",
  "remote_control",
  "system_admin",
];

const TRUST_NAMES = [
  "LEVEL 0 — UNKNOWN",
  "LEVEL 1 — VERIFIED",
  "LEVEL 2 — TRUSTED",
  "LEVEL 3 — PRIMARY",
];

let state = null;
let currentChallenge = null;

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json();
  if (!res.ok && !data.hasOwnProperty("passed")) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function showToast(msg) {
  const el = document.getElementById("toastBanner");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 4500);
}

function logEnroll(msg) {
  const el = document.getElementById("enrollLog");
  el.textContent += `[${new Date().toLocaleTimeString()}] ${msg}\n`;
  el.scrollTop = el.scrollHeight;
}

function switchSection(secId, title) {
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.section === secId);
  });
  document.querySelectorAll(".panel-section").forEach((p) => {
    p.classList.toggle("active", p.id === `sec-${secId}`);
  });
  if (title) document.getElementById("pageTitle").textContent = title;
}

function renderKpis(summary) {
  const strip = document.getElementById("kpiStrip");
  const items = [
    ["Total Devices", summary.total_devices],
    ["Primary", summary.primary_devices],
    ["Trusted", summary.trusted_devices],
    ["Online", summary.online_devices],
    ["Revoked", summary.revoked_devices],
    ["Alerts", summary.security_alerts],
  ];
  strip.innerHTML = items
    .map(([k, v]) => `<div class="kpi-chip"><div class="k-num">${v}</div><div class="k-lbl">${k}</div></div>`)
    .join("");
}

function renderTopology(devices) {
  const svg = document.getElementById("topologySvg");
  const cx = 450;
  const cy = 130;
  const primary = devices.filter((d) => d.trust_level === 3 && !d.revoked);
  const others = devices.filter((d) => d.trust_level < 3 || d.revoked);

  let html = `
    <circle cx="${cx}" cy="${cy}" r="36" fill="rgba(0,229,255,0.12)" stroke="#00e5ff" stroke-width="2"/>
    <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="#00e5ff" font-size="11" font-weight="bold">NOIR22</text>
    <text x="${cx}" y="${cy + 12}" text-anchor="middle" fill="#9be7ff" font-size="9">OWNER CORE</text>
  `;

  const pCoords = [
    [180, 130],
    [720, 130],
  ];
  primary.forEach((d, idx) => {
    const [x, y] = pCoords[idx % 2];
    html += `
      <line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="#00e5ff" stroke-width="2" class="pulse-line"/>
      <rect x="${x - 95}" y="${y - 28}" width="190" height="56" rx="10" fill="#0e1828" stroke="#00e5ff"/>
      <text x="${x}" y="${y - 4}" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="bold">${d.name}</text>
      <text x="${x}" y="${y + 14}" text-anchor="middle" fill="#00e5ff" font-size="10">PRIMARY • ${d.connection_status}</text>
    `;
  });

  others.forEach((d, idx) => {
    const angle = ((idx + 1) / (others.length + 1)) * Math.PI;
    const x = cx + Math.cos(angle) * 230;
    const y = idx % 2 === 0 ? 40 : 220;
    const stroke = d.revoked ? "#ff4d6d" : d.trust_level >= 2 ? "#3b82f6" : "#64748b";
    html += `
      <line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="${stroke}" stroke-width="1.5" stroke-dasharray="4 4"/>
      <rect x="${x - 75}" y="${y - 18}" width="150" height="36" rx="8" fill="#0c1118" stroke="${stroke}"/>
      <text x="${x}" y="${y - 1}" text-anchor="middle" fill="#e6f1ff" font-size="10.5">${d.name.slice(0, 20)}</text>
      <text x="${x}" y="${y + 12}" text-anchor="middle" fill="${stroke}" font-size="9">${d.revoked ? "REVOKED" : TRUST_NAMES[d.trust_level]}</text>
    `;
  });

  svg.innerHTML = html;
}

function openDeviceDrawer(device) {
  const drawer = document.getElementById("deviceDrawer");
  document.getElementById("drawerTitle").textContent = device.name;
  const alertsHtml = device.security_alerts.length
    ? device.security_alerts.map((a) => `<div class="badge danger">${a}</div>`).join(" ")
    : `<span class="badge ok">No Active Security Alerts</span>`;

  document.getElementById("drawerBody").innerHTML = `
    <div class="stack-list">
      <div class="kv-box"><div class="k">Device Name &amp; Type</div><div class="v">${device.name} (${device.device_type})</div></div>
      <div class="kv-box"><div class="k">Model &amp; Operating System</div><div class="v">${device.model} — ${device.os_name} ${device.os_version}</div></div>
      <div class="kv-box"><div class="k">Owner Verification Status</div><div class="v">${device.owner_verified ? "VERIFIED OWNER" : "UNVERIFIED / ISOLATED"}</div></div>
      <div class="kv-box"><div class="k">Connection Status</div><div class="v">${device.connection_status}</div></div>
      <div class="kv-box"><div class="k">Last Active Time</div><div class="v">${device.last_active}</div></div>
      <div class="kv-box"><div class="k">Device Trust Level</div><div class="v">${TRUST_NAMES[device.trust_level] || device.trust_level}</div></div>
      <div class="kv-box"><div class="k">Permissions Granted</div><div class="v">${device.permissions.length ? device.permissions.join(", ") : "None (Least-Privilege Locked)"}</div></div>
      <div class="kv-box"><div class="k">Available Storage &amp; Resource Usage</div><div class="v">${device.storage_free_gb} GB free / ${device.storage_total_gb} GB total • CPU ${device.cpu_usage_pct}% • RAM ${device.ram_usage_pct}%</div></div>
      <div class="kv-box"><div class="k">NOIR22 Version</div><div class="v">v${device.noir22_version}</div></div>
      <div class="kv-box"><div class="k">Synchronization Status</div><div class="v">${device.sync_status}</div></div>
      <div class="kv-box"><div class="k">Security Alerts</div><div class="v">${alertsHtml}</div></div>
    </div>
  `;
  drawer.classList.remove("hidden");
}

function renderDevices(devices) {
  const grid = document.getElementById("trustedDevicesGrid");
  grid.innerHTML = "";
  devices.forEach((d) => {
    const card = document.createElement("div");
    card.className = `device-card ${d.revoked ? "revoked" : ""}`;
    card.innerHTML = `
      <div class="card-head">
        <h3>${d.name}</h3>
        <span class="badge ${d.revoked ? "danger" : d.trust_level === 3 ? "cyan" : "blue"}">
          ${d.revoked ? "REVOKED" : TRUST_NAMES[d.trust_level]}
        </span>
      </div>
      <div class="device-meta">${d.model} • ${d.os_name} ${d.os_version} • ${d.connection_status}</div>
      <div class="device-meta">Sync: <strong>${d.sync_status}</strong> • v${d.noir22_version}</div>
      <div class="perm-tags">
        ${(d.permissions.length ? d.permissions : ["isolated_no_perms"]).map((p) => `<span class="perm-tag">${p}</span>`).join("")}
      </div>
    `;
    card.onclick = () => openDeviceDrawer(d);
    grid.appendChild(card);
  });
}

function renderPermissionsMatrix(devices) {
  const box = document.getElementById("permissionsMatrix");
  box.innerHTML = "";
  devices
    .filter((d) => d.trust_level >= 2 && !d.revoked)
    .forEach((d) => {
      const row = document.createElement("div");
      row.className = "stack-item";
      const checkboxes = ALL_PERMS.map((p) => {
        const checked = d.permissions.includes(p) ? "checked" : "";
        const disabled = p === "system_admin" && d.trust_level < 3 ? "disabled" : "";
        return `<label class="checkbox-inline"><input type="checkbox" data-perm="${p}" ${checked} ${disabled}/> ${p}</label>`;
      }).join(" ");
      row.innerHTML = `
        <div style="width:100%">
          <strong>${d.name}</strong> <span class="muted">(${TRUST_NAMES[d.trust_level]})</span>
          <div class="mfa-actions" style="margin-top:8px;">${checkboxes}</div>
          <button class="btn primary save-perm-btn">Save Permissions</button>
        </div>
      `;
      row.querySelector(".save-perm-btn").onclick = async () => {
        const selected = Array.from(row.querySelectorAll("input[type=checkbox]:checked")).map((i) => i.dataset.perm);
        try {
          await api(`/api/devices/${d.device_id}/permissions`, {
            method: "POST",
            body: JSON.stringify({ permissions: selected }),
          });
          showToast(`Updated permissions for ${d.name}`);
          await refreshAll();
        } catch (err) {
          showToast(`Permission update blocked: ${err.message}`);
        }
      };
      box.appendChild(row);
    });
}

function renderPrimaryAndQueue(devices, challenges) {
  const pGrid = document.getElementById("primaryDevicesGrid");
  pGrid.innerHTML = devices
    .filter((d) => d.trust_level === 3 && !d.revoked)
    .map(
      (d) => `<div class="device-card"><h3>${d.name}</h3><div class="device-meta">${d.device_id} • ${d.connection_status}</div><span class="badge cyan">ROOT PRIMARY AUTHORITY</span></div>`
    )
    .join("");

  const qList = document.getElementById("enrollmentQueueList");
  qList.innerHTML = challenges.length
    ? challenges
        .map(
          (c) => `
          <div class="stack-item">
            <div>
              <strong>${c.device_name}</strong> (${c.device_type}) — <code>${c.challenge_id}</code>
              <div class="muted">Status: ${c.status} • Factors: ${c.factors_passed.join(", ") || "none"} • Failed attempts: ${c.failed_attempts}</div>
            </div>
            <div class="mfa-actions">
              <button class="btn" onclick="quickPrimaryApprove('${c.challenge_id}')">Approve</button>
              <button class="btn danger" onclick="quickPrimaryReject('${c.challenge_id}')">Reject</button>
            </div>
          </div>`
        )
        .join("")
    : `<div class="muted">No pending enrollment requests.</div>`;
}

window.quickPrimaryApprove = async (challengeId) => {
  await api("/api/enrollment/primary-approve", { method: "POST", body: JSON.stringify({ challenge_id: challengeId }) });
  showToast(`Approved challenge ${challengeId} from Primary Windows Laptop`);
  await refreshAll();
};

window.quickPrimaryReject = async (challengeId) => {
  await api("/api/enrollment/primary-reject", { method: "POST", body: JSON.stringify({ challenge_id: challengeId }) });
  showToast(`Rejected challenge ${challengeId}`);
  await refreshAll();
};

function renderLostAndRevocations(devices, revocations) {
  const lostList = document.getElementById("lostStolenList");
  lostList.innerHTML = "";
  devices
    .filter((d) => !d.revoked)
    .forEach((d) => {
      const item = document.createElement("div");
      item.className = "stack-item";
      item.innerHTML = `
        <div>
          <strong>${d.name}</strong> <span class="muted">(${d.connection_status} • ${TRUST_NAMES[d.trust_level]})</span>
        </div>
        <div class="mfa-actions">
          <button class="btn danger">Lock &amp; Revoke</button>
          <button class="btn danger-outline">Revoke + Purge NOIR22 Data</button>
        </div>
      `;
      const [btnLock, btnPurge] = item.querySelectorAll("button");
      btnLock.onclick = async () => {
        await api(`/api/devices/${d.device_id}/revoke`, {
          method: "POST",
          body: JSON.stringify({ reason: "Reported lost/stolen by owner", lock_device: true, purge_noir22_data: false }),
        });
        showToast(`Revoked ${d.name}`);
        await refreshAll();
      };
      btnPurge.onclick = async () => {
        await api(`/api/devices/${d.device_id}/revoke`, {
          method: "POST",
          body: JSON.stringify({ reason: "Stolen — purge NOIR22 encrypted app data", lock_device: true, purge_noir22_data: true }),
        });
        showToast(`Revoked & queued NOIR22-only purge for ${d.name}`);
        await refreshAll();
      };
      lostList.appendChild(item);
    });

  const revList = document.getElementById("revocationHistoryList");
  revList.innerHTML = revocations.length
    ? revocations
        .map(
          (r) => `
          <div class="stack-item">
            <div>
              <strong>${r.device_id}</strong> — <span class="badge danger">${r.state}</span>
              <div class="muted">Reason: ${r.reason} • Key FP: <code>${r.key_fingerprint}</code></div>
            </div>
            <button class="btn" onclick="testReconnect('${r.device_id}')">Test Reconnect Enforcement</button>
          </div>`
        )
        .join("")
    : `<div class="muted">No revoked devices recorded.</div>`;
}

window.testReconnect = async (deviceId) => {
  const res = await fetch(`/api/devices/${deviceId}/reconnect-check`, { method: "POST" });
  const data = await res.json();
  showToast(data.message || JSON.stringify(data));
  await refreshAll();
};

function renderLogs(events, chainValid) {
  document.getElementById("auditChainPill").textContent = chainValid ? "Audit Chain: VALID (SHA-256)" : "Audit Chain: TAMPER DETECTED";
  document.getElementById("logIntegrityBadge").textContent = chainValid ? "CHAIN VERIFIED" : "INTEGRITY ALERT";
  document.getElementById("auditTableBody").innerHTML = events
    .map(
      (e) => `<tr><td>${e.seq}</td><td>${e.timestamp.slice(11, 19)}</td><td>${e.category}</td><td>${e.action}</td><td>${e.actor_id}</td><td>${e.target_id || "-"}</td><td>${e.outcome}</td></tr>`
    )
    .join("");
}

function renderSyncAndHealth(data) {
  const sync = data.sync;
  document.getElementById("syncOverviewBox").innerHTML = `
    <div class="kv-box"><div class="k">Encrypted Memory Items</div><div class="v">${sync.memory_count}</div></div>
    <div class="kv-box"><div class="k">Tasks / Notifications</div><div class="v">${sync.task_count} / ${sync.notification_count}</div></div>
    <div class="kv-box"><div class="k">Offline Queue Depth</div><div class="v">${sync.offline_queue_depth}</div></div>
    <div class="kv-box"><div class="k">Latest Voice Handoff</div><div class="v">${sync.voice_handoff ? `${sync.voice_handoff.from_device_id} → ${sync.voice_handoff.to_device_id}` : "None"}</div></div>
  `;

  document.getElementById("healthGrid").innerHTML = data.devices
    .map(
      (d) => `<div class="device-card"><h3>${d.name}</h3><div class="device-meta">${d.connection_status} • Sync: ${d.sync_status}</div><div>Storage Free: ${d.storage_free_gb}/${d.storage_total_gb} GB • CPU ${d.cpu_usage_pct}% • RAM ${d.ram_usage_pct}%</div></div>`
    )
    .join("");

  document.getElementById("activeSessionsList").innerHTML = data.active_sessions.length
    ? data.active_sessions
        .map((s) => `<div class="stack-item"><span><strong>${s.session_id}</strong>: ${s.initiator_device_id} ↔ ${s.peer_device_id}</span><span class="badge cyan">TTL ${s.expires_in_sec}s</span></div>`)
        .join("")
    : `<div class="muted">No active sessions.</div>`;

  const adapters = Object.entries(data.platform_adapters || {});
  const cands = (data.discovered_candidates || []).map(
    (c) => `<div class="device-card"><h3>LAN Peer: ${c.device_name}</h3><div class="device-meta">${c.endpoint_url}</div><span class="badge danger">UNTRUSTED (Wi-Fi != Trust)</span></div>`
  );
  document.getElementById("adaptersGrid").innerHTML =
    adapters
      .map(([k, v]) => `<div class="device-card"><h3>Adapter: ${k}</h3><div class="device-meta">${v.family} • ${v.keystore}</div><span class="badge blue">MODULAR READY</span></div>`)
      .join("") + cands.join("");
}

async function renderInstallerCatalog() {
  const res = await api("/api/installer/catalog");
  document.getElementById("installerCatalogGrid").innerHTML = res.catalog
    .map(
      (p) => `
      <div class="device-card">
        <div class="card-head"><h3>${p.display_name}</h3><span class="badge ${p.status === "available" ? "cyan" : "blue"}">${p.status}</span></div>
        <div class="device-meta">${p.target_os} • ${p.architecture} • v${p.version}</div>
        <div class="muted">SHA-256: <code>${p.sha256.slice(0, 20)}...</code></div>
        <div class="muted" style="margin-top:6px;">Signed &amp; Verified: ${p.signature_verified} • Auto-Exec: ${p.auto_execute}</div>
      </div>`
    )
    .join("");
}

async function refreshAll() {
  state = await api("/api/overview");
  document.getElementById("ownerIdText").textContent = `${state.owner.display_name} (${state.owner.owner_id})`;
  document.getElementById("ownerDetailBox").innerHTML = `
    <div class="kv-box"><div class="k">Canonical Owner ID</div><div class="v">${state.owner.owner_id}</div></div>
    <div class="kv-box"><div class="k">Root Ed25519 Public Key</div><div class="v">${state.owner.root_public_key_b64}</div></div>
    <div class="kv-box"><div class="k">Ecosystem Version</div><div class="v">v${state.owner.version}</div></div>
    <div class="kv-box"><div class="k">Recovery Key Fingerprint</div><div class="v">${state.owner.recovery_key_fingerprint || "Not set"}</div></div>
  `;
  renderKpis(state.summary);
  renderTopology(state.devices);
  renderDevices(state.devices);
  renderPermissionsMatrix(state.devices);
  renderPrimaryAndQueue(state.devices, state.challenges);
  renderLostAndRevocations(state.devices, state.revocations);
  renderLogs(state.audit_events, state.audit_chain_valid);
  renderSyncAndHealth(state);
}

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.onclick = () => switchSection(btn.dataset.section, btn.textContent);
  });
  document.getElementById("closeDrawerBtn").onclick = () => {
    document.getElementById("deviceDrawer").classList.add("hidden");
  };
  const shutdownBtn = document.getElementById("btnShutdownApp");
  if (shutdownBtn) {
    shutdownBtn.onclick = async () => {
      try {
        await api("/api/system/shutdown", { method: "POST" });
      } catch (_e) {}
      document.getElementById("desktopEngineBadge").textContent = "KERNEL: STOPPING...";
      window.close();
    };
  }

  document.getElementById("startEnrollForm").onsubmit = async (e) => {
    e.preventDefault();
    const res = await api("/api/enrollment/start", {
      method: "POST",
      body: JSON.stringify({
        device_name: document.getElementById("enrollDeviceName").value,
        device_type: document.getElementById("enrollDeviceType").value,
        model: document.getElementById("enrollModel").value,
        os_name: document.getElementById("enrollOsName").value,
        os_version: document.getElementById("enrollOsVersion").value,
        cleanup_on_unauthorized: document.getElementById("enrollCleanupPolicy").checked,
      }),
    });
    currentChallenge = res.challenge;
    document.getElementById("enrollmentWorkspace").classList.remove("hidden");
    document.getElementById("qrSvgHost").innerHTML = res.qr_svg;
    document.getElementById("chIdLabel").textContent = currentChallenge.challenge_id;
    document.getElementById("chCodeLabel").textContent = currentChallenge.pairing_code;
    document.getElementById("chStatusLabel").textContent = currentChallenge.status;
    document.getElementById("chFactorsLabel").textContent = "None";
    document.getElementById("enrollLog").textContent = "";
    logEnroll(`Prompt: ${res.prompt}`);
    logEnroll(`Isolated install created for ${res.device.device_id} (LEVEL 0 - UNKNOWN).`);
    await refreshAll();
  };

  const updateChallengeUI = (ch, msg) => {
    if (ch) {
      currentChallenge = ch;
      document.getElementById("chStatusLabel").textContent = ch.status;
      document.getElementById("chFactorsLabel").textContent = ch.factors_passed.join(", ") || "None";
    }
    logEnroll(msg);
  };

  document.getElementById("btnVerifyPassword").onclick = async () => {
    const pw = document.getElementById("enrollPasswordInput").value;
    const res = await api("/api/enrollment/verify-password", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, password: pw }),
    });
    updateChallengeUI(res.challenge, res.passed ? "Password verified." : `Password denied: ${res.reason || res.error}`);
  };

  document.getElementById("btnVerifyVoiceLive").onclick = async () => {
    const res = await api("/api/enrollment/verify-voice", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, mode: "live_owner" }),
    });
    updateChallengeUI(res.challenge, res.passed ? `Voice verified (score ${res.similarity_score}).` : `Voice rejected: ${res.reason}`);
  };

  document.getElementById("btnVerifyVoiceSpoof").onclick = async () => {
    const res = await api("/api/enrollment/verify-voice", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, mode: "prerecorded_spoof" }),
    });
    updateChallengeUI(res.challenge, `Anti-spoof check: ${res.reason}`);
  };

  document.getElementById("btnVerifyFaceLive").onclick = async () => {
    const res = await api("/api/enrollment/verify-face", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, mode: "live_owner" }),
    });
    updateChallengeUI(res.challenge, res.passed ? `Face verified (score ${res.similarity_score}).` : `Face rejected: ${res.reason}`);
  };

  document.getElementById("btnVerifyFaceSpoof").onclick = async () => {
    const res = await api("/api/enrollment/verify-face", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, mode: "photo_spoof" }),
    });
    updateChallengeUI(res.challenge, `Liveness anti-spoof check: ${res.reason}`);
  };

  document.getElementById("btnPrimaryApprove").onclick = async () => {
    const res = await api("/api/enrollment/primary-approve", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id, pairing_code: currentChallenge.pairing_code }),
    });
    updateChallengeUI(res.challenge, "Approved by Primary Windows Laptop.");
  };

  document.getElementById("btnPrimaryReject").onclick = async () => {
    const res = await api("/api/enrollment/primary-reject", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id }),
    });
    updateChallengeUI(res.challenge, "Enrollment rejected by Primary Windows Laptop.");
    await refreshAll();
  };

  document.getElementById("btnDisconnectPairing").onclick = async () => {
    const res = await api("/api/enrollment/disconnect", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentChallenge.challenge_id }),
    });
    updateChallengeUI(res.challenge, "Disconnected mid-pairing; challenge invalidated and device isolated.");
    await refreshAll();
  };

  document.getElementById("btnFinalizeEnroll").onclick = async () => {
    try {
      const res = await api("/api/enrollment/finalize", {
        method: "POST",
        body: JSON.stringify({ challenge_id: currentChallenge.challenge_id }),
      });
      logEnroll(`Connected to canonical owner ${res.owner_id} as TRUSTED device!`);
      showToast(`Device enrolled to canonical owner ${res.owner_id}`);
      await refreshAll();
    } catch (err) {
      logEnroll(`Finalization blocked: ${err.message}`);
    }
  };

  let airgapOffer = null;
  let airgapResp = null;
  let airgapCompleted = null;
  const logAirgap = (msg) => {
    const el = document.getElementById("airgapLog");
    el.textContent += `[${new Date().toLocaleTimeString()}] ${msg}\n`;
    el.scrollTop = el.scrollHeight;
  };

  document.getElementById("btnAirgapOffer").onclick = async () => {
    airgapOffer = await api("/api/offline/airgap/offer", {
      method: "POST",
      body: JSON.stringify({ pairing_code: currentChallenge ? currentChallenge.pairing_code : "424242" }),
    });
    document.getElementById("airgapOfferSvg").innerHTML = airgapOffer.offer_qr_svg;
    logAirgap(`Offer QR created (${airgapOffer.offer_id}) — Wi-Fi: false, Bluetooth: false.`);
  };

  document.getElementById("btnAirgapRespond").onclick = async () => {
    if (!airgapOffer) return showToast("Click '1. Generate Air-Gap Offer QR' first.");
    airgapResp = await api("/api/offline/airgap/respond", {
      method: "POST",
      body: JSON.stringify({ offer_qr_json: airgapOffer.offer_qr_json }),
    });
    document.getElementById("airgapRespSvg").innerHTML = airgapResp.response_qr_svg;
    document.getElementById("airgapSasLabel").textContent = airgapResp.sas_code;
    logAirgap(`Mobile signed Response QR offline. Visual SAS: ${airgapResp.sas_code}`);
  };

  document.getElementById("btnAirgapComplete").onclick = async () => {
    if (!airgapResp) return showToast("Run Step 2 first.");
    airgapCompleted = await api("/api/offline/airgap/complete", {
      method: "POST",
      body: JSON.stringify({ response_qr_json: airgapResp.response_qr_json }),
    });
    const keysMatch = airgapCompleted.session_key_b64 === airgapResp.session_key_b64;
    logAirgap(`Handshake completed! Identical AES-256-GCM key derived offline: ${keysMatch} (SAS ${airgapCompleted.sas_code})`);
    showToast(`Offline Air-Gap Paired! SAS ${airgapCompleted.sas_code}`);
    await refreshAll();
  };

  document.getElementById("btnAcousticChirp").onclick = async () => {
    const token = airgapOffer ? airgapOffer.acoustic_token.slice(0, 24) : "NOIR22-CHIRP-424242";
    const player = document.getElementById("acousticPlayer");
    player.src = `/api/offline/acoustic/chirp.wav?token=${encodeURIComponent(token)}&t=${Date.now()}`;
    player.classList.remove("hidden");
    player.play().catch(() => {});
    const dec = await api("/api/offline/acoustic/decode", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
    logAirgap(`Acoustic FSK chirp emitted (1850/2650 Hz) & CRC16 decoded: '${dec.decoded_token}'`);
  };

  document.getElementById("btnExportCapsule").onclick = async () => {
    if (!airgapCompleted) return showToast("Complete Step 3 first.");
    const exp = await api("/api/offline/capsule/export", {
      method: "POST",
      body: JSON.stringify({
        offer_id: airgapCompleted.offer_id,
        payload: { memory: "Synced via zero-radio offline capsule", ts: new Date().toISOString() },
      }),
    });
    const imp = await api("/api/offline/capsule/import", {
      method: "POST",
      body: JSON.stringify({ capsule: exp.capsule, session_key_b64: airgapResp.session_key_b64 }),
    });
    logAirgap(`Encrypted USB/Optical capsule verified (${exp.capsule.sha256_plaintext.slice(0, 16)}...): ${JSON.stringify(imp.decrypted_payload)}`);
  };

  document.getElementById("btnCheckCompat").onclick = async () => {
    const res = await api("/api/installer/compatibility", {
      method: "POST",
      body: JSON.stringify({
        os_name: document.getElementById("compatOs").value,
        ram_gb: Number(document.getElementById("compatRam").value),
        storage_free_gb: Number(document.getElementById("compatStorage").value),
      }),
    });
    const el = document.getElementById("compatResult");
    el.classList.remove("hidden");
    el.textContent = res.compatible ? `Compatible: ${res.os_name} meets all NOIR22 requirements.` : `Incompatible: ${res.issues.join("; ")}`;
  };

  document.getElementById("btnUpgradeVer").onclick = async () => {
    const res = await api("/api/installer/upgrade", { method: "POST", body: JSON.stringify({ new_version: "2.3.0" }) });
    showToast(`Upgraded to v${res.upgraded_to}; Owner ID preserved: ${res.owner_id_preserved}`);
    await refreshAll();
  };

  document.getElementById("btnGenRecovery").onclick = async () => {
    const res = await api("/api/recovery/generate", { method: "POST" });
    const el = document.getElementById("recoveryOutput");
    el.classList.remove("hidden");
    el.innerHTML = `New Recovery Key (store offline securely): <code>${res.recovery_key}</code>`;
    document.getElementById("recoverKeyInput").value = res.recovery_key;
    await refreshAll();
  };

  document.getElementById("btnTestRecover").onclick = async () => {
    const key = document.getElementById("recoverKeyInput").value;
    const res = await api("/api/recovery/recover", { method: "POST", body: JSON.stringify({ recovery_key: key }) });
    showToast(`Owner access recovered for ${res.owner_id}`);
  };

  document.getElementById("btnAddMemory").onclick = async () => {
    await api("/api/sync/memory", {
      method: "POST",
      body: JSON.stringify({
        title: document.getElementById("syncMemTitle").value,
        content: document.getElementById("syncMemContent").value,
      }),
    });
    showToast("Encrypted memory item saved to NOIR22 vault");
    await refreshAll();
  };

  document.getElementById("btnVoiceHandoff").onclick = async () => {
    await api("/api/sync/voice-handoff", { method: "POST", body: JSON.stringify({}) });
    showToast("Voice session handed off from Primary Windows Laptop to Primary Android Mobile");
    await refreshAll();
  };

  document.getElementById("btnRegisterLanCand").onclick = async () => {
    await api("/api/discovery/register-candidate", {
      method: "POST",
      body: JSON.stringify({
        device_id: document.getElementById("lanCandId").value,
        device_name: document.getElementById("lanCandName").value,
      }),
    });
    showToast("LAN candidate discovered — trust remains FALSE until owner verification");
    await refreshAll();
  };

  await refreshAll();
  await renderInstallerCatalog();

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onmessage = () => refreshAll();
});

"use strict";

const $ = id => document.getElementById(id);
let keysCache = [];

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Có lỗi xảy ra.");
  return data;
}

function showLogin() {
  $("loginCard").classList.remove("hidden");
  $("dashboard").classList.add("hidden");
}

function showDashboard() {
  $("loginCard").classList.add("hidden");
  $("dashboard").classList.remove("hidden");
  refreshAll();
}

async function checkSession() {
  try {
    await api("/api/admin/me");
    showDashboard();
  } catch {
    showLogin();
  }
}

$("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  $("loginMessage").textContent = "Đang đăng nhập...";
  $("loginMessage").className = "message";

  try {
    await api("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({
        username: $("username").value.trim(),
        password: $("password").value
      })
    });
    $("password").value = "";
    showDashboard();
  } catch (error) {
    $("loginMessage").textContent = error.message;
    $("loginMessage").className = "message error";
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try { await api("/api/admin/logout", { method: "POST", body: "{}" }); }
  finally { showLogin(); }
});

async function refreshAll() {
  await Promise.all([loadStats(), loadKeys()]);
}

async function loadStats() {
  const data = await api("/api/admin/stats");
  $("totalKeys").textContent = data.total;
  $("activeKeys").textContent = data.active;
  $("revokedKeys").textContent = data.revoked;
  $("totalDevices").textContent = data.devices;
}

async function loadKeys() {
  keysCache = await api("/api/admin/keys");
  renderKeys();
}

function renderKeys() {
  const query = $("search").value.trim().toLowerCase();
  const list = $("keysList");
  list.replaceChildren();

  const filtered = keysCache.filter(k =>
    k.key_preview.toLowerCase().includes(query) ||
    String(k.id).includes(query)
  );

  if (!filtered.length) {
    list.textContent = "Không tìm thấy Key.";
    list.className = "keys-list muted";
    return;
  }

  list.className = "keys-list";

  filtered.forEach(k => {
    const row = document.createElement("article");
    row.className = "key-row";

    const top = document.createElement("div");
    top.className = "key-row-top";

    const code = document.createElement("code");
    code.textContent = k.key_preview;

    const status = document.createElement("strong");
    const expired = k.expires_at && new Date(k.expires_at) <= new Date();
    status.className = k.status === "active" && !expired ? "status-active" : "status-revoked";
    status.textContent = expired ? "EXPIRED" : k.status.toUpperCase();

    top.append(code, status);

    const meta = document.createElement("div");
    meta.className = "key-meta";
    meta.textContent =
      `ID: ${k.id} • Thiết bị: ${k.device_count}/${k.max_devices} • Hết hạn: ${
        k.expires_at ? new Date(k.expires_at).toLocaleString() : "Vĩnh viễn"
      }`;

    const actions = document.createElement("div");
    actions.className = "key-actions";

    const deviceBtn = document.createElement("button");
    deviceBtn.textContent = "XEM THIẾT BỊ";
    deviceBtn.addEventListener("click", () => loadDevices(k.id));

    const toggleBtn = document.createElement("button");
    toggleBtn.textContent = k.status === "active" ? "KHÓA KEY" : "MỞ KHÓA";
    toggleBtn.addEventListener("click", () => changeStatus(k.id, k.status === "active" ? "revoked" : "active"));

    const deleteBtn = document.createElement("button");
    deleteBtn.textContent = "XÓA";
    deleteBtn.addEventListener("click", () => deleteKey(k.id));

    actions.append(deviceBtn, toggleBtn, deleteBtn);
    row.append(top, meta, actions);
    list.appendChild(row);
  });
}

async function changeStatus(id, status) {
  try {
    await api(`/api/admin/keys/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status })
    });
    await refreshAll();
  } catch (error) {
    alert(error.message);
  }
}

async function deleteKey(id) {
  if (!confirm("Bạn chắc chắn muốn xóa Key này và dữ liệu thiết bị liên quan?")) return;
  try {
    await api(`/api/admin/keys/${id}`, { method: "DELETE" });
    $("deviceDetails").textContent = "Đã xóa Key.";
    await refreshAll();
  } catch (error) {
    alert(error.message);
  }
}

async function loadDevices(id) {
  try {
    const devices = await api(`/api/admin/keys/${id}/devices`);
    const box = $("deviceDetails");
    box.replaceChildren();

    if (!devices.length) {
      box.textContent = "Key này chưa có thiết bị kích hoạt.";
      return;
    }

    devices.forEach(d => {
      const item = document.createElement("div");
      item.className = "device-row";
      const title = document.createElement("strong");
      title.textContent = d.device_name;
      const detail = document.createElement("div");
      detail.textContent =
        `Device ID: ${d.device_id}\nKích hoạt: ${new Date(d.activated_at).toLocaleString()}\nHoạt động gần nhất: ${new Date(d.last_seen).toLocaleString()}\nTrình duyệt: ${d.user_agent}`;
      item.append(title, detail);
      box.appendChild(item);
    });
  } catch (error) {
    $("deviceDetails").textContent = error.message;
  }
}

$("createBtn").addEventListener("click", async () => {
  $("createBtn").disabled = true;
  try {
    const data = await api("/api/admin/keys", {
      method: "POST",
      body: JSON.stringify({
        days: Number($("days").value),
        maxDevices: Number($("maxDevices").value)
      })
    });

    $("newKey").textContent = data.key;
    $("newKeyBox").classList.remove("hidden");
    await refreshAll();
  } catch (error) {
    alert(error.message);
  } finally {
    $("createBtn").disabled = false;
  }
});

$("copyNewKey").addEventListener("click", async () => {
  const key = $("newKey").textContent;
  try {
    await navigator.clipboard.writeText(key);
    $("copyNewKey").textContent = "COPIED!";
  } catch {
    alert("Không thể tự sao chép trong trình duyệt này. Hãy chọn và sao chép Key vừa tạo.");
  }
});

$("search").addEventListener("input", renderKeys);
$("refreshBtn").addEventListener("click", refreshAll);

checkSession();

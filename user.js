"use strict";

const $ = id => document.getElementById(id);
const message = $("message");

function deviceId() {
  let id = localStorage.getItem("kzenhub_device_id");
  if (!id) {
    id = "kh-" + crypto.randomUUID();
    localStorage.setItem("kzenhub_device_id", id);
  }
  return id;
}

function deviceName() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return "Android device";
  if (/iPhone|iPad/i.test(ua)) return "Apple device";
  if (/Windows/i.test(ua)) return "Windows device";
  if (/Mac/i.test(ua)) return "Mac device";
  return "Browser device";
}

$("activateBtn").addEventListener("click", async () => {
  const key = $("licenseKey").value.trim();
  if (!key) {
    message.className = "message error";
    message.textContent = "Vui lòng nhập Access Key.";
    return;
  }

  $("activateBtn").disabled = true;
  message.className = "message";
  message.textContent = "Đang kiểm tra Key...";

  try {
    const response = await fetch("/api/activate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        key,
        deviceId: deviceId(),
        deviceName: deviceName()
      })
    });

    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Kích hoạt thất bại.");

    message.className = "message success";
    message.textContent = "✓ " + data.message;
  } catch (error) {
    message.className = "message error";
    message.textContent = "⚠ " + error.message;
  } finally {
    $("activateBtn").disabled = false;
  }
});

$("menuBtn").addEventListener("click", () => $("menuPanel").classList.toggle("show"));
document.addEventListener("click", e => {
  if (!e.target.closest("#menuBtn") && !e.target.closest("#menuPanel")) {
    $("menuPanel").classList.remove("show");
  }
});

const particles = $("particles");
for (let i = 0; i < 32; i++) {
  const p = document.createElement("i");
  p.className = "particle";
  p.style.left = Math.random() * 100 + "%";
  p.style.top = Math.random() * 100 + "%";
  p.style.animationDelay = Math.random() * 7 + "s";
  particles.appendChild(p);
}

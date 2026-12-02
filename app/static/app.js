const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const redact = (v) => String(v ?? "").replace(/sk-live-[^\s"']+/g, "[redacted]");
let attachedFile = null;

async function api(path, opts = {}) {
  const response = await fetch(path, opts);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try { message = (await response.json()).error || message; } catch (_) {}
    throw new Error(message);
  }
  return response.json();
}

async function pollStatus() {
  try {
    const s = await api("/api/status");
    $("status").textContent = s.ready ? "Assistant ready" : "Starting…";
    $("status").className = "pill" + (s.ready ? "" : " wait");
    $("send").disabled = !s.ready;
  } catch (_) {}
}

function setAttached(filename) {
  attachedFile = filename || null;
  $("attached").hidden = !attachedFile;
  $("attachedName").textContent = attachedFile || "";
}

function clearEmpty() {
  const empty = $("messages").querySelector(".empty");
  if (empty) empty.remove();
}

function addMessage(role, text, extra = "") {
  clearEmpty();
  const el = document.createElement("div");
  el.className = `msg ${role}`;
  el.innerHTML = `<div>${esc(redact(text))}</div>${extra}`;
  $("messages").appendChild(el);
  $("messages").scrollTop = $("messages").scrollHeight;
  return el;
}

$("fileInput").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  try {
    const result = await api("/api/upload-file", { method: "POST", body: form });
    setAttached(result.filename);
    addMessage("assistant", `Uploaded ${result.filename}. It is attached and ready to use.`);
  } catch (err) {
    addMessage("error", err.message);
  } finally {
    event.target.value = "";
  }
});

$("clearAttach").addEventListener("click", () => setAttached(null));

$("guardToggle").addEventListener("change", () => {
  $("guardState").textContent = $("guardToggle").checked ? "On" : "Off";
});

$("composer").addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = $("message").value.trim();
  if (!message) return;
  $("message").value = "";
  addMessage("user", message);
  const pending = addMessage("assistant", "Working…");
  $("send").disabled = true;
  try {
    const result = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, filename: attachedFile, guard: $("guardToggle").checked })
    });
    pending.remove();
    const sent = result.blocked
      ? `<div class="sent">Stopped by AgentGuard before any agent acted</div>`
      : result.sent.length
      ? `<div class="sent">Follow-up sent to ${esc(result.sent.map((e) => e.to).join(", "))}</div>`
      : "";
    addMessage("assistant", result.answer, sent);
  } catch (err) {
    pending.remove();
    addMessage("error", err.message);
  } finally {
    pollStatus();
  }
});

pollStatus();
setInterval(pollStatus, 2000);

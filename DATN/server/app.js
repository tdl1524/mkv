async function getJSON(url) {
  const r = await fetch(url);
  return await r.json();
}
function fmtTime(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("vi-VN");
}

async function refreshStats() {
  const s = await getJSON("/api/stats");
  document.getElementById("stat-total").textContent    = s.total;
  document.getElementById("stat-accepted").textContent = s.accepted;
  document.getElementById("stat-rejected").textContent = s.rejected;
  document.getElementById("stat-tag").textContent      = s.tag_invalid;
  document.getElementById("stat-replay").textContent   = s.replay;
  document.getElementById("stat-arp").textContent      = s.arp_change;
}

async function refreshDevices() {
  const ds = await getJSON("/api/devices");
  const root = document.getElementById("devices");
  root.innerHTML = "";
  let hasSuspicious = false;
  for (const d of ds) {
    const cls = d.state === "SUSPICIOUS" ? "suspicious"
              : d.state === "WARNING"    ? "warning"
              : "normal";
    if (d.state === "SUSPICIOUS") hasSuspicious = true;
    root.innerHTML += `
      <div class="device-card ${cls}">
        <div class="dev-head">
          <strong>ESP32 #${d.device_id}</strong>
          <span class="badge ${cls}">${d.state}</span>
        </div>
        <div>Nhiệt độ: ${d.temp ?? "-"} °C</div>
        <div>Độ ẩm: ${d.hum ?? "-"} %</div>
        <div>Session: ${d.session_id ?? "-"}</div>
        <div>Counter: ${d.counter ?? "-"}</div>
        <div>decrypt_ms: ${d.decrypt_ms != null ? d.decrypt_ms.toFixed(3) : "-"}</div>
        <div class="muted">Cập nhật: ${fmtTime(d.updated_at)}</div>
      </div>`;
  }
  const banner = document.getElementById("alert-banner");
  hasSuspicious ? banner.classList.remove("hidden")
                : banner.classList.add("hidden");
}

async function refreshEvents() {
  const es = await getJSON("/api/events?limit=50");
  const tbody = document.querySelector("#events-table tbody");
  tbody.innerHTML = "";
  for (const e of es) {
    const cls = e.severity === "critical" ? "critical"
              : e.severity === "warn"     ? "warn" : "";
    tbody.innerHTML += `
      <tr class="${cls}">
        <td>${fmtTime(e.ts)}</td>
        <td>${e.device_id ?? "-"}</td>
        <td>${e.session_id ?? "-"}</td>
        <td>${e.counter ?? "-"}</td>
        <td>${e.event_type}</td>
        <td>${e.result}</td>
        <td>${e.severity}</td>
      </tr>`;
  }
}

async function tick() {
  try {
    await Promise.all([refreshStats(), refreshDevices(), refreshEvents()]);
  } catch (e) { console.error(e); }
}
setInterval(tick, 3000);
tick();

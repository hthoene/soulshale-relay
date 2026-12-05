// soulshale-relay dashboard: polls /api/stats every two seconds and draws it. Text from the
// relay only ever goes through textContent.
"use strict";

const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function svg(tag, attrs, text) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}

function bytes(n) {
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}

function rate(bps) {
  const bits = bps * 8;
  if (bits >= 1e9) return (bits / 1e9).toFixed(2) + " Gbit/s";
  if (bits >= 1e6) return (bits / 1e6).toFixed(1) + " Mbit/s";
  return (bits / 1e3).toFixed(0) + " kbit/s";
}

function duration(s) {
  if (s < 60) return s + " s";
  if (s < 3600) return Math.floor(s / 60) + " min";
  return Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min";
}

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Relay": "1" },
    body: JSON.stringify(body),
  };
  const r = await fetch(path, Object.assign({ credentials: "same-origin" }, opts));
  if (r.status === 401) { showLogin(); return null; }
  return r.json();
}

function showLogin() {
  $("app").hidden = true;
  $("logout").hidden = true;
  $("login").hidden = false;
}

function tile(label, value, sub) {
  const t = el("div", null, "tile");
  t.append(el("div", label, "label"), el("div", value, "value"));
  if (sub) t.append(el("div", sub, "sub"));
  return t;
}

function tiles(s) {
  const last = s.history.length ? s.history[s.history.length - 1] : { down: 0, up: 0, conns: 0, refused: 0 };
  const box = $("tiles");
  box.replaceChildren(
    tile("Tunnels", s.tunnels.length, "of " + s.totals.max_tunnels),
    tile("Players", s.tunnels.reduce((a, t) => a + t.players, 0), "of " + s.totals.max_players),
    tile("Down", rate(last.down), "servers → players"),
    tile("Up", rate(last.up), "players → servers"),
    tile("Connections/s", last.conns, last.refused + " refused/s"),
    tile("Load", (s.load.permille / 10).toFixed(0) + " %",
      "CPU " + (s.load.cpu / 10).toFixed(0) + " %, memory " + (s.load.memory / 10).toFixed(0) + " %"),
    tile("Capacity", s.mode, s.busy ? "busy: refusing new ones" : s.machine.cores + " cores, " + s.machine.memory_mib + " MiB"),
  );
  if (s.busy) box.lastChild.querySelector(".sub").classList.add("bad");
}

// A line chart of two series on one axis, with legend, end labels and a hover crosshair.
function chart(box, history, series, format) {
  const w = box.clientWidth || 400, h = box.clientHeight || 170;
  const pad = { l: 56, r: 64, t: 22, b: 18 };
  const n = history.length;
  const max = Math.max(1, ...history.flatMap((p) => series.map((s) => s.get(p))));
  const x = (i) => pad.l + (n <= 1 ? 0 : (i / (n - 1)) * (w - pad.l - pad.r));
  const y = (v) => h - pad.b - (v / max) * (h - pad.t - pad.b);
  const root = svg("svg", { viewBox: `0 0 ${w} ${h}`, role: "img" });
  for (const f of [0, 0.5, 1]) {
    root.append(svg("line", { x1: pad.l, x2: w - pad.r, y1: y(max * f), y2: y(max * f), class: "grid" }));
    root.append(svg("text", { x: pad.l - 6, y: y(max * f) + 3, "text-anchor": "end", class: "axis" }, format(max * f)));
  }
  root.append(svg("text", { x: pad.l, y: h - 4, class: "axis" }, "−" + Math.max(0, n - 1) + " s"));
  root.append(svg("text", { x: w - pad.r, y: h - 4, "text-anchor": "end", class: "axis" }, "now"));
  series.forEach((s, k) => {
    if (!n) return;
    const d = history.map((p, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(s.get(p)).toFixed(1)).join(" ");
    root.append(svg("path", { d, class: "line s" + (k + 1) }));
    const lastV = s.get(history[n - 1]);
    root.append(svg("text", { x: x(n - 1) + 6, y: y(lastV) + 4 + (k ? 10 : -2), class: "label" }, s.name));
  });
  const legend = el("div", null, "legend");
  series.forEach((s, k) => { const i = el("span", s.name); i.prepend(el("i", null, "k" + (k + 1))); legend.append(i); });
  const tip = el("div", null, "tip"); tip.hidden = true;
  const cross = svg("line", { y1: pad.t, y2: h - pad.b, class: "cross", visibility: "hidden" });
  const dots = series.map((s, k) => svg("circle", { r: 4, class: "dot" + (k + 1), visibility: "hidden" }));
  root.append(cross, ...dots);
  const hit = svg("rect", { x: pad.l, y: 0, width: Math.max(1, w - pad.l - pad.r), height: h, fill: "transparent" });
  root.append(hit);
  hit.addEventListener("mousemove", (e) => {
    if (!n) return;
    const r = root.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * w;
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - pad.l) / (w - pad.l - pad.r)) * (n - 1))));
    const p = history[i];
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("visibility", "visible");
    series.forEach((s, k) => { dots[k].setAttribute("cx", x(i)); dots[k].setAttribute("cy", y(s.get(p))); dots[k].setAttribute("visibility", "visible"); });
    tip.textContent = new Date(p.t * 1000).toLocaleTimeString() + " · " + series.map((s) => s.name + " " + format(s.get(p))).join(" · ");
    tip.hidden = false;
    tip.style.left = Math.min(r.width - 220, Math.max(0, (x(i) / w) * r.width + 8)) + "px";
    tip.style.top = "0px";
  });
  hit.addEventListener("mouseleave", () => {
    tip.hidden = true; cross.setAttribute("visibility", "hidden");
    dots.forEach((d) => d.setAttribute("visibility", "hidden"));
  });
  box.replaceChildren(legend, root, tip);
}

async function act(command, args) {
  const r = await api("/api/action", { command, args });
  if (r) { $("action-result").textContent = r.result; refresh(); }
}

function tunnels(list) {
  $("tunnel-count").textContent = "(" + list.length + ")";
  const body = $("tunnels").tBodies[0];
  body.replaceChildren(...list.map((t) => {
    const tr = el("tr");
    tr.append(el("td", t.name), el("td", t.players, "num"), el("td", bytes(t.down), "num"), el("td", bytes(t.up), "num"),
      el("td", duration(t.uptime), "num"), el("td", t.software), el("td", t.ip));
    const td = el("td", null, "actions");
    const button = (label, fn) => { const b = el("button", label); b.type = "button"; b.addEventListener("click", fn); td.append(b); };
    button("Kick", () => act("kick", [t.name]));
    button("Rename", () => {
      const n = prompt("New name for " + t.name + " (the old one is withdrawn):");
      if (n) act("rename", [t.name, n.trim().toLowerCase()]);
    });
    button("Revoke name", () => { if (confirm("Withdraw the name " + t.name + "?")) act("revoke", [t.name]); });
    button("Ban", () => { if (confirm("Ban the key of " + t.name + "?")) act("ban", ["key", t.key]); });
    tr.append(td);
    return tr;
  }));
}

function simpleRows(table, rows) {
  table.tBodies[0].replaceChildren(...rows.map((cells) => {
    const tr = el("tr");
    cells.forEach(([v, cls]) => tr.append(el("td", v, cls)));
    return tr;
  }));
}

function render(s) {
  $("where").textContent = "· " + s.domain + (s.id ? " · " + s.id : "");
  tiles(s);
  chart($("chart-bw"), s.history, [
    { name: "down", get: (p) => p.down },
    { name: "up", get: (p) => p.up },
  ], rate);
  chart($("chart-pt"), s.history, [
    { name: "players", get: (p) => p.players },
    { name: "tunnels", get: (p) => p.tunnels },
  ], (v) => String(Math.round(v)));
  tunnels(s.tunnels);
  simpleRows($("drops"), Object.entries(s.drops).sort((a, b) => b[1] - a[1]).map(([k, v]) => [[k.replace(/_/g, " ")], [v, "num"]]));
  simpleRows($("relays"), s.cluster.relays.map((r) => [
    [r.id || "(this relay)"], [(r.load / 10).toFixed(0) + " %", "num"], [r.accepting ? "accepting" : "full"],
    [[r.ipv4, r.ipv6].filter(Boolean).join(", ") || "-"], [r.dns ? "on" : "off"],
  ]));
  const c = s.counters;
  simpleRows($("counters"), [
    [["names bound"], [s.names.bound, "num"]],
    [["own names"], [s.names.custom ? "allowed" : "off", "num"]],
    [["word list entries"], [s.names.list_entries, "num"]],
    [["name check service"], [s.names.check, "num"]],
    [["cluster"], [s.cluster.enabled ? (s.cluster.registry ? "registry" : (s.cluster.connected ? "linked" : "registry unreachable")) : "off", "num"]],
    [["player connections"], [c.accepted, "num"]],
    [["joins"], [c.joins, "num"]],
    [["pings"], [c.pings, "num"]],
    [["tunnels came online"], [c.registrations, "num"]],
    [["probes"], [c.probes, "num"]],
    [["forwarded to / from other relays"], [c.forwarded + " / " + c.forwarded_in, "num"]],
  ]);
}

let timer = null;
async function refresh() {
  let s = null;
  try { s = await api("/api/stats"); } catch (e) { return; }
  if (!s) return;
  $("login").hidden = true;
  $("logout").hidden = false;
  $("app").hidden = false;
  render(s);
}

document.addEventListener("DOMContentLoaded", () => {
  $("login").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await fetch("/api/login", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Relay": "1" },
      body: JSON.stringify({ password: $("password").value }),
    });
    $("password").value = "";
    if (r.ok) { $("login-error").textContent = ""; refresh(); }
    else $("login-error").textContent = "Wrong password (or too many attempts; wait a minute).";
  });
  $("logout").addEventListener("click", async () => { await api("/api/logout", {}); showLogin(); });
  refresh();
  timer = setInterval(refresh, 2000);
});

const RANGES = { "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000 };
const PALETTE = ["#d4894c", "#5ec8c5", "#8eb6ff", "#f0a0a8", "#c3e88d", "#d7b4f3", "#f2c14e", "#9ad7ff"];
const PKG_LABELS = {
  "qemu-kvm": "QEMU",
  "qemu-img": "qemu-img",
  "libvirt-daemon": "libvirt",
  "libvirt-client": "libvirt client",
  "libvirt-libs": "libvirt libs",
  "openvswitch": "Open vSwitch",
  "openvswitch-kmod": "OVS kernel module",
  "dpdk": "DPDK",
  "edk2-ovmf": "OVMF",
  "seabios": "SeaBIOS",
  "systemd": "systemd",
};
const PKG_ORDER = Object.keys(PKG_LABELS);

const state = {
  range: sessionStorage.getItem("insights_range") || "6h",
  admin: false,
  open: {},
  alertViews: {},
  alertPages: {},
  policy: null,
  alertNotice: "",
  treeReady: false,
  tree: [],
  cpu: "all",
  seq: 0,
  dbSize: "",
};
const charts = [];

function esc(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(path, opts) {
  opts = opts || {};
  const headers = { "Content-Type": "application/json" };
  if (opts.admin) headers["X-Admin-Token"] = localStorage.getItem("insights_admin_token") || "";
  const res = await fetch(path, {
    method: opts.method || "GET",
    headers: headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
  }
  if (!res.ok) {
    const detail = data && data.detail ? data.detail : res.statusText;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return data;
}

function parseRoute() {
  const parts = (location.hash.replace(/^#/, "") || "/").split("/").filter(Boolean);
  if (parts[0] === "alerting") return { page: "alerting" };
  if (parts[0] === "e" && parts[1]) {
    var page = "env";
    if (parts[2] === "vms") page = "vms";
    else if (parts[2] === "alerts") page = "alerts";
    return { page: page, id: decodeURIComponent(parts[1]) };
  }
  if (parts[0] === "n" && parts[1]) {
    return {
      page: "node",
      id: decodeURIComponent(parts[1]),
      section: parts[2] || "overview",
      device: parts.length > 3 ? decodeURIComponent(parts.slice(3).join("/")) : "",
    };
  }
  return { page: "home" };
}

function findEnv(id) {
  return state.tree.find(function (env) { return env.id === id; }) || null;
}

function findNode(id) {
  for (let i = 0; i < state.tree.length; i++) {
    const nodes = state.tree[i].nodes || [];
    for (let j = 0; j < nodes.length; j++) {
      if (nodes[j].id === id) return { env: state.tree[i], node: nodes[j] };
    }
  }
  return null;
}

function policyRule(id) {
  const groups = (state.policy && state.policy.groups) || [];
  for (let i = 0; i < groups.length; i++) {
    const rules = groups[i].rules || [];
    for (let j = 0; j < rules.length; j++) {
      if (rules[j].id === id) return rules[j];
    }
  }
  return null;
}

function policyOn(id) {
  const rule = policyRule(id);
  if (!rule) return true;
  return rule.enabled !== false;
}

function policyNumber(id, key, fallback) {
  const rule = policyRule(id);
  const fields = (rule && rule.fields) || [];
  for (let i = 0; i < fields.length; i++) {
    if (fields[i].key === key && fields[i].value != null && fields[i].value !== "") return Number(fields[i].value);
  }
  return fallback;
}

function statusOf(node) {
  if (!node || node.removed) return { cls: node && node.removed ? "removed" : "wait", text: node && node.removed ? "removed" : "waiting" };
  if (!node.last_seen) return { cls: "wait", text: "waiting" };
  const seen = new Date(node.last_seen).getTime();
  const age = Date.now() - seen;
  const lateOn = policyOn("host.late");
  const goneOn = policyOn("host.disconnected");
  const downOn = policyOn("host.down");
  const lateMin = policyNumber("host.late", "minutes", 45);
  const goneMin = policyNumber("host.disconnected", "minutes", 90);
  const downMin = policyNumber("host.down", "minutes", 180);
  if (!lateOn && !goneOn && !downOn) return { cls: "ok", text: "live" };
  let liveMin = 0;
  if (lateOn) liveMin = lateMin;
  if (goneOn && (!liveMin || goneMin < liveMin)) liveMin = goneMin;
  if (downOn && (!liveMin || downMin < liveMin)) liveMin = downMin;
  if (age < liveMin * 60 * 1000) return { cls: "ok", text: "live" };
  const pingAt = node.ping_at ? new Date(node.ping_at).getTime() : 0;
  const pingSec = policyNumber("ping.down", "interval_seconds", 600);
  const freshMs = Math.max(30 * 60 * 1000, pingSec * 2 * 1000);
  const pingFresh = node.ping_ok === true && Date.now() - pingAt < freshMs;
  const hostUp = pingFresh && pingAt >= seen + (lateOn ? lateMin : liveMin) * 60 * 1000;
  if (goneOn && hostUp && age >= goneMin * 60 * 1000) return { cls: "disconnected", text: "disconnected" };
  if (downOn && !hostUp && age >= downMin * 60 * 1000) return { cls: "down", text: "down" };
  if (lateOn && age >= lateMin * 60 * 1000) return { cls: "late", text: "late" };
  return { cls: "ok", text: "live" };
}

function ago(ts) {
  if (!ts) return "never";
  const seconds = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  if (seconds < 90) return Math.round(seconds) + "s ago";
  if (seconds < 5400) return Math.round(seconds / 60) + "m ago";
  if (seconds < 172800) return Math.round(seconds / 3600) + "h ago";
  return Math.round(seconds / 86400) + "d ago";
}

function fmtGiB(bytes) {
  if (bytes == null || bytes === "") return "—";
  return (Number(bytes) / 1073741824).toFixed(1) + " GiB";
}

function fmtBytes(bytes) {
  if (bytes == null) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = Number(bytes);
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return value.toFixed(value >= 10 || i === 0 ? 0 : 1) + " " + units[i];
}

function fmtNum(value, digits) {
  if (value == null || Number.isNaN(value)) return "—";
  return Number(value).toFixed(digits == null ? 1 : digits);
}

function fmtPct(value) {
  return value == null || Number.isNaN(value) ? "—" : Number(value).toFixed(1) + "%";
}

function fmtRate(value, units) {
  if (value == null || Number.isNaN(value)) return "—";
  let v = Math.abs(Number(value));
  let i = 0;
  const sign = Number(value) < 0 ? "-" : "";
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  const digits = v >= 100 || i === 0 ? 0 : v >= 10 ? 1 : 2;
  return sign + v.toFixed(digits) + " " + units[i];
}

function fmtBits(bytesPerSec) { return fmtRate((bytesPerSec || 0) * 8, ["b/s", "Kb/s", "Mb/s", "Gb/s"]); }
function fmtBps(bytesPerSec) { return fmtRate(bytesPerSec, ["B/s", "KB/s", "MB/s", "GB/s"]); }
function fmtMs(value) {
  if (value == null || Number.isNaN(value)) return "—";
  const v = Number(value);
  if (Math.abs(v) >= 100) return v.toFixed(0) + " ms";
  if (Math.abs(v) >= 10) return v.toFixed(1) + " ms";
  return v.toFixed(2) + " ms";
}

function stepLabel(seconds) {
  if (!seconds || seconds <= 60) return "1 minute";
  if (seconds < 3600) return (seconds / 60) + " minutes";
  return (seconds / 3600) + " hours";
}

function rangeBounds() {
  const seconds = RANGES[state.range] || RANGES["6h"];
  const end = new Date();
  const start = new Date(end.getTime() - seconds * 1000);
  return { start: start.toISOString(), end: end.toISOString(), spanMs: seconds * 1000 };
}

function seriesURL(path, extra) {
  const bounds = rangeBounds();
  const params = new URLSearchParams(Object.assign({ start: bounds.start, end: bounds.end }, extra || {}));
  return path + "?" + params.toString();
}

function uniform(values) {
  const uniq = [];
  values.forEach(function (value) {
    if (value && uniq.indexOf(value) === -1) uniq.push(value);
  });
  if (!uniq.length) return "—";
  if (uniq.length === 1) return uniq[0];
  return "Mixed";
}

function pkgRank(name) {
  const index = PKG_ORDER.indexOf(name);
  return index === -1 ? 100 : index;
}

function pkgLabel(name) { return PKG_LABELS[name] || name; }

function vmSummary(inv) {
  if (!inv) return "—";
  const vms = inv.vms || [];
  const running = vms.filter(function (vm) { return vm.state === "running"; }).length;
  const total = inv.vm_count != null ? inv.vm_count : vms.length;
  return running + " running / " + total;
}

function vmLabel(vm) {
  if (!vm) return "";
  return vm.title || vm.name || "";
}

function ipv4List(node) {
  const ips = [];
  const addresses = (node.inventory && node.inventory.addresses) || [];
  addresses.forEach(function (row) {
    const ip = String(row.addr || "").split("/")[0];
    if (ip.indexOf(":") === -1 && ip && ips.indexOf(ip) === -1) ips.push(ip);
  });
  if (!ips.length && node.primary_ip) return node.primary_ip;
  return ips.join(", ") || "—";
}

function active(href) { return location.hash === href ? "active" : ""; }

function ensureOpen(route) {
  if (route.page === "env" || route.page === "vms" || route.page === "alerts") state.open["e:" + route.id] = true;
  if (route.page === "node") {
    const found = findNode(route.id);
    if (!found) return;
    state.open["e:" + found.env.id] = true;
    state.open["hlist:" + found.env.id] = true;
    state.open["n:" + found.node.id] = true;
    if (route.section === "disk" || route.section === "boot") state.open["d:" + found.node.id] = true;
    if (route.section === "nic" || route.section === "net" || route.section === "bond" || route.section === "lldp") state.open["i:" + found.node.id] = true;
  }
}

function renderSidebar() {
  let html = "";
  state.tree.forEach(function (env) {
    const open = !!state.open["e:" + env.id];
    const envHref = "#/e/" + encodeURIComponent(env.id);
    html += '<div class="env"><div class="env-row">';
    html += '<button type="button" class="chev" data-toggle="e:' + esc(env.id) + '" aria-label="Toggle environment">' + (open ? "▾" : "▸") + "</button>";
    html += '<a class="grow ' + active(envHref) + '" href="' + envHref + '"><span class="host">' + esc(env.name) + '</span><span class="kind">' + esc(env.kind) + "</span></a>";
    html += "</div>";
    if (open) {
      html += '<div class="env-body">';
      html += '<a class="sub ' + active(envHref) + '" href="' + envHref + '">Summary</a>';
      html += '<a class="sub ' + active(envHref + "/alerts") + '" href="' + envHref + '/alerts">Alerts';
      if (env.open_alerts) html += ' <span class="pill down">' + esc(env.open_alerts) + "</span>";
      html += "</a>";
      const hostKey = "hlist:" + env.id;
      const hostsOpen = !!state.open[hostKey];
      html += '<button type="button" class="hosts-toggle" data-toggle="' + esc(hostKey) + '" aria-expanded="' + (hostsOpen ? "true" : "false") + '">';
      html += '<span class="chev" aria-hidden="true">' + (hostsOpen ? "▾" : "▸") + "</span><span>Hosts</span></button>";
      if (hostsOpen) {
      html += '<div class="hosts-list">';
      (env.nodes || []).forEach(function (node) {
        const nodeOpen = !!state.open["n:" + node.id];
        const nodeHref = "#/n/" + encodeURIComponent(node.id);
        const st = statusOf(node);
        html += '<div class="node-block"><div class="node-row">';
        html += '<button type="button" class="chev" data-toggle="n:' + esc(node.id) + '" aria-label="Toggle host">' + (nodeOpen ? "▾" : "▸") + "</button>";
        html += '<a class="grow host-link ' + active(nodeHref) + '" href="' + nodeHref + '"><span class="host-name">' + esc(node.label || node.hostname) + "</span>";
        html += '<span class="pill ' + st.cls + '">' + st.text + "</span></a></div>";
        if (nodeOpen) {
          html += '<div class="child">';
          html += link(nodeHref, "Overview");
          html += link(nodeHref + "/cpu", "CPU");
          html += link(nodeHref + "/mem", "Memory");
          html += link(nodeHref + "/ipmi", "IPMI");
          html += group("d:" + node.id, "Disks", node.disks || [], function (name) {
            return nodeHref + "/disk/" + encodeURIComponent(name);
          }, link(nodeHref + "/boot", "Boot disks"));
          html += group("i:" + node.id, "Network", (node.nics || []).map(function (nic) { return nic.name; }), function (name) {
            return nodeHref + "/nic/" + encodeURIComponent(name);
          }, [link(nodeHref + "/net", "Reachability"), link(nodeHref + "/bond", "Bonding"), link(nodeHref + "/lldp", "LLDP")]);
          html += "</div>";
        }
        html += "</div>";
      });
      if (!(env.nodes || []).length) html += '<p class="foot-note">No hosts reporting yet.</p>';
      html += "</div>";
      }
      html += '<a class="sub ' + active(envHref + "/vms") + '" href="' + envHref + '/vms">VMs</a>';
      html += "</div>";
    }
    html += "</div>";
  });
  if (!state.tree.length) html = '<p class="foot-note">No environments yet.</p>';
  document.getElementById("tree").innerHTML = html;
  document.getElementById("db-size").textContent = state.dbSize ? "Database " + state.dbSize : "";
  markAlerting();
}

function link(href, label) {
  return '<a class="sub ' + active(href) + '" href="' + href + '">' + esc(label) + "</a>";
}

function group(key, label, names, hrefFor, first) {
  const open = !!state.open[key];
  let html = '<div class="node-row"><button type="button" class="chev" data-toggle="' + esc(key) + '" aria-label="Toggle ' + esc(label) + '">' + (open ? "▾" : "▸") + "</button>";
  html += '<span class="group-name">' + esc(label) + " (" + names.length + ")</span></div>";
  if (open) {
    const leading = !first ? [] : (Array.isArray(first) ? first : [first]);
    leading.forEach(function (item) {
      html += '<div class="leaf">' + item + "</div>";
    });
    names.forEach(function (name) {
      const href = hrefFor(name);
      html += '<div class="leaf">' + link(href, name) + "</div>";
    });
  }
  return html;
}

function markAlerting() {
  const button = document.getElementById("alerting");
  if (button) button.classList.toggle("on", parseRoute().page === "alerting");
}

function markRange() {
  document.querySelectorAll("#ranges button").forEach(function (button) {
    button.setAttribute("aria-pressed", button.dataset.range === state.range ? "true" : "false");
  });
}

function markAdmin() {
  const button = document.getElementById("admin");
  button.textContent = state.admin ? "Admin on" : "Admin";
  button.classList.toggle("on", state.admin);
}

function setCrumb(text) {
  document.getElementById("crumb").textContent = text;
  document.title = text + " · Insights";
}

function clearCharts() {
  while (charts.length) charts.pop().destroy();
}

function configureCharts() {
  if (typeof Chart === "undefined" || configureCharts.done) return;
  configureCharts.done = true;
  Chart.defaults.font.family = '"IBM Plex Sans", "Segoe UI", Helvetica, Arial, sans-serif';
  Chart.defaults.color = "#93a1b3";
  Chart.defaults.borderColor = "rgba(255,255,255,0.06)";
}

function prepare(points, stepSeconds) {
  const maxGap = (stepSeconds || 60) * 1000 * 2.5;
  const out = [];
  for (let i = 0; i < (points || []).length; i++) {
    if (i > 0 && points[i].t - points[i - 1].t > maxGap) out.push({ t: points[i - 1].t + 1, _gap: true });
    out.push(points[i]);
  }
  return out;
}

function xy(points, key, map) {
  return points.map(function (point) {
    if (point._gap) return { x: point.t, y: null };
    const raw = point[key];
    if (raw == null) return { x: point.t, y: null };
    return { x: point.t, y: map ? map(raw, point) : raw };
  });
}

function lineSet(label, color, data, extra) {
  const visible = data.filter(function (point) { return point.y != null; }).length;
  const dataset = {
    label: label,
    data: data,
    borderColor: color,
    backgroundColor: color,
    pointRadius: visible <= 2 ? 3 : 0,
    pointHoverRadius: 4,
    borderWidth: 1.75,
    tension: 0.12,
    spanGaps: false,
    fill: false,
  };
  if (extra) Object.assign(dataset, extra);
  return dataset;
}

function hasData(datasets) {
  return datasets.some(function (dataset) {
    return dataset.data.some(function (point) { return point.y != null; });
  });
}

function chartCard(id, title, now, ready, emptyText) {
  const body = ready
    ? '<div class="chart-box"><canvas id="' + id + '"></canvas></div>'
    : '<div class="empty">' + (emptyText || 'No samples in this range yet. Agents push every 30 minutes. On a host, run <span class="mono">insights-agent push</span> to send what it has collected.') + "</div>";
  return '<section class="chart-card"><div class="chart-head"><h3>' + esc(title) + "</h3><span>" + esc(now || "") + "</span></div>" + body + "</section>";
}

function mountCharts(specs, spanMs) {
  configureCharts();
  if (typeof Chart === "undefined") return;
  specs.forEach(function (spec) {
    const canvas = document.getElementById(spec.id);
    if (!canvas) return;
    charts.push(new Chart(canvas, {
      type: "line",
      data: { datasets: spec.datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        parsing: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { display: spec.datasets.length > 1, labels: { boxWidth: 12, color: "#c5d0dc" } },
          tooltip: {
            callbacks: {
              title: function (items) {
                if (!items.length) return "";
                return new Date(items[0].parsed.x).toLocaleString();
              },
              label: function (item) {
                const value = item.parsed.y;
                if (value == null) return item.dataset.label + ": —";
                return item.dataset.label + ": " + (spec.format ? spec.format(value) : fmtNum(value, 2));
              },
            },
          },
        },
        scales: {
          x: {
            type: "linear",
            ticks: {
              maxTicksLimit: 6,
              color: "#93a1b3",
              callback: function (value) { return formatTick(value, spanMs); },
            },
            grid: { color: "rgba(255,255,255,0.04)" },
          },
          y: {
            beginAtZero: spec.beginAtZero !== false,
            stacked: !!spec.stacked,
            suggestedMax: spec.suggestedMax,
            ticks: {
              color: "#93a1b3",
              maxTicksLimit: 6,
              callback: function (value) { return spec.format ? spec.format(value) : fmtNum(value, 1); },
            },
            grid: { color: "rgba(255,255,255,0.05)" },
            title: spec.yTitle ? { display: true, text: spec.yTitle, color: "#93a1b3" } : undefined,
          },
        },
      },
    }));
  });
}

function formatTick(value, spanMs) {
  const date = new Date(value);
  if (spanMs > 2 * 86400000) {
    return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function stat(label, value, sub, wide, href) {
  const tag = href ? "a" : "div";
  const hrefAttr = href ? ' href="' + href + '"' : "";
  return "<" + tag + ' class="stat' + (wide ? " wide" : "") + (href ? " stat-link" : "") + '"' + hrefAttr + "><span>" + esc(label) + "</span><strong" + (wide ? ' class="wrap"' : "") + ">" + esc(value) + "</strong>" + (sub ? "<em>" + esc(sub) + "</em>" : "") + "</" + tag + ">";
}

function detailSection(targetType, targetId, annotations) {
  const rows = (annotations || []).map(function (item) {
    return "<li><span class=\"k\">" + esc(item.key) + '</span><span class="v">' + esc(item.value) + "</span>" +
      (state.admin ? '<button type="button" data-del-ann="' + esc(item.id) + '">Remove</button>' : "") + "</li>";
  }).join("");
  const form = state.admin
    ? '<form class="inline-form" data-form="detail" data-target-type="' + esc(targetType) + '" data-target-id="' + esc(targetId) + '">' +
      '<input name="key" placeholder="Key, for example rack" required maxlength="80">' +
      '<input name="value" placeholder="Value" maxlength="2000">' +
      '<button class="primary" type="submit">Add detail</button></form>'
    : '<p class="muted">Unlock Admin to add details such as a rack, serial number, or owner.</p>';
  return "<h2>Details</h2><ul class=\"details\">" + (rows || '<li class="muted">No extra details yet.</li>') + "</ul>" + form;
}

function packageGrid(packages) {
  const keys = Object.keys(packages || {}).sort(function (a, b) {
    return pkgRank(a) - pkgRank(b) || a.localeCompare(b);
  });
  if (!keys.length) return '<p class="muted">No package versions reported yet.</p>';
  return '<dl class="kv-grid">' + keys.map(function (key) {
    return "<div><dt>" + esc(pkgLabel(key)) + "</dt><dd>" + esc(packages[key]) + "</dd></div>";
  }).join("") + "</dl>";
}

function cpuLine(points, key, label, color) {
  return lineSet(label, color, xy(points, key));
}

async function buildEnv(id) {
  const data = await api("/api/v1/environments/" + encodeURIComponent(id));
  const env = data.environment;
  const nodes = data.nodes || [];
  const inventories = nodes.map(function (node) { return node.inventory || {}; });
  const running = inventories.reduce(function (sum, inv) {
    return sum + (inv.vms || []).filter(function (vm) { return vm.state === "running"; }).length;
  }, 0);
  const vmTotal = inventories.reduce(function (sum, inv) { return sum + (Number(inv.vm_count) || 0); }, 0);
  const cores = inventories.reduce(function (sum, inv) { return sum + (Number(inv.cpus) || 0); }, 0);
  const sockets = inventories.reduce(function (sum, inv) { return sum + (Number(inv.sockets) || 0); }, 0);
  const memory = inventories.reduce(function (sum, inv) { return sum + (Number(inv.mem_total_bytes) || 0); }, 0);
  const bounds = rangeBounds();
  const cpu = await api(seriesURL("/api/v1/environments/" + encodeURIComponent(id) + "/series", { metric: "cpu_busy" }));
  const mem = await api(seriesURL("/api/v1/environments/" + encodeURIComponent(id) + "/series", { metric: "mem_used" }));
  const cpuSets = (cpu.series || []).map(function (series, index) {
    return lineSet(series.hostname, PALETTE[index % PALETTE.length], xy(prepare(series.points, cpu.step_seconds), "value"));
  });
  const memSets = (mem.series || []).map(function (series, index) {
    return lineSet(series.hostname, PALETTE[index % PALETTE.length], xy(prepare(series.points, mem.step_seconds), "value"));
  });
  const chartsOut = [];
  let html = '<div class="title-row"><h1 class="page-title">' + esc(env.name) + "</h1>";
  html += '<span class="pill">' + esc(env.kind) + "</span></div>";
  html += envForm(env);
  html += '<p class="note">Chart resolution ' + esc(stepLabel(cpu.step_seconds)) + " · samples are collected every minute and arrive in 30 minute batches.</p>";
  html += '<div class="stats">';
  html += stat("Hosts", String(nodes.length));
  html += stat("VMs", running + " running", vmTotal + " defined", false, "#/e/" + encodeURIComponent(env.id) + "/vms");
  html += stat("Logical CPUs", cores ? String(cores) : "—", sockets ? sockets + " sockets" : "");
  html += stat("Memory", memory ? fmtGiB(memory) : "—");
  html += stat("Distribution", uniform(inventories.map(function (inv) { return inv.distro; })), "", true);
  html += stat("Kernel", uniform(inventories.map(function (inv) { return inv.kernel; })), "", true);
  html += stat("CPU", uniform(inventories.map(function (inv) { return inv.cpu_model; })), "", true);
  html += "</div>";
  html += chartCard("chart-cpu", "CPU busy (100 − idle)", "", hasData(cpuSets));
  html += chartCard("chart-mem", "Memory usage", "", hasData(memSets));
  if (hasData(cpuSets)) chartsOut.push({ id: "chart-cpu", datasets: cpuSets, format: fmtPct, yTitle: "busy" });
  if (hasData(memSets)) chartsOut.push({ id: "chart-mem", datasets: memSets, format: fmtPct, yTitle: "used" });
  html += hardwareTable(nodes);
  html += softwareTable(nodes);
  html += detailSection("environment", env.id, data.annotations || []);
  return { html: html, crumb: env.name, charts: chartsOut, spanMs: bounds.spanMs };
}

function envForm(env) {
  if (!state.admin) return '<p class="subhead">' + esc(env.description || "No description yet.") + "</p>";
  const kinds = ["nutanix", "openstack", "linux", "other"];
  if (kinds.indexOf(env.kind) === -1) kinds.push(env.kind);
  return '<form class="stack-form" data-form="env" data-id="' + esc(env.id) + '">' +
    '<textarea name="description" rows="2" placeholder="Description">' + esc(env.description || "") + "</textarea>" +
    '<div class="row"><select name="kind">' + kinds.map(function (kind) {
      return '<option value="' + esc(kind) + '"' + (kind === env.kind ? " selected" : "") + ">" + esc(kind) + "</option>";
    }).join("") + '</select><button class="primary" type="submit">Save</button></div></form>';
}

function hardwareTable(nodes) {
  let html = "<h2>Hardware</h2><div class=\"panel table-wrap\"><table><thead><tr>";
  ["Host", "Addresses", "Distribution", "Kernel", "CPU", "Sockets", "Cores", "Threads", "Memory", "VMs"].forEach(function (name) {
    html += "<th>" + name + "</th>";
  });
  html += "</tr></thead><tbody>";
  if (!nodes.length) html += '<tr><td colspan="10">Waiting for the first agent push.</td></tr>';
  nodes.forEach(function (node) {
    const inv = node.inventory || {};
    const href = "#/n/" + encodeURIComponent(node.id);
    const st = statusOf(node);
    html += "<tr><td><a href=\"" + href + "\">" + esc(node.hostname) + '</a> <span class="pill ' + st.cls + '">' + st.text + "</span></td>";
    html += "<td class=\"mono\">" + esc(ipv4List(node)) + "</td>";
    html += "<td>" + esc(inv.distro || "—") + "</td>";
    html += '<td class="mono wrap">' + esc(inv.kernel || "—") + "</td>";
    html += '<td class="wrap">' + esc(inv.cpu_model || "—") + "</td>";
    html += "<td>" + esc(inv.sockets == null ? "—" : inv.sockets) + "</td>";
    html += "<td>" + esc(inv.cores_per_socket == null ? "—" : inv.cores_per_socket) + "</td>";
    html += "<td>" + esc(inv.cpus == null ? "—" : inv.cpus) + "</td>";
    html += "<td>" + esc(inv.mem_total_bytes ? fmtGiB(inv.mem_total_bytes) : "—") + "</td>";
    html += "<td>" + esc(vmSummary(inv)) + "</td></tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

function softwareTable(nodes) {
  const keys = [];
  nodes.forEach(function (node) {
    Object.keys((node.inventory && node.inventory.packages) || {}).forEach(function (key) {
      if (keys.indexOf(key) === -1) keys.push(key);
    });
  });
  keys.sort(function (a, b) { return pkgRank(a) - pkgRank(b) || a.localeCompare(b); });
  let html = "<h2>Software</h2><div class=\"panel table-wrap\"><table><thead><tr><th>Package</th>";
  nodes.forEach(function (node) { html += "<th>" + esc(node.hostname) + "</th>"; });
  html += "</tr></thead><tbody>";
  if (!keys.length) html += '<tr><td colspan="' + (nodes.length + 1) + '">No package versions yet.</td></tr>';
  keys.forEach(function (key) {
    html += "<tr><td>" + esc(pkgLabel(key)) + "</td>";
    nodes.forEach(function (node) {
      const version = ((node.inventory && node.inventory.packages) || {})[key] || "—";
      html += '<td class="mono">' + esc(version) + "</td>";
    });
    html += "</tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

async function buildNode(id, section, device) {
  const node = await api("/api/v1/nodes/" + encodeURIComponent(id));
  const inv = node.inventory || {};
  const latest = node.latest || {};
  const bounds = rangeBounds();
  const base = "/api/v1/nodes/" + encodeURIComponent(id) + "/series";
  const chartsOut = [];
  const st = statusOf(node);
  let html = '<div class="title-row"><h1 class="page-title">' + esc(node.hostname) + "</h1>";
  html += '<span class="pill ' + st.cls + '">' + st.text + "</span>";
  html += '<span class="title-actions">';
  html += reinstallButton(node, node.removed ? "Add again" : "Reinstall agent");
  html += '<button type="button" class="danger" data-remove-host="' + esc(node.id) + '" data-remove-name="' + esc(node.hostname) + '" data-remove-env="' + esc(node.environment.id) + '">Remove host</button>';
  html += "</span></div>";
  html += '<p class="subhead">' + esc(node.environment.name) + " · " + esc(ipv4List(node)) + " · last push " + esc(ago(node.last_seen));
  if (node.agent_version) html += " · agent " + esc(node.agent_version);
  html += "</p>";
  html += "<p class=\"hint\">" + agentHint(node, st) + "</p>";

  if (section === "overview") {
    html += overviewFacts(node, inv, latest);
    html += hardwareDetails(node);
    html += "<h2>Software</h2>" + packageGrid(inv.packages);
    html += extraBlock(inv.extra);
    html += vmTable(inv);
    html += detailSection("node", node.id, node.annotations || []);
  } else if (section === "cpu" || section === "load") {
    const cpuName = state.cpu || "all";
    const cpu = await api(seriesURL(base, { metric: "cpu", cpu: cpuName }));
    const load = await api(seriesURL(base, { metric: "load" }));
    const pts = prepare(cpu.points, cpu.step_seconds);
    const loadPts = prepare(load.points, load.step_seconds);
    const idleBusy = [
      lineSet("%idle", "#8fd99a", xy(pts, "idle")),
      lineSet("%busy", "#d4894c", xy(pts, "idle", function (idle) { return 100 - idle; })),
    ];
    const sets = [
      cpuLine(pts, "usr", "%usr", "#8eb6ff"),
      cpuLine(pts, "nice", "%nice", "#c3e88d"),
      cpuLine(pts, "sys", "%sys", "#d4894c"),
      cpuLine(pts, "iowait", "%iowait", "#f0a0a8"),
      cpuLine(pts, "irq", "%irq", "#9ad7ff"),
      cpuLine(pts, "soft", "%soft", "#d7b4f3"),
      cpuLine(pts, "steal", "%steal", "#e2b657"),
      cpuLine(pts, "guest", "%guest", "#e7edf4"),
    ];
    html += '<div class="row" style="margin-top:14px"><label for="cpu-select">mpstat CPU</label><select id="cpu-select">' + cpuOptions(inv.cpus, cpuName) + "</select></div>";
    html += '<p class="note">Resolution ' + esc(stepLabel(cpu.step_seconds)) + ". %busy is 100 − %idle. It is the time not spent idle: user, system, iowait, interrupts, steal, and guest. Guest time is already included in %busy and is also drawn on its own below. Percentages come from the same /proc/stat counters mpstat uses.</p>";
    html += mpstatFacts(latest);
    const loadSets = [
      lineSet("1 min", "#e7edf4", xy(loadPts, "load1")),
      lineSet("5 min", "#93a1b3", xy(loadPts, "load5")),
      lineSet("15 min", "#5c6b7e", xy(loadPts, "load15")),
    ];
    html += chartCard("chart-idle", "%idle and %busy", "", hasData(idleBusy));
    html += chartCard("chart-cpu", "mpstat breakdown", "", hasData(sets));
    html += '<div class="stats">';
    html += stat("Load 1", fmtNum(latest.load1, 2));
    html += stat("Load 5", fmtNum(latest.load5, 2));
    html += stat("Load 15", fmtNum(latest.load15, 2), inv.cpus ? "of " + inv.cpus + " CPUs" : "");
    html += "</div>";
    if (inv.cpus) html += '<p class="note">This host has ' + esc(inv.cpus) + " logical CPUs. A load near that number means the host is fully busy.</p>";
    html += chartCard("chart-load", "Load average", latest.load1 == null ? "" : fmtNum(latest.load1, 2), hasData(loadSets));
    if (hasData(idleBusy)) chartsOut.push({ id: "chart-idle", datasets: idleBusy, format: fmtPct, yTitle: "%", suggestedMax: 100 });
    if (hasData(sets)) chartsOut.push({ id: "chart-cpu", datasets: sets, format: fmtPct, yTitle: "%" });
    if (hasData(loadSets)) chartsOut.push({ id: "chart-load", datasets: loadSets, format: function (v) { return fmtNum(v, 2); } });
  } else if (section === "mem") {
    const mem = await api(seriesURL(base, { metric: "mem" }));
    const pts = prepare(mem.points, mem.step_seconds);
    const avail = [lineSet("MemAvailable", "#5ec8c5", xy(pts, "mem_available", function (value) { return value / 1073741824; }))];
    const used = [lineSet("used", "#d4894c", xy(pts, "mem_total", function (_total, point) {
      if (!point.mem_total) return null;
      return (point.mem_total - point.mem_available) / point.mem_total * 100;
    }))];
    html += '<p class="note">Resolution ' + esc(stepLabel(mem.step_seconds)) + "</p>";
    html += '<div class="stats">';
    html += stat("MemAvailable", fmtGiB(latest.mem_available));
    html += stat("MemTotal", fmtGiB(inv.mem_total_bytes || latest.mem_total));
    html += stat("Used", latest.mem_total ? fmtPct((latest.mem_total - latest.mem_available) / latest.mem_total * 100) : "—");
    html += "</div>";
    html += chartCard("chart-avail", "MemAvailable", "", hasData(avail));
    html += chartCard("chart-used", "Memory used", "", hasData(used));
    if (hasData(avail)) chartsOut.push({ id: "chart-avail", datasets: avail, format: function (v) { return fmtNum(v, 2) + " GiB"; }, yTitle: "GiB" });
    if (hasData(used)) chartsOut.push({ id: "chart-used", datasets: used, format: fmtPct, yTitle: "used" });
  } else if (section === "disk") {
    const disk = (node.disks || []).find(function (item) { return item.name === device; });
    const series = await api(seriesURL(base, { metric: "disk", device: device }));
    const pts = prepare(series.points, series.step_seconds);
    const latency = [
      lineSet("read", "#8fd99a", xy(pts, "read_await_ms")),
      lineSet("write", "#e2b657", xy(pts, "write_await_ms")),
    ];
    const throughput = [
      lineSet("read", "#8fd99a", xy(pts, "read_bps")),
      lineSet("write", "#e2b657", xy(pts, "write_bps")),
    ];
    const iops = [
      lineSet("read", "#8fd99a", xy(pts, "read_iops")),
      lineSet("write", "#e2b657", xy(pts, "write_iops")),
    ];
    html += "<h2>" + esc(device) + "</h2>";
    html += '<div class="stats">';
    html += stat("Size", disk ? fmtBytes(disk.size_bytes) : "—");
    html += stat("Type", disk ? (disk.rotational ? "HDD" : "SSD") : "—");
    html += stat("Model", disk && disk.model ? disk.model : "—", "", true);
    html += "</div>";
    html += '<p class="note">Resolution ' + esc(stepLabel(series.step_seconds)) + ". Latency is average service time for operations in that minute. Minutes with no operations are left blank. Counters are the same ones sar -d reads.</p>";
    html += chartCard("chart-lat", "Read and write latency", "", hasData(latency));
    html += chartCard("chart-bw", "Throughput", "", hasData(throughput));
    html += chartCard("chart-iops", "IOPS", "", hasData(iops));
    if (hasData(latency)) chartsOut.push({ id: "chart-lat", datasets: latency, format: fmtMs, yTitle: "ms" });
    if (hasData(throughput)) chartsOut.push({ id: "chart-bw", datasets: throughput, format: fmtBps, yTitle: "bytes/s" });
    if (hasData(iops)) chartsOut.push({ id: "chart-iops", datasets: iops, format: function (v) { return fmtNum(v, 1) + " IOPS"; } });
    const smart = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/smart/" + encodeURIComponent(device));
    html += "<h2>SMART</h2>";
    if (smart.nvme) {
      html += '<p class="note">Collected ' + esc(ago(smart.collected_at)) + '. <span class="mono">smartctl</span> did not return SMART for this NVMe disk, so the agent ran <span class="mono">nvme smart-log</span>. Error counts are from <span class="mono">nvme error-log</span>, using <span class="mono">/dev/spdk</span> when that path exists.</p>';
      html += nvmeSmartTable(smart.nvme);
      if (smart.text) html += '<details class="note"><summary>Command output</summary><pre class="pre-box">' + esc(smart.text) + "</pre></details>";
    } else if (smart.text) {
      html += '<p class="note">Collected ' + esc(ago(smart.collected_at)) + ". The agent runs smartctl -a -T permissive about once an hour.</p>";
      html += '<pre class="pre-box">' + esc(smart.text) + "</pre>";
    } else {
      html += '<p class="note">No SMART report yet. The agent runs <span class="mono">smartctl -a -T permissive</span> about once an hour and sends it on the next push. An NVMe disk that smartctl cannot read is collected with <span class="mono">nvme smart-log</span>. A Marvell riser is reported on Boot disks.</p>';
    }
  } else if (section === "boot") {
    const report = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/boot");
    html += bootView(report);
  } else if (section === "nic") {
    const nic = (node.nics || []).find(function (item) { return item.name === device; });
    const series = await api(seriesURL(base, { metric: "net", iface: device }));
    const pts = prepare(series.points, series.step_seconds);
    const sets = [
      lineSet("rx", "#8eb6ff", xy(pts, "rx_bps")),
      lineSet("tx", "#d4894c", xy(pts, "tx_bps")),
    ];
    html += "<h2>" + esc(device) + "</h2>";
    html += '<div class="stats">';
    html += stat("Kind", nic && nic.kind ? nic.kind : "—");
    html += stat("State", nic && nic.operstate ? nic.operstate : "—");
    html += stat("Speed", nic && nic.speed_mbps ? nic.speed_mbps + " Mb/s" : "—");
    html += stat("MAC", nic && nic.mac ? nic.mac : "—", "", true);
    html += "</div>";
    if (nic && (nic.addresses || []).length) {
      html += '<p class="subhead mono">' + esc(nic.addresses.join(", ")) + "</p>";
    }
    html += '<p class="note">Resolution ' + esc(stepLabel(series.step_seconds)) + ". Bandwidth is computed from the same /proc/net/dev counters sar -n DEV uses. Only physical uplinks and bonds are collected. Open vSwitch bridges are not.</p>";
    html += chartCard("chart-net", "Bandwidth", "", hasData(sets));
    if (hasData(sets)) chartsOut.push({ id: "chart-net", datasets: sets, format: fmtBits, yTitle: "bits/s" });
    const stats = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/nic-stats/" + encodeURIComponent(device));
    const counterNames = Object.keys(stats.counters || {}).sort();
    html += "<h2>Errors and drops</h2>";
    html += '<p class="note">From <span class="mono">ethtool -S</span>' + (stats.collected_at ? ", collected " + esc(ago(stats.collected_at)) : "") + ". Packet and byte totals are left out. CRC errors and other error counters raise an alert when they increase.</p>";
    html += '<div class="panel table-wrap"><table><thead><tr><th>Counter</th><th>Value</th></tr></thead><tbody>';
    if (!counterNames.length) html += '<tr><td colspan="2">No error counters yet. The agent collects these about every 30 minutes.</td></tr>';
    counterNames.forEach(function (name) {
      html += "<tr><td class=\"mono\">" + esc(name) + "</td><td>" + esc(stats.counters[name]) + "</td></tr>";
    });
    html += "</tbody></table></div>";
  } else if (section === "bond") {
    const report = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/bonds");
    html += bondView(report);
  } else if (section === "lldp") {
    const report = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/lldp");
    html += lldpView(report);
  } else if (section === "net") {
    const pings = await api(seriesURL("/api/v1/nodes/" + encodeURIComponent(id) + "/pings", {}));
    const pts = prepare(pings.points, 600);
    const up = [lineSet("reachable", "#8fd99a", xy(pts, "ok", function (ok) { return ok ? 1 : 0; }), { stepped: true, pointRadius: 3 })];
    const rtt = [lineSet("RTT", "#8eb6ff", xy(pts, "rtt_ms", function (value, point) { return point.ok ? value : null; }))];
    const last = (pings.points || [])[(pings.points || []).length - 1];
    html += "<h2>Reachability</h2>";
    html += '<p class="note">The Insights server pings this host every 10 minutes. A gap or a 0 means that ping did not get a reply.</p>';
    html += chartCard("chart-ping", "Ping replies", last ? (last.ok ? "up" : "down") : "", hasData(up), "No pings in this range yet. The server checks about every 10 minutes.");
    html += chartCard("chart-rtt", "Ping round trip", last && last.rtt_ms != null ? fmtNum(last.rtt_ms, 2) + " ms" : "", hasData(rtt), "No successful pings in this range yet.");
    if (hasData(up)) chartsOut.push({ id: "chart-ping", datasets: up, format: function (v) { return v ? "up" : "down"; }, yTitle: "", suggestedMax: 1 });
    if (hasData(rtt)) chartsOut.push({ id: "chart-rtt", datasets: rtt, format: function (v) { return fmtNum(v, 2) + " ms"; }, yTitle: "ms" });
  } else if (section === "ipmi") {
    const log = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/ipmi");
    const events = log.events || [];
    html += "<h2>IPMI event log</h2>";
    html += '<p class="note">From <span class="mono">ipmitool sel list</span>, collected about every 30 minutes. Events already in the log the first time are recorded without an alert. Events that show up later raise one.</p>';
    html += '<div class="panel table-wrap"><table><thead><tr><th>Record</th><th>When</th><th>Event</th><th>First seen</th></tr></thead><tbody>';
    if (!events.length) html += '<tr><td colspan="4">No events yet. The next agent push fills this log.</td></tr>';
    events.forEach(function (event) {
      html += "<tr><td class=\"mono\">" + esc(event.record_id || "—") + "</td><td>" + esc(event.recorded_at || "—") + "</td><td>" + esc(event.message || event.raw || "—") + "</td><td>" + esc(ago(event.first_seen)) + "</td></tr>";
    });
    html += "</tbody></table></div>";
  } else {
    html += '<div class="empty">Unknown section.</div>';
  }
  const sectionLabels = { net: "Reachability", bond: "Bonding", lldp: "LLDP", boot: "Boot disks", ipmi: "IPMI", mem: "Memory", cpu: "CPU", load: "CPU" };
  const sectionName = section === "overview" ? "" : " / " + (device || sectionLabels[section] || section);
  return { html: html, crumb: node.environment.name + " / " + node.hostname + sectionName, charts: chartsOut, spanMs: bounds.spanMs };
}

function vdClass(status) {
  const text = String(status || "").toLowerCase();
  if (!text) return "";
  if (text === "functional" || text === "optimal" || text === "online" || text === "healthy" || text === "ok") return "ok";
  if (text === "offline" || text === "failed" || text === "fail") return "down";
  return "late";
}

function bootView(report) {
  let html = "<h2>Boot disks</h2>";
  if (!report.collected_at) {
    html += '<div class="empty">No boot-controller report yet. Once an hour the agent runs <span class="mono">mvcli</span> for a Marvell SATA riser, or <span class="mono">mnv_cli</span> for a Marvell NVMe riser. The controller event log is not read.</div>';
    return html;
  }
  const controllers = report.controllers || [];
  html += '<p class="note">Collected ' + esc(ago(report.collected_at)) + ". SATA uses mvcli. NVMe uses mnv_cli, plus nvme list. smartctl does not see the physical disks behind these cards.</p>";
  if (!controllers.length) {
    html += '<div class="empty">The agent did not find a Marvell boot controller.</div>';
    return html;
  }
  controllers.forEach(function (ctrl) {
    const card = ctrl.controller || {};
    html += "<h2>" + esc(ctrl.label || ctrl.tool || "Controller") + "</h2>";
    if (ctrl.pci) html += '<p class="note mono">' + esc(ctrl.pci) + "</p>";
    html += '<div class="stats">';
    html += stat("Product", card.product || "—", card.sub_product || "", true);
    html += stat("Firmware", card.firmware || "—", card.bios ? "BIOS " + card.bios : "");
    html += stat("RAID", card.raid || "—");
    if (card.ports) html += stat("Ports", card.ports);
    if (card.pcie) html += stat("PCIe", card.pcie);
    html += "</div>";
    (card.health || []).forEach(function (item) {
      const cls = item.ok ? "ok" : "down";
      html += '<p class="note">' + esc(item.name) + ' <span class="pill ' + cls + '">' + esc(item.value) + "</span></p>";
    });
    const vds = ctrl.virtual_disks || [];
    html += '<div class="panel table-wrap"><table><thead><tr><th>Virtual disk</th><th>RAID</th><th>Status</th><th>Members</th><th>Size</th></tr></thead><tbody>';
    if (!vds.length) html += '<tr><td colspan="5">No virtual disk reported.</td></tr>';
    vds.forEach(function (vd) {
      const label = vd.name || (vd.id !== "" && vd.id != null ? "VD " + vd.id : "VD");
      html += "<tr><td>" + esc(label) + (vd.boot ? " · boot" : "") + "</td>";
      html += "<td>" + esc(vd.raid || "—") + "</td>";
      html += '<td><span class="pill ' + vdClass(vd.status) + '">' + esc(vd.status || "—") + "</span></td>";
      html += "<td class=\"mono\">" + esc(vd.members || "—") + "</td>";
      html += "<td>" + esc(vd.size || "—") + "</td></tr>";
      if (vd.progress) {
        html += '<tr><td colspan="5">' + esc(vd.progress) + "</td></tr>";
      }
    });
    html += "</tbody></table></div>";
    (ctrl.disks || []).forEach(function (disk) {
      const title = disk.model ? disk.model : "Disk " + (disk.id || "");
      html += "<h2>" + esc(title) + "</h2>";
      html += '<div class="stats">';
      html += stat("ID", disk.id || "—");
      html += stat("Serial", disk.serial || "—", "", true);
      html += stat("Firmware", disk.firmware || "—", "", true);
      html += stat("Size", disk.size || "—");
      if (disk.speed) html += stat("Link", disk.speed);
      if (disk.kind) html += stat("Type", disk.kind);
      if (disk.smart_status) html += stat("SMART", disk.smart_status);
      html += "</div>";
      if (disk.nvme) html += nvmeSmartTable(disk.nvme);
      else html += sataSmartTable(disk.attributes || []);
    });
    const listed = ctrl.nvme || [];
    if (listed.length) {
      html += "<h2>NVMe devices</h2>";
      html += '<div class="panel table-wrap"><table><thead><tr><th>Device</th><th>Serial</th><th>Firmware</th></tr></thead><tbody>';
      listed.forEach(function (item) {
        html += "<tr><td class=\"mono\">" + esc(item.device) + "</td><td class=\"mono\">" + esc(item.serial || "—") + "</td><td>" + esc(item.firmware || "—") + "</td></tr>";
      });
      html += "</tbody></table></div>";
    }
    if ((ctrl.devices || []).length) {
      html += '<p class="note">OS device ' + esc(ctrl.devices.join(", ")) + "</p>";
    }
    if (ctrl.raw) {
      html += '<details class="note"><summary>Command output</summary><pre class="pre-box">' + esc(ctrl.raw) + "</pre></details>";
    }
  });
  return html;
}

function nvmeSmartTable(nvme, warningAbove) {
  if (warningAbove == null) warningAbove = 0;
  const writtenLabel = /[A-Za-z]/.test(String(nvme.data_written || "")) ? "Data written" : "Data units written";
  const readLabel = /[A-Za-z]/.test(String(nvme.data_read || "")) ? "Data read" : "Data units read";
  const rows = [
    ["Critical warning", nvme.critical_warning, "Replace if greater than " + warningAbove, nvme.critical_warning > warningAbove],
    ["Temperature", nvme.temperature_c == null ? "—" : nvme.temperature_c + " °C", "", false],
    ["Available spare", nvme.available_spare == null ? "—" : nvme.available_spare + "%", nvme.spare_threshold == null ? "" : "Replace below " + nvme.spare_threshold + "%", nvme.spare_threshold != null && nvme.available_spare != null && nvme.available_spare < nvme.spare_threshold],
    ["Percentage used", nvme.percentage_used == null ? "—" : nvme.percentage_used + "%", "Replace above 90%", nvme.percentage_used > 90],
    ["Media errors", nvme.media_errors, "Replace if greater than 0", nvme.media_errors > 0],
    [writtenLabel, nvme.data_written || "—", "", false],
    [readLabel, nvme.data_read || "—", "", false],
    ["Power on hours", nvme.power_on_hours, "", false],
    ["Power cycles", nvme.power_cycles, "", false],
    ["Unsafe shutdowns", nvme.unsafe_shutdowns, "", false],
    ["Error log entries", nvme.error_log_entries, "Replace if greater than 0", nvme.error_log_entries > 0],
    ["Warning temperature time", nvme.warning_temp_time, "", false],
    ["Critical temperature time", nvme.critical_temp_time, "Replace if greater than 0", nvme.critical_temp_time > 0],
  ];
  if (Array.isArray(nvme.sensors) && nvme.sensors.length) {
    rows.splice(2, 0, ["Temperature sensors", nvme.sensors.map(function (n) { return n + " °C"; }).join(", "), "", false]);
  }
  if (nvme.endurance_warning != null) {
    rows.push(["Endurance warning", nvme.endurance_warning, "Replace if greater than 0", nvme.endurance_warning > 0]);
  }
  if (nvme.error_count != null) {
    rows.push(["Error log count", nvme.error_count, "Replace if greater than 0", nvme.error_count > 0]);
  }
  let html = '<div class="panel table-wrap"><table><thead><tr><th>SMART</th><th>Value</th><th></th></tr></thead><tbody>';
  rows.forEach(function (row) {
    if (row[1] == null || row[1] === "") return;
    html += "<tr><td>" + esc(row[0]) + "</td><td>" + esc(row[1]) + "</td><td>";
    if (row[3]) html += '<span class="pill down">' + esc(row[2] || "check") + "</span>";
    else if (row[2]) html += '<span class="note">' + esc(row[2]) + "</span>";
    html += "</td></tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

function sataSmartTable(attributes) {
  if (!attributes.length) {
    return '<p class="note">No SMART attributes from mvcli.</p>';
  }
  let html = '<div class="panel table-wrap"><table><thead><tr><th>ID</th><th>Attribute</th><th>Raw</th><th>Current</th><th>Threshold</th></tr></thead><tbody>';
  attributes.forEach(function (attr) {
    const low = attr.threshold > 0 && attr.current != null && attr.current <= attr.threshold;
    const rawBad = attr.raw > 0 && ["05", "c5", "c6", "bb", "aa", "ac", "b8"].indexOf(attr.id) !== -1;
    html += '<tr><td class="mono">' + esc(attr.id) + "</td><td>" + esc(attr.name || "—") + "</td><td>" + esc(attr.display == null ? "—" : attr.display);
    if (rawBad) html += ' <span class="pill down">error</span>';
    html += "</td>";
    html += "<td>" + esc(attr.current == null ? "—" : attr.current) + "</td><td>";
    html += esc(attr.threshold == null ? "—" : attr.threshold);
    if (low) html += ' <span class="pill down">threshold</span>';
    html += "</td></tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

function bondView(report) {
  let html = "<h2>Bonding</h2>";
  if (!report.collected_at) {
    html += '<div class="empty">No bond report yet. The agent runs <span class="mono">ovs-appctl bond/show</span> about every 30 minutes.</div>';
    return html;
  }
  html += '<p class="note">From <span class="mono">ovs-appctl bond/show</span>, collected ' + esc(ago(report.collected_at)) + ".</p>";
  const bonds = report.bonds || [];
  if (!bonds.length) {
    html += '<div class="empty">No bonds are configured.</div>';
    return html;
  }
  bonds.forEach(function (bond) {
    html += "<h2>" + esc(bond.name) + "</h2>";
    html += '<div class="stats">';
    html += stat("Mode", bond.mode || "—");
    html += stat("LACP", bond.lacp_status || "—");
    html += stat("Fallback", bond.fallback || "—");
    html += "</div>";
    html += '<div class="panel table-wrap"><table><thead><tr><th>Member</th><th>Role</th></tr></thead><tbody>';
    const members = bond.members || [];
    if (!members.length) html += '<tr><td colspan="2">No members reported.</td></tr>';
    members.forEach(function (member) {
      const role = member.role || "down";
      const cls = role === "active" ? "ok" : (role === "down" ? "down" : "");
      html += '<tr><td class="mono">' + esc(member.name) + '</td><td><span class="pill ' + cls + '">' + esc(role) + "</span></td></tr>";
    });
    html += "</tbody></table></div>";
    if (bond.lacp_status === "negotiated") {
      html += '<p class="note">LACP is negotiated, so more than one member can be active.</p>';
    } else if (bond.lacp_status === "configured" && bond.fallback === "active-backup") {
      html += '<p class="note">LACP has not negotiated, so the bond is using its active-backup fallback.</p>';
    }
  });
  return html;
}

function lldpView(report) {
  let html = "<h2>LLDP</h2>";
  if (!report.collected_at) {
    html += '<div class="empty">No LLDP report yet. The agent runs <span class="mono">lldpctl</span> once a day.</div>';
    return html;
  }
  html += '<p class="note">From <span class="mono">lldpctl</span>, collected ' + esc(ago(report.collected_at)) + ".</p>";
  if (report.available === false) {
    html += '<div class="empty">lldpctl is not installed on this host.</div>';
    return html;
  }
  const neighbors = report.neighbors || [];
  if (!neighbors.length) {
    html += '<div class="empty">No LLDP neighbors.</div>';
    return html;
  }
  neighbors.forEach(function (neighbor) {
    const ips = (neighbor.mgmt_ips || []).join(", ");
    const caps = (neighbor.capabilities || []).join(", ");
    const vlans = (neighbor.vlans || []).join(" · ");
    const portNote = neighbor.port_descr && neighbor.port_descr !== neighbor.port ? neighbor.port_descr : "";
    html += "<h2>" + esc(neighbor.iface || "interface") + "</h2>";
    html += '<div class="stats">';
    html += stat("Neighbor", neighbor.sys_name || "—", neighbor.via || "", true);
    html += stat("Port", neighbor.port || "—", portNote, true);
    html += stat("Address", ips || "—", "", true);
    html += stat("Chassis", neighbor.chassis_id || "—", neighbor.chassis_type || "");
    if (caps) html += stat("Capabilities", caps, "", true);
    if (vlans) html += stat("VLAN", vlans, "", true);
    if (neighbor.age) html += stat("Age", neighbor.age);
    html += "</div>";
    if (neighbor.sys_descr) html += '<p class="note lldp-descr">' + esc(neighbor.sys_descr) + "</p>";
  });
  return html;
}

function overviewFacts(node, inv, latest) {
  const threads = inv.threads_per_core && inv.cores_per_socket ? inv.sockets + " sockets × " + inv.cores_per_socket + " cores × " + inv.threads_per_core + " threads" : "";
  let html = '<div class="stats">';
  html += stat("Distribution", inv.distro || "—", "", true);
  html += stat("Kernel", inv.kernel || "—", "", true);
  html += stat("CPU", inv.cpu_model || "—", threads, true);
  html += stat("Memory", inv.mem_total_bytes ? fmtGiB(inv.mem_total_bytes) : "—", latest.mem_available ? fmtGiB(latest.mem_available) + " available" : "");
  html += stat("VMs", vmSummary(inv));
  html += stat("CPU now", latest.idle == null ? "—" : fmtPct(latest.idle) + " idle", latest.cpu_busy == null ? "" : fmtPct(latest.cpu_busy) + " busy");
  html += stat("Load now", latest.load1 == null ? "—" : fmtNum(latest.load1, 2), inv.cpus ? "of " + inv.cpus + " CPUs" : "");
  html += "</div>";
  const addresses = inv.addresses || [];
  if (addresses.length) {
    html += "<h2>Addresses</h2><div class=\"panel table-wrap\"><table><thead><tr><th>Interface</th><th>Address</th></tr></thead><tbody>";
    addresses.forEach(function (row) {
      html += "<tr><td>" + esc(row.iface) + '</td><td class="mono">' + esc(row.addr) + "</td></tr>";
    });
    html += "</tbody></table></div>";
  }
  return html;
}

function mpstatFacts(latest) {
  let html = '<div class="stats">';
  [["%idle", latest.idle], ["%busy", latest.cpu_busy], ["%usr", latest.usr], ["%sys", latest.sys], ["%guest", latest.guest], ["%iowait", latest.iowait], ["%steal", latest.steal], ["%irq", latest.irq], ["%soft", latest.soft]].forEach(function (pair) {
    html += stat(pair[0], pair[1] == null ? "—" : fmtPct(pair[1]));
  });
  html += "</div>";
  return html;
}

function cpuOptions(count, selected) {
  let html = '<option value="all"' + (selected === "all" ? " selected" : "") + ">all</option>";
  const n = Number(count) || 0;
  for (let i = 0; i < n; i++) {
    const value = String(i);
    html += '<option value="' + value + '"' + (selected === value ? " selected" : "") + ">cpu" + value + "</option>";
  }
  return html;
}

function extraBlock(extra) {
  const entries = Object.entries(extra || {}).filter(function (pair) { return pair[1]; });
  if (!entries.length) return "";
  return "<h2>Platform</h2><dl class=\"kv-grid\">" + entries.map(function (pair) {
    return "<div><dt>" + esc(pair[0]) + "</dt><dd>" + esc(pair[1]) + "</dd></div>";
  }).join("") + "</dl>";
}

function vmRows(vms) {
  return (vms || []).slice().sort(function (a, b) {
    return vmLabel(a).localeCompare(vmLabel(b));
  });
}

function vmTable(inv) {
  const vms = vmRows(inv && inv.vms);
  if (!vms.length) return "<h2>Virtual machines</h2><p class=\"muted\">virsh did not report any guests.</p>";
  let html = "<h2>Virtual machines</h2><div class=\"panel vm-scroll table-wrap\"><table><thead><tr><th>Name</th><th>State</th><th>vCPUs</th><th>Memory</th><th>libvirt name</th></tr></thead><tbody>";
  vms.forEach(function (vm) {
    html += "<tr><td>" + esc(vmLabel(vm)) + "</td><td>" + esc(vm.state || "—") + "</td><td>" + esc(vm.vcpus == null ? "—" : vm.vcpus) + "</td><td>" + esc(vm.memory_bytes ? fmtGiB(vm.memory_bytes) : "—") + '</td><td class="mono">' + esc(vm.title ? vm.name : "") + "</td></tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

function dash(value) {
  if (value == null || value === "") return "—";
  return esc(value);
}

function fmtLink(mbps) {
  if (mbps == null || mbps === "") return "—";
  const n = Number(mbps);
  if (!n || n < 0) return "—";
  if (n % 1000 === 0) return String(n / 1000) + " Gb/s";
  return String(n) + " Mb/s";
}

function hwTable(headers, rows, cells) {
  if (!rows || !rows.length) return '<p class="muted">None reported.</p>';
  let html = '<div class="panel table-wrap"><table><thead><tr>';
  headers.forEach(function (name) { html += "<th>" + esc(name) + "</th>"; });
  html += "</tr></thead><tbody>";
  rows.forEach(function (row) {
    html += "<tr>";
    cells(row).forEach(function (value) { html += "<td>" + value + "</td>"; });
    html += "</tr>";
  });
  html += "</tbody></table></div>";
  return html;
}

function joinBits(parts) {
  return parts.filter(Boolean).join(" · ") || "—";
}

function hardwareDetails(node) {
  const hw = (node.inventory && node.inventory.hardware) || {};
  const system = hw.system || {};
  const bios = hw.bios || {};
  const board = hw.board || {};
  const bmc = hw.bmc || {};
  const cpu = hw.cpu || {};
  const memory = hw.memory || {};
  const ready = !!(system.product || system.serial || (cpu.sockets && cpu.sockets.length) || (memory.dimms && memory.dimms.length));
  let html = '<section class="host-block">';
  html += '<p class="subhead">' + esc(joinBits([
    joinBits([system.vendor, system.product]).replace(/^—$/, ""),
    system.serial ? "serial " + system.serial : "",
  ].filter(function (part) { return part && part !== "—"; }))) + "</p>";
  if (!ready) {
    html += '<p class="muted">Hardware has not been reported yet. The next agent push fills this host.</p></section>';
    return html;
  }
  html += '<div class="stats">';
  html += stat("BIOS", joinBits([bios.vendor, bios.version]), joinBits([bios.date, bios.rom_size ? "ROM " + bios.rom_size : ""]));
  html += stat("BMC", bmc.firmware ? bmc.firmware : "—", joinBits([bmc.manufacturer, bmc.ipmi_version ? "IPMI " + bmc.ipmi_version : ""]));
  html += stat("Board", joinBits([board.vendor, board.name]), board.serial ? "serial " + board.serial : "");
  html += stat("Microcode", cpu.microcode || "—", cpu.cache ? "cache " + cpu.cache : "");
  html += "</div>";

  html += "<h3>CPU</h3>";
  html += hwTable(
    ["Socket", "Model", "Cores", "Threads", "Speed", "Max", "Signature"],
    cpu.sockets || [],
    function (row) {
      return [dash(row.socket), dash(row.model), dash(row.cores), dash(row.threads), dash(row.current_speed), dash(row.max_speed), '<span class="mono">' + dash(row.signature) + "</span>"];
    }
  );

  const dimms = memory.dimms || [];
  html += "<h3>DIMMs</h3>";
  html += '<p class="note">' + dimms.length + " installed" + (memory.empty_slots ? ", " + memory.empty_slots + " empty" : "") + (memory.ecc ? " · " + esc(memory.ecc) : "") + "</p>";
  html += hwTable(
    ["Locator", "Size", "Type", "Speed", "Manufacturer", "Part", "Serial", "Rank"],
    dimms,
    function (row) {
      return [dash(row.locator), dash(row.size), dash(row.type), dash(row.configured_speed || row.speed), dash(row.manufacturer), '<span class="mono">' + dash(row.part_number) + "</span>", '<span class="mono">' + dash(row.serial) + "</span>", dash(row.rank)];
    }
  );

  html += "<h3>Storage</h3>";
  html += hwTable(
    ["Name", "Kind", "Size", "Model", "Serial", "Firmware", "Interface"],
    (hw.storage || []).filter(function (row) {
      const model = String(row.model || "").trim().toLowerCase();
      return row.kind !== "virtual" && model !== "vdisk" && model.slice(-6) !== " vdisk";
    }),
    function (row) {
      return [dash(row.name), dash(row.kind), row.size_bytes ? esc(fmtGiB(row.size_bytes)) : "—", dash(row.model), '<span class="mono">' + dash(row.serial) + "</span>", '<span class="mono">' + dash(row.firmware) + "</span>", dash(row.transport)];
    }
  );

  html += "<h3>HBAs</h3>";
  html += hwTable(
    ["Device", "PCI", "Driver", "Firmware", "Revision", "Note"],
    hw.controllers || [],
    function (row) {
      return [dash(row.name), '<span class="mono">' + dash(row.address) + "</span>", dash(row.driver), '<span class="mono">' + dash(row.firmware) + "</span>", dash(row.revision), dash(row.note)];
    }
  );

  html += "<h3>NICs</h3>";
  html += hwTable(
    ["Name", "Link", "Speed", "MAC", "Device", "Driver", "Firmware"],
    hw.nics || [],
    function (row) {
      const driver = row.driver_version ? row.driver + " " + row.driver_version : row.driver;
      return [dash(row.name), dash(row.operstate), fmtLink(row.speed_mbps), '<span class="mono">' + dash(row.mac) + "</span>", dash(row.device), dash(driver), '<span class="mono">' + dash(row.firmware) + "</span>"];
    }
  );

  html += "<h3>GPUs and display</h3>";
  html += hwTable(
    ["Device", "PCI", "Driver", "Firmware", "Note"],
    hw.gpus || [],
    function (row) {
      const driver = row.driver_version ? row.driver + " " + row.driver_version : row.driver;
      return [dash(row.name), '<span class="mono">' + dash(row.address) + "</span>", dash(driver), '<span class="mono">' + dash(row.firmware) + "</span>", dash(row.note)];
    }
  );

  html += "<h3>Power supplies</h3>";
  html += hwTable(
    ["Location", "Manufacturer", "Model", "Serial", "Revision", "Capacity", "Status"],
    hw.power || [],
    function (row) {
      return [dash(row.location), dash(row.manufacturer), dash(row.model), '<span class="mono">' + dash(row.serial) + "</span>", dash(row.revision), dash(row.capacity), dash(row.status)];
    }
  );
  html += "</section>";
  return html;
}

async function buildVms(id) {
  const data = await api("/api/v1/environments/" + encodeURIComponent(id));
  const env = data.environment;
  const nodes = data.nodes || [];
  const rows = [];
  nodes.forEach(function (node) {
    vmRows(node.inventory && node.inventory.vms).forEach(function (vm) {
      rows.push({ vm: vm, node: node });
    });
  });
  rows.sort(function (a, b) {
    return vmLabel(a.vm).localeCompare(vmLabel(b.vm)) || a.node.hostname.localeCompare(b.node.hostname);
  });
  let vcpus = 0;
  let memory = 0;
  let running = 0;
  rows.forEach(function (row) {
    if (row.vm.vcpus) vcpus += Number(row.vm.vcpus);
    if (row.vm.memory_bytes) memory += Number(row.vm.memory_bytes);
    if (row.vm.state === "running") running += 1;
  });
  let html = '<div class="title-row"><h1 class="page-title">' + esc(env.name) + "</h1><span class=\"pill\">VMs</span></div>";
  html += '<p class="subhead">Guest names are the Title column from <span class="mono">virsh list --title</span>. vCPUs and memory are from <span class="mono">virsh dominfo</span>.</p>';
  html += '<div class="stats">';
  html += stat("VMs", String(rows.length), running + " running");
  html += stat("VM vCPUs", vcpus ? String(vcpus) : "—");
  html += stat("VM memory", memory ? fmtGiB(memory) : "—");
  html += "</div>";
  html += '<div class="panel table-wrap" style="margin-top:16px"><table><thead><tr><th>VM</th><th>Node</th><th>State</th><th>vCPUs</th><th>Memory</th><th>libvirt name</th></tr></thead><tbody>';
  if (!rows.length) html += '<tr><td colspan="6">No guests reported yet. The next agent push fills this list.</td></tr>';
  rows.forEach(function (row) {
    const href = "#/n/" + encodeURIComponent(row.node.id);
    html += "<tr><td>" + esc(vmLabel(row.vm)) + '</td><td><a href="' + href + '">' + esc(row.node.hostname) + "</a></td><td>" + esc(row.vm.state || "—") + "</td><td>" + esc(row.vm.vcpus == null ? "—" : row.vm.vcpus) + "</td><td>" + esc(row.vm.memory_bytes ? fmtGiB(row.vm.memory_bytes) : "—") + '</td><td class="mono">' + esc(row.vm.title ? row.vm.name : "") + "</td></tr>";
  });
  html += "</tbody></table></div>";
  return { html: html, crumb: env.name + " / VMs", charts: [], spanMs: 0 };
}

function alertStat(envId, label, value, view, current) {
  const pressed = view === current;
  return '<button type="button" class="stat" data-alert-env="' + esc(envId) + '" data-alert-view="' + view + '" aria-pressed="' + (pressed ? "true" : "false") + '"><span>' + esc(label) + "</span><strong>" + esc(String(value)) + "</strong></button>";
}

function alertPager(envId, page, pages) {
  if (!pages || pages < 2) return "";
  let html = '<div class="pager">';
  html += '<button type="button" data-alert-env="' + esc(envId) + '" data-alert-page="' + (page - 1) + '"' + (page <= 1 ? " disabled" : "") + ">Previous</button>";
  let previous = 0;
  for (let n = 1; n <= pages; n++) {
    if (n !== 1 && n !== pages && Math.abs(n - page) > 2) continue;
    if (previous && n - previous > 1) html += '<span class="pager-gap">…</span>';
    html += '<button type="button" class="pager-num' + (n === page ? " on" : "") + '" data-alert-env="' + esc(envId) + '" data-alert-page="' + n + '" aria-current="' + (n === page ? "page" : "false") + '">' + n + "</button>";
    previous = n;
  }
  html += '<button type="button" data-alert-env="' + esc(envId) + '" data-alert-page="' + (page + 1) + '"' + (page >= pages ? " disabled" : "") + ">Next</button>";
  html += "</div>";
  return html;
}

async function buildAlerts(id) {
  const env = findEnv(id);
  const view = state.alertViews[id] === "acknowledged" ? "acknowledged" : "open";
  const requested = state.alertPages[id + ":" + view] || 1;
  const data = await api("/api/v1/environments/" + encodeURIComponent(id) + "/alerts?status=" + encodeURIComponent(view) + "&page=" + encodeURIComponent(requested));
  const alerts = data.alerts || [];
  const open = data.open == null ? alerts.length : data.open;
  const acknowledged = data.acknowledged == null ? 0 : data.acknowledged;
  const page = data.page || requested;
  const pages = data.pages || 1;
  state.alertPages[id + ":" + view] = page;
  let html = '<div class="title-row"><h1 class="page-title">' + esc(env ? env.name : "Alerts") + '</h1><span class="pill">Alerts</span>';
  if (view === "open" && open) {
    html += '<span class="title-actions"><button type="button" data-ack-all="' + esc(id) + '">Acknowledge all</button></span>';
  }
  html += "</div>";
  html += '<p class="subhead">Ping failures, disk faults, new IPMI events, NIC error increases, and boot-riser faults. The list is newest first, 100 at a time. Acknowledge marks an alert so it is no longer open. Acknowledge all does that for every open alert here, including other pages. A later increase, or a problem that went away and came back, opens it again.</p>';
  html += '<div class="stats">' + alertStat(id, "Open", open, "open", view) + alertStat(id, "Acknowledged", acknowledged, "acknowledged", view) + "</div>";
  html += alertPager(id, page, pages);
  html += '<div class="panel table-wrap" style="margin-top:16px"><table><thead><tr><th>When</th><th>Host</th><th>Alert</th><th>Status</th><th></th></tr></thead><tbody>';
  if (!alerts.length) html += '<tr><td colspan="5">' + (view === "open" ? "No open alerts." : "No acknowledged alerts.") + "</td></tr>";
  alerts.forEach(function (item) {
    const cls = item.status === "open" ? "down" : "removed";
    html += "<tr><td>" + esc(ago(item.updated_at)) + '</td><td><a href="' + esc(item.href) + '">' + esc(item.hostname) + "</a></td><td>" + esc(item.title);
    if (item.detail) html += '<div class="note">' + esc(item.detail) + "</div>";
    html += '</td><td><span class="pill ' + cls + '">' + esc(item.status) + "</span></td><td>";
    if (item.status === "open") html += '<button type="button" data-ack-alert="' + esc(item.id) + '">Acknowledge</button>';
    html += "</td></tr>";
  });
  html += "</tbody></table></div>";
  html += alertPager(id, page, pages);
  return { html: html, crumb: (env ? env.name : "Environment") + " / Alerts", charts: [], spanMs: 0 };
}

function collectAlertRules(form) {
  const rules = [];
  form.querySelectorAll(".rule").forEach(function (block) {
    const values = {};
    block.querySelectorAll("[data-field]").forEach(function (input) {
      values[input.getAttribute("data-field")] = Number(input.value);
    });
    const box = block.querySelector("[data-enabled]");
    rules.push({
      id: block.getAttribute("data-rule"),
      enabled: !!(box && box.checked),
      values: values,
    });
  });
  return rules;
}

async function loadPolicy() {
  try {
    state.policy = await api("/api/v1/alert-settings");
  } catch (err) {
    if (!state.policy) state.policy = { groups: [] };
  }
}

async function buildAlerting() {
  if (!state.policy) await loadPolicy();
  const groups = (state.policy && state.policy.groups) || [];
  let html = '<div class="title-row"><h1 class="page-title">Alerting</h1><span class="title-actions">';
  html += '<button type="button" id="alert-reset">Restore defaults</button>';
  html += '<button class="primary" type="submit" form="alert-form">Save</button></span></div>';
  html += '<p class="subhead">Every alert Insights can open is listed here. Turn one off to stop new alerts of that kind. One that is already open stays until you acknowledge it. Save and Restore defaults need the admin token. A new kind of alert is added on this page together with the check that opens it.</p>';
  if (state.alertNotice) {
    html += '<p class="note">' + esc(state.alertNotice) + "</p>";
    state.alertNotice = "";
  }
  html += '<form id="alert-form" data-form="alerting">';
  groups.forEach(function (group) {
    html += '<section class="panel rule-group"><h2>' + esc(group.title) + "</h2>";
    if (group.note) html += '<p class="note">' + esc(group.note) + "</p>";
    (group.rules || []).forEach(function (rule) {
      html += '<div class="rule" data-rule="' + esc(rule.id) + '">';
      html += '<label class="rule-enable"><input type="checkbox" data-enabled' + (rule.enabled ? " checked" : "") + "> <span>" + esc(rule.title) + "</span></label>";
      html += '<p class="note">' + esc(rule.detail) + "</p>";
      (rule.fields || []).forEach(function (field) {
        html += '<label class="rule-field">' + esc(field.label);
        if (field.unit) html += ' <span class="muted">(' + esc(field.unit) + ")</span>";
        html += '<input data-field="' + esc(field.key) + '" type="number" min="' + esc(field.min) + '" max="' + esc(field.max) + '" value="' + esc(field.value) + '"></label>';
      });
      html += "</div>";
    });
    html += "</section>";
  });
  if (!groups.length) html += '<p class="note">Alerting setup could not be loaded.</p>';
  html += "</form>";
  return { html: html, crumb: "Alerting", charts: [], spanMs: 0 };
}

async function renderContent() {
  const seq = ++state.seq;
  clearCharts();
  const content = document.getElementById("content");
  content.innerHTML = '<p class="muted">Loading…</p>';
  const route = parseRoute();
  try {
    let view;
    if (route.page === "home") {
      view = { html: '<h1 class="page-title">Insights</h1><p class="subhead">Select an environment. Hosts appear here after their agent pushes.</p>', crumb: "Insights", charts: [], spanMs: 0 };
    } else if (route.page === "env") {
      view = await buildEnv(route.id);
    } else if (route.page === "vms") {
      view = await buildVms(route.id);
    } else if (route.page === "alerts") {
      view = await buildAlerts(route.id);
    } else if (route.page === "alerting") {
      view = await buildAlerting();
    } else {
      view = await buildNode(route.id, route.section, route.device);
    }
    if (seq !== state.seq) return;
    clearCharts();
    content.innerHTML = view.html;
    setCrumb(view.crumb);
    mountCharts(view.charts || [], view.spanMs || rangeBounds().spanMs);
  } catch (err) {
    if (seq !== state.seq) return;
    content.innerHTML = '<div class="banner">' + esc(err.message) + "</div>";
    setCrumb("Insights");
  }
}

async function reloadTree() {
  const data = await api("/api/v1/tree");
  state.tree = data.environments || [];
  state.dbSize = data.database_size || "";
  if (!state.treeReady) {
    state.tree.forEach(function (env) { state.open["e:" + env.id] = true; });
    state.treeReady = true;
  }
  renderSidebar();
}

async function refresh() {
  await loadPolicy();
  await reloadTree();
  if (parseRoute().page === "alerting" && document.getElementById("alert-form")) return;
  await renderContent();
}

function closeModal() {
  const modal = document.getElementById("modal");
  modal.classList.add("hidden");
  modal.innerHTML = "";
}

function openModal(html, onReady) {
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = html;
  if (onReady) onReady(modal);
}

function ensureAdmin() {
  if (state.admin) return Promise.resolve(true);
  return new Promise(function (resolve) {
    openModal(
      '<form class="dialog" id="admin-form"><h2>Admin token</h2><p class="muted">This action needs the admin token. It stays in this browser.</p><input id="admin-token" type="password" autocomplete="off" placeholder="Admin token" required><div class="row"><button type="button" id="admin-cancel">Cancel</button><button class="primary" type="submit">Unlock</button></div></form>',
      function (modal) {
        let settled = false;
        function finish(value) {
          if (settled) return;
          settled = true;
          closeModal();
          resolve(value);
        }
        modal.querySelector("#admin-cancel").onclick = function () { finish(false); };
        modal.querySelector("#admin-form").onsubmit = async function (ev) {
          ev.preventDefault();
          localStorage.setItem("insights_admin_token", document.getElementById("admin-token").value.trim());
          try {
            await api("/api/v1/admin/check", { admin: true });
            state.admin = true;
            markAdmin();
            finish(true);
          } catch (err) {
            localStorage.removeItem("insights_admin_token");
            state.admin = false;
            alert("That token was not accepted.");
          }
        };
      }
    );
  });
}

function openAdmin() {
  if (state.admin) {
    openModal(
      '<form class="dialog" id="admin-form"><h2>Admin</h2><p class="muted">This browser can add environments and hosts, add details, and remove hosts.</p><div class="row"><button type="button" id="admin-lock">Lock</button><button type="button" id="admin-close">Close</button></div></form>',
      function (modal) {
        modal.querySelector("#admin-close").onclick = closeModal;
        modal.querySelector("#admin-lock").onclick = function () {
          localStorage.removeItem("insights_admin_token");
          state.admin = false;
          markAdmin();
          closeModal();
          refresh();
        };
      }
    );
    return;
  }
  openModal(
    '<form class="dialog" id="admin-form"><h2>Admin</h2><p class="muted">Paste the admin token printed when Insights was deployed. It stays in this browser only.</p><input id="admin-token" type="password" autocomplete="off" placeholder="Admin token" required><div class="row"><button type="button" id="admin-cancel">Cancel</button><button class="primary" type="submit">Unlock</button></div></form>',
    function (modal) {
      modal.querySelector("#admin-cancel").onclick = closeModal;
      modal.querySelector("#admin-form").onsubmit = async function (ev) {
        ev.preventDefault();
        localStorage.setItem("insights_admin_token", document.getElementById("admin-token").value.trim());
        try {
          await api("/api/v1/admin/check", { admin: true });
          state.admin = true;
          markAdmin();
          closeModal();
          await refresh();
        } catch (err) {
          localStorage.removeItem("insights_admin_token");
          state.admin = false;
          alert("That token was not accepted.");
        }
      };
    }
  );
}

function openRemoveHost(id, name, envId) {
  openModal(
    '<form class="dialog" id="remove-form"><h2>Remove ' + esc(name) + '</h2><p class="muted">Either way, collection stops and the agent on this machine uninstalls itself the next time it connects.</p><div class="choice"><button type="button" id="remove-keep">Preserve the data<span class="choice-note">The host stays in the list as removed. Charts and inventory remain. New samples are not stored.</span></button><button type="button" class="danger" id="remove-purge">Remove completely<span class="choice-note">The host leaves the list. Its charts, inventory, and details are deleted.</span></button><button type="button" id="remove-cancel">Cancel</button></div></form>',
    function (modal) {
      modal.querySelector("#remove-cancel").onclick = closeModal;
      modal.querySelector("#remove-keep").onclick = function () { finish("keep"); };
      modal.querySelector("#remove-purge").onclick = function () { finish("purge"); };
      async function finish(mode) {
        modal.querySelectorAll("button").forEach(function (button) { button.disabled = true; });
        try {
          await api("/api/v1/nodes/" + encodeURIComponent(id) + "/remove", {
            method: "POST",
            admin: true,
            body: { mode: mode },
          });
          closeModal();
          if (mode === "purge") location.hash = "#/e/" + encodeURIComponent(envId);
          await refresh();
        } catch (err) {
          modal.querySelectorAll("button").forEach(function (button) { button.disabled = false; });
          alert(err.message);
        }
      }
    }
  );
}

function reinstallButton(node, label) {
  return '<button type="button" data-restore-host="' + esc(node.id) + '" data-restore-name="' + esc(node.hostname) + '" data-restore-env="' + esc(node.environment.name) + '" data-restore-kind="' + esc(node.environment.kind || "linux") + '" data-restore-address="' + esc(node.primary_ip || node.hostname) + '" data-restore-mode="' + (node.removed ? "again" : "reinstall") + '">' + esc(label) + "</button>";
}

function agentHint(node, st) {
  if (node.removed) {
    return "Collection has stopped. The history is still on this page. Add again installs the agent and new samples continue here.";
  }
  if (st.text === "disconnected") {
    return "This machine answers ping, but the agent has not pushed since " + ago(node.last_seen) + ". An upgrade or a reinstall removes the agent. Reinstall agent puts it back on this page.";
  }
  if (st.text === "down") {
    return "The agent has not pushed since " + ago(node.last_seen) + ", and the last ping did not answer. If this machine was upgraded or reinstalled, Reinstall agent puts it back on this page.";
  }
  return 'The agent pushes every 30 minutes. After an upgrade or a reinstall it is gone: Reinstall agent puts it back on this page. To send what it has already collected, run <span class="mono">ssh root@' + esc(node.primary_ip || node.hostname) + " insights-agent push</span>";
}

function openAddHosts(preset) {
  const restoring = !!(preset && preset.nodeId);
  const reinstall = restoring && preset.mode === "reinstall";
  const names = (state.tree || []).map(function (env) {
    return '<option value="' + esc(env.name) + '"></option>';
  }).join("");
  const envField = restoring
    ? '<input name="environment" value="' + esc(preset.environment) + '" readonly>'
    : '<input name="environment" list="env-names" placeholder="Environment, for example EE10" required maxlength="64" autocomplete="off"><datalist id="env-names">' + names + "</datalist>";
  const hostField = restoring
    ? '<input name="hosts" value="' + esc(preset.address) + '" required maxlength="80" autocomplete="off">'
    : '<textarea name="hosts" rows="5" placeholder="One host per line&#10;10.69.0.102&#10;nutanix@10.69.1.104" required></textarea>';
  const extra = restoring
    ? ""
    : '<select name="kind"><option>nutanix</option><option>openstack</option><option>linux</option><option>other</option></select><input name="description" placeholder="Description, optional" maxlength="2000" autocomplete="off">';
  const title = reinstall ? "Reinstall agent" : (restoring ? "Add again" : "Add hosts");
  const intro = reinstall
    ? "Installs the agent on this machine again. Use this after an upgrade or a reinstall removed it. The history on this page stays."
    : (restoring
      ? "Installs the agent again. The history already on this page stays, and collection continues here."
      : "Installs the agent over SSH, the same way the command line does. The password is used for this install and is not saved.");
  const hint = restoring
    ? "Change the address if the machine came back on a new one. The password is used for this install and is not saved. New samples continue on this same page."
    : "A line can name its own user, such as nutanix@10.69.1.104. The other lines use the user above. Kind and description apply when the environment is new.";
  openModal(
    '<form class="dialog stack-form" id="hosts-form"><h2>' + title + '</h2><p class="muted">' + intro + "</p>" + envField + extra + '<input name="user" value="root" placeholder="SSH user" required maxlength="32" autocomplete="off"><input name="password" type="password" placeholder="SSH password" required autocomplete="off">' + hostField + '<p class="hint">' + hint + '</p><div id="host-result"></div><div class="row"><button type="button" id="hosts-cancel">Cancel</button><button class="primary" type="submit" id="hosts-submit">Install</button></div></form>',
    function (modal) {
      modal.querySelector("#hosts-cancel").onclick = closeModal;
      modal.querySelector("#hosts-form").onsubmit = async function (ev) {
        ev.preventDefault();
        const form = ev.target;
        const button = modal.querySelector("#hosts-submit");
        const result = modal.querySelector("#host-result");
        const name = form.environment.value.trim();
        const existing = (state.tree || []).find(function (env) { return env.name === name; });
        const kind = restoring ? preset.kind : (existing ? existing.kind : form.kind.value);
        const description = restoring || existing ? "" : form.description.value;
        button.disabled = true;
        modal.querySelector("#hosts-cancel").disabled = true;
        result.innerHTML = '<p class="note">Installing the agent. This can take a minute for each host.</p>';
        try {
          const data = await api("/api/v1/hosts/deploy", {
            method: "POST",
            admin: true,
            body: {
              environment: name,
              kind: kind,
              description: description,
              user: form.user.value.trim(),
              password: form.password.value,
              hosts: form.hosts.value,
              node_id: restoring ? preset.nodeId : "",
            },
          });
          const rows = data.results || [];
          result.innerHTML = rows.map(function (row) {
            return '<p class="deploy-line ' + (row.ok ? "ok" : "bad") + '">' + esc(row.host) + " — " + esc(row.detail) + "</p>";
          }).join("") || '<p class="deploy-line bad">No hosts were installed.</p>';
          form.password.value = "";
          button.textContent = "Install again";
          modal.querySelector("#hosts-cancel").textContent = "Close";
          if (rows.some(function (row) { return row.ok; })) await refresh();
        } catch (err) {
          result.innerHTML = '<p class="deploy-line bad">' + esc(err.message) + "</p>";
        }
        button.disabled = false;
        modal.querySelector("#hosts-cancel").disabled = false;
      };
    }
  );
}

function openAddEnv() {
  openModal(
    '<form class="dialog" id="env-form"><h2>Add environment</h2><input name="name" placeholder="Name, for example EE10" required maxlength="64"><select name="kind"><option>nutanix</option><option>openstack</option><option>linux</option><option>other</option></select><textarea name="description" rows="3" placeholder="Description"></textarea><div class="row"><button type="button" id="env-cancel">Cancel</button><button class="primary" type="submit">Create</button></div></form>',
    function (modal) {
      modal.querySelector("#env-cancel").onclick = closeModal;
      modal.querySelector("#env-form").onsubmit = async function (ev) {
        ev.preventDefault();
        const form = ev.target;
        try {
          const created = await api("/api/v1/environments", {
            method: "POST",
            admin: true,
            body: { name: form.name.value.trim(), kind: form.kind.value, description: form.description.value },
          });
          closeModal();
          await reloadTree();
          location.hash = "#/e/" + encodeURIComponent(created.id);
        } catch (err) {
          alert(err.message);
        }
      };
    }
  );
}

function bind() {
  document.getElementById("brand").addEventListener("click", function () {
    state.open = {};
    renderSidebar();
  });
  document.getElementById("tree").addEventListener("click", function (ev) {
    const button = ev.target.closest("[data-toggle]");
    if (!button) return;
    ev.preventDefault();
    const key = button.getAttribute("data-toggle");
    state.open[key] = !state.open[key];
    renderSidebar();
  });
  document.getElementById("ranges").addEventListener("click", function (ev) {
    const button = ev.target.closest("[data-range]");
    if (!button) return;
    state.range = button.dataset.range;
    sessionStorage.setItem("insights_range", state.range);
    markRange();
    renderContent();
  });
  document.getElementById("refresh").addEventListener("click", function () { refresh().catch(function (err) { alert(err.message); }); });
  document.getElementById("admin").addEventListener("click", openAdmin);
  document.getElementById("add-env").addEventListener("click", function () {
    if (!state.admin) { openAdmin(); return; }
    openAddEnv();
  });
  document.getElementById("add-hosts").addEventListener("click", function () {
    ensureAdmin().then(function (ok) {
      if (ok) openAddHosts();
    });
  });
  document.getElementById("alerting").addEventListener("click", function () {
    location.hash = "#/alerting";
  });
  document.getElementById("content").addEventListener("submit", async function (ev) {
    const form = ev.target.closest("form");
    if (!form) return;
    ev.preventDefault();
    try {
      if (form.dataset.form === "detail") {
        await api("/api/v1/annotations", {
          method: "POST",
          admin: true,
          body: {
            target_type: form.dataset.targetType,
            target_id: form.dataset.targetId,
            key: form.key.value.trim(),
            value: form.value.value,
          },
        });
      } else if (form.dataset.form === "env") {
        await api("/api/v1/environments/" + encodeURIComponent(form.dataset.id), {
          method: "PATCH",
          admin: true,
          body: { description: form.description.value, kind: form.kind.value },
        });
      } else if (form.dataset.form === "alerting") {
        const ok = await ensureAdmin();
        if (!ok) return;
        state.policy = await api("/api/v1/alert-settings", {
          method: "PUT",
          admin: true,
          body: { rules: collectAlertRules(form) },
        });
        state.alertNotice = "Saved.";
        await renderContent();
        renderSidebar();
        return;
      } else {
        return;
      }
      await refresh();
    } catch (err) {
      alert(err.message);
    }
  });
  document.getElementById("content").addEventListener("click", async function (ev) {
    const restore = ev.target.closest("[data-restore-host]");
    if (restore) {
      const preset = {
        nodeId: restore.getAttribute("data-restore-host"),
        name: restore.getAttribute("data-restore-name"),
        environment: restore.getAttribute("data-restore-env"),
        kind: restore.getAttribute("data-restore-kind") || "linux",
        address: restore.getAttribute("data-restore-address"),
        mode: restore.getAttribute("data-restore-mode") || "again",
      };
      ensureAdmin().then(function (ok) {
        if (ok) openAddHosts(preset);
      });
      return;
    }
    const remove = ev.target.closest("[data-remove-host]");
    if (remove) {
      const id = remove.getAttribute("data-remove-host");
      const name = remove.getAttribute("data-remove-name");
      const envId = remove.getAttribute("data-remove-env");
      ensureAdmin().then(function (ok) {
        if (ok) openRemoveHost(id, name, envId);
      });
      return;
    }
    const resetAlerts = ev.target.closest("#alert-reset");
    if (resetAlerts) {
      ensureAdmin().then(async function (ok) {
        if (!ok) return;
        resetAlerts.disabled = true;
        try {
          state.policy = await api("/api/v1/alert-settings", { method: "DELETE", admin: true });
          state.alertNotice = "Restored the defaults.";
          await renderContent();
          renderSidebar();
        } catch (err) {
          resetAlerts.disabled = false;
          alert(err.message);
        }
      });
      return;
    }
    const pageButton = ev.target.closest("[data-alert-page]");
    if (pageButton && !pageButton.disabled) {
      const envId = pageButton.getAttribute("data-alert-env");
      const view = state.alertViews[envId] === "acknowledged" ? "acknowledged" : "open";
      const next = parseInt(pageButton.getAttribute("data-alert-page"), 10);
      if (next >= 1) state.alertPages[envId + ":" + view] = next;
      renderContent();
      return;
    }
    const viewButton = ev.target.closest("[data-alert-view]");
    if (viewButton) {
      state.alertViews[viewButton.getAttribute("data-alert-env")] = viewButton.getAttribute("data-alert-view");
      renderContent();
      return;
    }
    const ackAll = ev.target.closest("[data-ack-all]");
    if (ackAll) {
      const envId = ackAll.getAttribute("data-ack-all");
      ensureAdmin().then(async function (ok) {
        if (!ok) return;
        ackAll.disabled = true;
        try {
          await api("/api/v1/environments/" + encodeURIComponent(envId) + "/alerts/ack", { method: "POST", admin: true });
          await refresh();
        } catch (err) {
          ackAll.disabled = false;
          alert(err.message);
        }
      });
      return;
    }
    const ack = ev.target.closest("[data-ack-alert]");
    if (ack) {
      const alertId = ack.getAttribute("data-ack-alert");
      ensureAdmin().then(async function (ok) {
        if (!ok) return;
        try {
          await api("/api/v1/alerts/" + encodeURIComponent(alertId) + "/ack", { method: "POST", admin: true });
          await refresh();
        } catch (err) {
          alert(err.message);
        }
      });
      return;
    }
    const button = ev.target.closest("[data-del-ann]");
    if (!button) return;
    if (!confirm("Remove this detail?")) return;
    try {
      await api("/api/v1/annotations/" + encodeURIComponent(button.getAttribute("data-del-ann")), { method: "DELETE", admin: true });
      await refresh();
    } catch (err) {
      alert(err.message);
    }
  });
  document.getElementById("content").addEventListener("change", function (ev) {
    if (ev.target.id !== "cpu-select") return;
    state.cpu = ev.target.value;
    renderContent();
  });
  document.getElementById("modal").addEventListener("click", function (ev) {
    if (ev.target.id === "modal") closeModal();
  });
  window.addEventListener("hashchange", function () {
    ensureOpen(parseRoute());
    renderSidebar();
    renderContent();
  });
  setInterval(function () {
    if (document.querySelector("input:focus, textarea:focus, select:focus")) return;
    if (!document.getElementById("modal").classList.contains("hidden")) return;
    refresh().catch(function () {});
  }, 60000);
}

async function boot() {
  bind();
  markRange();
  const saved = localStorage.getItem("insights_admin_token");
  if (saved) {
    try {
      await api("/api/v1/admin/check", { admin: true });
      state.admin = true;
    } catch (err) {
      state.admin = false;
    }
  }
  markAdmin();
  try {
    await loadPolicy();
    await reloadTree();
  } catch (err) {
    document.getElementById("content").innerHTML = '<div class="banner">' + esc(err.message) + "</div>";
    return;
  }
  if (!location.hash && state.tree[0]) location.hash = "#/e/" + encodeURIComponent(state.tree[0].id);
  else {
    ensureOpen(parseRoute());
    renderSidebar();
    renderContent();
  }
}

boot();

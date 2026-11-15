/* netmap frontend: Cytoscape graph + details/findings/activity panels + job tracking */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
const ago = (t) => {
  if (!t) return "never";
  const s = Date.now() / 1000 - t;
  if (s < 90) return `${Math.round(s)}s ago`;
  if (s < 5400) return `${Math.round(s / 60)}m ago`;
  if (s < 129600) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch {}
    throw new Error(msg);
  }
  return res.json();
}

const SEV = ["info", "low", "medium", "high", "critical"];
const RISK_COLOR = ["#46c98b", "#6cc3ff", "#f5c542", "#ff8c42", "#ff4d6d"];
const TYPES = {
  internet: { shape: "star", color: "#4ea1ff", label: "Internet" },
  hop: { shape: "diamond", color: "#5b6b80", label: "WAN hop" },
  router: { shape: "diamond", color: "#2f81f7", label: "Router" },
  network: { shape: "diamond", color: "#2aa198", label: "Switch / AP" },
  segment: { shape: "round-rectangle", color: "#394656", label: "LAN segment" },
  "this-host": { shape: "round-rectangle", color: "#8957e5", label: "This host" },
  server: { shape: "rectangle", color: "#3fb950", label: "Server" },
  nas: { shape: "barrel", color: "#d29922", label: "NAS" },
  workstation: { shape: "rectangle", color: "#6e7bf2", label: "Workstation" },
  mobile: { shape: "round-tag", color: "#bc8cff", label: "Mobile" },
  iot: { shape: "ellipse", color: "#e3b341", label: "IoT" },
  camera: { shape: "pentagon", color: "#f778ba", label: "Camera" },
  printer: { shape: "cut-rectangle", color: "#9aa5b1", label: "Printer" },
  media: { shape: "ellipse", color: "#58a6ff", label: "Media / TV" },
  vm: { shape: "rectangle", color: "#56d364", label: "VM" },
  unknown: { shape: "ellipse", color: "#6b7785", label: "Unknown" },
  "docker-net": { shape: "hexagon", color: "#1d63ed", label: "Docker net" },
  container: { shape: "round-rectangle", color: "#2496ed", label: "Container" },
  tailnet: { shape: "octagon", color: "#7d5fff", label: "Tailnet" },
  "ts-peer": { shape: "round-octagon", color: "#9f8cff", label: "Tailscale peer" },
  "zb-coordinator": { shape: "star", color: "#ff9e2c", label: "Zigbee coordinator" },
  "zb-router": { shape: "triangle", color: "#f0b429", label: "Zigbee router" },
  "zb-end": { shape: "ellipse", color: "#c9a227", label: "Zigbee end device" },
  "tuya-sub": { shape: "round-diamond", color: "#ff6a3d", label: "Tuya device (cloud)" },
  "tuya-cloud": { shape: "round-rectangle", color: "#c4512d", label: "Tuya Cloud" },
};
const lqiColor = (q) => (q >= 120 ? "#46c98b" : q >= 60 ? "#9bd45a" : q >= 30 ? "#f5c542" : "#ff4d6d");
const USER_TYPES = ["", "router", "network", "server", "vm", "nas", "workstation", "mobile", "iot", "camera", "printer", "media", "unknown"];

let cy;
let state = { selected: null, graph: null, jobs: [], profiles: null, env: null, lastJobStates: {} };
const POS_KEY = "netmap.positions";
const loadPositions = () => { try { return JSON.parse(localStorage.getItem(POS_KEY) || "{}"); } catch { return {}; } };
const savePositions = () => {
  try {
    const pos = {};
    cy.nodes().forEach((n) => { pos[n.id()] = n.position(); });
    localStorage.setItem(POS_KEY, JSON.stringify(pos));
  } catch {}
};

// ------------------------------------------------------------------ graph
function initCy() {
  cy = cytoscape({
    container: $("#cy"),
    wheelSensitivity: 0.25,
    minZoom: 0.15,
    maxZoom: 3,
    style: [
      {
        selector: "node",
        style: {
          label: "data(label)", "text-wrap": "wrap", "text-valign": "bottom", "text-margin-y": 4,
          "font-size": 9, color: getComputedStyle(document.body).getPropertyValue("--text") || "#ddd",
          "text-outline-width": 2, "text-outline-color": getComputedStyle(document.body).getPropertyValue("--bg") || "#111",
          shape: (n) => (TYPES[n.data("type")] || TYPES.unknown).shape,
          "background-color": (n) => (TYPES[n.data("type")] || TYPES.unknown).color,
          width: (n) => (n.data("group") === "host" ? 22 + Math.min(n.data("nports") || 0, 20) * 1.3 : 26),
          height: (n) => (n.data("group") === "host" ? 22 + Math.min(n.data("nports") || 0, 20) * 1.3 : 26),
          "border-width": (n) => (n.data("group") === "host" ? 3 : 0),
          "border-color": (n) => RISK_COLOR[n.data("risk") || 0],
        },
      },
      { selector: 'node[type="internet"]', style: { width: 46, height: 46, "font-size": 11, "font-weight": "bold" } },
      { selector: 'node[type="segment"]', style: { width: 70, height: 26, "text-valign": "center", "text-margin-y": 0, "font-size": 9, color: "#fff", "text-outline-width": 0 } },
      { selector: 'node[type="router"]', style: { width: 44, height: 44 } },
      { selector: 'node[type="this-host"]', style: { width: 38, height: 38 } },
      { selector: 'node[type="container"]', style: { width: 14, height: 14, "font-size": 7 } },
      { selector: 'node[type="zb-end"]', style: { width: 14, height: 14, "font-size": 7 } },
      { selector: 'node[type="zb-router"]', style: { width: 20, height: 20, "font-size": 8 } },
      { selector: 'node[type="zb-coordinator"]', style: { width: 34, height: 34 } },
      { selector: 'node[group="zigbee"][group!="host"]', style: { "border-width": (n) => (n.data("risk") ? 2 : 0), "border-color": (n) => RISK_COLOR[n.data("risk") || 0] } },
      { selector: 'node[status="down"]', style: { opacity: 0.35, "border-style": "dashed" } },
      { selector: "node[?critical]", style: { "underlay-color": "#ffd166", "underlay-padding": 5, "underlay-opacity": 0.35, "underlay-shape": "ellipse" } },
      { selector: "node:selected", style: { "overlay-color": "#4ea1ff", "overlay-opacity": 0.25, "overlay-padding": 6 } },
      { selector: "node.match", style: { "overlay-color": "#f5c542", "overlay-opacity": 0.35, "overlay-padding": 8 } },
      { selector: "node.faded, edge.faded", style: { opacity: 0.12 } },
      {
        selector: "edge",
        style: {
          width: 1.4, "line-color": "#3a4757", "curve-style": "bezier", "target-arrow-shape": "none",
          label: "data(label)", "font-size": 7, color: "#8392a5", "text-rotation": "autorotate",
        },
      },
      { selector: 'edge[kind="wan"]', style: { width: 3, "line-color": "#4ea1ff" } },
      { selector: 'edge[kind="uplink"]', style: { width: 2, "line-color": "#2aa198" } },
      { selector: 'edge[kind="docker"]', style: { "line-color": "#2496ed", "line-style": "dotted" } },
      { selector: 'edge[kind="vpn"]', style: { "line-color": "#7d5fff", "line-style": "dashed" } },
      { selector: 'edge[kind="manual"]', style: { "line-color": "#e3b341", width: 2 } },
      { selector: 'edge[kind="zigbee"]', style: { "line-color": (e) => lqiColor(e.data("lqi")), width: 1, "line-style": "dashed", opacity: 0.55, label: "", "curve-style": "straight" } },
      { selector: 'edge[kind="zigbee"].zb-backbone', style: { width: 2.4, "line-style": "solid", opacity: 0.9 } },
      { selector: 'edge[kind="zigbee"].zb-hidden', style: { display: "none" } },
      { selector: 'edge[kind="zigbee"].lbl', style: { display: "element", label: "data(label)", "font-size": 8, color: "#fff", "text-background-color": "#000", "text-background-opacity": 0.6, "text-background-padding": 1, opacity: 1 } },
      { selector: 'edge[kind="zigbee-assumed"]', style: { "line-color": "#c9a227", "line-style": "dotted", opacity: 0.5 } },
      { selector: 'edge[kind="zigbee-bridge"]', style: { "line-color": "#ff9e2c", width: 2.5 } },
      { selector: 'edge[kind="tuya"]', style: { "line-color": "#ff6a3d", "line-style": "dotted", opacity: 0.6, "curve-style": "straight" } },
      { selector: 'node[type="tuya-sub"]', style: { width: 16, height: 16, "font-size": 7, "border-width": (n) => (n.data("risk") ? 2 : 0), "border-color": (n) => RISK_COLOR[n.data("risk") || 0] } },
    ],
  });
  cy.on("tap", "node", (e) => selectNode(e.target.id()));
  cy.on("tap", (e) => { if (e.target === cy) clearFocus(); });
  cy.on("dragfree", "node", savePositions);
  renderLegend();
}

function renderLegend() {
  const used = new Set(cy ? cy.nodes().map((n) => n.data("type")) : []);
  const types = Object.entries(TYPES).filter(([k]) => used.has(k));
  $("#legend").innerHTML =
    types.map(([, t]) => `<span><i style="background:${t.color}"></i>${t.label}</span>`).join("") +
    `<span style="width:100%"></span>Ring = risk: ` +
    SEV.map((s, i) => `<span><i style="background:${RISK_COLOR[i]}"></i>${i === 0 ? "ok/info" : s}</span>`).join("") +
    `<span>size = open ports · faded = offline</span>` +
    (used.has("zb-router") ? `<span style="width:100%"></span>Zigbee LQI: <span><i style="background:#46c98b"></i>≥120</span><span><i style="background:#9bd45a"></i>60+</span><span><i style="background:#f5c542"></i>30+</span><span><i style="background:#ff4d6d"></i>&lt;30</span><span>solid = strongest-path backbone, dashed = other neighbors (click a device or tick "all links")</span>` : "");
}

function runLayout(fit = true, animate = true) {
  const name = $("#layout").value;
  const opts = { name, animate, animationDuration: 500, fit, padding: 40 };
  if (name === "breadthfirst") Object.assign(opts, { roots: cy.$("#internet"), spacingFactor: 1.1, directed: false, circle: false });
  if (name === "cose") Object.assign(opts, { nodeRepulsion: 9000, idealEdgeLength: 80, gravity: 0.3, numIter: 1500 });
  if (name === "concentric") Object.assign(opts, {
    concentric: (n) => (n.id() === "internet" ? 10 : n.data("type") === "router" ? 9 : n.data("group") === "infra" ? 8 : 5 - (n.data("risk") || 0)),
    levelWidth: () => 1, minNodeSpacing: 20,
  });
  const zbNodes = cy.nodes('[group="zigbee"], [type="tuya-sub"], #tuya-cloud');
  if (name === "cose" || zbNodes.length === 0) {
    const l = cy.layout(opts);
    l.on("layoutstop", savePositions);
    l.run();
    return;
  }
  // IP topology first, then the Zigbee mesh as rings (coordinator → routers → end devices) underneath
  const ipEles = cy.elements().not(zbNodes).not(zbNodes.connectedEdges());
  const main = ipEles.layout({ ...opts, fit: false, animate: false });
  main.on("layoutstop", () => {
    layoutZigbee();
    layoutTuya();
    if (fit) cy.animate({ fit: { padding: 40 } }, { duration: animate ? 400 : 0 });
  });
  main.run();
}

// ---- Zigbee mesh: backbone = maximum spanning tree over LQI, laid out as a radial tree
function markZigbeeBackbone() {
  const edges = cy.edges('[kind="zigbee"]').sort((a, b) => (b.data("lqi") || 0) - (a.data("lqi") || 0));
  const parent = {};
  const find = (x) => (parent[x] === undefined || parent[x] === x ? (parent[x] = x) : (parent[x] = find(parent[x])));
  edges.removeClass("zb-backbone");
  edges.forEach((e) => {
    const a = find(e.source().id()), b = find(e.target().id());
    if (a !== b) { parent[a] = b; e.addClass("zb-backbone"); }
  });
  const showAll = $("#show-zb-all")?.checked;
  edges.forEach((e) => e.toggleClass("zb-hidden", !showAll && !e.hasClass("zb-backbone")));
  return cy.edges(".zb-backbone").map((e) => e.id()).sort().join("|") + "#" + cy.nodes('[group="zigbee"], [type="tuya-sub"]').map((n) => n.id()).sort().join("|");
}

function layoutTuya() {
  const subs = cy.nodes('[type="tuya-sub"]');
  const cloud = cy.getElementById("tuya-cloud");
  if (!subs.length && !cloud.length) return;
  const cluster = cloud.length ? cloud.union(cloud.successors("node")) : cy.collection();
  // children of LAN hosts (e.g. the Zigbee lock under the Tuya gateway): small fan right under the host
  const byHost = {};
  subs.not(cluster).forEach((n) => { const p = n.incomers("node")[0]; if (p) (byHost[p.id()] ||= { p, kids: [] }).kids.push(n); });
  Object.values(byHost).forEach(({ p, kids }) => {
    kids.forEach((n, i) => n.position({ x: p.position("x") + (i - (kids.length - 1) / 2) * 60, y: p.position("y") + 75 + (i % 2) * 14 }));
  });
  if (cluster.length) {
    // cloud-only devices: compact tree to the left of the Zigbee mesh, under the IP topology
    const ip = cy.nodes().not(cluster).not(subs).not('[group="zigbee"]');
    const ipBox = ip.boundingBox();
    const zb = cy.nodes('[group="zigbee"]');
    const leaves = cluster.filter((n) => n.outgoers("node").length === 0).length;
    const w = Math.max(500, leaves * 85), h = 340;
    const x2 = zb.length ? zb.boundingBox().x1 - 120 : ipBox.x1 + w;
    cluster.union(cluster.edgesWith(cluster)).layout({
      name: "breadthfirst", roots: cloud, directed: true, animate: false, fit: false, spacingFactor: 1,
      avoidOverlap: true, boundingBox: { x1: 0, y1: 0, w, h },
    }).run();
    // breadthfirst doesn't honour boundingBox offsets reliably: translate the result into place
    const cb = cluster.boundingBox();
    const dx = x2 - cb.x2, dy = ipBox.y2 + 160 - cb.y1;
    cluster.forEach((n) => n.position({ x: n.position("x") + dx, y: n.position("y") + dy }));
  }
  savePositions();
}

function layoutZigbee() {
  const zbNodes = cy.nodes('[group="zigbee"]');
  if (!zbNodes.length) return;
  const coord = zbNodes.filter('[type="zb-coordinator"]')[0] || zbNodes[0];
  // adjacency over backbone (+ "assumed" links for devices missing from the map)
  const adj = {};
  cy.edges('[kind="zigbee"].zb-backbone, [kind="zigbee-assumed"]').forEach((e) => {
    const a = e.source().id(), b = e.target().id();
    (adj[a] ||= []).push(b); (adj[b] ||= []).push(a);
  });
  const children = {}, depth = { [coord.id()]: 0 }, order = [coord.id()];
  for (let i = 0; i < order.length; i++) {
    const u = order[i];
    // routers first so end devices hang at the edge of their parent's sector
    const next = (adj[u] || []).filter((v) => depth[v] === undefined)
      .sort((x, y) => (cy.getElementById(x).data("type") === "zb-router" ? 0 : 1) - (cy.getElementById(y).data("type") === "zb-router" ? 0 : 1));
    children[u] = next;
    next.forEach((v) => { depth[v] = depth[u] + 1; order.push(v); });
  }
  const orphans = zbNodes.filter((n) => depth[n.id()] === undefined).map((n) => n.id());
  const maxDepth = Math.max(1, ...Object.values(depth)) + (orphans.length ? 1 : 0);
  orphans.forEach((o) => { depth[o] = maxDepth; children[coord.id()].push(o); children[o] = []; });
  const leaves = {};
  const countLeaves = (u) => (leaves[u] = (children[u] || []).length ? children[u].reduce((s, c) => s + countLeaves(c), 0) : 1);
  countLeaves(coord.id());
  const ring = Math.max(170, (leaves[coord.id()] * 95) / (2 * Math.PI * maxDepth));
  const R = ring * maxDepth;
  const ipNodes = cy.nodes().not(zbNodes);
  const bb = ipNodes.length ? ipNodes.boundingBox() : { x1: 0, y2: 0, w: 0 };
  const bridge = coord.incomers("node").not(zbNodes);
  const cx = bridge.length ? bridge.position("x") : bb.x1 + bb.w / 2;
  const cyy = bb.y2 + 140 + R;
  const pos = {};
  const place = (u, a0, a1) => {
    const a = (a0 + a1) / 2, r = depth[u] * ring;
    pos[u] = { x: cx + r * Math.cos(a), y: cyy + r * Math.sin(a) };
    let cur = a0;
    for (const c of children[u] || []) {
      const span = ((a1 - a0) * leaves[c]) / leaves[u];
      place(c, cur, cur + span);
      cur += span;
    }
  };
  place(coord.id(), -Math.PI / 2, (3 * Math.PI) / 2);
  pos[coord.id()] = { x: cx, y: cyy };
  // shift the mesh so its top edge sits just below the IP topology
  const minY = Math.min(...Object.values(pos).map((p) => p.y));
  const dy = bb.y2 + 140 - minY;
  zbNodes.forEach((n) => { const p = pos[n.id()]; if (p) n.position({ x: p.x, y: p.y + dy }); });
  savePositions();
}

async function refreshGraph({ relayout = false } = {}) {
  const g = await api("/api/graph");
  state.graph = g;
  const saved = loadPositions();
  const incoming = new Set([...g.elements.nodes, ...g.elements.edges].map((e) => e.data.id));
  cy.batch(() => {
    cy.elements().forEach((el) => { if (!incoming.has(el.id())) el.remove(); });
    let newNodes = 0;
    for (const n of g.elements.nodes) {
      const ex = cy.getElementById(n.data.id);
      if (ex.length) ex.data(n.data);
      else {
        const pos = saved[n.data.id];
        cy.add({ group: "nodes", data: n.data, position: pos || undefined });
        if (!pos) newNodes++;
      }
    }
    for (const e of g.elements.edges) {
      const ex = cy.getElementById(e.data.id);
      if (ex.length) ex.data(e.data);
      else cy.add({ group: "edges", data: e.data });
    }
    applyFilters();
    const sig = markZigbeeBackbone();
    let oldSig = null;
    try { oldSig = localStorage.getItem("netmap.zbsig"); localStorage.setItem("netmap.zbsig", sig); } catch {}
    const zbChanged = sig !== oldSig && cy.nodes('[group="zigbee"], [type="tuya-sub"]').length > 0;
    if (zbChanged && !relayout && newNodes < cy.nodes().length) setTimeout(() => { layoutZigbee(); layoutTuya(); }, 0);
    if (relayout || newNodes > 0) {
      const all = newNodes === cy.nodes().length;
      setTimeout(() => runLayout(relayout || all, !all), 0);
    } else if (!state.fitted) { cy.fit(undefined, 40); }
    state.fitted = true;
  });
  renderSummary(g);
  renderLegend();
}

function applyFilters() {
  const showDown = $("#show-down").checked, showZb = $("#show-zigbee").checked;
  cy.nodes().forEach((n) => n.style("display", (!showDown && n.data("status") === "down") || (!showZb && (n.data("group") === "zigbee" || n.data("type") === "tuya-sub")) ? "none" : "element"));
  const q = $("#search").value.trim().toLowerCase();
  cy.nodes().removeClass("match");
  if (q) {
    cy.nodes().forEach((n) => {
      const d = n.data();
      const hay = [d.label, d.ip, d.tuya_name, d.vendor, d.model, d.product, d.category, d.gateway, d.ieee, d.type, (d.tags || []).join(" "), (d.ports || []).join(" "), d.image].join(" ").toLowerCase();
      if (hay.includes(q)) n.addClass("match");
    });
  }
}

function renderSummary(g) {
  const s = g.summary || {};
  const chips = ["critical", "high", "medium", "low"].filter((k) => s[k]).map((k) => `<span class="chip sev-${k}" data-sev="${k}">${s[k]} ${k}</span>`).join("");
  $("#summary").innerHTML = `<span class="muted">${g.counts.up}/${g.counts.hosts} up</span> ${chips || '<span class="chip sev-info">no findings</span>'}`;
  $$("#summary .chip").forEach((c) => (c.onclick = () => switchTab("findings")));
}

function focusNode(id) {
  const n = cy.getElementById(id);
  if (!n.length) return;
  cy.elements().addClass("faded");
  cy.edges(".lbl").removeClass("lbl");
  n.closedNeighborhood().removeClass("faded");
  n.connectedEdges('[kind="zigbee"]').addClass("lbl");
  cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 400 });
  cy.$(":selected").unselect();
  n.select();
}
function clearFocus() { cy.elements().removeClass("faded"); cy.edges(".lbl").removeClass("lbl"); }

// ------------------------------------------------------------------ details panel
function switchTab(t) {
  $$(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
  $$(".tab").forEach((s) => s.classList.toggle("active", s.id === `tab-${t}`));
  if (t === "findings") renderFindings();
  if (t === "activity") renderActivity();
}

async function selectNode(id) {
  state.selected = id;
  focusNode(id);
  switchTab("details");
  const n = cy.getElementById(id);
  const d = n.data();
  if (id.startsWith("host:")) return renderHost(d.ip);
  if (d.group === "zigbee") { try { state.zbFindings = (await api("/api/findings")).findings; } catch {} }
  if (d.tuya_id) {
    let devs = [];
    try { devs = await api("/api/tuya/devices"); } catch {}
    const t = devs.find((x) => x.id === d.tuya_id);
    if (t) {
      const parent = devs.find((x) => x.id === t.parent);
      const box = $("#tab-details");
      box.innerHTML = `<h2>${esc(t.name)}</h2><p class="muted">${esc((TYPES[d.type] || {}).label || d.type)} · ${t.online ? "online" : "offline"}</p>
        ${tuyaKv({ ...t, parent_name: parent?.name })}
        <h3>Actions</h3><div class="actions"><button data-act='{"kind":"tuya"}'>Refresh from Tuya Cloud</button></div>`;
      bindActs(box); bindSecrets(box);
      return;
    }
  }
  const box = $("#tab-details");
  const rows = Object.entries(d).filter(([k, v]) => !["id", "group", "label"].includes(k) && v !== "" && v != null);
  box.innerHTML = `<h2>${esc(d.label).replace(/\n/g, " · ")}</h2><p class="muted">${esc((TYPES[d.type] || {}).label || d.type)}</p>
    <div class="kv">${rows.map(([k, v]) => `<div>${esc(k)}</div><div>${esc(Array.isArray(v) ? v.join(", ") : v)}</div>`).join("")}</div>
    ${d.type === "internet" ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"traceroute","targets":["1.1.1.1"]}'>Trace path to 1.1.1.1</button></div>` : ""}
    ${d.type === "segment" ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"discover","subnet":"${esc(d.label.split("\n")[1])}"}'>Re-discover segment</button><button data-act='{"kind":"broadcast"}'>Broadcast discovery</button></div>` : ""}
    ${d.type === "docker-net" || d.type === "container" ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"docker"}'>Refresh Docker inventory</button></div>` : ""}
    ${d.group === "zigbee" ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"zigbee"}'>Refresh mesh + network map</button><button data-act='{"kind":"zigbee","profile":"nomap"}'>Refresh device states only</button></div>
      ${(state.zbFindings || []).filter((f) => f.zb && f.zb === d.ieee).map((f) => findingHtml(f, false)).join("")}` : ""}
    ${d.group === "tuya" || d.type === "tuya-sub" ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"tuya"}'>Refresh from Tuya Cloud</button></div>` : ""}
    ${d.type === "hop" && d.ip ? `<h3>Actions</h3><div class="actions"><button data-act='{"kind":"ports","targets":["${esc(d.ip)}"],"profile":"quick"}'>Quick port scan</button></div>` : ""}`;
  bindActs(box);
}

function secretHtml(value) {
  if (!value) return '<span class="muted">— (not provided by Tuya)</span>';
  return `<span class="secret" data-secret="${esc(value)}"><code class="secret-val">••••••••••••••••</code>
    <button class="small" data-reveal>show</button><button class="small" data-copy>copy</button></span>`;
}
function bindSecrets(root) {
  $$(".secret", root).forEach((el) => {
    const val = el.dataset.secret, code = $(".secret-val", el);
    $("[data-reveal]", el).onclick = (e) => {
      const shown = code.textContent === val;
      code.textContent = shown ? "••••••••••••••••" : val;
      e.target.textContent = shown ? "show" : "hide";
    };
    $("[data-copy]", el).onclick = async (e) => {
      try { await navigator.clipboard.writeText(val); e.target.textContent = "copied"; }
      catch { code.textContent = val; e.target.textContent = "select it"; }
      setTimeout(() => (e.target.textContent = "copy"), 1500);
    };
  });
}
function tuyaKv(t) {
  return `<div class="kv"><div>Name</div><div>${esc(t.name)}</div>
    <div>Product</div><div>${esc(t.product || "")} <span class="muted">(${esc(t.category || "")})</span></div>
    <div>Cloud status</div><div>${t.online ? "online" : "<b style='color:var(--crit)'>offline</b>"}</div>
    <div>Device ID</div><div><code>${esc(t.id)}</code></div>
    <div>Local key</div><div>${secretHtml(t.local_key)}</div>
    ${t.uuid ? `<div>UUID</div><div><code>${esc(t.uuid)}</code></div>` : ""}
    ${t.node_id ? `<div>Node ID</div><div><code>${esc(t.node_id)}</code></div>` : ""}
    ${t.parent_name ? `<div>Parent</div><div>${esc(t.parent_name)}</div>` : ""}
    ${t.children ? `<div>Children</div><div>${t.children} (shown on the map)</div>` : ""}
    ${t.lan_ip ? `<div>LAN</div><div>${esc(t.lan_ip)}:6668</div>` : ""}</div>`;
}

function portRows(ports) {
  const list = Object.values(ports || {}).sort((a, b) => a.port - b.port);
  if (!list.length) return '<p class="muted">No port data yet.</p>';
  return `<table><tr><th>Port</th><th>Service</th><th>Product / version</th><th>Seen</th></tr>${list.map((p) => {
    const scripts = Object.entries(p.scripts || {});
    return `<tr><td class="port">${p.port}/${p.proto}${p.state !== "open" ? ` <span class="muted">${esc(p.state)}</span>` : ""}</td>
      <td>${esc(p.service || "")}${p.tunnel ? ` <span class="tag">${esc(p.tunnel)}</span>` : ""}</td>
      <td>${esc([p.product, p.version, p.extrainfo && `(${p.extrainfo})`].filter(Boolean).join(" "))}
      ${scripts.map(([sid, out]) => `<details class="script"><summary>${esc(sid)}</summary><pre>${esc(out)}</pre></details>`).join("")}</td>
      <td class="muted">${ago(p.last_seen)}</td></tr>`;
  }).join("")}</table>`;
}

function findingHtml(f, withIgnore) {
  return `<div class="finding ${f.severity}" data-ip="${esc(f.ip || "")}" data-zb="${esc(f.zb || "")}">
    <div class="row"><span class="chip sev-${f.severity}">${f.severity}</span><span class="t">${esc(f.title)}</span>
    <span class="grow"></span>${withIgnore ? `<button class="small" data-ignore="${esc(f.id)}" title="Accept risk / hide">ignore</button>` : f.ip ? `<span class="muted">${esc(f.ip)}</span>` : ""}</div>
    <div class="d">${esc(f.detail)}</div></div>`;
}

async function renderHost(ip) {
  const box = $("#tab-details");
  let h;
  try { state.tuyaDevices = await api("/api/tuya/devices"); } catch { state.tuyaDevices = []; }
  try { h = await api(`/api/hosts/${encodeURIComponent(ip)}`); } catch (e) { box.innerHTML = `<p>${esc(e.message)}</p>`; return; }
  const hostOptions = Object.values(state.graph.elements.nodes).filter((n) => n.data.group === "host" && n.data.ip !== ip)
    .map((n) => n.data).sort((a, b) => a.label.localeCompare(b.label));
  const priv = state.profiles?.privileged;
  const t = (k) => JSON.stringify({ ...k, targets: [ip] }).replace(/'/g, "&#39;");
  box.innerHTML = `
    <h2>${esc(h.label || h.hostnames[0] || ip)}</h2>
    <p class="muted">${esc(ip)} · ${esc((TYPES[h.type || h.guessed_type] || {}).label || h.guessed_type)} · <b style="color:${h.status === "up" ? "var(--ok)" : "var(--crit)"}">${esc(h.status)}</b> · seen ${ago(h.last_seen)}</p>
    <h3>Scan this host</h3>
    <div class="actions">
      <button data-act='${t({ kind: "ports", profile: "quick" })}'>Quick ports</button>
      <button data-act='${t({ kind: "ports", profile: "standard" })}'>Services (top 1000)</button>
      <button data-act='${t({ kind: "ports", profile: "full" })}'>All 65535</button>
      <button data-act='${t({ kind: "ports", profile: "udp" })}' ${priv ? "" : 'disabled title="needs root / nmap caps"'}>UDP top 50</button>
      <button data-act='${t({ kind: "os" })}'>OS detect${priv ? "" : " (TTL)"}</button>
      <button data-act='${t({ kind: "scripts", script_set: "safe" })}'>Safe scripts</button>
      <button data-act='${t({ kind: "scripts", script_set: "auth" })}'>Weak-auth checks</button>
      <button data-act='${t({ kind: "scripts", script_set: "vulners" })}'>CVE lookup</button>
      <button data-act='${t({ kind: "scripts", script_set: "vuln" })}' class="danger" title="Intrusive NSE vuln scripts">Vuln scripts</button>
      <button data-act='${t({ kind: "traceroute" })}'>Traceroute</button>
    </div>
    <div class="actions" style="margin-top:6px"><input id="custom-ports" placeholder="custom ports e.g. 22,80,8000-8100" class="grow"><button id="btn-custom-ports">Scan</button></div>

    ${h.tuya ? `<h3>Tuya</h3>${tuyaKv(h.tuya)}<div class="actions" style="margin-top:6px"><button data-act='{"kind":"tuya"}'>Refresh from Tuya Cloud</button></div>` : ""}
    ${!h.tuya && (state.tuyaDevices || []).length ? `<h3>Tuya</h3><div class="actions"><select id="tuya-link" class="grow"><option value="">Link to a Tuya device…</option>${state.tuyaDevices.filter((d) => !d.lan_ip && !d.parent).sort((a, b) => a.name.localeCompare(b.name)).map((d) => `<option value="${esc(d.id)}">${esc(d.name)} — ${esc(d.product || d.category)}${d.online ? "" : " (offline)"}</option>`).join("")}</select><button id="btn-tuya-link">Link</button></div>` : ""}
    ${h.tuya ? `<p class="muted" style="margin:4px 0 0"><a href="#" id="tuya-unlink">unlink Tuya device</a></p>` : ""}
    <h3>Weak points (${h.findings.length})</h3>
    ${h.findings.map((f) => findingHtml(f, true)).join("") || '<p class="muted">Nothing flagged.</p>'}
    ${h.ignored.length ? `<p class="muted">${h.ignored.length} ignored · <a href="#" id="unignore">restore</a></p>` : ""}

    <h3>Open ports</h3>
    ${portRows(h.ports)}

    <h3>Your notes</h3>
    <div class="form">
      <label>Label</label><input id="f-label" value="${esc(h.label)}" placeholder="${esc(h.hostnames[0] || "e.g. proxmox-01")}">
      <label>Role</label><select id="f-type">${USER_TYPES.map((x) => `<option value="${x}" ${x === h.type ? "selected" : ""}>${x ? (TYPES[x] || {}).label || x : `auto (${esc(h.guessed_type)})`}</option>`).join("")}</select>
      <label title="Physical/logical parent: switch, AP, hypervisor…">Uplink</label><select id="f-uplink"><option value="">(LAN segment)</option>${hostOptions.map((o) => `<option value="${esc(o.ip)}" ${o.ip === h.uplink ? "selected" : ""}>${esc(o.label.replace("\n", " · "))}</option>`).join("")}</select>
      <label>Tags</label><input id="f-tags" value="${esc((h.tags || []).join(", "))}" placeholder="prod, backup, iot-vlan">
      <label>Critical</label><label class="chk"><input type="checkbox" id="f-critical" ${h.critical ? "checked" : ""}> alert if offline</label>
      <label>Notes</label><textarea id="f-notes" placeholder="What runs here, credentials location, backup status…">${esc(h.notes)}</textarea>
      <span></span><div class="actions"><button class="primary" id="btn-save">Save</button><button class="danger" id="btn-delete">Forget host</button></div>
    </div>

    <h3>Identity</h3>
    <div class="kv">
      <div>MAC</div><div>${esc(h.mac || "—")}</div>
      <div>Vendor</div><div>${esc(h.vendor || "—")}</div>
      <div>Hostnames</div><div>${esc(h.hostnames.join(", ") || "—")}</div>
      <div>OS</div><div>${h.os ? `${esc(h.os.name)} <span class="muted">(${h.os.accuracy}% via ${esc(h.os.source || "nmap")})</span>` : "—"}</div>
      <div>TTL / latency</div><div>${h.ttl ?? "—"} / ${h.latency_ms != null ? h.latency_ms + " ms" : "—"}</div>
      <div>Found by</div><div>${esc((h.discovered_by || []).join(", ") || "—")}</div>
      <div>First seen</div><div>${fmtTime(h.first_seen)}</div>
      ${(h.mac_history || []).length ? `<div>MAC history</div><div>${h.mac_history.map((m) => esc(m.mac) + " until " + fmtTime(m.until)).join("<br>")}</div>` : ""}
    </div>
    ${h.services_mdns?.length ? `<h3>Broadcast-advertised services</h3><pre>${esc(h.services_mdns.join("\n"))}</pre>` : ""}
    ${Object.keys(h.scripts || {}).length ? `<h3>Host scripts</h3>${Object.entries(h.scripts).map(([k, v]) => `<details class="script"><summary>${esc(k)}</summary><pre>${esc(v)}</pre></details>`).join("")}` : ""}
    <h3>Scan coverage</h3>
    <div class="kv">${Object.entries(h.scans || {}).map(([k, v]) => `<div>${esc(k)}</div><div>${ago(v)}</div>`).join("") || "<div>none</div><div></div>"}</div>`;
  bindActs(box);
  bindSecrets(box);
  const tl = $("#btn-tuya-link");
  if (tl) tl.onclick = async () => {
    const id = $("#tuya-link").value;
    if (!id) return;
    await api("/api/tuya/link", { method: "PUT", body: { device_id: id, ip } });
    await refreshGraph(); renderHost(ip);
  };
  const tu = $("#tuya-unlink");
  if (tu) tu.onclick = async (e) => {
    e.preventDefault();
    await api("/api/tuya/link", { method: "PUT", body: { device_id: h.tuya.id, ip: null } });
    await refreshGraph(); renderHost(ip);
  };
  $("#btn-custom-ports").onclick = () => {
    const p = $("#custom-ports").value.trim();
    if (p) startScan({ kind: "ports", profile: "standard", targets: [ip], ports: p });
  };
  $("#btn-save").onclick = async () => {
    await api(`/api/hosts/${ip}`, { method: "PATCH", body: {
      label: $("#f-label").value.trim(), type: $("#f-type").value, uplink: $("#f-uplink").value,
      tags: $("#f-tags").value.split(",").map((x) => x.trim()).filter(Boolean),
      critical: $("#f-critical").checked, notes: $("#f-notes").value,
    } });
    await refreshGraph();
    renderHost(ip);
  };
  $("#btn-delete").onclick = async () => {
    if (!confirm(`Forget ${ip} and all its scan data?`)) return;
    await api(`/api/hosts/${ip}`, { method: "DELETE" });
    $("#tab-details").innerHTML = '<p class="muted">Host removed.</p>';
    refreshGraph();
  };
  $$("[data-ignore]", box).forEach((b) => (b.onclick = async (e) => {
    e.stopPropagation();
    await api(`/api/hosts/${ip}`, { method: "PATCH", body: { ignored_findings: [...h.ignored, b.dataset.ignore] } });
    await refreshGraph(); renderHost(ip);
  }));
  const un = $("#unignore");
  if (un) un.onclick = async (e) => { e.preventDefault(); await api(`/api/hosts/${ip}`, { method: "PATCH", body: { ignored_findings: [] } }); await refreshGraph(); renderHost(ip); };
}

function bindActs(root) {
  $$("[data-act]", root).forEach((b) => (b.onclick = () => startScan(JSON.parse(b.dataset.act))));
}

async function renderFindings() {
  const box = $("#tab-findings");
  box.innerHTML = '<p class="muted">Analyzing…</p>';
  const an = await api("/api/findings");
  const byCat = {};
  an.findings.forEach((f) => (byCat[f.category] ||= []).push(f));
  const showInfo = box.dataset.info === "1";
  const fs = an.findings.filter((f) => showInfo || f.severity !== "info");
  box.innerHTML = `<div class="actions" style="margin-bottom:8px">${["critical", "high", "medium", "low", "info"].map((s) => `<span class="chip sev-${s}">${an.summary[s] || 0} ${s}</span>`).join("")}
    <span class="grow"></span><label class="chk"><input type="checkbox" id="show-info" ${showInfo ? "checked" : ""}> show info</label></div>
    <p class="muted">Categories: ${Object.entries(byCat).map(([k, v]) => `${esc(k)} (${v.length})`).join(" · ")}</p>
    ${fs.map((f) => findingHtml(f, false)).join("") || '<p class="muted">No findings. Run port/service scans to analyze exposure.</p>'}`;
  $("#show-info").onchange = (e) => { box.dataset.info = e.target.checked ? "1" : "0"; renderFindings(); };
  $$(".finding", box).forEach((el) => (el.onclick = () => {
    if (el.dataset.zb) selectNode(`zb:${el.dataset.zb}`);
    else if (el.dataset.ip) selectNode(`host:${el.dataset.ip}`);
  }));
}

async function renderActivity() {
  const ev = await api("/api/history");
  $("#tab-activity").innerHTML = `<h3>Recent changes</h3>` + (ev.map((e) =>
    `<div class="event"><time>${new Date(e.ts * 1000).toLocaleString()}</time>${e.ip ? `<a href="#" data-ip="${esc(e.ip)}">${esc(e.ip)}</a> ` : ""}${esc(e.message)}</div>`).join("") || '<p class="muted">No events yet.</p>');
  $$("#tab-activity [data-ip]").forEach((a) => (a.onclick = (e) => { e.preventDefault(); selectNode(`host:${a.dataset.ip}`); }));
}

// ------------------------------------------------------------------ jobs
async function startScan(req) {
  try {
    const j = await api("/api/scan", { method: "POST", body: req });
    state.lastJobStates[j.id] = j.state;
    pollJobs();
  } catch (e) { alert(`Scan failed to start: ${e.message}`); }
}

let pollTimer;
async function pollJobs() {
  clearTimeout(pollTimer);
  try {
    const list = await api("/api/jobs");
    let finished = false;
    for (const j of list) {
      const prev = state.lastJobStates[j.id];
      if (prev && prev !== j.state && ["done", "error", "cancelled"].includes(j.state)) finished = true;
      state.lastJobStates[j.id] = j.state;
    }
    state.jobs = list;
    renderJobs();
    if (finished) {
      await refreshGraph();
      if (state.selected?.startsWith("host:")) renderHost(state.selected.slice(5));
      if ($("#tab-findings").classList.contains("active")) renderFindings();
    }
    if ($("#log-dialog").open) refreshLog();
    const running = list.some((j) => j.state === "running" || j.state === "queued");
    pollTimer = setTimeout(pollJobs, running ? 1500 : 6000);
  } catch { pollTimer = setTimeout(pollJobs, 6000); }
}

function renderJobs() {
  const list = state.jobs.slice(0, 15);
  $("#jobs").innerHTML = list.length ? list.map((j) =>
    `<div class="job ${j.state}" data-id="${j.id}" title="${esc(j.log.slice(-1)[0] || "")}"><span class="dot"></span>${esc(j.title)} <span class="muted">${j.state === "running" ? "…" : j.state}</span></div>`).join("")
    : '<span class="muted">No scans yet.</span>';
  $$("#jobs .job").forEach((el) => (el.onclick = () => openLog(el.dataset.id)));
}

let logJob = null;
async function openLog(id) { logJob = id; await refreshLog(); $("#log-dialog").showModal(); }
async function refreshLog() {
  if (!logJob) return;
  const j = await api(`/api/jobs/${logJob}`);
  $("#log-title").textContent = `${j.title} — ${j.state}`;
  const body = $("#log-body");
  const atBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - 20;
  body.textContent = j.log.join("\n") || "(no output yet)";
  if (atBottom) body.scrollTop = body.scrollHeight;
  $("#log-cancel").disabled = !["running", "queued"].includes(j.state);
}
$("#log-close").onclick = () => { $("#log-dialog").close(); logJob = null; };
$("#log-cancel").onclick = async () => { await api(`/api/jobs/${logJob}/cancel`, { method: "POST" }); refreshLog(); };

// ------------------------------------------------------------------ boot
async function boot() {
  initCy();
  const [env, profiles] = await Promise.all([api("/api/env"), api("/api/profiles")]);
  state.env = env; state.profiles = profiles;
  $("#subnet").value = env.suggested_subnet || "";
  if (!env.privileged) {
    const b = $("#banner");
    b.innerHTML = `Running unprivileged: discovery uses ping + ARP cache, port scans use TCP connect, OS detection falls back to TTL, UDP scans are disabled.
      For full power grant nmap raw-socket capabilities: <code>sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip ${esc(env.nmap_path)}</code> and restart. <a href="#" id="hide-banner">dismiss</a>`;
    b.classList.remove("hidden");
    $("#hide-banner").onclick = (e) => { e.preventDefault(); b.classList.add("hidden"); };
  }
  $("#btn-discover").onclick = () => startScan({ kind: "discover", subnet: $("#subnet").value.trim() });
  $$("header [data-scan]").forEach((b) => (b.onclick = () => { startScan(JSON.parse(b.dataset.scan)); b.closest("details")?.removeAttribute("open"); }));
  $("#btn-relayout").onclick = () => { try { localStorage.removeItem(POS_KEY); } catch {} runLayout(true); };
  $("#layout").onchange = () => runLayout(true);
  $("#show-down").onchange = applyFilters;
  $("#show-zigbee").onchange = applyFilters;
  $("#show-zb-all").onchange = markZigbeeBackbone;
  $("#btn-zigbee-settings").onclick = openZigbeeSettings;
  $("#btn-tuya-settings").onclick = openTuyaSettings;
  $("#search").oninput = applyFilters;
  $("#search").onkeydown = (e) => { if (e.key === "Enter") { const m = cy.nodes(".match"); if (m.length) selectNode(m[0].id()); } };
  $$(".tabs button").forEach((b) => (b.onclick = () => switchTab(b.dataset.tab)));
  $("#btn-add-host").onclick = async () => {
    const ip = prompt("IP address of the host to add (e.g. a device that never answers scans):");
    if (!ip) return;
    const label = prompt("Label (optional):") || "";
    try { await api("/api/hosts", { method: "POST", body: { ip, label } }); await refreshGraph(); selectNode(`host:${ip}`); } catch (e) { alert(e.message); }
  };
  await refreshGraph();
  if (cy.nodes().length <= 1) $("#tab-details").innerHTML += `<p><button class="primary" id="first-run">Discover ${esc(env.suggested_subnet || "")} now</button></p>`;
  const fr = $("#first-run");
  if (fr) fr.onclick = () => startScan({ kind: "discover", subnet: $("#subnet").value.trim() });
  pollJobs();
}
async function openZigbeeSettings() {
  const cfg = await api("/api/config/zigbee");
  const dlg = $("#zb-dialog");
  $("#zb-url").value = cfg.url || "";
  $("#zb-token").value = "";
  $("#zb-token").placeholder = cfg.has_token ? "(token saved — leave blank to keep)" : "frontend.auth_token (optional)";
  dlg.showModal();
}
$("#zb-cancel").onclick = () => $("#zb-dialog").close();
$("#zb-save").onclick = async () => {
  const token = $("#zb-token").value.trim();
  try {
    await api("/api/config/zigbee", { method: "PUT", body: { url: $("#zb-url").value.trim(), ...(token ? { token } : {}) } });
    $("#zb-dialog").close();
    startScan({ kind: "zigbee" });
  } catch (e) { alert(e.message); }
};
async function openTuyaSettings() {
  const cfg = await api("/api/config/tuya");
  $("#tu-region").innerHTML = cfg.regions.map((r) => `<option ${r === cfg.region ? "selected" : ""}>${r}</option>`).join("");
  $("#tu-id").value = cfg.access_id;
  $("#tu-secret").value = "";
  $("#tu-secret").placeholder = cfg.has_secret ? "(saved — leave blank to keep)" : "Access Secret";
  $("#tu-gw").value = cfg.gateway_ip;
  $("#tu-dialog").showModal();
}
$("#tu-cancel").onclick = () => $("#tu-dialog").close();
$("#tu-save").onclick = async () => {
  const secret = $("#tu-secret").value.trim();
  try {
    await api("/api/config/tuya", { method: "PUT", body: { region: $("#tu-region").value, access_id: $("#tu-id").value.trim(),
      gateway_ip: $("#tu-gw").value.trim() || null, ...(secret ? { access_secret: secret } : {}) } });
    $("#tu-dialog").close();
    startScan({ kind: "tuya" });
  } catch (e) { alert(e.message); }
};
boot();

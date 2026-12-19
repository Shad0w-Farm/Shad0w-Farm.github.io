/* Injin console: a dependency-free single-page app over /api/v1.
 *
 * Security notes: every value from the server may come from a scanned target, so the DOM is built with
 * textContent only (the `el` helper below); nothing is ever assigned to innerHTML. The bearer token is kept
 * in sessionStorage unless the user ticks "remember on this device".
 */
(() => {
  "use strict";

  const SEV = ["critical", "high", "medium", "low", "info"];
  const TYPE_COLORS = {
    Engagement: "#7c5cff", Scope: "#7c5cff", Domain: "#22d3ee", Subdomain: "#38bdf8", Host: "#60a5fa",
    Network: "#818cf8", Service: "#a78bfa", WebApp: "#34d399", Endpoint: "#2dd4bf", Technology: "#94a3b8",
    Finding: "#ff4d6d", Vulnerability: "#ff8c42", Repository: "#facc15", ContainerImage: "#fb923c",
    Package: "#d6d3d1", Credential: "#f472b6", Certificate: "#c084fc",
  };
  const store = {
    get server() { return localStorage.getItem("injin.server") || ""; },
    get token() { return sessionStorage.getItem("injin.token") || localStorage.getItem("injin.token") || ""; },
    get demo() { return sessionStorage.getItem("injin.mode") === "demo" || new URLSearchParams(location.search).has("demo"); },
  };
  const state = { me: null, engagement: null, demo: false, demoData: null, chat: [] };

  // ---------------------------------------------------------------- DOM helpers
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (k === "dataset") Object.assign(n.dataset, v);
      else n.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return n;
  }
  const $ = (id) => document.getElementById(id);
  const sevBadge = (s) => el("span", { class: `badge b-${SEV.includes(s) ? s : "info"}` }, s || "info");
  const statusBadge = (s) => el("span", { class: `badge ${["fixed", "false_positive", "accepted_risk"].includes(s) ? "b-ok" : "b-muted"}` }, (s || "").replace("_", " "));
  const fmtTime = (v) => { if (!v) return ""; const d = typeof v === "number" ? new Date(v * 1000) : new Date(v); return isNaN(d) ? String(v) : d.toLocaleString(); };
  const short = (s, n = 80) => (s && s.length > n ? s.slice(0, n - 1) + "…" : s || "");

  function toast(msg, err = false) {
    const t = $("toast");
    t.textContent = msg; t.className = err ? "toast err" : "toast"; t.hidden = false;
    clearTimeout(toast._t); toast._t = setTimeout(() => { t.hidden = true; }, 4200);
  }
  function view(...kids) { const v = $("view"); v.replaceChildren(...kids); v.focus?.(); }
  function card(title, ...kids) { return el("div", { class: "card" }, title ? el("h2", {}, title) : null, ...kids); }
  function empty(msg) { return el("div", { class: "empty" }, msg); }
  function loading() { view(empty("Loading…")); }

  function drawer(...kids) {
    $("drawer-body").replaceChildren(...kids);
    $("drawer").hidden = false;
    $("drawer-close").focus();
  }
  function closeDrawer() { $("drawer").hidden = true; }

  // ---------------------------------------------------------------- API
  class ApiError extends Error { constructor(status, msg, body) { super(msg); this.status = status; this.body = body; } }

  async function api(path, { method = "GET", body, raw = false } = {}) {
    if (state.demo) return demoApi(path, method, body);
    const headers = { Accept: "application/json" };
    if (store.token) headers.Authorization = `Bearer ${store.token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let resp;
    try {
      resp = await fetch(`${store.server}/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
    } catch (e) {
      throw new ApiError(0, `Cannot reach the Injin server${store.server ? " at " + store.server : ""}.`);
    }
    if (raw && resp.ok) return resp;
    let data = null;
    try { data = await resp.json(); } catch { /* not JSON */ }
    if (!resp.ok && resp.status !== 202) throw new ApiError(resp.status, (data && data.error) || `HTTP ${resp.status}`, data);
    return data;
  }

  // ---------------------------------------------------------------- demo mode (static snapshot, e.g. GitHub Pages)
  async function loadDemo() {
    const r = await fetch("demo/snapshot.json", { cache: "no-store" });
    if (!r.ok) throw new Error("no demo snapshot");
    return r.json();
  }
  function demoApi(path, method, body) {
    const d = state.demoData;
    const [p, qs] = path.split("?");
    const q = new URLSearchParams(qs || "");
    if (method === "POST") {
      if (p === "/ask") {
        const a = d.ask_examples.find((x) => x.question.toLowerCase() === String(body.question).toLowerCase());
        return Promise.resolve(a || { question: body.question, answer: "This is the static demo, so the assistant can only replay the example questions above. Run `injin demo` on your machine and set llm.provider to use your own model (OpenAI, Azure OpenAI, Anthropic, or a local Ollama / vLLM for air-gapped networks).", provider: "demo", model: null, steps: [], usage: {}, duration_ms: 0 });
      }
      return Promise.reject(new ApiError(403, "The demo is read-only. Run `injin demo` locally to try triage, approvals and scans."));
    }
    if (p === "/findings") {
      let rows = d.findings.findings;
      const min = SEV.indexOf(q.get("min_severity") || "info");
      rows = rows.filter((f) => SEV.indexOf(f.properties.severity) <= (min < 0 ? 4 : min));
      if (q.get("status")) rows = rows.filter((f) => f.properties.status === q.get("status"));
      else if (q.get("include_closed") !== "true") rows = rows.filter((f) => ["open", "triaged", "confirmed"].includes(f.properties.status));
      if (q.get("q")) { const t = q.get("q").toLowerCase(); rows = rows.filter((f) => (f.title + " " + f.rid).toLowerCase().includes(t)); }
      return Promise.resolve({ total: rows.length, findings: rows });
    }
    if (p === "/objects") {
      const type = q.get("type") || "Asset";
      const t = (q.get("q") || "").toLowerCase();
      const rows = d.objects.filter((o) => (type === "Asset" ? d.asset_types.includes(o.type) : o.type === type) && (!t || (o.title + o.rid).toLowerCase().includes(t)));
      return Promise.resolve({ total: rows.length, objects: rows.slice(0, 200) });
    }
    if (p === "/object") {
      const o = d.details[q.get("rid")];
      return o ? Promise.resolve(o) : Promise.reject(new ApiError(404, "not in the demo snapshot"));
    }
    if (p === "/graph") return Promise.resolve(d.graph);
    if (p.startsWith("/functions/")) {
      const name = p.slice(11);
      if (name === "risk_score" || name === "blast_radius") return Promise.resolve(d.functions[`${name}:${q.get("rid")}`] || { note: "not in the snapshot" });
      return Promise.resolve(d.functions[name] || {});
    }
    if (p.startsWith("/reports/")) return Promise.resolve(d.reports[p.slice(9)]);
    if (p === "/approvals") return Promise.resolve(q.get("status") === "all" ? d.approvals_all : d.approvals);
    const key = p.slice(1).replace(/\//g, "_");
    if (key in d) return Promise.resolve(d[key]);
    return Promise.reject(new ApiError(404, `${p} is not in the demo snapshot`));
  }

  // ---------------------------------------------------------------- shell
  function setActive(page) {
    for (const a of document.querySelectorAll("#nav a")) a.classList.toggle("active", a.dataset.page === page);
    $("sidebar").classList.remove("open");
  }
  function renderShell() {
    const m = state.me;
    $("brand-title").textContent = (m && m.title) || "Injin";
    $("demo-banner").hidden = !state.demo;
    const who = $("whoami");
    who.replaceChildren(
      m ? el("div", {}, el("strong", {}, m.user), " · ", m.role) : "",
      m ? el("div", {}, state.demo ? "static demo" : `signed in via ${m.via}`, " · v", m.version) : "",
      m && m.llm && m.llm.enabled ? el("div", {}, "LLM: ", m.llm.provider, m.llm.model ? ` (${m.llm.model})` : "") : el("div", {}, "LLM: not configured"),
    );
    const e = state.engagement;
    $("engagement").replaceChildren(
      ...(e ? [
        el("strong", {}, e.client || e.engagement_id),
        el("span", { class: "badge b-muted" }, e.engagement_id),
        el("span", { class: `badge ${e.window_open ? "b-ok" : "b-high"}` }, e.window_open ? "window open" : "window closed"),
        e.authorized_by ? el("span", { class: "hint" }, "authorized by ", e.authorized_by) : null,
      ] : []),
    );
  }
  async function refreshApprovalsPill() {
    try {
      const rows = await api("/approvals");
      const pill = $("nav-approvals");
      pill.hidden = !rows.length; pill.textContent = rows.length;
    } catch { /* ignore */ }
  }

  // ---------------------------------------------------------------- pages
  async function pageDashboard() {
    loading();
    const [ov, paths, next, approvals] = await Promise.all([
      api("/overview"), api("/functions/attack_paths").catch(() => ({ paths: [] })),
      api("/functions/next_actions").catch(() => ({ suggestions: [] })), api("/approvals").catch(() => []),
    ]);
    const ex = ov.exposure;
    const sev = ex.open_findings_by_severity || {};
    const total = SEV.reduce((a, s) => a + (sev[s] || 0), 0);
    const kpis = el("div", { class: "grid cols-5" }, SEV.map((s) =>
      el("a", { class: `card kpi sev-${s}`, href: `#/findings?min_severity=${s}` }, el("span", { class: "n" }, sev[s] || 0), el("span", { class: "l" }, s))));
    const assetsByType = Object.entries(ex.assets_by_type || {}).sort((a, b) => b[1] - a[1]);
    const maxA = Math.max(1, ...assetsByType.map((x) => x[1]));
    const surface = card("Attack surface",
      el("p", { class: "hint" }, `${assetsByType.reduce((a, x) => a + x[1], 0)} in-scope assets, ${ex.internet_facing_assets || 0} reachable from the internet, ${total} open findings.`),
      el("ul", { class: "list" }, assetsByType.map(([t, n]) => el("li", {},
        el("span", { style: `width:120px` }, t), el("div", { class: "bar", style: "flex:1" }, el("span", { style: `width:${(100 * n) / maxA}%` })), el("b", {}, n)))),
      ex.open_ports && Object.keys(ex.open_ports).length ? el("p", { class: "hint" }, "Open ports: ", Object.entries(ex.open_ports).map(([p, n]) => `${p} (${n})`).join(", ")) : null);
    const risky = card("Riskiest assets",
      (ex.riskiest_assets || []).length ? el("table", {}, el("tbody", {}, ex.riskiest_assets.slice(0, 8).map((a) =>
        el("tr", { class: "click", onclick: () => showObject(a.rid) },
          el("td", {}, el("div", { class: "wrap" }, short(a.title, 70)), el("div", { class: "hint" }, a.type, " · ", a.basis)),
          el("td", {}, el("b", {}, a.risk)))))) : empty("No findings yet."));
    const pathCard = card("Likeliest attack paths from the internet",
      (paths.paths || []).length ? (paths.paths || []).slice(0, 5).map(renderPath) : empty("No path to a finding yet."));
    const nextCard = card("Suggested next steps",
      (next.suggestions || []).length ? el("ul", { class: "list" }, next.suggestions.slice(0, 6).map((s) => el("li", {},
        el("span", { class: "badge b-muted" }, s.params.tool), el("span", { class: "wrap" }, short(s.asset.title, 60)),
        el("span", { class: "spacer" }), s.needs_approval ? el("span", { class: "badge b-high" }, "needs approval") : el("span", { class: "badge b-info" }, s.risk)))) : empty("Nothing to suggest."));
    const banner = approvals.length ? el("a", { class: "card", href: "#/approvals", style: "border-color:var(--high);display:block;margin-bottom:16px" },
      `✋ ${approvals.length} intrusive action${approvals.length > 1 ? "s" : ""} waiting for a human approval`) : null;
    view(el("h1", {}, "Overview"), el("p", { class: "sub" }, "What the AI and your scanners have found, and where the risk is."),
      banner, kpis, el("div", { class: "grid cols-2", style: "margin-top:16px" }, surface, risky, pathCard, nextCard));
  }

  function renderPath(p) {
    const hops = [];
    p.hops.forEach((h, i) => {
      if (i) hops.push(el("span", { class: "arrow" }, `—${h.via || ""}→`));
      hops.push(el("a", { class: "hop", href: "#", onclick: (e) => { e.preventDefault(); showObject(h.rid); } }, `${h.type}: ${short(h.title, 40)}`));
    });
    const f = p.hops[p.hops.length - 1].findings || [];
    return el("div", { class: "path" }, el("span", { class: "badge b-critical" }, `risk ${p.path_risk}`), hops, f.length ? el("div", { class: "hint", style: "width:100%" }, f.join(" · ")) : null);
  }

  async function pageFindings(params) {
    const q = { min_severity: params.get("min_severity") || "info", status: params.get("status") || "", q: params.get("q") || "", include_closed: params.get("include_closed") || "false" };
    const sevSel = el("select", { "aria-label": "Minimum severity" }, ["info", "low", "medium", "high", "critical"].map((s) => el("option", { value: s, selected: s === q.min_severity }, `${s} and above`)));
    const stSel = el("select", { "aria-label": "Status" }, ["", "open", "triaged", "confirmed", "false_positive", "accepted_risk", "fixed"].map((s) => el("option", { value: s, selected: s === q.status }, s ? s.replace("_", " ") : "all open")));
    const search = el("input", { type: "search", placeholder: "Search title or asset", value: q.q, "aria-label": "Search findings" });
    const go = () => { location.hash = `#/findings?min_severity=${sevSel.value}&status=${stSel.value}&q=${encodeURIComponent(search.value)}`; };
    sevSel.onchange = go; stSel.onchange = go; search.onkeydown = (e) => { if (e.key === "Enter") go(); };
    const body = el("div", {}, empty("Loading…"));
    view(el("h1", {}, "Findings"), el("p", { class: "sub" }, "Deduplicated across every scanner. Click a finding for evidence, the affected assets and triage."),
      el("div", { class: "toolbar" }, sevSel, stSel, search, el("button", { onclick: go }, "Filter")), card(null, body));
    const qs = new URLSearchParams({ min_severity: q.min_severity, limit: "300" });
    if (q.status) qs.set("status", q.status);
    if (q.q) qs.set("q", q.q);
    const data = await api(`/findings?${qs}`);
    if (!data.findings.length) { body.replaceChildren(empty("No findings match.")); return; }
    body.replaceChildren(el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Severity"), el("th", {}, "Finding"), el("th", {}, "Affects"), el("th", {}, "Tool"), el("th", {}, "Status"))),
      el("tbody", {}, data.findings.map((f) => el("tr", { class: "click", onclick: () => showFinding(f) },
        el("td", {}, sevBadge(f.properties.severity)),
        el("td", {}, el("div", {}, short(f.title, 90)), el("div", { class: "hint wrap" }, short(f.properties.location || "", 80))),
        el("td", { class: "wrap hint" }, (f.affects || []).slice(0, 2).map((a) => el("div", {}, short(a, 50)))),
        el("td", {}, f.properties.tool), el("td", {}, statusBadge(f.properties.status)))))));
  }

  function propsList(props, skip = []) {
    const dl = el("dl", { class: "props" });
    for (const [k, v] of Object.entries(props || {})) {
      if (skip.includes(k) || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
      dl.append(el("dt", {}, k.replace(/_/g, " ")), el("dd", { class: typeof v === "object" ? "mono" : "" }, typeof v === "object" ? JSON.stringify(v) : String(v)));
    }
    return dl;
  }

  function showFinding(f) {
    const p = f.properties;
    const can = state.me && state.me.can;
    const statuses = can && can.operator ? ["triaged", "confirmed", "false_positive", "accepted_risk", "fixed", "open"] : ["triaged", "confirmed"];
    const sel = el("select", { "aria-label": "New status" }, statuses.map((s) => el("option", { value: s }, s.replace("_", " "))));
    const note = el("textarea", { placeholder: "Why? (kept in the audit log)" });
    const triage = can && can.analyst ? card("Triage",
      el("div", { class: "row" }, sel, el("button", { class: "primary", onclick: async () => {
        try { await api("/findings/triage", { method: "POST", body: { finding: f.rid, status: sel.value, note: note.value || null } }); toast("Finding updated and audited."); closeDrawer(); route(); } catch (e) { toast(e.message, true); }
      } }, "Save")), el("div", { style: "margin-top:8px" }, note),
      can.operator ? null : el("p", { class: "hint" }, "Closing a finding (false positive, accepted risk, fixed) needs an operator.")) : null;
    drawer(el("div", { class: "row" }, sevBadge(p.severity), statusBadge(p.status), el("span", { class: "hint" }, p.tool)),
      el("h1", { id: "drawer-title", style: "margin-top:8px" }, f.title),
      p.description ? el("p", {}, p.description) : null,
      el("h2", {}, "Affects"), el("ul", { class: "list" }, (f.affects || []).map((a) => el("li", {}, el("a", { href: "#", onclick: (e) => { e.preventDefault(); showObject(a); } }, a)))),
      p.evidence ? [el("h2", {}, "Evidence (from the target: untrusted)"), el("pre", {}, p.evidence)] : null,
      el("h2", {}, "Details"), propsList(p, ["description", "evidence", "name", "severity", "status", "engagement_id"]),
      triage);
  }

  async function showObject(rid) {
    drawer(empty("Loading…"));
    try {
      const [o, risk] = await Promise.all([api(`/object?rid=${encodeURIComponent(rid)}`), api(`/functions/risk_score?rid=${encodeURIComponent(rid)}`).catch(() => null)]);
      const linkRow = (dir, lk) => el("li", {}, el("span", { class: "badge b-muted" }, lk.link), el("a", { href: "#", class: "wrap", onclick: (e) => { e.preventDefault(); showObject(dir === "out" ? lk.to : lk.from); } }, dir === "out" ? lk.to : lk.from));
      drawer(el("span", { class: "badge b-muted" }, o.type), el("h1", { id: "drawer-title", class: "wrap" }, o.title),
        risk && risk.score !== undefined ? el("p", {}, el("b", {}, `Risk ${risk.score} / 10`), " · ", el("span", { class: "hint" }, risk.basis || "")) : null,
        el("div", { class: "row" }, el("a", { href: `#/graph?rid=${encodeURIComponent(rid)}`, onclick: closeDrawer }, "Show on the graph →")),
        el("h2", { style: "margin-top:14px" }, "Properties"), propsList(o.properties, ["engagement_id"]),
        o.links_out && o.links_out.length ? [el("h2", {}, "Links out"), el("ul", { class: "list" }, o.links_out.map((l) => linkRow("out", l)))] : null,
        o.links_in && o.links_in.length ? [el("h2", {}, "Links in"), el("ul", { class: "list" }, o.links_in.map((l) => linkRow("in", l)))] : null);
    } catch (e) { drawer(empty(e.message)); }
  }

  async function pageAssets(params) {
    const type = params.get("type") || "Asset";
    const types = ["Asset", "Domain", "Subdomain", "Host", "Service", "WebApp", "Endpoint", "Technology", "Repository", "ContainerImage", "Package", "Credential", "Vulnerability", "Scan"];
    const sel = el("select", { "aria-label": "Object type" }, types.map((t) => el("option", { value: t, selected: t === type }, t === "Asset" ? "All assets" : t)));
    const search = el("input", { type: "search", placeholder: "Search", value: params.get("q") || "" });
    const go = () => { location.hash = `#/assets?type=${sel.value}&q=${encodeURIComponent(search.value)}`; };
    sel.onchange = go; search.onkeydown = (e) => { if (e.key === "Enter") go(); };
    const body = el("div", {}, empty("Loading…"));
    view(el("h1", {}, "Assets"), el("p", { class: "sub" }, "Every object in the engagement's security ontology."), el("div", { class: "toolbar" }, sel, search, el("button", { onclick: go }, "Search")), card(null, body));
    const qs = new URLSearchParams({ type, limit: "300" });
    if (params.get("q")) qs.set("q", params.get("q"));
    const data = await api(`/objects?${qs}`);
    body.replaceChildren(data.objects.length ? el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Type"), el("th", {}, "Name"), el("th", {}, "Seen by"))),
      el("tbody", {}, data.objects.map((o) => el("tr", { class: "click", onclick: () => showObject(o.rid) },
        el("td", {}, el("span", { class: "badge b-muted" }, o.type)), el("td", { class: "wrap" }, short(o.title, 100)), el("td", { class: "hint" }, (o.properties.sources || []).join(", ")))))) : empty("Nothing here yet."));
  }

  // ---------------------------------------------------------------- graph (small force layout, no library)
  async function pageGraph(params) {
    const rid = params.get("rid");
    const wrap = el("div", { class: "card graph-wrap" }, empty("Loading the graph…"));
    view(el("h1", {}, "Attack graph"), el("p", { class: "sub" }, rid ? `Neighbourhood of ${rid}. ` : "The engagement's ontology. ", "Drag to pan, scroll to zoom, click a node for details."), wrap);
    const g = await api(`/graph${rid ? "?rid=" + encodeURIComponent(rid) + "&depth=2" : ""}`);
    drawGraph(wrap, g, rid);
  }

  function drawGraph(wrap, g, focus) {
    const nodes = g.objects.filter((o) => o.type !== "AuditEvent" && o.type !== "ToolRun").map((o, i) => ({ ...o, x: Math.cos(i) * 200 + Math.random() * 40, y: Math.sin(i) * 200 + Math.random() * 40, vx: 0, vy: 0 }));
    const idx = new Map(nodes.map((n, i) => [n.rid, i]));
    const edges = g.links.filter((l) => idx.has(l.src) && idx.has(l.dst)).map((l) => ({ s: idx.get(l.src), t: idx.get(l.dst), type: l.link_type }));
    if (!nodes.length) { wrap.replaceChildren(empty("The graph is empty.")); return; }
    for (let it = 0; it < 320; it++) {
      const alpha = 1 - it / 320;
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y; const d2 = dx * dx + dy * dy + 0.01; const f = (150 / d2) * alpha;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      for (const e of edges) {
        const a = nodes[e.s], b = nodes[e.t]; const dx = b.x - a.x, dy = b.y - a.y; const d = Math.sqrt(dx * dx + dy * dy) || 1; const f = ((d - 50) / d) * 0.06 * alpha;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      for (const n of nodes) { n.vx -= n.x * 0.03 * alpha; n.vy -= n.y * 0.03 * alpha; n.x += Math.max(-30, Math.min(30, n.vx)); n.y += Math.max(-30, Math.min(30, n.vy)); n.vx *= 0.55; n.vy *= 0.55; }
    }
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    const root = document.createElementNS(NS, "g");
    svg.append(root);
    let tx = 0, ty = 0, k = 1;
    const fit = () => {
      // fit the middle 90% of the nodes, so a few far-flung leaves do not shrink everything else
      const r = wrap.getBoundingClientRect();
      const q = (arr, p) => arr[Math.floor(p * (arr.length - 1))];
      const xs = nodes.map((n) => n.x).sort((a, b) => a - b), ys = nodes.map((n) => n.y).sort((a, b) => a - b);
      const x0 = q(xs, 0.05), x1 = q(xs, 0.95), y0 = q(ys, 0.05), y1 = q(ys, 0.95);
      k = Math.max(0.45, Math.min(r.width / (x1 - x0 + 160), r.height / (y1 - y0 + 160), 1.6));
      tx = r.width / 2 - ((x0 + x1) / 2) * k; ty = r.height / 2 - ((y0 + y1) / 2) * k; apply();
    };
    const apply = () => root.setAttribute("transform", `translate(${tx},${ty}) scale(${k})`);
    for (const e of edges) {
      const l = document.createElementNS(NS, "line");
      l.setAttribute("class", "edge"); l.setAttribute("x1", nodes[e.s].x); l.setAttribute("y1", nodes[e.s].y); l.setAttribute("x2", nodes[e.t].x); l.setAttribute("y2", nodes[e.t].y);
      const t = document.createElementNS(NS, "title"); t.textContent = e.type; l.append(t); root.append(l);
    }
    for (const n of nodes) {
      const gN = document.createElementNS(NS, "g");
      gN.setAttribute("class", `node${n.rid === focus ? " hl" : ""}`); gN.setAttribute("transform", `translate(${n.x},${n.y})`);
      const c = document.createElementNS(NS, "circle");
      const sev = n.type === "Finding" ? (n.properties && n.properties.severity) : null;
      c.setAttribute("r", n.type === "Finding" ? 9 : n.type === "Engagement" ? 12 : 7);
      c.setAttribute("fill", sev === "critical" ? "#ff4d6d" : sev === "high" ? "#ff8c42" : sev === "medium" ? "#ffd166" : TYPE_COLORS[n.type] || "#94a3b8");
      const tt = document.createElementNS(NS, "title"); tt.textContent = `${n.type}: ${n.title}`; c.append(tt);
      const label = document.createElementNS(NS, "text"); label.setAttribute("x", 11); label.setAttribute("y", 3); label.textContent = short(n.title, 28);
      gN.append(c, label);
      gN.addEventListener("click", (ev) => { ev.stopPropagation(); showObject(n.rid); });
      root.append(gN);
    }
    let drag = null;
    svg.addEventListener("pointerdown", (e) => { drag = { x: e.clientX - tx, y: e.clientY - ty }; svg.setPointerCapture(e.pointerId); });
    svg.addEventListener("pointermove", (e) => { if (drag) { tx = e.clientX - drag.x; ty = e.clientY - drag.y; apply(); } });
    svg.addEventListener("pointerup", () => { drag = null; });
    svg.addEventListener("wheel", (e) => { e.preventDefault(); const r = svg.getBoundingClientRect(); const mx = e.clientX - r.left, my = e.clientY - r.top; const nk = Math.max(0.2, Math.min(4, k * (e.deltaY < 0 ? 1.12 : 0.89))); tx = mx - ((mx - tx) * nk) / k; ty = my - ((my - ty) * nk) / k; k = nk; apply(); }, { passive: false });
    const types = [...new Set(nodes.map((n) => n.type))];
    const legend = el("div", { class: "graph-legend" }, types.map((t) => el("span", {}, el("i", { style: `background:${TYPE_COLORS[t] || "#94a3b8"}` }), t)));
    wrap.replaceChildren(svg, legend);
    requestAnimationFrame(fit);
  }

  async function pageApprovals() {
    loading();
    const [pending, all] = await Promise.all([api("/approvals"), api("/approvals?status=all")]);
    const canDecide = state.me && state.me.can && state.me.can.operator && !state.demo;
    const decide = async (a, decision) => {
      let reason = null;
      if (decision === "deny") { reason = prompt("Reason for denying (kept in the audit log)?") || null; }
      try { await api(`/approvals/${encodeURIComponent(a.id)}/decision`, { method: "POST", body: { decision, reason } }); toast(`${decision === "approve" ? "Approved" : "Denied"}: ${a.tool} on ${a.target}`); refreshApprovalsPill(); route(); } catch (e) { toast(e.message, true); }
    };
    const rows = pending.map((a) => el("div", { class: "card", style: "margin-bottom:12px" },
      el("div", { class: "row" }, el("span", { class: "badge b-high" }, "intrusive"), el("strong", {}, a.tool), el("span", {}, "on"), el("code", { class: "wrap" }, a.target), el("span", { class: "spacer" }), el("span", { class: "hint" }, "expires ", fmtTime(a.expires_at))),
      el("p", { class: "hint" }, "Requested by ", a.requested_by, " at ", fmtTime(a.requested_at), ". Approval is single use and bound to this exact tool, target and parameters."),
      el("pre", {}, JSON.stringify(a.params, null, 2)),
      canDecide ? el("div", { class: "row" }, el("button", { class: "primary", onclick: () => decide(a, "approve") }, "Approve"), el("button", { class: "danger", onclick: () => decide(a, "deny") }, "Deny"))
        : el("p", { class: "hint" }, state.demo ? "Read-only demo." : "Only an operator can decide. From a terminal: ", state.demo ? "" : el("code", {}, `injin approvals approve ${a.id}`))));
    const history = all.filter((a) => a.status !== "pending");
    view(el("h1", {}, "Approvals"), el("p", { class: "sub" }, "The AI can ask for an intrusive scan but can never grant one. A human decides here."),
      rows.length ? rows : card(null, empty("Nothing is waiting for you.")),
      history.length ? card("History", el("table", {}, el("tbody", {}, history.slice(0, 50).map((a) => el("tr", {}, el("td", {}, statusBadge(a.status)), el("td", {}, a.tool), el("td", { class: "wrap" }, a.target), el("td", { class: "hint" }, a.decided_by || "")))))) : null);
  }

  async function pageScans() {
    loading();
    const [tools, jobs] = await Promise.all([api("/tools"), api("/jobs").catch(() => ({ jobs: [], depth: {} }))]);
    const canRun = state.me && state.me.can && state.me.can.analyst && !state.demo;
    const toolSel = el("select", { "aria-label": "Tool" }, tools.map((t) => el("option", { value: t.name }, `${t.name} (${t.risk}${t.installed ? "" : ", not installed"})`)));
    const target = el("input", { placeholder: "Target: host, URL, CIDR, repo:… or image:…", style: "flex:1;min-width:260px" });
    const submit = el("button", { class: "primary", disabled: !canRun, onclick: async () => {
      try { const r = await api("/scans", { method: "POST", body: { tool: toolSel.value, target: target.value } }); toast(r.status === "awaiting_approval" ? "Queued: this scan needs an operator's approval first." : `Queued as job ${r.id}`); route(); } catch (e) { toast(e.message, true); }
    } }, "Queue scan");
    view(el("h1", {}, "Scans"), el("p", { class: "sub" }, "Queue a scan against an in-scope target. The scope gate, rules of engagement and approvals apply as they do for the AI."),
      card("New scan", el("div", { class: "row" }, toolSel, target, submit), canRun ? null : el("p", { class: "hint" }, state.demo ? "Read-only demo." : "Queuing scans needs the analyst role.")),
      el("div", { class: "grid cols-2", style: "margin-top:16px" },
        card("Recent jobs", jobs.jobs.length ? el("table", {}, el("tbody", {}, jobs.jobs.map((j) => el("tr", {}, el("td", {}, statusBadge(j.status)), el("td", {}, (j.params && j.params.tool) || j.action), el("td", { class: "wrap" }, (j.params && j.params.target) || ""), el("td", { class: "hint" }, fmtTime(j.created_at)))))) : empty("No background jobs yet.")),
        card("Scanners", el("table", {}, el("tbody", {}, tools.map((t) => el("tr", {}, el("td", {}, el("b", {}, t.name)), el("td", {}, el("span", { class: `badge ${t.risk === "intrusive" ? "b-high" : t.risk === "active" ? "b-medium" : "b-info"}` }, t.risk)), el("td", { class: "hint" }, t.category), el("td", {}, t.installed ? el("span", { class: "badge b-ok" }, "installed") : el("span", { class: "badge b-muted" }, "missing")))))))));
  }

  const SUGGESTIONS = [
    "What are the three most important things to fix first, and why?",
    "Show me the riskiest attack path from the internet.",
    "Which findings affect admin.example.com?",
    "Summarise this engagement for a CISO in five lines.",
  ];
  async function pageAsk() {
    const m = state.me || {};
    const log = el("div", { class: "chat" });
    const input = el("textarea", { placeholder: "Ask about this engagement…", rows: 3 });
    const send = el("button", { class: "primary" }, "Ask");
    const render = () => log.replaceChildren(...state.chat.map((c) => el("div", { class: `msg ${c.role === "user" ? "user" : "bot"}` }, c.content,
      c.meta ? el("div", { class: "meta" }, c.meta) : null)));
    const ask = async (question) => {
      if (!question.trim()) return;
      state.chat.push({ role: "user", content: question }); render(); input.value = ""; send.disabled = true;
      try {
        const history = state.chat.slice(0, -1).filter((c) => !c.error).map((c) => ({ role: c.role, content: c.content }));
        const a = await api("/ask", { method: "POST", body: { question, history } });
        const tools = a.steps.map((s) => s.tool).join(", ");
        state.chat.push({ role: "assistant", content: a.answer || "(no answer)", meta: `${a.provider}${a.model ? " · " + a.model : ""}${tools ? " · looked at: " + tools : ""}${a.duration_ms ? " · " + (a.duration_ms / 1000).toFixed(1) + "s" : ""}` });
      } catch (e) { state.chat.push({ role: "assistant", content: e.message, error: true }); }
      send.disabled = false; render();
    };
    send.onclick = () => ask(input.value);
    input.onkeydown = (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) ask(input.value); };
    const llm = m.llm || {};
    const status = llm.enabled
      ? el("p", { class: "hint" }, `Using your own model: ${llm.provider}${llm.model ? " · " + llm.model : ""}. ${llm.actions ? "It may submit governed actions (scope and approvals still apply)." : "Read-only: it can look but not act."} Every question is audited.`)
      : el("div", { class: "card" }, el("b", {}, "No model is configured on this server."), el("p", { class: "hint" }, "Injin works with any MCP client (Claude, Cursor, Copilot…) without one. To ask here, bring your own LLM in config.yaml:"),
        el("pre", {}, "llm:\n  provider: ollama        # or openai, azure_openai, anthropic\n  model: llama3.1:8b      # any tool-calling model\n  # base_url: http://gpu-box:8000/v1   # vLLM, LM Studio, LiteLLM, your gateway…"));
    view(el("h1", {}, "Ask Injin"), el("p", { class: "sub" }, "Questions are answered from the engagement's graph, with the evidence it used."), status,
      el("div", { class: "suggest" }, SUGGESTIONS.map((s) => el("button", { onclick: () => ask(s), disabled: !llm.enabled && !state.demo }, s))),
      log, el("div", { class: "card", style: "margin-top:12px" }, input, el("div", { class: "row", style: "margin-top:8px" }, el("span", { class: "hint" }, "Ctrl/⌘ + Enter to send"), el("span", { class: "spacer" }), send)));
    send.disabled = !llm.enabled && !state.demo;
    render();
  }

  async function pageAudit() {
    loading();
    const [rows, ver] = await Promise.all([api("/audit?n=300"), api("/audit/verify").catch(() => null)]);
    view(el("h1", {}, "Audit log"), el("p", { class: "sub" }, "Every allow, deny, approval and execution, in a hash chain that shows any edit or deletion."),
      ver ? el("div", { class: "card", style: "margin-bottom:16px" }, el("span", { class: `badge ${ver.ok ? "b-ok" : "b-critical"}` }, ver.ok ? "chain intact" : "chain broken"), " ", `${ver.entries} entries, ${ver.keyed ? "keyed (HMAC)" : "unkeyed: set INJIN_SECRET_KEY"}`, ver.error ? el("div", { class: "hint" }, ver.error) : null) : null,
      card(null, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "When"), el("th", {}, "Who"), el("th", {}, "Action"), el("th", {}, "Target"), el("th", {}, "Outcome"))),
        el("tbody", {}, rows.map((e) => el("tr", { class: "click", onclick: () => drawer(el("h1", { id: "drawer-title" }, `Audit entry ${e.seq}`), el("pre", {}, JSON.stringify(e, null, 2))) },
          el("td", { class: "hint" }, e.seq), el("td", { class: "hint" }, fmtTime(e.ts)), el("td", {}, e.actor), el("td", {}, e.action), el("td", { class: "wrap" }, short(e.target || "", 60)),
          el("td", {}, el("span", { class: `badge ${["ok", "allowed", "approved"].includes(e.outcome) ? "b-ok" : ["denied", "error", "failed"].includes(e.outcome) ? "b-critical" : "b-muted"}` }, e.outcome))))))));
  }

  async function pageReports() {
    const dl = async (fmt) => {
      try {
        let text;
        if (state.demo) text = await api(`/reports/${fmt}`);
        else { const r = await api(`/reports/${fmt}`, { raw: true }); text = await r.text(); }
        const ext = { markdown: "md", json: "json", sarif: "sarif", defectdojo: "defectdojo.json" }[fmt];
        const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: `injin-${(state.engagement && state.engagement.engagement_id) || "report"}.${ext}` });
        document.body.append(a); a.click(); a.remove();
      } catch (e) { toast(e.message, true); }
    };
    const item = (fmt, title, text) => el("div", { class: "card" }, el("h2", {}, title), el("p", { class: "hint" }, text), el("button", { class: "primary", onclick: () => dl(fmt) }, "Download"));
    view(el("h1", {}, "Reports"), el("p", { class: "sub" }, "Rendered from the graph on demand, for people, pipelines and findings hubs."),
      el("div", { class: "grid cols-2" },
        item("markdown", "Assessment report", "Executive summary, attack surface, riskiest assets, attack paths and every finding with evidence."),
        item("sarif", "SARIF 2.1.0", "For GitHub code scanning, Azure DevOps, GitLab and any SARIF viewer."),
        item("defectdojo", "DefectDojo import", "Generic Findings Import JSON, with triage status mapped to active / verified / false positive."),
        item("json", "Full JSON", "Exposure, risk and findings as one document, for your own dashboards.")));
  }

  function pageSettings() {
    const server = el("input", { value: store.server, placeholder: "Same origin (leave empty when served by Injin)" });
    const token = el("input", { type: "password", value: store.token, placeholder: "Bearer token", autocomplete: "off" });
    const remember = el("input", { type: "checkbox", id: "remember", checked: !!localStorage.getItem("injin.token") });
    const save = () => {
      localStorage.setItem("injin.server", server.value.trim().replace(/\/$/, ""));
      sessionStorage.removeItem("injin.token"); localStorage.removeItem("injin.token");
      if (token.value) (remember.checked ? localStorage : sessionStorage).setItem("injin.token", token.value.trim());
      sessionStorage.removeItem("injin.mode");
      boot();
    };
    const demoBtn = el("button", { onclick: () => { sessionStorage.setItem("injin.mode", "demo"); boot(); } }, "Open the demo instead");
    view(el("div", { class: "card login" }, el("h1", {}, "Connect to Injin"),
      el("p", { class: "hint" }, "Paste a token from your administrator (", el("code", {}, "injin token new --name you --role analyst"), "), or sign in through your company's single sign-on page if it is set up."),
      el("label", {}, "Server URL"), server, el("label", {}, "Token"), token,
      el("label", { for: "remember", style: "display:flex;gap:8px;align-items:center" }, remember, "Remember on this device"),
      el("div", { class: "row", style: "margin-top:16px" }, el("button", { class: "primary", onclick: save }, "Connect"), el("span", { class: "spacer" }), demoBtn, store.token ? el("button", { onclick: () => { sessionStorage.removeItem("injin.token"); localStorage.removeItem("injin.token"); boot(); } }, "Sign out") : null)));
  }

  // ---------------------------------------------------------------- router
  const PAGES = { dashboard: pageDashboard, findings: pageFindings, graph: pageGraph, assets: pageAssets, approvals: pageApprovals, scans: pageScans, ask: pageAsk, audit: pageAudit, reports: pageReports, settings: pageSettings };
  async function route() {
    const [path, qs] = (location.hash.replace(/^#\/?/, "") || "dashboard").split("?");
    if (path === "connect") {
      // one-click sign-in link printed by `injin demo`: keep the token for this tab only, then drop it from the URL
      const t = new URLSearchParams(qs || "").get("token");
      if (t) { sessionStorage.setItem("injin.token", t); sessionStorage.removeItem("injin.mode"); }
      history.replaceState(null, "", location.pathname + location.search + "#/dashboard");
      boot();
      return;
    }
    const page = PAGES[path] ? path : "dashboard";
    setActive(page);
    if (!state.me && page !== "settings") { pageSettings(); return; }
    try { await PAGES[page](new URLSearchParams(qs || "")); } catch (e) {
      if (e.status === 401) { state.me = null; pageSettings(); toast(e.message, true); return; }
      view(card(null, empty(e.message)));
    }
  }

  async function boot() {
    state.demo = store.demo;
    try {
      if (state.demo) { state.demoData = await loadDemo(); }
      state.me = await api("/me");
      state.engagement = await api("/engagement");
    } catch (e) {
      state.me = null;
      if (!state.demo && (e.status === 404 || e.status === 0) && !store.server) {
        // not served by an Injin server (e.g. GitHub Pages): fall back to the bundled demo if there is one
        try { state.demoData = await loadDemo(); state.demo = true; sessionStorage.setItem("injin.mode", "demo"); state.me = await api("/me"); state.engagement = await api("/engagement"); } catch { /* no demo */ }
      }
      if (!state.me && e.status && e.status !== 401 && e.status !== 404) toast(e.message, true);
    }
    renderShell();
    if (state.me) refreshApprovalsPill();
    route();
  }

  window.addEventListener("hashchange", route);
  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") closeDrawer(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  $("menu").addEventListener("click", () => $("sidebar").classList.toggle("open"));
  boot();
})();

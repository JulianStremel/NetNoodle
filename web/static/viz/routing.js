// Routing: the networks and how they connect. Routers (gateways) are in
// the center, networks around them; arrows show which network may open
// connections to which other one (from the firewall of the source, for
// example UniFi zone policies). Select a network for its devices now, the
// devices that were in it before, and its rules.
import { fill } from "../map-kit.js";
import { buildRouting, rulesOf } from "./routing-layout.js";

export const meta = {
  id: "routing",
  title: "Routing",
  description: "Networks around their router: green arrows = connections allowed, red = blocked, amber = only partly. Click a network for its devices and rules.",
};

const NS = "http://www.w3.org/2000/svg";
const PURPOSE = { lan: "LAN", guest: "guest", vpn: "VPN", remote: "remote site", wan: "internet" };
const STORE = "nn.map.routing.show";

function svg(tag, attrs = {}, ...children) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.setAttribute("class", v);
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

function loadShow() {
  try {
    const v = JSON.parse(localStorage.getItem(STORE) || "null");
    if (v && typeof v === "object") return { allow: v.allow !== false, partial: v.partial !== false, block: !!v.block };
  } catch { /* private mode or bad value */ }
  return { allow: true, partial: true, block: false };
}

export function mount(container, graph, kit) {
  kit.loadCSS("viz/routing.css");
  const { el } = kit;
  let G = graph, M = null, sel = null, destroyed = false;
  const show = loadShow();

  const check = (key, label) => el("label", { class: "rt-check" },
    el("input", { type: "checkbox", checked: show[key], onchange: (e) => {
      show[key] = e.target.checked;
      try { localStorage.setItem(STORE, JSON.stringify(show)); } catch { /* ignore */ }
      draw();
    } }), el("span", { class: `rt-key rt-key-${key}` }), label);
  const bar = el("div", { class: "rt-bar" }, el("span", { class: "muted" }, "Show rules:"),
    check("allow", "allowed"), check("partial", "partly allowed"), check("block", "blocked"));
  const stage = el("div", { class: "rt-stage" });
  const panel = el("aside", { class: "rt-panel", "aria-live": "polite" });
  const root = el("div", { class: "rt" }, bar, el("div", { class: "rt-body" }, stage, panel));
  container.append(root);

  const riskClass = (r) => `rt-risk-${!r ? 0 : r >= 9 ? 4 : r >= 7 ? 3 : r >= 4 ? 2 : 1}`;

  function draw() {
    if (destroyed) return;
    const v = M.view;
    const marker = (kind) => svg("marker", { id: `rt-arrow-${kind}`, viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
      svg("path", { d: "M0,0 L10,5 L0,10 z", class: `rt-head rt-${kind}` }));
    const focus = sel ? new Set([sel]) : null;
    const visibleRule = (r) => (sel ? r.from === sel || r.to === sel : show[r.kind]);
    const rules = M.rules.filter(visibleRule);
    if (focus) for (const r of rules) { focus.add(r.from); focus.add(r.to); }
    const routerById = new Map(M.routers.map((r) => [r.id, r]));
    const spokes = M.nets.filter((n) => routerById.has(n.router)).map((n) => {
      const r = routerById.get(n.router);
      return svg("line", { x1: r.x, y1: r.y, x2: n.x, y2: n.y, class: `rt-spoke${focus && !focus.has(n.id) ? " rt-dim" : ""}` });
    });
    const arrows = rules.map((r) => svg("path", {
      d: r.path, class: `rt-rule rt-${r.kind}`, "marker-end": `url(#rt-arrow-${r.kind})`,
    }, svg("title", {}, `${r.a.label} → ${r.b.label}: ${r.partial ? "partly " : ""}${r.action === "allow" ? "allowed" : "blocked"}${r.name ? ` (${r.name})` : ""}`)));
    const routers = M.routers.map((r) => svg("g", {
      class: "rt-router", transform: `translate(${r.x},${r.y})`, tabindex: 0, role: "button",
      "aria-label": `Router ${r.name}, open device`,
      onclick: () => kit.openDevice(r.id),
      onkeydown: (e) => { if (e.key === "Enter") kit.openDevice(r.id); },
    }, svg("rect", { x: -52, y: -16, width: 104, height: 32, rx: 8, class: `rt-router-box ${riskClass(r.node?.risk)}` }),
    svg("text", { y: 4, class: "rt-router-name" }, r.name.length > 16 ? r.name.slice(0, 15) + "…" : r.name),
    svg("title", {}, `${r.name}: routes ${M.nets.filter((n) => n.router === r.id).length} networks`)));
    const nets = M.nets.map((n) => {
      const dim = focus && !focus.has(n.id);
      const lx = n.x >= 0 ? 1 : -1;
      const side = Math.abs(Math.cos(n.a)) > 0.35;
      const tx = side ? n.x + lx * (n.r + 8) : n.x;
      const ty = side ? n.y - (n.sub ? 3 : -4) : n.y + (n.y < 0 ? -(n.r + 22) : n.r + 16);
      const anchor = side ? (lx > 0 ? "start" : "end") : "middle";
      return svg("g", {
        class: `rt-net rt-p-${n.purpose || "guess"}${n.id === sel ? " rt-sel" : ""}${dim ? " rt-dim" : ""}`,
        tabindex: 0, role: "button", "aria-pressed": String(n.id === sel), "aria-label": `${n.label}, ${n.count} devices`,
        onclick: () => select(n.id === sel ? null : n.id),
        onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(n.id === sel ? null : n.id); } },
      }, svg("circle", { cx: n.x, cy: n.y, r: n.r, class: `rt-disk ${riskClass(n.risk)}${n.guessed ? " rt-guessed" : ""}` }),
      svg("text", { x: n.x, y: n.y + 4, class: "rt-count" }, n.purpose === "wan" ? "⌁" : String(n.count)),
      svg("text", { x: tx, y: ty, "text-anchor": anchor, class: "rt-label" }, n.label),
      n.sub ? svg("text", { x: tx, y: ty + 13, "text-anchor": anchor, class: "rt-sub" }, n.sub) : null);
    });
    const empty = !M.nets.length;
    const svgEl = svg("svg", {
      class: "rt-svg", viewBox: `${v.x} ${v.y} ${v.w} ${v.h}`, preserveAspectRatio: "xMidYMid meet", role: "img",
      "aria-label": "Networks around their routers and the rules between them",
    }, svg("defs", {}, marker("allow"), marker("partial"), marker("block")),
    svg("g", {}, spokes), svg("g", {}, arrows), svg("g", {}, routers), svg("g", {}, nets));
    fill(stage, empty ? el("p", { class: "muted rt-empty" }, "No networks known yet.") : svgEl);
    renderPanel();
  }

  function deviceRow(id, role) {
    const n = G.nodes.find((x) => x.id === id);
    if (!n) return null;
    return el("li", {}, el("button", { class: "link", type: "button", onclick: () => kit.openDevice(id) },
      `${kit.kindGlyph[n.kind] || "?"} ${n.name || "#" + id}`),
    el("span", { class: "muted" }, ` ${role}${n.risk ? ` · risk ${(+n.risk).toFixed(1)}` : ""}`));
  }

  function renderPanel() {
    const hasRules = M.rules.length > 0;
    const known = M.nets.some((n) => !n.guessed);
    if (!sel) {
      fill(panel,
        el("h3", {}, "Networks"),
        el("p", { class: "muted" }, `${M.nets.length} networks · ${M.routers.length} router${M.routers.length === 1 ? "" : "s"} · ${M.rules.length} rules`),
        !known ? el("p", { class: "muted" }, "No source reports its networks yet, so these are guessed from addresses (/24, /64). The UniFi integration (Network 9.3 or later) reports networks, VPN servers and firewall zones.") : null,
        known && !hasRules ? el("p", { class: "muted" }, "No rules: the source reports no firewall policies between these networks.") : null,
        el("p", { class: "muted" }, "Click a network to see its devices and every rule from and to it. Rules show new connections; replies are always allowed."),
        el("ul", { class: "rt-list" }, M.nets.map((n) => el("li", {}, el("button", { class: "link", type: "button", onclick: () => select(n.id) }, n.label),
          el("span", { class: "muted" }, n.purpose === "wan" ? " internet side of the router" : ` ${n.count} now${n.echoes ? `, ${n.echoes} before` : ""}`)))));
      return;
    }
    const n = M.netById.get(sel);
    if (!n) {
      sel = null;
      renderPanel();
      return;
    }
    const { out, in: inc } = rulesOf(M, sel);
    const ruleRow = (r, other) => el("li", { class: `rt-r rt-r-${r.kind}` },
      `${r.partial ? "partly " : ""}${r.action === "allow" ? "allowed" : "blocked"}: `, el("button", { class: "link", type: "button", onclick: () => select(other.id) }, other.label),
      r.name ? el("span", { class: "muted" }, ` (${r.name})`) : null);
    const router = M.routers.find((r) => r.id === n.router);
    const now = (n.nw.devices || []).filter((id) => id !== n.router);
    fill(panel,
      el("div", { class: "rt-p-head" }, el("h3", {}, n.label),
        el("button", { class: "rt-x", type: "button", "aria-label": "Close", onclick: () => select(null) }, "×")),
      el("p", { class: "muted" }, [PURPOSE[n.purpose] || "guessed from addresses", n.sub, n.nw.zone ? `zone ${n.nw.zone}` : ""].filter(Boolean).join(" · ")),
      router ? el("p", {}, "Router: ", el("button", { class: "link", type: "button", onclick: () => kit.openDevice(router.id) }, router.name)) : null,
      el("h4", {}, `Can reach (${out.filter((r) => r.action === "allow").length})`),
      out.length ? el("ul", { class: "rt-list" }, out.map((r) => ruleRow(r, r.b))) : el("p", { class: "muted" }, "No rule known."),
      el("h4", {}, `Reached from (${inc.filter((r) => r.action === "allow").length})`),
      inc.length ? el("ul", { class: "rt-list" }, inc.map((r) => ruleRow(r, r.a))) : el("p", { class: "muted" }, "No rule known."),
      el("h4", {}, `Devices now (${now.length})`),
      now.length ? el("ul", { class: "rt-list" }, now.slice(0, 200).map((id) => deviceRow(id, roleIn(id, n.id)))) : el("p", { class: "muted" }, "None."),
      (n.nw.echoes || []).length ? [el("h4", {}, `Before (${n.nw.echoes.length})`),
        el("ul", { class: "rt-list" }, n.nw.echoes.slice(0, 200).map((id) => deviceRow(id, "was here")))] : null);
  }

  function roleIn(id, net) {
    const n = G.nodes.find((x) => x.id === id);
    const m = (n?.memberships || []).find((x) => x.network === net);
    return m?.role === "multihomed" ? "also in other networks" : "";
  }

  function select(id) {
    sel = id;
    draw();
  }

  function load(g) {
    G = g || { nodes: [] };
    M = buildRouting(G);
    if (sel && !M.netById.has(sel)) sel = null;
    draw();
  }

  load(graph);
  const onKey = (e) => { if (e.key === "Escape" && sel) select(null); };
  document.addEventListener("keydown", onKey);
  return {
    update(g) { if (!destroyed) load(g); },
    destroy() {
      destroyed = true;
      document.removeEventListener("keydown", onKey);
      root.remove();
    },
  };
}

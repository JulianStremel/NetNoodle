// Pure layout of the Routing view (routing.js). No DOM, runs in Node.
//
// The routers (gateways) are in the center. Every network is a disk on a
// ring around them, ordered by purpose (internet at the top, then LANs,
// guest, VPN, remote sites; guessed networks without a router last). A
// spoke joins a network to its router. Rules are arrows from one network
// to another that bend toward the center, because the traffic goes through
// the router; A->B and B->A bend to opposite sides.

import { networkShort } from "./netroles.js";

const ORDER = { wan: 0, lan: 1, guest: 2, vpn: 3, remote: 4 };
const rank = (nw) => (nw.router ? 0 : 10) + (ORDER[nw.purpose] ?? 5);

export function buildRouting(graph) {
  const routing = graph?.routing || {};
  const byId = new Map((graph?.nodes || []).map((n) => [n.id, n]));
  const src = (routing.networks && routing.networks.length ? routing.networks : graph?.networks) || [];
  const nets = src.filter((nw) => nw && nw.id != null).map((nw) => ({
    id: String(nw.id), nw,
    label: networkShort(graph, nw.id),
    sub: [nw.vlan ? `VLAN ${nw.vlan}` : "", (nw.cidrs || []).join(", ") || (nw.purpose === "wan" ? "" : "no address range")].filter(Boolean).join(" · "),
    count: (nw.devices || []).filter((id) => id !== nw.router).length,
    echoes: (nw.echoes || []).length,
    risk: Math.max(0, Math.min(10, +nw.risk || 0)),
    purpose: nw.purpose || "",
    guessed: !nw.source,
    router: nw.router || 0,
    x: 0, y: 0, r: 0,
  }));
  nets.sort((a, b) => rank(a.nw) - rank(b.nw) || a.label.localeCompare(b.label) || (a.id < b.id ? -1 : 1));
  const routerIds = [...new Set([...(routing.routers || []), ...nets.map((n) => n.router).filter(Boolean)])];
  const routers = routerIds.map((id, i) => ({
    id, name: String(byId.get(id)?.name || `device ${id}`), node: byId.get(id) || null,
    x: (i - (routerIds.length - 1) / 2) * 120, y: 0,
  }));
  const N = nets.length;
  const R = Math.max(170, (N * 62) / (2 * Math.PI) + 60);
  nets.forEach((n, i) => {
    const a = -Math.PI / 2 + (N ? (i * 2 * Math.PI) / N : 0);
    n.a = a;
    n.x = Math.cos(a) * R;
    n.y = Math.sin(a) * R;
    n.r = 14 + Math.min(16, 3.2 * Math.sqrt(n.count + n.echoes));
  });
  const netById = new Map(nets.map((n) => [n.id, n]));
  const rules = [];
  const have = new Set();
  for (const r of routing.rules || []) {
    const a = netById.get(String(r.from)), b = netById.get(String(r.to));
    if (!a || !b || a === b) continue;
    have.add(`${a.id}\u0000${b.id}`);
    rules.push({ from: a.id, to: b.id, action: r.action === "allow" ? "allow" : "block", partial: !!r.partial, name: r.name || "", a, b });
  }
  for (const r of rules) {
    r.kind = r.partial ? "partial" : r.action;
    r.path = arrowPath(r.a, r.b, have.has(`${r.b.id}\u0000${r.a.id}`));
  }
  let x0 = -R, x1 = R, y0 = -R, y1 = R;
  // Room for the labels: beside a disk on the left and right, above or
  // below it at the top and bottom (see routing.js).
  for (const n of nets) {
    const tw = Math.max(n.label.length * 7.4, n.sub.length * 6.2) + 12;
    const side = Math.abs(Math.cos(n.a)) > 0.35;
    if (side) {
      if (n.x >= 0) x1 = Math.max(x1, n.x + n.r + tw);
      else x0 = Math.min(x0, n.x - n.r - tw);
      y0 = Math.min(y0, n.y - n.r - 6); y1 = Math.max(y1, n.y + n.r + 6);
    } else {
      x0 = Math.min(x0, n.x - tw / 2); x1 = Math.max(x1, n.x + tw / 2);
      y0 = Math.min(y0, n.y - n.r - (n.y < 0 ? 40 : 6)); y1 = Math.max(y1, n.y + n.r + (n.y < 0 ? 6 : 36));
    }
  }
  for (const r of routers) {
    x0 = Math.min(x0, r.x - 70); x1 = Math.max(x1, r.x + 70);
  }
  return { nets, netById, routers, rules, view: { x: x0, y: y0, w: x1 - x0, h: y1 - y0 }, R };
}

// arrowPath: a quadratic curve from the rim of a to the rim of b, pulled
// toward the center; with a reverse rule it bends to one side.
export function arrowPath(a, b, both) {
  const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
  const dx = b.x - a.x, dy = b.y - a.y;
  const d = Math.hypot(dx, dy) || 1;
  let cx = mx * 0.35, cy = my * 0.35;
  if (both) {
    cx += (-dy / d) * 26;
    cy += (dx / d) * 26;
  }
  const rim = (p, tx, ty, pad) => {
    const ux = tx - p.x, uy = ty - p.y;
    const l = Math.hypot(ux, uy) || 1;
    return [p.x + (ux / l) * (p.r + pad), p.y + (uy / l) * (p.r + pad)];
  };
  const [sx, sy] = rim(a, cx, cy, 3);
  const [ex, ey] = rim(b, cx, cy, 7);
  const f = (v) => Math.round(v * 10) / 10;
  return `M${f(sx)},${f(sy)} Q${f(cx)},${f(cy)} ${f(ex)},${f(ey)}`;
}

// rulesOf returns the rules from and to a network.
export function rulesOf(model, id) {
  return { out: model.rules.filter((r) => r.from === id), in: model.rules.filter((r) => r.to === id) };
}

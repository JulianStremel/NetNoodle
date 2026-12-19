// Network memberships of graph nodes (GET /api/graph, D-076). No DOM, so
// layout modules and Node can use it.
//
// memberships give a role per network: home (the one network a device is
// in now), multihomed (one of several at the same time), router (it routes
// the network) and past (seen there before). Older servers send only
// networks.
const onMap = (n) => new Set(n.networks || []);

// currentNetworks: the networks the device is in now, home first.
export function currentNetworks(n) {
  if (!Array.isArray(n.memberships) || !n.memberships.length) return [...(n.networks || [])];
  const map = onMap(n);
  return n.memberships.filter((m) => m.role !== "past" && map.has(m.network)).map((m) => m.network);
}

// pastNetworks: networks the device was in before, but is not now.
export function pastNetworks(n) {
  if (!Array.isArray(n.memberships)) return [];
  const map = onMap(n);
  return n.memberships.filter((m) => m.role === "past" && map.has(m.network)).map((m) => m.network);
}

// homeNetwork: the one network to place a device in (or null).
export function homeNetwork(n) {
  return n.home || currentNetworks(n)[0] || (n.networks || [])[0] || null;
}

// isRouter: the device routes at least one network.
export function isRouter(n) {
  return (n.memberships || []).some((m) => m.role === "router");
}

export const ROLE_LABEL = { home: "now", multihomed: "now, with others", router: "routes it", past: "before" };

// networkLabel names a network: "IoT · VLAN 20 · 192.168.20.0/24", or the
// ID for a network that no source described.
export function networkLabel(graph, id) {
  const nw = (graph?.routing?.networks || graph?.networks || []).find((x) => x.id === id);
  if (!nw || !nw.name) return String(id);
  const parts = [nw.name];
  if (nw.vlan) parts.push(`VLAN ${nw.vlan}`);
  if ((nw.cidrs || []).length) parts.push(nw.cidrs.join(", "));
  return parts.join(" · ");
}

// networkShort is a short name for tight places (tabs, sectors, signs).
export function networkShort(graph, id) {
  const nw = (graph?.routing?.networks || graph?.networks || []).find((x) => x.id === id);
  return nw?.name || String(id);
}

// membershipText lists the networks of a device with their roles.
export function membershipText(graph, n) {
  if (!Array.isArray(n.memberships) || !n.memberships.length) return (n.networks || []).join(", ");
  return n.memberships.map((m) => `${networkShort(graph, m.network)} (${ROLE_LABEL[m.role] || m.role})`).join(", ");
}

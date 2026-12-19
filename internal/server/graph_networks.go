package server

import (
	"net/netip"
	"sort"
	"time"

	"github.com/JulianStremel/netnoodle/internal/store"
)

// Networks of the graph (D-076). A source such as UniFi reports networks
// with their real ranges; an address outside of them falls into a guessed
// /24 or /64. Each device gets one membership per network with a role:
// current (home, multihomed, router) or past. Old addresses stay with a
// device (a laptop that was on the VPN last week), but only the current
// networks count for risk and placement.

type knownNet struct {
	prefix netip.Prefix
	key    string
}

// netKey is the graph ID of a reported network.
func netKey(n store.NetworkRow) string {
	if len(n.CIDRs) > 0 {
		return n.CIDRs[0]
	}
	return n.Source + ":" + n.ID
}

func buildNetworks(g *Graph, devs []store.DeviceRow, nets []store.NetworkRow, rules []store.NetworkRuleRow) {
	all := map[string]*GraphNetwork{}
	var order []string
	get := func(key string) *GraphNetwork {
		nw := all[key]
		if nw == nil {
			nw = &GraphNetwork{ID: key, CIDRs: []string{}, Devices: []int64{}, Echoes: []int64{}}
			all[key] = nw
			order = append(order, key)
		}
		return nw
	}
	// Reported networks; longest prefix first for the address lookup.
	var known []knownNet
	keyOf := map[[2]string]string{} // (source, id) -> key
	routes := map[int64][]string{}  // router -> keys
	for _, n := range nets {
		key := netKey(n)
		keyOf[[2]string{n.Source, n.ID}] = key
		nw := get(key)
		if nw.Source == "" {
			nw.Name, nw.VLAN, nw.Purpose, nw.Zone, nw.Source = n.Name, n.VLAN, n.Purpose, n.Zone, n.Source
			nw.CIDRs = append(nw.CIDRs, n.CIDRs...)
		}
		if n.RouterID != 0 && nw.Router == 0 {
			nw.Router = n.RouterID
			routes[n.RouterID] = append(routes[n.RouterID], key)
		}
		for _, c := range n.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				known = append(known, knownNet{p, key})
			}
		}
	}
	sort.SliceStable(known, func(a, b int) bool { return known[a].prefix.Bits() > known[b].prefix.Bits() })
	lookup := func(s string) string {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return ""
		}
		ip = ip.Unmap().WithZone("")
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			return ""
		}
		for _, k := range known {
			if k.prefix.Contains(ip) {
				return k.key
			}
		}
		return networkOf(s)
	}
	byID := map[int64]*GraphNode{}
	for i := range g.Nodes {
		byID[g.Nodes[i].ID] = &g.Nodes[i]
	}
	for _, d := range devs {
		n := byID[d.ID]
		if n == nil {
			continue
		}
		type acc struct {
			ips  []string
			seen time.Time
		}
		mem := map[string]*acc{}
		var keys []string
		for _, ip := range n.IPs {
			k := lookup(ip)
			if k == "" {
				continue
			}
			a := mem[k]
			if a == nil {
				a = &acc{}
				mem[k] = a
				keys = append(keys, k)
			}
			a.ips = append(a.ips, ip)
			seen, ok := d.IPSeen[ip]
			if !ok || seen.IsZero() {
				// An address from the interfaces of the last report.
				seen = d.LastSeen
			}
			if seen.After(a.seen) {
				a.seen = seen
			}
		}
		var newest time.Time
		for _, a := range mem {
			if a.seen.After(newest) {
				newest = a.seen
			}
		}
		routed := map[string]bool{}
		for _, k := range routes[d.ID] {
			routed[k] = true
			if mem[k] == nil {
				mem[k] = &acc{seen: d.LastSeen}
				keys = append(keys, k)
			}
		}
		current := 0
		for _, k := range keys {
			if !routed[k] && !mem[k].seen.Before(newest.Add(-currentWindow)) {
				current++
			}
		}
		var cur, past []GraphMembership
		for _, k := range keys {
			a := mem[k]
			m := GraphMembership{Network: k, IPs: a.ips, LastSeen: a.seen}
			if m.IPs == nil {
				m.IPs = []string{}
			}
			switch {
			case routed[k]:
				m.Role = roleRouter
			case a.seen.Before(newest.Add(-currentWindow)):
				m.Role = rolePast
			case current > 1:
				m.Role = roleMultihomed
			default:
				m.Role = roleHome
			}
			if m.Role == rolePast {
				past = append(past, m)
			} else {
				cur = append(cur, m)
			}
		}
		// Newest first; a router's own address network before the others.
		sortMem := func(ms []GraphMembership) {
			sort.SliceStable(ms, func(a, b int) bool {
				ia, ib := len(ms[a].IPs) > 0, len(ms[b].IPs) > 0
				if ia != ib {
					return ia
				}
				return ms[a].LastSeen.After(ms[b].LastSeen)
			})
		}
		sortMem(cur)
		sortMem(past)
		n.Memberships = append(cur, past...)
		if len(cur) > 0 {
			n.Home = cur[0].Network
		}
		for _, m := range n.Memberships {
			nw := get(m.Network)
			if m.Role == rolePast {
				nw.Echoes = append(nw.Echoes, n.ID)
			} else {
				nw.Devices = append(nw.Devices, n.ID)
				nw.Risk = max(nw.Risk, n.Risk)
			}
		}
	}
	sort.Strings(order)
	routers := map[int64]bool{}
	for _, k := range order {
		nw := all[k]
		if len(nw.CIDRs) == 0 && nw.Source == "" {
			nw.CIDRs = []string{k}
		}
		g.Routing.Networks = append(g.Routing.Networks, *nw)
		if nw.Router != 0 {
			routers[nw.Router] = true
		}
		others := len(nw.Echoes)
		for _, id := range nw.Devices {
			if id != nw.Router {
				others++
			}
		}
		if others > 0 {
			g.Networks = append(g.Networks, *nw)
		}
	}
	for id := range routers {
		g.Routing.Routers = append(g.Routing.Routers, id)
	}
	sort.Slice(g.Routing.Routers, func(a, b int) bool { return g.Routing.Routers[a] < g.Routing.Routers[b] })
	// Memberships of networks that are not on the map (a router's
	// networks without other devices) stay in Memberships for the detail
	// view, but not in Networks, which the map views place devices by.
	onMap := map[string]bool{}
	for _, nw := range g.Networks {
		onMap[nw.ID] = true
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		n.Networks = []string{}
		for _, m := range n.Memberships {
			if onMap[m.Network] {
				n.Networks = append(n.Networks, m.Network)
			}
		}
		if n.Home != "" && !onMap[n.Home] {
			n.Home = ""
			for _, m := range n.Memberships {
				if m.Role != rolePast && onMap[m.Network] {
					n.Home = m.Network
					break
				}
			}
		}
	}
	seen := map[[2]string]bool{}
	for _, r := range rules {
		from, ok1 := keyOf[[2]string{r.Source, r.From}]
		to, ok2 := keyOf[[2]string{r.Source, r.To}]
		if !ok1 || !ok2 || from == to || seen[[2]string{from, to}] {
			continue
		}
		seen[[2]string{from, to}] = true
		g.Routing.Rules = append(g.Routing.Rules, GraphRule{From: from, To: to, Action: r.Action, Partial: r.Partial, Name: r.Name, Source: r.Source})
	}
}

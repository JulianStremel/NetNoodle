package server

import (
	"slices"
	"testing"
	"time"

	"github.com/JulianStremel/netnoodle/internal/proto"
	"github.com/JulianStremel/netnoodle/internal/store"
)

func TestGraphNetworksRoles(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ip := func(v string) proto.Identifier { return proto.Identifier{Kind: "ip", Value: v, Strength: proto.Weak} }
	devs := []store.DeviceRow{
		{ID: 1, Name: "gateway", Kind: "network-device", LastSeen: now, Identifiers: []proto.Identifier{ip("192.168.1.1")},
			IPSeen: map[string]time.Time{"192.168.1.1": now}},
		// On the LAN now, on the VPN two days ago.
		{ID: 2, Name: "laptop", Kind: "host", LastSeen: now, Identifiers: []proto.Identifier{ip("192.168.1.20"), ip("192.168.3.2")},
			IPSeen: map[string]time.Time{"192.168.1.20": now.Add(-5 * time.Minute), "192.168.3.2": now.Add(-48 * time.Hour)}},
		// Two interfaces at the same time.
		{ID: 3, Name: "nas", Kind: "host", LastSeen: now, Identifiers: []proto.Identifier{ip("192.168.1.5"), ip("192.168.20.5")},
			IPSeen: map[string]time.Time{"192.168.1.5": now, "192.168.20.5": now.Add(-20 * time.Minute)}},
		// Outside of every reported network: a guessed /24.
		{ID: 4, Name: "vps", Kind: "host", LastSeen: now, Identifiers: []proto.Identifier{ip("10.9.0.7")}},
	}
	nets := []store.NetworkRow{
		{Source: "unifi", ID: "lan", Name: "Default", CIDRs: []string{"192.168.1.0/24"}, VLAN: 1, Purpose: "lan", RouterID: 1},
		{Source: "unifi", ID: "iot", Name: "IoT", CIDRs: []string{"192.168.20.0/24"}, VLAN: 20, Purpose: "lan", RouterID: 1},
		{Source: "unifi", ID: "vpn:1", Name: "WireGuard", CIDRs: []string{"192.168.3.0/24"}, Purpose: "vpn", RouterID: 1},
		{Source: "unifi", ID: "wan", Name: "Internet", Purpose: "wan", RouterID: 1},
	}
	rules := []store.NetworkRuleRow{
		{Source: "unifi", From: "iot", To: "lan", Action: "block", Name: "IoT to LAN"},
		{Source: "unifi", From: "lan", To: "wan", Action: "allow"},
		{Source: "unifi", From: "lan", To: "gone", Action: "allow"},
	}
	g := buildGraphNets(devs, nil, nil, nets, rules, now)
	by := map[int64]GraphNode{}
	for _, n := range g.Nodes {
		by[n.ID] = n
	}
	roles := func(n GraphNode) map[string]string {
		out := map[string]string{}
		for _, m := range n.Memberships {
			out[m.Network] = m.Role
		}
		return out
	}
	if r := roles(by[2]); r["192.168.1.0/24"] != roleHome || r["192.168.3.0/24"] != rolePast || by[2].Home != "192.168.1.0/24" {
		t.Fatalf("laptop: %v home %q", r, by[2].Home)
	}
	if !slices.Equal(by[2].Networks, []string{"192.168.1.0/24", "192.168.3.0/24"}) {
		t.Fatalf("laptop networks = %v", by[2].Networks)
	}
	if r := roles(by[3]); r["192.168.1.0/24"] != roleMultihomed || r["192.168.20.0/24"] != roleMultihomed {
		t.Fatalf("nas: %v", r)
	}
	gw := roles(by[1])
	if len(gw) != 4 || gw["unifi:wan"] != roleRouter || gw["192.168.1.0/24"] != roleRouter || by[1].Home != "192.168.1.0/24" {
		t.Fatalf("gateway: %v home %q", gw, by[1].Home)
	}
	// The internet has no device but the router: not on the map.
	if slices.Contains(by[1].Networks, "unifi:wan") {
		t.Fatalf("gateway networks = %v", by[1].Networks)
	}
	if r := roles(by[4]); r["10.9.0.0/24"] != roleHome {
		t.Fatalf("vps: %v", r)
	}
	nw := map[string]GraphNetwork{}
	for _, n := range g.Networks {
		nw[n.ID] = n
	}
	if len(g.Networks) != 4 {
		t.Fatalf("map networks = %+v", g.Networks)
	}
	vpn := nw["192.168.3.0/24"]
	if vpn.Name != "WireGuard" || vpn.Purpose != "vpn" || !slices.Equal(vpn.Devices, []int64{1}) || !slices.Equal(vpn.Echoes, []int64{2}) {
		t.Fatalf("vpn = %+v", vpn)
	}
	if lan := nw["192.168.1.0/24"]; !slices.Equal(lan.Devices, []int64{1, 2, 3}) || lan.Router != 1 || lan.VLAN != 1 {
		t.Fatalf("lan = %+v", lan)
	}
	if guess := nw["10.9.0.0/24"]; guess.Source != "" || !slices.Equal(guess.CIDRs, []string{"10.9.0.0/24"}) {
		t.Fatalf("guessed = %+v", guess)
	}
	if len(g.Routing.Networks) != 5 || !slices.Equal(g.Routing.Routers, []int64{1}) {
		t.Fatalf("routing = %+v", g.Routing)
	}
	if len(g.Routing.Rules) != 2 || g.Routing.Rules[0] != (GraphRule{From: "192.168.20.0/24", To: "192.168.1.0/24", Action: "block", Name: "IoT to LAN", Source: "unifi"}) ||
		g.Routing.Rules[1].To != "unifi:wan" {
		t.Fatalf("rules = %+v", g.Routing.Rules)
	}
	if g.Stats["networks"] != 4 {
		t.Fatalf("stats = %v", g.Stats)
	}
}

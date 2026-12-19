package unifi

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/JulianStremel/netnoodle/internal/proto"
)

// Networks, VPN servers, site-to-site tunnels and the zone-based firewall
// of the Network Integration API (Network 9.3 and later). All of it is
// optional: an older controller without these endpoints still reports its
// devices and clients.

type network struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	Enabled               bool   `json:"enabled"`
	VLANID                int    `json:"vlanId"`
	Management            string `json:"management"`
	ZoneID                string `json:"zoneId"`
	IsolationEnabled      bool   `json:"isolationEnabled"`
	InternetAccessEnabled *bool  `json:"internetAccessEnabled"`
	IPv4                  *struct {
		HostIPAddress  string   `json:"hostIpAddress"`
		PrefixLength   int      `json:"prefixLength"`
		AdditionalNets []string `json:"additionalHostIpSubnets"`
	} `json:"ipv4Configuration"`
	IPv6 *struct {
		AdditionalNets []string `json:"additionalHostIpSubnets"`
	} `json:"ipv6Configuration"`
}

type zone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"networkIds"`
}

type vpnServer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
}

type tunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

type endpoint struct {
	ZoneID        string          `json:"zoneId"`
	TrafficFilter json.RawMessage `json:"trafficFilter"`
}

type policy struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Enabled     bool                   `json:"enabled"`
	Index       int                    `json:"index"`
	Action      struct{ Type string }  `json:"action"`
	Source      endpoint               `json:"source"`
	Destination endpoint               `json:"destination"`
	States      []string               `json:"connectionStateFilter"`
	IPsec       string                 `json:"ipsecFilter"`
	Schedule    *struct{ Mode string } `json:"schedule"`
}

// siteNetworks reads the network configuration of a site. Errors of the
// optional endpoints leave the part out.
func (u *Source) siteNetworks(ctx context.Context, siteID string, gateway string, clients []client) ([]proto.Network, []proto.NetworkRule) {
	base := "/sites/" + url.PathEscape(siteID)
	list, err := all[network](ctx, u, base+"/networks")
	if err != nil {
		return nil, nil
	}
	nets := make([]network, 0, len(list))
	for _, n := range list {
		// The list has no addresses; the details have them.
		var d network
		if n.ID != "" && u.get(ctx, base+"/networks/"+url.PathEscape(n.ID), &d) == nil && d.ID == n.ID {
			n = d
		}
		nets = append(nets, n)
	}
	zones, _ := all[zone](ctx, u, base+"/firewall/zones")
	policies, _ := all[policy](ctx, u, base+"/firewall/policies")
	servers, _ := all[vpnServer](ctx, u, base+"/vpn/servers")
	tunnels, _ := all[tunnel](ctx, u, base+"/vpn/site-to-site-tunnels")
	return Networks(gateway, nets, zones, policies, servers, tunnels, clients)
}

// netInfo is a network with what the rule evaluation needs.
type netInfo struct {
	out      proto.Network
	zone     string // zone id
	internet bool   // false if internet access is off
}

// IDs of the synthetic networks.
const (
	wanID       = "wan"
	vpnPrefix   = "vpn:"
	tunnelIDPfx = "s2s:"
)

// Networks converts the configuration of a site to networks and rules.
// gateway is the UniFi device ID of the gateway ("" if none is known).
// Exported for tests.
func Networks(gateway string, nets []network, zones []zone, policies []policy, servers []vpnServer, tunnels []tunnel, clients []client) ([]proto.Network, []proto.NetworkRule) {
	var router []proto.Identifier
	if gateway != "" {
		router = []proto.Identifier{{Kind: "unifi.device", Value: gateway, Strength: proto.Strong}}
	}
	zoneOf := map[string]string{} // member id -> zone id
	zoneByName := map[string]string{}
	zoneName := map[string]string{}
	for _, z := range zones {
		zoneName[z.ID] = z.Name
		zoneByName[strings.ToLower(z.Name)] = z.ID
		for _, id := range z.NetworkIDs {
			zoneOf[id] = z.ID
		}
	}
	var infos []netInfo
	var lan []netip.Prefix
	for _, n := range nets {
		if n.ID == "" || !n.Enabled {
			continue
		}
		z := n.ZoneID
		if z == "" {
			z = zoneOf[n.ID]
		}
		p := proto.Network{ID: n.ID, Name: n.Name, VLAN: n.VLANID, Purpose: proto.PurposeLAN, Isolated: n.IsolationEnabled, Router: router}
		if strings.EqualFold(zoneName[z], "hotspot") {
			p.Purpose = proto.PurposeGuest
		}
		if n.IPv4 != nil && n.IPv4.HostIPAddress != "" {
			if a, err := netip.ParseAddr(n.IPv4.HostIPAddress); err == nil && n.IPv4.PrefixLength > 0 {
				pf := netip.PrefixFrom(a, n.IPv4.PrefixLength).Masked()
				p.CIDRs = append(p.CIDRs, pf.String())
				lan = append(lan, pf)
			}
			for _, extra := range n.IPv4.AdditionalNets {
				if pf, err := netip.ParsePrefix(extra); err == nil {
					p.CIDRs = append(p.CIDRs, pf.Masked().String())
					lan = append(lan, pf.Masked())
				}
			}
		}
		if n.IPv6 != nil {
			for _, extra := range n.IPv6.AdditionalNets {
				if pf, err := netip.ParsePrefix(extra); err == nil {
					p.CIDRs = append(p.CIDRs, pf.Masked().String())
				}
			}
		}
		info := netInfo{out: p, zone: z, internet: n.InternetAccessEnabled == nil || *n.InternetAccessEnabled}
		info.out.Zone = zoneName[z]
		infos = append(infos, info)
	}
	// VPN clients have no MAC address and no network ID in the API. Their
	// addresses outside the LAN networks are the client networks of the VPN
	// servers; with one server they are its network.
	var enabled []vpnServer
	for _, s := range servers {
		if s.ID != "" && s.Enabled {
			enabled = append(enabled, s)
		}
	}
	vpnNets := []string{}
	seen := map[string]bool{}
	for _, c := range clients {
		if !strings.EqualFold(c.Type, "VPN") {
			continue
		}
		a, err := netip.ParseAddr(c.IPAddress)
		if err != nil {
			continue
		}
		a = a.Unmap()
		inside := false
		for _, pf := range lan {
			if pf.Contains(a) {
				inside = true
			}
		}
		bits := 24
		if !a.Is4() {
			bits = 64
		}
		pf, _ := a.Prefix(bits)
		if !inside && !seen[pf.String()] {
			seen[pf.String()] = true
			vpnNets = append(vpnNets, pf.String())
		}
	}
	sort.Strings(vpnNets)
	vpnZone := zoneByName["vpn"]
	for _, s := range enabled {
		z := zoneOf[s.ID]
		if z == "" {
			z = vpnZone
		}
		p := proto.Network{ID: vpnPrefix + s.ID, Name: s.Name, Purpose: proto.PurposeVPN, Zone: zoneName[z], Router: router}
		if len(enabled) == 1 {
			p.CIDRs = vpnNets
		}
		infos = append(infos, netInfo{out: p, zone: z, internet: true})
	}
	for _, t := range tunnels {
		if t.ID == "" {
			continue
		}
		z := zoneOf[t.ID]
		if z == "" {
			z = vpnZone
		}
		infos = append(infos, netInfo{out: proto.Network{ID: tunnelIDPfx + t.ID, Name: t.Name, Purpose: proto.PurposeRemote, Zone: zoneName[z], Router: router}, zone: z, internet: true})
	}
	if z := zoneByName["external"]; z != "" {
		infos = append(infos, netInfo{out: proto.Network{ID: wanID, Name: "Internet", Purpose: proto.PurposeWAN, Zone: zoneName[z], Router: router}, zone: z, internet: true})
	}
	out := make([]proto.Network, 0, len(infos))
	for _, in := range infos {
		out = append(out, in.out)
	}
	return out, rules(infos, policies)
}

// rules decides for each pair of networks whether new connections from
// the first reach the second. The zone-based firewall checks the enabled
// policies from one zone to the other by index; the first one that
// matches all traffic between the two networks decides. Policies that
// match only a part (ports, addresses, a schedule) make the result
// partial. Pairs that no policy decides are left out.
func rules(infos []netInfo, policies []policy) []proto.NetworkRule {
	ps := append([]policy(nil), policies...)
	sort.SliceStable(ps, func(a, b int) bool { return ps[a].Index < ps[b].Index })
	var out []proto.NetworkRule
	for _, a := range infos {
		if a.zone == "" || a.out.Purpose == proto.PurposeWAN {
			continue
		}
		for _, b := range infos {
			if a.out.ID == b.out.ID || b.zone == "" {
				continue
			}
			r, ok := decide(a, b, ps)
			if !ok {
				continue
			}
			if r.Action == "allow" {
				switch {
				case b.out.Purpose == proto.PurposeWAN && !a.internet:
					r = proto.NetworkRule{Action: "block", Name: "internet access off"}
				case b.out.Purpose != proto.PurposeWAN && (a.out.Isolated || b.out.Isolated):
					r = proto.NetworkRule{Action: "block", Name: "network isolation"}
				}
			}
			r.From, r.To = a.out.ID, b.out.ID
			out = append(out, r)
		}
	}
	return out
}

func decide(a, b netInfo, ps []policy) (proto.NetworkRule, bool) {
	var seenAllow, seenBlock bool
	for _, p := range ps {
		if !p.Enabled || p.Source.ZoneID != a.zone || p.Destination.ZoneID != b.zone {
			continue
		}
		if len(p.States) > 0 && !containsFold(p.States, "NEW") {
			continue // return traffic only
		}
		sm := matchFilter(p.Source.TrafficFilter, a.out.ID)
		dm := matchFilter(p.Destination.TrafficFilter, b.out.ID)
		if sm == noMatch || dm == noMatch {
			continue
		}
		allow := strings.EqualFold(p.Action.Type, "ALLOW")
		if sm == partMatch || dm == partMatch || p.IPsec != "" || (p.Schedule != nil && !strings.EqualFold(p.Schedule.Mode, "ALWAYS")) {
			if allow {
				seenAllow = true
			} else {
				seenBlock = true
			}
			continue
		}
		r := proto.NetworkRule{Name: p.Name}
		if allow {
			r.Action, r.Partial = "allow", seenBlock
		} else {
			r.Action, r.Partial = "block", seenAllow
		}
		return r, true
	}
	return proto.NetworkRule{}, false
}

type match int

const (
	noMatch match = iota
	partMatch
	fullMatch
)

// matchFilter tells whether a traffic filter of a policy matches the
// network with the given ID (an integration network ID, "vpn:<server>",
// "s2s:<tunnel>" or "wan").
func matchFilter(raw json.RawMessage, id string) match {
	if len(raw) == 0 || string(raw) == "null" {
		return fullMatch
	}
	var f struct {
		Type    string `json:"type"`
		Network *struct {
			IDs      []string `json:"networkIds"`
			Opposite bool     `json:"matchOpposite"`
		} `json:"networkFilter"`
		VPN *struct {
			IDs      []string `json:"vpnServerIds"`
			Opposite bool     `json:"matchOpposite"`
		} `json:"vpnServerFilter"`
		Tunnel *struct {
			ID string `json:"siteToSiteVpnTunnelId"`
		} `json:"siteToSiteVpnTunnelFilter"`
		MAC  json.RawMessage `json:"macAddressFilter"`
		Port json.RawMessage `json:"portFilter"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return partMatch
	}
	sub := func(m match) match {
		if m == fullMatch && (len(f.MAC) > 0 && string(f.MAC) != "null" || len(f.Port) > 0 && string(f.Port) != "null") {
			return partMatch
		}
		return m
	}
	in := func(ids []string, opposite bool, x string) match {
		has := false
		for _, v := range ids {
			if v == x {
				has = true
			}
		}
		if has != opposite {
			return sub(fullMatch)
		}
		return noMatch
	}
	switch strings.ToUpper(f.Type) {
	case "NETWORK":
		if f.Network == nil {
			return partMatch
		}
		return in(f.Network.IDs, f.Network.Opposite, id)
	case "VPN_SERVER":
		if f.VPN == nil {
			return partMatch
		}
		return in(f.VPN.IDs, f.VPN.Opposite, strings.TrimPrefix(id, vpnPrefix))
	case "SITE_TO_SITE_VPN_TUNNEL":
		if f.Tunnel == nil {
			return partMatch
		}
		if tunnelIDPfx+f.Tunnel.ID == id {
			return fullMatch
		}
		return noMatch
	case "PORT":
		return partMatch
	}
	// IP or MAC addresses, regions, applications, domains: a part.
	return partMatch
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// isGateway tells whether a UniFi device routes (by its features or model).
func isGateway(d device) bool {
	for _, f := range d.Features {
		if strings.EqualFold(f, "gateway") {
			return true
		}
	}
	m := strings.ToUpper(d.Model)
	for _, p := range []string{"UGW", "UDM", "UDR", "UXG", "UCG", "UDW", "UX"} {
		if strings.HasPrefix(m, p) {
			return true
		}
	}
	return false
}

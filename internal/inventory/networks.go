package inventory

import (
	"net/netip"
	"strings"

	"github.com/JulianStremel/netnoodle/internal/proto"
)

// Limits for the networks of one observation.
const (
	MaxNetworks     = 256
	maxNetworkCIDRs = 64
	maxNetworkRules = MaxNetworks * MaxNetworks
)

// NetworkRecord is a network of a source with its router resolved to a
// device (0 if unknown).
type NetworkRecord struct {
	proto.Network
	RouterID int64
}

// NormalizeNetworks cleans the networks and rules of an observation in
// place. Networks without an id, duplicate ids, bad CIDRs and rules that
// name unknown networks are dropped; long lists are cut.
func NormalizeNetworks(obs *proto.Observation) {
	if len(obs.Networks) > MaxNetworks {
		obs.Networks = obs.Networks[:MaxNetworks]
	}
	seen := map[string]bool{}
	nets := obs.Networks[:0]
	for _, n := range obs.Networks {
		n.ID = CleanText(n.ID, 128)
		if n.ID == "" || seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		n.Name = CleanText(n.Name, 128)
		n.Zone = CleanText(n.Zone, 128)
		switch n.Purpose {
		case proto.PurposeLAN, proto.PurposeGuest, proto.PurposeVPN, proto.PurposeRemote, proto.PurposeWAN:
		default:
			n.Purpose = ""
		}
		if n.VLAN < 0 || n.VLAN > 4095 {
			n.VLAN = 0
		}
		if len(n.CIDRs) > maxNetworkCIDRs {
			n.CIDRs = n.CIDRs[:maxNetworkCIDRs]
		}
		cidrs := []string{}
		dup := map[string]bool{}
		for _, c := range n.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), p.Addr().Unmap().BitLen())).Masked()
			// A default route is not a network of devices.
			if p.Bits() == 0 || dup[p.String()] {
				continue
			}
			dup[p.String()] = true
			cidrs = append(cidrs, p.String())
		}
		n.CIDRs = cidrs
		n.Router = NormalizeIdentifiers(withoutAgentIDs(n.Router))
		nets = append(nets, n)
	}
	obs.Networks = nets
	if len(obs.Networks) == 0 {
		obs.NetworkRules = nil
		return
	}
	if len(obs.NetworkRules) > maxNetworkRules {
		obs.NetworkRules = obs.NetworkRules[:maxNetworkRules]
	}
	type pair struct{ from, to string }
	have := map[pair]bool{}
	rules := obs.NetworkRules[:0]
	for _, r := range obs.NetworkRules {
		r.From, r.To = CleanText(r.From, 128), CleanText(r.To, 128)
		if !seen[r.From] || !seen[r.To] || r.From == r.To || have[pair{r.From, r.To}] {
			continue
		}
		if r.Action != "allow" && r.Action != "block" {
			continue
		}
		have[pair{r.From, r.To}] = true
		r.Name = CleanText(r.Name, 255)
		rules = append(rules, r)
	}
	obs.NetworkRules = rules
}

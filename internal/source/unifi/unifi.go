// Package unifi is a read-only source for the UniFi Network Integration
// API (API key in the X-API-KEY header). It reports UniFi network devices
// and their firmware, all clients the controller knows, and (Network 9.3
// and later) the networks, VPN servers, site-to-site tunnels and which
// network may reach which other one by the zone-based firewall.
//
// Settings:
//
//	{
//	  "url": "https://192.168.1.1",          // console or controller
//	  "api_key": "...",                      // create in Network > Settings > Control Plane > Integrations
//	  "api_path": "/proxy/network/integration/v1",   // default; self-hosted controllers may differ
//	  "fingerprint": "<sha256 hex>",         // pin the self-signed certificate (recommended)
//	  "insecure_skip_verify": false,
//	  "sites": ["Default"]                   // names or ids; empty = all
//	}
package unifi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/JulianStremel/netnoodle/internal/proto"
	"github.com/JulianStremel/netnoodle/internal/registry"
	"github.com/JulianStremel/netnoodle/internal/source"
	"github.com/JulianStremel/netnoodle/internal/tlspin"
)

func init() {
	source.Registry.RegisterWithSchema("unifi", New, source.SettingsSchema(
		source.Field{Key: "url", Label: "Console URL", Type: "url", Required: true, Help: "HTTPS address of the UniFi console."},
		source.Field{Key: "api_key", Label: "API key", Type: "secret", Required: true, Help: "Read-only Network Integration API key."},
		source.Field{Key: "fingerprint", Label: "Certificate fingerprint", Type: "fingerprint", Help: "SHA-256 of the server certificate. Empty uses system trust."},
		source.Field{Key: "api_path", Label: "API path", Type: "string", Default: "/proxy/network/integration/v1", Help: "Change for a self-hosted controller if needed."},
		source.Field{Key: "sites", Label: "Sites", Type: "list", Help: "Site names or IDs, one per line. Empty selects all sites."},
	))
}

// Settings configure the source.
type Settings struct {
	URL        string   `json:"url"`
	APIKey     string   `json:"api_key"`
	APIKeyFile string   `json:"api_key_file,omitempty"`
	APIPath    string   `json:"api_path,omitempty"`
	FP         string   `json:"fingerprint,omitempty"`
	Insecure   bool     `json:"insecure_skip_verify,omitempty"`
	Sites      []string `json:"sites,omitempty"`
	// AllowHTTP permits a plain http URL; the API key is then readable on
	// the network.
	AllowHTTP bool `json:"allow_insecure_http,omitempty"`
}

// Source is the UniFi source.
type Source struct {
	name string
	s    Settings
	base string
	c    *http.Client
}

// New builds the source from settings.
func New(name string, raw json.RawMessage) (source.Source, error) {
	var s Settings
	if err := registry.Decode(raw, &s); err != nil {
		return nil, err
	}
	if s.APIKey == "" && s.APIKeyFile != "" {
		b, err := os.ReadFile(s.APIKeyFile)
		if err != nil {
			return nil, err
		}
		s.APIKey = strings.TrimSpace(string(b))
	}
	if s.URL == "" || s.APIKey == "" {
		return nil, errors.New("url and api_key (or api_key_file) are required")
	}
	if err := tlspin.CheckURL(s.URL, s.AllowHTTP); err != nil {
		return nil, err
	}
	if s.APIPath == "" {
		s.APIPath = "/proxy/network/integration/v1"
	}
	c, err := tlspin.Client(s.FP, s.Insecure, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return &Source{name: name, s: s, base: strings.TrimRight(s.URL, "/") + "/" + strings.Trim(s.APIPath, "/"), c: c}, nil
}

func (u *Source) Name() string { return u.name }

type page[T any] struct {
	Offset     int `json:"offset"`
	Limit      int `json:"limit"`
	Count      int `json:"count"`
	TotalCount int `json:"totalCount"`
	Data       []T `json:"data"`
}

type site struct {
	ID                string `json:"id"`
	InternalReference string `json:"internalReference"`
	Name              string `json:"name"`
}

type device struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Model           string   `json:"model"`
	MACAddress      string   `json:"macAddress"`
	IPAddress       string   `json:"ipAddress"`
	State           string   `json:"state"`
	FirmwareVersion string   `json:"firmwareVersion"`
	Features        []string `json:"features"`
}

type client struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	Name           string `json:"name"`
	ConnectedAt    string `json:"connectedAt"`
	IPAddress      string `json:"ipAddress"`
	MACAddress     string `json:"macAddress"`
	UplinkDeviceID string `json:"uplinkDeviceId"`
}

// Paging limits (security review 2026-11-20: a malicious controller could
// send 500 pages of 32 MiB each). A page has at most pageSize records,
// and one list at most maxItems.
const pageSize = 200
const maxPages = 500
const maxItems = 20000
const maxPageBytes = 4 << 20

func (u *Source) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", u.s.APIKey)
	req.Header.Set("Accept", "application/json")
	res, err := u.c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPageBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxPageBytes {
		return fmt.Errorf("GET %s: answer larger than %d bytes", path, maxPageBytes)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", path, res.Status)
	}
	return json.Unmarshal(body, out)
}

func all[T any](ctx context.Context, u *Source, path string) ([]T, error) {
	var out []T
	for i, off := 0, 0; i < maxPages; i++ {
		var p page[T]
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		if err := u.get(ctx, fmt.Sprintf("%s%soffset=%d&limit=%d", path, sep, off, pageSize), &p); err != nil {
			return nil, err
		}
		if len(p.Data) > pageSize {
			return nil, fmt.Errorf("%s: page has %d records, asked for %d", path, len(p.Data), pageSize)
		}
		if len(out)+len(p.Data) > maxItems {
			return nil, fmt.Errorf("%s: more than %d records", path, maxItems)
		}
		out = append(out, p.Data...)
		off += len(p.Data)
		if len(p.Data) == 0 || off >= p.TotalCount {
			return out, nil
		}
	}
	return out, fmt.Errorf("%s: more than %d pages", path, maxPages)
}

// Poll reads all selected sites and emits one observation per site.
func (u *Source) Poll(ctx context.Context, emit func(proto.Observation) error) error {
	sites, err := all[site](ctx, u, "/sites")
	if err != nil {
		return err
	}
	sites, err = selectSites(sites, u.s.Sites)
	if err != nil {
		return err
	}
	for _, st := range sites {
		devs, err := all[device](ctx, u, "/sites/"+url.PathEscape(st.ID)+"/devices")
		if err != nil {
			return err
		}
		clients, err := all[client](ctx, u, "/sites/"+url.PathEscape(st.ID)+"/clients")
		if err != nil {
			return err
		}
		gateway := ""
		for _, d := range devs {
			if isGateway(d) {
				gateway = d.ID
				break
			}
		}
		nets, rules := u.siteNetworks(ctx, st.ID, gateway, clients)
		obs := proto.Observation{ObservedAt: time.Now().UTC(), Entities: Entities(st.Name, devs, clients), Networks: nets, NetworkRules: rules}
		if err := emit(obs); err != nil {
			return err
		}
	}
	return nil
}

func selectSites(all []site, want []string) ([]site, error) {
	if len(want) == 0 {
		return all, nil
	}
	var out []site
	for _, w := range want {
		found := false
		for _, s := range all {
			if strings.EqualFold(s.Name, w) || s.ID == w || s.InternalReference == w {
				out = append(out, s)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("site %q not found", w)
		}
	}
	return out, nil
}

// Entities converts UniFi devices and clients to entities. Exported for tests.
func Entities(siteName string, devs []device, clients []client) []proto.Entity {
	var out []proto.Entity
	for _, d := range devs {
		e := proto.Entity{
			Kind: proto.KindNetworkDevice,
			Name: d.Name,
			Identifiers: []proto.Identifier{
				{Kind: "unifi.device", Value: d.ID, Strength: proto.Strong},
			},
			Attributes: map[string]string{
				"vendor":      "Ubiquiti",
				"model":       d.Model,
				"unifi.site":  siteName,
				"unifi.state": d.State,
			},
		}
		if d.MACAddress != "" {
			e.Interfaces = []proto.Interface{{MAC: d.MACAddress, IPs: nonEmpty(d.IPAddress)}}
		} else if d.IPAddress != "" {
			e.Identifiers = append(e.Identifiers, proto.Identifier{Kind: "ip", Value: d.IPAddress, Strength: proto.Weak})
		}
		if d.FirmwareVersion != "" {
			e.Attributes["firmware"] = d.FirmwareVersion
			model := strings.ToLower(strings.ReplaceAll(d.Model, " ", "-"))
			if model == "" {
				model = "unifi-device"
			}
			e.Components = []proto.Component{{
				PURL:    "pkg:generic/ubiquiti/" + url.PathEscape(model) + "@" + url.PathEscape(d.FirmwareVersion),
				Name:    "UniFi firmware " + d.Model,
				Version: d.FirmwareVersion,
			}}
		}
		out = append(out, e)
	}
	for _, c := range clients {
		e := proto.Entity{
			Kind: proto.KindUnknown,
			Name: c.Name,
			Identifiers: []proto.Identifier{
				{Kind: "unifi.client", Value: c.ID, Strength: proto.Strong},
			},
			Attributes: map[string]string{
				"unifi.site":        siteName,
				"unifi.connection":  strings.ToLower(c.Type),
				"unifi.uplink":      c.UplinkDeviceID,
				"unifi.connectedat": c.ConnectedAt,
			},
		}
		if c.MACAddress != "" {
			e.Interfaces = []proto.Interface{{MAC: c.MACAddress, IPs: nonEmpty(c.IPAddress)}}
		} else if c.IPAddress != "" {
			e.Identifiers = append(e.Identifiers, proto.Identifier{Kind: "ip", Value: c.IPAddress, Strength: proto.Weak})
		}
		out = append(out, e)
	}
	return out
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

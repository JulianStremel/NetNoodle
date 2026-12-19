package unifi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/JulianStremel/netnoodle/internal/proto"
)

// fakeController serves a minimal Integration API with paging.
func fakeController(t *testing.T, key string) *httptest.Server {
	t.Helper()
	sites := []map[string]any{{"id": "s-1", "internalReference": "default", "name": "Default"}}
	devices := []map[string]any{{
		"id": "d-1", "name": "Gateway", "model": "UDM Pro", "features": []string{"gateway", "switching"}, "macAddress": "74:ac:b9:00:00:01",
		"ipAddress": "192.168.1.1", "state": "ONLINE", "firmwareVersion": "4.0.21",
	}}
	clients := []map[string]any{{"id": "c-vpn", "type": "VPN", "name": "laptop", "ipAddress": "192.168.3.2"}}
	for i := 0; i < 250; i++ { // more than one page
		clients = append(clients, map[string]any{
			"id": fmt.Sprintf("c-%d", i), "type": "WIRED", "name": fmt.Sprintf("host%d", i),
			"macAddress": fmt.Sprintf("00:1a:2b:00:%02x:%02x", i/256, i%256), "ipAddress": fmt.Sprintf("192.168.1.%d", 10+i%240),
			"uplinkDeviceId": "d-1",
		})
	}
	pageOf := func(w http.ResponseWriter, r *http.Request, data []map[string]any) {
		off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		end := min(off+lim, len(data))
		if off > len(data) {
			off = len(data)
		}
		json.NewEncoder(w).Encode(map[string]any{"offset": off, "limit": lim, "count": end - off, "totalCount": len(data), "data": data[off:end]})
	}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-KEY") != key {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	base := "/proxy/network/integration/v1"
	mux.HandleFunc(base+"/sites", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, sites) }))
	mux.HandleFunc(base+"/sites/s-1/devices", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, devices) }))
	mux.HandleFunc(base+"/sites/s-1/clients", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, clients) }))
	// Networks: LAN and IoT (details only), zones, policies, one VPN server.
	nets := []map[string]any{
		{"id": "n-lan", "name": "Default", "enabled": true, "vlanId": 1, "management": "GATEWAY", "default": true},
		{"id": "n-iot", "name": "IoT", "enabled": true, "vlanId": 20, "management": "GATEWAY"},
	}
	details := map[string]string{
		"n-lan": `{"id":"n-lan","name":"Default","enabled":true,"vlanId":1,"management":"GATEWAY","zoneId":"z-int","isolationEnabled":false,"internetAccessEnabled":true,"ipv4Configuration":{"hostIpAddress":"192.168.1.1","prefixLength":24}}`,
		"n-iot": `{"id":"n-iot","name":"IoT","enabled":true,"vlanId":20,"management":"GATEWAY","zoneId":"z-iot","isolationEnabled":false,"internetAccessEnabled":false,"ipv4Configuration":{"hostIpAddress":"192.168.20.1","prefixLength":24}}`,
	}
	zones := []map[string]any{
		{"id": "z-int", "name": "Internal", "networkIds": []string{"n-lan"}},
		{"id": "z-iot", "name": "IoT", "networkIds": []string{"n-iot"}},
		{"id": "z-vpn", "name": "Vpn", "networkIds": []string{}},
		{"id": "z-ext", "name": "External", "networkIds": []string{}},
	}
	var policies []map[string]any
	_ = json.Unmarshal([]byte(`[
		{"id":"p1","name":"LAN to IoT","enabled":true,"index":10,"action":{"type":"ALLOW"},"source":{"zoneId":"z-int"},"destination":{"zoneId":"z-iot"}},
		{"id":"p2","name":"IoT to LAN","enabled":true,"index":20,"action":{"type":"BLOCK"},"source":{"zoneId":"z-iot"},"destination":{"zoneId":"z-int"}},
		{"id":"p3","name":"IoT return","enabled":true,"index":5,"action":{"type":"ALLOW"},"connectionStateFilter":["ESTABLISHED","RELATED"],"source":{"zoneId":"z-iot"},"destination":{"zoneId":"z-int"}},
		{"id":"p4","name":"VPN to printer","enabled":true,"index":30,"action":{"type":"ALLOW"},"source":{"zoneId":"z-vpn"},"destination":{"zoneId":"z-int","trafficFilter":{"type":"IP_ADDRESS","ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":false}}}},
		{"id":"p5","name":"VPN default","enabled":true,"index":40,"action":{"type":"BLOCK"},"source":{"zoneId":"z-vpn"},"destination":{"zoneId":"z-int"}},
		{"id":"p6","name":"Internet","enabled":true,"index":50,"action":{"type":"ALLOW"},"source":{"zoneId":"z-int"},"destination":{"zoneId":"z-ext"}},
		{"id":"p7","name":"IoT internet","enabled":true,"index":51,"action":{"type":"ALLOW"},"source":{"zoneId":"z-iot"},"destination":{"zoneId":"z-ext"}},
		{"id":"p8","name":"off","enabled":false,"index":1,"action":{"type":"BLOCK"},"source":{"zoneId":"z-int"},"destination":{"zoneId":"z-iot"}}
	]`), &policies)
	servers := []map[string]any{{"id": "v-1", "name": "WireGuard", "type": "WIREGUARD", "enabled": true}}
	mux.HandleFunc(base+"/sites/s-1/networks", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, nets) }))
	mux.HandleFunc(base+"/sites/s-1/networks/", auth(func(w http.ResponseWriter, r *http.Request) {
		d, ok := details[strings.TrimPrefix(r.URL.Path, base+"/sites/s-1/networks/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, d)
	}))
	mux.HandleFunc(base+"/sites/s-1/firewall/zones", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, zones) }))
	mux.HandleFunc(base+"/sites/s-1/firewall/policies", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, policies) }))
	mux.HandleFunc(base+"/sites/s-1/vpn/servers", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, servers) }))
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func fingerprintOf(srv *httptest.Server) string {
	return fmt.Sprintf("%x", sha256sum(srv.Certificate().Raw))
}

func TestPoll(t *testing.T) {
	srv := fakeController(t, "secret")
	settings := fmt.Sprintf(`{"url":%q,"api_key":"secret","fingerprint":%q}`, srv.URL, fingerprintOf(srv))
	src, err := New("unifi-home", json.RawMessage(settings))
	if err != nil {
		t.Fatal(err)
	}
	var got []proto.Observation
	if err := src.Poll(context.Background(), func(o proto.Observation) error { got = append(got, o); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Entities) != 252 {
		t.Fatalf("observations = %d, entities = %d", len(got), len(got[0].Entities))
	}
	gw := got[0].Entities[0]
	if gw.Kind != proto.KindNetworkDevice || gw.Attributes["firmware"] != "4.0.21" || len(gw.Components) != 1 ||
		gw.Components[0].PURL != "pkg:generic/ubiquiti/udm-pro@4.0.21" {
		t.Fatalf("gateway = %+v", gw)
	}
}

func TestPollNetworks(t *testing.T) {
	srv := fakeController(t, "secret")
	src, err := New("unifi-home", json.RawMessage(fmt.Sprintf(`{"url":%q,"api_key":"secret","fingerprint":%q}`, srv.URL, fingerprintOf(srv))))
	if err != nil {
		t.Fatal(err)
	}
	var obs proto.Observation
	if err := src.Poll(context.Background(), func(o proto.Observation) error { obs = o; return nil }); err != nil {
		t.Fatal(err)
	}
	byID := map[string]proto.Network{}
	for _, n := range obs.Networks {
		byID[n.ID] = n
		if len(n.Router) != 1 || n.Router[0].Value != "d-1" {
			t.Fatalf("%s: router = %+v", n.ID, n.Router)
		}
	}
	if n := byID["n-lan"]; len(n.CIDRs) != 1 || n.CIDRs[0] != "192.168.1.0/24" || n.VLAN != 1 || n.Zone != "Internal" || n.Purpose != proto.PurposeLAN {
		t.Fatalf("lan = %+v", n)
	}
	if n := byID["vpn:v-1"]; n.Purpose != proto.PurposeVPN || len(n.CIDRs) != 1 || n.CIDRs[0] != "192.168.3.0/24" || n.Zone != "Vpn" {
		t.Fatalf("vpn = %+v", n)
	}
	if n := byID["wan"]; n.Purpose != proto.PurposeWAN {
		t.Fatalf("wan = %+v (all %v)", n, byID)
	}
	got := map[string]string{}
	for _, r := range obs.NetworkRules {
		v := r.Action
		if r.Partial {
			v += "+partial"
		}
		got[r.From+">"+r.To] = v + " (" + r.Name + ")"
	}
	want := map[string]string{
		"n-lan>n-iot":   "allow (LAN to IoT)",          // disabled p8 ignored
		"n-iot>n-lan":   "block (IoT to LAN)",          // return-traffic rule ignored
		"vpn:v-1>n-lan": "block+partial (VPN default)", // the printer rule allows a part
		"n-lan>wan":     "allow (Internet)",
		"n-iot>wan":     "block (internet access off)",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("rules = %v", got)
	}
}

func TestBadKeyAndPin(t *testing.T) {
	srv := fakeController(t, "secret")
	ctx := context.Background()
	src, _ := New("u", json.RawMessage(fmt.Sprintf(`{"url":%q,"api_key":"wrong","fingerprint":%q}`, srv.URL, fingerprintOf(srv))))
	if err := src.Poll(ctx, func(proto.Observation) error { return nil }); err == nil {
		t.Fatal("wrong key accepted")
	}
	bad := "00" + fingerprintOf(srv)[2:]
	src, _ = New("u", json.RawMessage(fmt.Sprintf(`{"url":%q,"api_key":"secret","fingerprint":%q}`, srv.URL, bad)))
	if err := src.Poll(ctx, func(proto.Observation) error { return nil }); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func TestSelectSites(t *testing.T) {
	all := []site{{ID: "a", Name: "Default"}, {ID: "b", Name: "Office"}}
	if s, err := selectSites(all, []string{"office"}); err != nil || len(s) != 1 || s[0].ID != "b" {
		t.Fatalf("got %v %v", s, err)
	}
	if _, err := selectSites(all, []string{"nope"}); err == nil {
		t.Fatal("missing site accepted")
	}
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }

// TestOversizedPageRefused: a page with more records than asked for is
// refused (security review 2026-11-20).
func TestOversizedPageRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := strings.TrimSuffix(strings.Repeat(`{"id":"s","name":"x"},`, pageSize+1), ",")
		fmt.Fprintf(w, `{"offset":0,"limit":%d,"count":%d,"totalCount":%d,"data":[%s]}`, pageSize, pageSize+1, pageSize+1, data)
	}))
	defer srv.Close()
	src, err := New("u", json.RawMessage(fmt.Sprintf(`{"url":%q,"api_key":"secret","fingerprint":%q}`, srv.URL, fingerprintOf(srv))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all[site](context.Background(), src.(*Source), "/sites"); err == nil || !strings.Contains(err.Error(), "records") {
		t.Fatal(err)
	}
}

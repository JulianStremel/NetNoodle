package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/JulianStremel/netnoodle/internal/proto"
	"github.com/JulianStremel/netnoodle/internal/store"
)

func TestRemovePeer(t *testing.T) {
	ts, c, pw, s := newTestServerS(t)
	s.cfg.DataDir = t.TempDir()
	_, fp, err := LoadOrCreateCert(s.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s.fingerprint = fp
	remove := func(id int64, body map[string]any, out any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		return doJSON(t, c, "POST", fmt.Sprintf("%s/api/peers/%d/remove", ts.URL, id), "", string(b), out)
	}
	if got := remove(1, map[string]any{"name": "web01", "created": s.now(), "password": pw}, nil); got != 401 {
		t.Fatalf("unauthenticated removal: %d", got)
	}
	doJSON(t, c, "POST", ts.URL+"/api/login", "", fmt.Sprintf(`{"user":"admin","password":%q}`, pw), nil)

	var jt struct{ Token string }
	doJSON(t, c, "POST", ts.URL+"/api/join-tokens", "", `{"role":"agent","name":"web01"}`, &jt)
	var agent struct {
		ID    int64
		Token string
	}
	if got := doJSON(t, ts.Client(), "POST", ts.URL+"/v1/enroll", "", `{"join_token":"`+jt.Token+`"}`, &agent); got != 200 {
		t.Fatalf("enroll: %d", got)
	}
	peers, err := s.st.ListPeers(t.Context())
	if err != nil || len(peers) != 1 {
		t.Fatal(peers, err)
	}
	id, created := peers[0].ID, peers[0].Created

	if got := remove(id, map[string]any{"name": "web01", "created": created, "password": "wrong"}, nil); got != 403 {
		t.Fatalf("wrong password: %d", got)
	}
	if got := remove(id, map[string]any{"name": "other", "created": created, "password": pw}, nil); got != 404 {
		t.Fatalf("wrong name: %d", got)
	}
	if got := remove(id, map[string]any{"password": pw}, nil); got != 400 {
		t.Fatalf("missing name: %d", got)
	}
	if got := remove(id, map[string]any{"name": "web01", "password": pw}, nil); got != 400 {
		t.Fatalf("missing creation time: %d", got)
	}
	var res struct {
		Result    store.RemovePeerResult `json:"result"`
		Uninstall map[string]string      `json:"uninstall"`
	}
	if got := remove(id, map[string]any{"name": "web01", "created": created, "password": pw}, &res); got != 200 {
		t.Fatalf("remove: %d", got)
	}
	spki, err := s.installPins()
	if err != nil {
		t.Fatal(err)
	}
	if res.Result.Peer.Name != "web01" || !strings.HasSuffix(res.Uninstall["linux"], "/bin/sh -s -- --uninstall 'web01'") ||
		!strings.Contains(res.Uninstall["linux"], spki) || !strings.Contains(res.Uninstall["windows"], "'--uninstall' 'web01' }") {
		t.Fatalf("response: %+v", res)
	}
	obs := `{"version":"v1","source":"web01","entities":[{"kind":"host","identifiers":[{"kind":"agent","value":"x","strength":"strong"}]}]}`
	if got := doJSON(t, ts.Client(), "POST", ts.URL+"/v1/observations", agent.Token, obs, nil); got != 401 {
		t.Fatalf("removed peer still reports: %d", got)
	}
	if got := remove(id, map[string]any{"name": "web01", "created": created, "password": pw}, nil); got != 404 {
		t.Fatalf("second removal: %d", got)
	}
	events, err := s.st.ListEvents(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		found = found || e.Type == "peer.removed"
	}
	if !found {
		t.Fatal("no peer.removed event")
	}
}

func TestRemoveActorWithActions(t *testing.T) {
	ts, c, pw, s := newTestServerS(t)
	doJSON(t, c, "POST", ts.URL+"/api/login", "", fmt.Sprintf(`{"user":"admin","password":%q}`, pw), nil)
	ctx, now := t.Context(), s.now()
	if _, err := s.st.CreateJoinToken(ctx, HashToken("join"), store.RoleActor, "fw", 1, now.Add(3600e9)); err != nil {
		t.Fatal(err)
	}
	p, err := s.st.Enroll(ctx, HashToken("join"), "fw", HashToken("tok"), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	devices := ingestEntity(t, s, proto.Entity{Identifiers: []proto.Identifier{{Kind: "serial", Value: "d1", Strength: proto.Strong}}})
	prop, _, err := s.st.UpsertProposal(ctx, store.Proposal{DeviceID: devices, VulnID: "v", Action: "isolate", Tier: "auto", State: "auto", TTL: 60, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	o := store.Order{Order: proto.Order{Version: proto.Version, ID: "o1", Actor: "fw", Action: "isolate", Targets: prop.TargetSnapshot, TTL: 60, NotAfter: now.Add(3600e9)}, ProposalID: prop.ID, ActorPeerID: p.ID, CreatedAt: now, RevertAction: "unisolate"}
	o.Envelope.Payload, _ = json.Marshal(o.Order)
	o.Envelope.Sig = []byte("sig")
	if err = s.st.QueueOrder(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, err = s.st.SendOrders(ctx, p.ID, now, false); err != nil {
		t.Fatal(err)
	}
	body := func(keep bool) string {
		b, _ := json.Marshal(map[string]any{"name": "fw", "created": p.Created, "password": pw, "keep_actions": keep})
		return string(b)
	}
	var e struct{ Error string }
	if got := doJSON(t, c, "POST", fmt.Sprintf("%s/api/peers/%d/remove", ts.URL, p.ID), "", body(false), &e); got != 409 || !strings.Contains(e.Error, "1 actions in effect") {
		t.Fatalf("actor with action: %d %+v", got, e)
	}
	var res struct{ Result store.RemovePeerResult }
	if got := doJSON(t, c, "POST", fmt.Sprintf("%s/api/peers/%d/remove", ts.URL, p.ID), "", body(true), &res); got != 200 || !res.Result.Retained || res.Result.ActiveActions != 1 {
		t.Fatalf("keep actions: %d %+v", got, res)
	}
}

func ingestEntity(t *testing.T, s *Server, e proto.Entity) int64 {
	t.Helper()
	res, err := s.Ingest(t.Context(), proto.Observation{Version: proto.Version, Source: "scan", ObservedAt: s.now(), Entities: []proto.Entity{e}}, []byte("{}"))
	if err != nil || len(res.Devices) != 1 {
		t.Fatal(res, err)
	}
	return res.Devices[0]
}

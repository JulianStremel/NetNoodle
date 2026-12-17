package storetest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/JulianStremel/netnoodle/internal/proto"
	"github.com/JulianStremel/netnoodle/internal/store"
)

func enrollAs(t *testing.T, st store.Store, role, name, token string, now time.Time) store.Peer {
	t.Helper()
	ctx := context.Background()
	_, err := st.CreateJoinToken(ctx, []byte("join-"+token), role, name, 1, now.Add(time.Hour))
	must(t, err)
	p, err := st.Enroll(ctx, []byte("join-"+token), name, []byte(token), now, nil)
	must(t, err)
	return p
}

func peerListed(t *testing.T, st store.Store, id int64) bool {
	t.Helper()
	ps, err := st.ListPeers(context.Background())
	must(t, err)
	for _, p := range ps {
		if p.ID == id {
			return true
		}
	}
	return false
}

func testRemovePeerAgent(t *testing.T, open func(*testing.T) store.Store) {
	st, ctx, now := open(t), context.Background(), time.Now().UTC()
	p := enrollAs(t, st, store.RoleAgent, "web01", "web01-token", now)
	// A spare join token for the same name must not bring the peer back.
	_, err := st.CreateJoinToken(ctx, []byte("spare"), store.RoleAgent, "web01", 1, now.Add(time.Hour))
	must(t, err)
	only := ingest(t, st, "web01", now, false, proto.Entity{Identifiers: []proto.Identifier{strong("serial", "only-agent")}}).Devices[0]
	shared := ingest(t, st, "web01", now, false, proto.Entity{Identifiers: []proto.Identifier{strong("serial", "shared")}}).Devices[0]
	ingest(t, st, "scan", now, false, proto.Entity{Identifiers: []proto.Identifier{strong("serial", "shared")}})

	res, err := st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "web01", ForgetDevices: true}, now)
	must(t, err)
	if res.Retained || res.Peer.Name != "web01" || res.DevicesRemoved != 1 || res.DevicesKept != 0 {
		t.Fatalf("result: %+v", res)
	}
	if _, err := st.PeerByToken(ctx, []byte("web01-token")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("token survived removal: %v", err)
	}
	if peerListed(t, st, p.ID) {
		t.Fatal("removed peer listed")
	}
	if _, err := st.Enroll(ctx, []byte("spare"), "web01", []byte("spare-peer"), now, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("spare join token still valid: %v", err)
	}
	if _, err := st.GetDevice(ctx, only); err == nil {
		t.Fatal("device reported only by the removed peer survived")
	}
	if _, err := st.GetDevice(ctx, shared); err != nil {
		t.Fatalf("shared device removed: %v", err)
	}
	// The name is free again.
	again := enrollAs(t, st, store.RoleAgent, "web01", "web01-again", now)
	if again.Name != "web01" {
		t.Fatal(again)
	}
	if _, err := st.RemovePeer(ctx, again.ID, store.RemovePeerOptions{Name: "other"}, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removal with a wrong name: %v", err)
	}
	if !peerListed(t, st, again.ID) {
		t.Fatal("removal with a wrong name changed the peer")
	}
}

func testRemovePeerKeepsDevicesByDefault(t *testing.T, open func(*testing.T) store.Store) {
	st, ctx, now := open(t), context.Background(), time.Now().UTC()
	p := enrollAs(t, st, store.RoleSource, "scan2", "scan2-token", now)
	id := ingest(t, st, "scan2", now, false, proto.Entity{Identifiers: []proto.Identifier{strong("serial", "kept")}}).Devices[0]
	res, err := st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "scan2"}, now)
	must(t, err)
	if res.DevicesRemoved != 0 {
		t.Fatal(res)
	}
	if _, err := st.GetDevice(ctx, id); err != nil {
		t.Fatalf("device removed without ForgetDevices: %v", err)
	}
}

func testRemovePeerActor(t *testing.T, open func(*testing.T) store.Store) {
	st, ctx, now := open(t), context.Background(), time.Now().UTC()
	p := actor(t, st, "fw", now)
	done := newOrder(t, st, now, "done", p)
	must(t, st.QueueOrder(ctx, done))
	_, err := st.SendOrders(ctx, p.ID, now, false)
	must(t, err)
	must(t, st.FinishOrder(ctx, p.ID, proto.OrderResult{OrderID: done.ID, Status: proto.OrderDone, At: now}, now))
	queued := newOrder(t, st, now, "queued", p)
	must(t, st.QueueOrder(ctx, queued))

	res, err := st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "fw"}, now)
	if !errors.Is(err, store.ErrActiveActions) || res.ActiveActions != 1 {
		t.Fatalf("removal with an action in effect: %+v, %v", res, err)
	}
	if !peerListed(t, st, p.ID) {
		t.Fatal("refused removal changed the peer")
	}

	res, err = st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "fw", KeepActions: true}, now)
	must(t, err)
	if !res.Retained || res.ActiveActions != 1 || res.CancelledOrders != 1 {
		t.Fatalf("result: %+v", res)
	}
	if peerListed(t, st, p.ID) {
		t.Fatal("removed actor listed")
	}
	if _, err := st.PeerByToken(ctx, []byte("token-fw")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("token survived removal: %v", err)
	}
	if err := st.SetPeerDisabled(ctx, p.ID, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed actor enabled again: %v", err)
	}
	got, err := st.GetOrder(ctx, queued.ID)
	must(t, err)
	if got.State != "cancelled" {
		t.Fatal(got)
	}
	proposal, err := st.GetProposal(ctx, queued.ProposalID)
	must(t, err)
	if proposal.State != "pending" {
		t.Fatal(proposal)
	}
	kept, err := st.GetOrder(ctx, done.ID)
	must(t, err)
	if !kept.RevertDueAt.IsZero() {
		t.Fatalf("revert still scheduled for a removed actor: %+v", kept)
	}
	actors, err := st.ListActors(ctx)
	must(t, err)
	for _, a := range actors {
		if a.Peer.ID == p.ID {
			t.Fatal("removed actor offered for orders")
		}
	}
	again := enrollAs(t, st, store.RoleActor, "fw", "fw-again", now)
	if again.ID == p.ID || again.Name != "fw" {
		t.Fatal(again)
	}
	if _, err := st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "fw", KeepActions: true}, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second removal: %v", err)
	}
	// Devices that orders refer to stay, also with ForgetDevices.
	scan := enrollAs(t, st, store.RoleSource, "scan", "scan-token", now)
	res, err = st.RemovePeer(ctx, scan.ID, store.RemovePeerOptions{Name: "scan", ForgetDevices: true}, now)
	must(t, err)
	if res.DevicesKept != 2 || res.DevicesRemoved != 0 {
		t.Fatalf("devices with orders: %+v", res)
	}
}

func testRemovePeerOpenInstallation(t *testing.T, open func(*testing.T) store.Store) {
	st, ctx, now := open(t), context.Background(), time.Now().UTC()
	o := store.OnboardSession{ID: "remove-open-installation", SecretHash: make([]byte, 32), Kind: "agent", Name: "half", Platform: "linux", Expires: now.Add(time.Hour)}
	must(t, st.CreateOnboard(ctx, o, []byte("half-join"), store.RoleAgent, now))
	p, err := st.Enroll(ctx, []byte("half-join"), "half", []byte("half-token"), now, nil)
	must(t, err)
	if !p.Provisional {
		t.Fatal(p)
	}
	_, err = st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "half"}, now)
	must(t, err)
	got, err := st.GetOnboard(ctx, o.ID)
	must(t, err)
	if got.State != "aborted" || !strings.Contains(got.Error, "removed") {
		t.Fatal(got)
	}
}

func testRemovePeerPull(t *testing.T, open func(*testing.T) store.Store) {
	st, ctx, now := open(t), context.Background(), time.Now().UTC()
	p, err := st.CreatePullPeer(ctx, store.PullPeer{Peer: store.Peer{Name: "dmz", Role: store.RoleAgent}, Transport: "https", Address: "10.0.0.1:7444", Interval: time.Hour, NextPull: now}, []byte("dmz-token"), now)
	must(t, err)
	_, err = st.RemovePeer(ctx, p.ID, store.RemovePeerOptions{Name: "dmz"}, now)
	must(t, err)
	if _, err := st.GetPullPeer(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pull peer survived: %v", err)
	}
	due, err := st.DuePullPeers(ctx, now.Add(time.Hour))
	must(t, err)
	if len(due) != 0 {
		t.Fatal(due)
	}
}

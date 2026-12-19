package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/JulianStremel/netnoodle/internal/store"
	"github.com/JulianStremel/netnoodle/internal/version"
)

type agentUpdateFixture struct {
	url    string
	c      *http.Client // logged-in admin
	anon   *http.Client
	pw     string
	s      *Server
	asset  string
	archiv []byte
}

func setupAgentUpdate(t *testing.T) agentUpdateFixture {
	t.Helper()
	ts, c, pw, s := newTestServerS(t)
	old := version.Version
	version.Version = "v1.3.0"
	t.Cleanup(func() { version.Version = old })
	s.cfg.DataDir = t.TempDir()
	_, fp, err := LoadOrCreateCert(s.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s.fingerprint = fp
	archive := []byte("signed agent archive")
	sum := sha256.Sum256(archive)
	asset := "nn-agent_v1.3.0_linux_x86_64.tar.gz"
	sums := fmt.Sprintf("%x  %s\n%s  other.zip\n%s  nn-agent_v1.3.0_windows_amd64.zip\n", sum, asset, strings.Repeat("e", 64), strings.Repeat("d", 64))
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.3.0/SHA256SUMS":
			io.WriteString(w, sums)
		case "/v1.3.0/SHA256SUMS.ed25519":
			io.WriteString(w, "c2ln")
		case "/v1.3.0/" + asset:
			w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fixture.Close)
	s.SetInstallReleaseSource(fixture.URL, fixture.Client())
	post(t, c, ts.URL+"/api/login", "application/json", `{"user":"admin","password":"`+pw+`"}`)
	anon := ts.Client()
	return agentUpdateFixture{url: ts.URL, c: c, anon: anon, pw: pw, s: s, asset: asset, archiv: archive}
}

func (f agentUpdateFixture) check(t *testing.T, token, query string) agentUpdateAnswer {
	t.Helper()
	var a agentUpdateAnswer
	if code := doJSON(t, f.anon, "GET", f.url+"/v1/agent/update?"+query, token, "", &a); code != 200 {
		t.Fatalf("check %s: %d", query, code)
	}
	return a
}

func peerID(t *testing.T, s *Server, name string) int64 {
	t.Helper()
	ps, err := s.st.ListPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.Name == name {
			return p.ID
		}
	}
	t.Fatalf("no peer %s", name)
	return 0
}

func TestAgentUpdateOfferIsSignedAndManualByDefault(t *testing.T) {
	f := setupAgentUpdate(t)
	tok := enrollPeer(t, f.c, f.anon, f.url, "agent", "pc1")
	q := "platform=linux-x86_64&current=v1.2.0"
	a := f.check(t, tok, q)
	if a.Offer != nil || !strings.Contains(a.Reason, "manual") || a.Target != "v1.3.0" {
		t.Fatalf("default mode must not offer: %+v", a)
	}
	a = f.check(t, tok, q+"&manual=1")
	o := a.Offer
	if o == nil || o.Asset != f.asset || o.Version != "v1.3.0" {
		t.Fatalf("manual request: %+v", a)
	}
	sum := sha256.Sum256(f.archiv)
	if o.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("hash")
	}
	exp, err := time.Parse(time.RFC3339, o.Expires)
	if err != nil || o.Statement != offerStatement("pc1", "v1.3.0", f.asset, o.SHA256, exp) {
		t.Fatalf("statement %q", o.Statement)
	}
	der, _ := base64.StdEncoding.DecodeString(o.Certificate)
	if Fingerprint(der) != f.s.fingerprint {
		t.Fatal("certificate is not the pinned one")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(o.Signature)
	digest := sha256.Sum256([]byte(o.Statement))
	if !ecdsa.VerifyASN1(cert.PublicKey.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("offer signature")
	}
	// Up to date, development builds and bad queries.
	if a := f.check(t, tok, "platform=linux-x86_64&current=v1.3.0"); a.Offer != nil {
		t.Fatal("offer to an up-to-date agent")
	}
	if a := f.check(t, tok, "platform=linux-x86_64&manual=1"); a.Offer != nil {
		t.Fatal("offer to a development build")
	}
	for _, bad := range []string{"platform=linux-evil", "platform=linux-x86_64&current=1.2.0%0a"} {
		if code := doJSON(t, f.anon, "GET", f.url+"/v1/agent/update?"+bad, tok, "", nil); code != 400 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	// Only agents.
	src := enrollPeer(t, f.c, f.anon, f.url, "source", "scan1")
	if code := doJSON(t, f.anon, "GET", f.url+"/v1/agent/update?"+q, src, "", nil); code != 403 {
		t.Fatalf("source peer: %d", code)
	}
	// Mode off refuses even a manual request.
	if code := doJSON(t, f.c, "PUT", f.url+"/api/agent-updates", "", `{"mode":"off"}`, nil); code != 200 {
		t.Fatal(code)
	}
	if a := f.check(t, tok, q+"&manual=1"); a.Offer != nil {
		t.Fatal("offer while off")
	}
}

func TestAgentUpdateFilesComeFromTheCache(t *testing.T) {
	f := setupAgentUpdate(t)
	tok := enrollPeer(t, f.c, f.anon, f.url, "agent", "pc1")
	get := func(name string) (int, string) {
		req, _ := http.NewRequest("GET", f.url+"/v1/agent/update/files/"+name, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := f.anon.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, body := get(f.asset); code != 200 || body != string(f.archiv) {
		t.Fatalf("asset: %d %q", code, body)
	}
	if code, body := get("SHA256SUMS.ed25519"); code != 200 || body != "c2ln" {
		t.Fatalf("signature: %d %q", code, body)
	}
	for _, bad := range []string{"other.zip", "nn-agent_v1.2.0_linux_x86_64.tar.gz", "nn-agent_v1.3.0_linux_x86_64.exe", "..%2fkey.pem"} {
		if code, _ := get(bad); code != 404 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	if code := doJSON(t, f.anon, "GET", f.url+"/v1/agent/update/files/SHA256SUMS", "", "", nil); code != 401 {
		t.Fatalf("anonymous download: %d", code)
	}
}

func TestAgentUpdateCanaryRolloutPauseAndHealth(t *testing.T) {
	f := setupAgentUpdate(t)
	ctx := context.Background()
	pc1 := enrollPeer(t, f.c, f.anon, f.url, "agent", "pc1")
	canary := enrollPeer(t, f.c, f.anon, f.url, "agent", "canary1")
	cid := peerID(t, f.s, "canary1")
	q := "platform=linux-x86_64&current=v1.2.0"
	if code := doJSON(t, f.c, "POST", fmt.Sprintf("%s/api/agent-updates/peers/%d", f.url, cid), "", `{"canary":true}`, nil); code != 200 {
		t.Fatal(code)
	}
	// Automatic rollout needs the password.
	if code := doJSON(t, f.c, "PUT", f.url+"/api/agent-updates", "", `{"mode":"auto","password":"wrong"}`, nil); code != 403 {
		t.Fatal(code)
	}
	if code := doJSON(t, f.c, "PUT", f.url+"/api/agent-updates", "", `{"mode":"auto","password":"`+f.pw+`"}`, nil); code != 200 {
		t.Fatal(code)
	}
	if a := f.check(t, pc1, q); a.Offer != nil || !strings.Contains(a.Reason, "canary") {
		t.Fatalf("non-canary before canary: %+v", a)
	}
	if a := f.check(t, canary, q); a.Offer == nil {
		t.Fatalf("canary: %+v", a)
	}
	// The canary rolls back: the rollout stops.
	if code := doJSON(t, f.anon, "POST", f.url+"/v1/agent/update/status", canary, `{"state":"rolled-back","from":"v1.2.0","to":"v1.3.0","reason":"no report\nwithin 10 minutes"}`, nil); code != 200 {
		t.Fatal(code)
	}
	if a := f.check(t, pc1, q); a.Offer != nil || !strings.Contains(a.Reason, "paused") {
		t.Fatalf("after rollback: %+v", a)
	}
	if a := f.check(t, canary, q); a.Offer != nil {
		t.Fatal("rolled-back peer gets the same update again")
	}
	var view struct {
		Paused string
		Peers  []agentUpdatePeerView
	}
	doJSON(t, f.c, "GET", f.url+"/api/agent-updates", "", "", &view)
	if !strings.Contains(view.Paused, "canary1") || len(view.Peers) != 2 {
		t.Fatalf("view: %+v", view)
	}
	for _, p := range view.Peers {
		if p.Name == "canary1" && (p.Status == nil || p.Status.Reason != "no report within 10 minutes" || !p.Canary) {
			t.Fatalf("canary view: %+v", p)
		}
	}
	// Resume; the canary installs, reports and becomes healthy.
	if code := doJSON(t, f.c, "PUT", f.url+"/api/agent-updates", "", `{"resume":true,"password":"`+f.pw+`"}`, nil); code != 200 {
		t.Fatal(code)
	}
	if a := f.check(t, canary, q); a.Offer == nil {
		t.Fatal("canary after resume")
	}
	if code := doJSON(t, f.anon, "POST", f.url+"/v1/agent/update/status", canary, `{"state":"swapped","from":"v1.2.0","to":"v1.3.0"}`, nil); code != 200 {
		t.Fatal(code)
	}
	// The peer cannot claim healthy itself.
	if code := doJSON(t, f.anon, "POST", f.url+"/v1/agent/update/status", canary, `{"state":"healthy","to":"v1.3.0"}`, nil); code != 400 {
		t.Fatal(code)
	}
	if a := f.check(t, pc1, q); a.Offer != nil {
		t.Fatal("non-canary while the canary is unconfirmed")
	}
	f.s.agentReported(ctx, store.Peer{ID: cid, Name: "canary1"}, "v1.2.0")
	if a := f.check(t, canary, "platform=linux-x86_64&current=v1.3.0"); a.Status == nil || a.Status.State != "swapped" {
		t.Fatalf("old version report must not confirm: %+v", a.Status)
	}
	f.s.agentReported(ctx, store.Peer{ID: cid, Name: "canary1"}, "v1.3.0")
	if a := f.check(t, canary, "platform=linux-x86_64&current=v1.3.0"); a.Status == nil || a.Status.State != "healthy" {
		t.Fatalf("health: %+v", a.Status)
	}
	if a := f.check(t, pc1, q); a.Offer == nil {
		t.Fatal("non-canary after a healthy canary")
	}
}

func TestAgentUpdateNowFromTheUI(t *testing.T) {
	f := setupAgentUpdate(t)
	tok := enrollPeer(t, f.c, f.anon, f.url, "agent", "pc1")
	id := peerID(t, f.s, "pc1")
	u := fmt.Sprintf("%s/api/agent-updates/peers/%d", f.url, id)
	if code := doJSON(t, f.c, "POST", u, "", `{"update":true,"password":"wrong"}`, nil); code != 403 {
		t.Fatal(code)
	}
	if code := doJSON(t, f.c, "POST", u, "", `{"update":true,"password":"`+f.pw+`"}`, nil); code != 200 {
		t.Fatal(code)
	}
	q := "platform=windows-x86_64&current=v1.2.0"
	a := f.check(t, tok, q)
	if a.Offer == nil || a.Offer.Asset != "nn-agent_v1.3.0_windows_amd64.zip" {
		t.Fatalf("requested update: %+v", a)
	}
	// Done once the agent runs the target version.
	f.check(t, tok, "platform=windows-x86_64&current=v1.3.0")
	if a := f.check(t, tok, q); a.Offer != nil {
		t.Fatal("request kept after the update")
	}
	if code := doJSON(t, f.c, "POST", fmt.Sprintf("%s/api/agent-updates/peers/%d", f.url, 9999), "", `{"canary":true}`, nil); code != 404 {
		t.Fatal(code)
	}
}

func TestCleanReason(t *testing.T) {
	if got := cleanReason("a\x00b\nc"); got != "a b c" {
		t.Fatal(got)
	}
	if got := cleanReason(strings.Repeat("ä", 150)); len(got) > 200 || !strings.HasPrefix(got, "ää") {
		t.Fatal(len(got))
	}
}

// Review fixes: a canary that already runs the target does not block the
// rollout; repeated reports never undo healthy; Update now keeps a running
// update.
func TestAgentUpdateReviewFixes(t *testing.T) {
	f := setupAgentUpdate(t)
	ctx := context.Background()
	pc1 := enrollPeer(t, f.c, f.anon, f.url, "agent", "pc1")
	enrollPeer(t, f.c, f.anon, f.url, "agent", "fresh")
	fresh := peerID(t, f.s, "fresh")
	if e := f.s.st.SetPeerVersion(ctx, fresh, "v1.3.0"); e != nil {
		t.Fatal(e)
	}
	doJSON(t, f.c, "POST", fmt.Sprintf("%s/api/agent-updates/peers/%d", f.url, fresh), "", `{"canary":true}`, nil)
	doJSON(t, f.c, "PUT", f.url+"/api/agent-updates", "", `{"mode":"auto","password":"`+f.pw+`"}`, nil)
	q := "platform=linux-x86_64&current=v1.2.0"
	if a := f.check(t, pc1, q); a.Offer == nil {
		t.Fatalf("canary on the target blocks: %+v", a)
	}
	status := func(state string) {
		if code := doJSON(t, f.anon, "POST", f.url+"/v1/agent/update/status", pc1, `{"state":"`+state+`","from":"v1.2.0","to":"v1.3.0"}`, nil); code != 200 {
			t.Fatal(code)
		}
	}
	status("swapped")
	id := peerID(t, f.s, "pc1")
	if code := doJSON(t, f.c, "POST", fmt.Sprintf("%s/api/agent-updates/peers/%d", f.url, id), "", `{"update":true,"password":"`+f.pw+`"}`, nil); code != 200 {
		t.Fatal(code)
	}
	if a := f.check(t, pc1, "platform=linux-x86_64&current=v1.3.0"); a.Status == nil || a.Status.State != "swapped" {
		t.Fatalf("Update now dropped a running update: %+v", a.Status)
	}
	f.s.agentReported(ctx, store.Peer{ID: id, Name: "pc1"}, "v1.3.0")
	status("swapped")
	if a := f.check(t, pc1, "platform=linux-x86_64&current=v1.3.0"); a.Status == nil || a.Status.State != "healthy" {
		t.Fatalf("repeated swapped undid healthy: %+v", a.Status)
	}
}

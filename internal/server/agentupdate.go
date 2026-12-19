package server

// Agent self-update, server side (docs/design/lifecycle.md section 4).
//
// The server decides WHEN an agent updates and to WHICH version (always the
// server's own release). It never decides WHAT code runs: the agent's root
// updater installs only an archive whose hash is in a SHA256SUMS file that
// carries the offline release signature (Ed25519, key built into the agent),
// and whose offer statement is signed with this server's TLS key (pinned by
// the agent). A compromised server can therefore at most re-offer a signed
// release; it cannot hand out its own code.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/JulianStremel/netnoodle/internal/store"
	"github.com/JulianStremel/netnoodle/internal/updater"
	"github.com/JulianStremel/netnoodle/internal/version"
)

const (
	agentUpdateKey = "agent_update"
	// Largest release file the server caches and serves to agents.
	maxAgentAsset = 128 << 20
	// The offline release signature of SHA256SUMS (raw Ed25519, base64).
	releaseSigName = "SHA256SUMS.ed25519"
	// An offer is valid this long; the agent refuses an expired statement.
	offerLifetime = 30 * time.Minute
	// Peer entries kept in the rollout state.
	maxAgentEntries = 4096
)

// Agent update modes.
const (
	agentUpdateOff    = "off"    // never offer
	agentUpdateManual = "manual" // only when asked: from the device or "Update now" here
	agentUpdateAuto   = "auto"   // canary peers first, then all
)

// Peer update states. The peer reports all but healthy; the server sets
// healthy when the peer's next report carries the new version.
var agentStates = []string{"checking", "downloading", "failed", "swapped", "healthy", "rolled-back"}

type agentPeerUpdate struct {
	State  string    `json:"state"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

type agentUpdateState struct {
	Mode      string                     `json:"mode"`
	Paused    string                     `json:"paused,omitempty"`
	Canary    []int64                    `json:"canary"`
	Requested []int64                    `json:"requested"`
	Peers     map[string]agentPeerUpdate `json:"peers"`
}

type agentReleaseCache struct {
	// One download at a time; other requests wait for it and then use the
	// cached file (a cold cache must not look like a failed update).
	mu sync.Mutex
}

func (s *Server) loadAgentUpdate(ctx context.Context) (agentUpdateState, error) {
	st := agentUpdateState{Mode: agentUpdateManual, Peers: map[string]agentPeerUpdate{}}
	v, e := s.st.GetSetting(ctx, agentUpdateKey)
	if errors.Is(e, store.ErrNotFound) {
		return st, nil
	}
	if e != nil {
		return st, e
	}
	if e = json.Unmarshal([]byte(v), &st); e != nil {
		return st, e
	}
	if st.Peers == nil {
		st.Peers = map[string]agentPeerUpdate{}
	}
	if st.Mode != agentUpdateOff && st.Mode != agentUpdateManual && st.Mode != agentUpdateAuto {
		st.Mode = agentUpdateManual
	}
	return st, nil
}

func (s *Server) saveAgentUpdate(ctx context.Context, st agentUpdateState) error {
	if len(st.Peers) > maxAgentEntries {
		// Drop the oldest entries; they are history only.
		keys := make([]string, 0, len(st.Peers))
		for k := range st.Peers {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return st.Peers[keys[i]].At.Before(st.Peers[keys[j]].At) })
		for _, k := range keys[:len(keys)-maxAgentEntries] {
			delete(st.Peers, k)
		}
	}
	b, e := json.Marshal(st)
	if e != nil {
		return e
	}
	return s.st.SetSetting(ctx, agentUpdateKey, string(b))
}

// agentPlatform maps the agent's platform string to the release asset.
var agentPlatformRE = regexp.MustCompile(`^(linux-(x86_64|aarch64|armv7)|windows-(x86_64|arm64))$`)

// agentTarget is the release every agent should run: the server's own.
func agentTarget() (string, bool) {
	return version.Version, releaseTag.MatchString(version.Version)
}

type agentOffer struct {
	Version     string `json:"version"`
	Asset       string `json:"asset"`
	SHA256      string `json:"sha256"`
	Expires     string `json:"expires"`
	Statement   string `json:"statement"`
	Signature   string `json:"signature"`
	Certificate string `json:"certificate"`
}

type agentUpdateAnswer struct {
	Target string           `json:"target,omitempty"`
	Status *agentPeerUpdate `json:"status,omitempty"`
	Offer  *agentOffer      `json:"offer,omitempty"`
	// Why there is no offer (shown on the device, never secret).
	Reason string `json:"reason,omitempty"`
}

// offerStatement is the exact text the server signs and the agent rebuilds.
// Every field is validated and has no line breaks.
func offerStatement(peer, tag, asset, sum string, expires time.Time) string {
	return "nn-agent-update-v1\npeer=" + peer + "\nversion=" + tag + "\nasset=" + asset + "\nsha256=" + sum + "\nexpires=" + expires.UTC().Format(time.RFC3339) + "\n"
}

// signingKey loads the server's TLS key; the agent pins its certificate.
func (s *Server) signingKey() (*ecdsa.PrivateKey, []byte, error) {
	pair, e := tls.LoadX509KeyPair(filepath.Join(s.cfg.DataDir, "tls", "cert.pem"), filepath.Join(s.cfg.DataDir, "tls", "key.pem"))
	if e != nil || len(pair.Certificate) == 0 {
		return nil, nil, fmt.Errorf("server certificate unavailable")
	}
	if Fingerprint(pair.Certificate[0]) != s.fingerprint {
		return nil, nil, fmt.Errorf("certificate changed")
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("server key is not ECDSA")
	}
	return key, pair.Certificate[0], nil
}

// mayOffer applies the rollout rules. manual is true when someone on the
// device asked (tray, CLI).
func (s *Server) mayOffer(ctx context.Context, st agentUpdateState, p store.Peer, target string, manual bool) (bool, string) {
	if st.Mode == agentUpdateOff {
		return false, "agent updates are off on the server"
	}
	if slices.Contains(st.Requested, p.ID) || manual {
		return true, ""
	}
	if st.Mode != agentUpdateAuto {
		return false, "updates are installed on request (mode manual)"
	}
	if st.Paused != "" {
		return false, "rollout paused: " + st.Paused
	}
	if e, ok := st.Peers[strconv.FormatInt(p.ID, 10)]; ok && e.To == target && (e.State == "rolled-back" || e.State == "failed") {
		return false, "this update failed here before; retry with Update now"
	}
	if slices.Contains(st.Canary, p.ID) {
		return true, ""
	}
	peers, e := s.st.ListPeers(ctx)
	if e != nil {
		return false, "try again"
	}
	for _, c := range peers {
		if !slices.Contains(st.Canary, c.ID) || c.Disabled || c.Role != store.RoleAgent {
			continue
		}
		// A canary that already runs the target (for example installed
		// fresh) counts like one that updated and reported.
		if e := st.Peers[strconv.FormatInt(c.ID, 10)]; c.Version != target && (e.To != target || e.State != "healthy") {
			return false, "waiting for the canary peers"
		}
	}
	return true, ""
}

// handleAgentUpdate answers the agent's root updater: its status on the
// server (for the health check) and, if the rollout allows, a signed offer.
func (s *Server) handleAgentUpdate(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if !s.peerRate.allow("upd-"+strconv.FormatInt(p.ID, 10), s.now()) {
		writeErr(w, http.StatusTooManyRequests, "too many update checks")
		return
	}
	q := r.URL.Query()
	platform, current, manual := q.Get("platform"), q.Get("current"), q.Get("manual") == "1"
	if len(r.URL.RawQuery) > 256 || !agentPlatformRE.MatchString(platform) || (current != "" && !releaseTag.MatchString(current)) {
		writeErr(w, 400, "invalid update query")
		return
	}
	s.agentUpdMu.Lock()
	defer s.agentUpdMu.Unlock()
	st, e := s.loadAgentUpdate(r.Context())
	if e != nil {
		writeErr(w, 503, "try again")
		return
	}
	ans := agentUpdateAnswer{}
	if e, ok := st.Peers[strconv.FormatInt(p.ID, 10)]; ok {
		ans.Status = &e
	}
	target, ok := agentTarget()
	if !ok {
		ans.Reason = "the server is not a release build"
		writeJSON(w, 200, ans)
		return
	}
	ans.Target = target
	if !updater.Newer(target, current) {
		ans.Reason = "up to date"
		if current == target {
			// A device that asked for an update and has it is done.
			st.Requested = slices.DeleteFunc(st.Requested, func(id int64) bool { return id == p.ID })
			_ = s.saveAgentUpdate(r.Context(), st)
		}
		writeJSON(w, 200, ans)
		return
	}
	if allowed, why := s.mayOffer(r.Context(), st, p, target, manual); !allowed {
		ans.Reason = why
		writeJSON(w, 200, ans)
		return
	}
	asset, _, e := releaseAsset(target, platform, "agent")
	if e != nil {
		writeErr(w, 400, "unsupported platform")
		return
	}
	hashes, _, e := s.releaseHashes(r.Context(), target)
	if e != nil || hashes[asset] == "" {
		ans.Reason = "release checksums unavailable on the server"
		writeJSON(w, 200, ans)
		return
	}
	key, cert, e := s.signingKey()
	if e != nil {
		writeErr(w, 503, "signing key unavailable")
		return
	}
	expires := s.now().Add(offerLifetime).UTC().Truncate(time.Second)
	text := offerStatement(p.Name, target, asset, hashes[asset], expires)
	digest := sha256.Sum256([]byte(text))
	sig, e := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if e != nil {
		writeErr(w, 503, "signing failed")
		return
	}
	ans.Offer = &agentOffer{Version: target, Asset: asset, SHA256: hashes[asset], Expires: expires.Format(time.RFC3339), Statement: text, Signature: base64.StdEncoding.EncodeToString(sig), Certificate: base64.StdEncoding.EncodeToString(cert)}
	writeJSON(w, 200, ans)
}

// handleAgentUpdateFile serves the release files of the server's target
// version from a local cache, so agents need no Internet access. The agent
// verifies every byte; the cache only avoids repeated downloads.
func (s *Server) handleAgentUpdateFile(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if !s.peerRate.allow("updf-"+strconv.FormatInt(p.ID, 10), s.now()) {
		writeErr(w, http.StatusTooManyRequests, "too many downloads")
		return
	}
	target, ok := agentTarget()
	name := r.PathValue("name")
	if !ok {
		writeErr(w, 404, "no release")
		return
	}
	if name != "SHA256SUMS" && name != releaseSigName {
		if !strings.HasPrefix(name, "nn-agent_"+target+"_") || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".zip")) || strings.ContainsAny(name, "/\\") {
			writeErr(w, 404, "no such file")
			return
		}
	}
	path, e := s.cachedReleaseFile(r.Context(), target, name)
	if e != nil {
		s.log.Warn("agent update file", "file", name, "err", e)
		writeErr(w, 503, "release file unavailable")
		return
	}
	f, e := os.Open(path)
	if e != nil {
		writeErr(w, 503, "release file unavailable")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, time.Time{}, f)
}

func (s *Server) cachedReleaseFile(ctx context.Context, tag, name string) (string, error) {
	dir := filepath.Join(s.cfg.DataDir, "agent-releases", tag)
	path := filepath.Join(dir, name)
	if fi, e := os.Lstat(path); e == nil && fi.Mode().IsRegular() {
		return path, nil
	}
	hashes, base, e := s.releaseHashes(ctx, tag)
	if e != nil {
		return "", e
	}
	want := ""
	if name != "SHA256SUMS" && name != releaseSigName {
		if want = hashes[name]; want == "" {
			return "", fmt.Errorf("not in SHA256SUMS")
		}
	}
	s.agentFiles.mu.Lock()
	defer s.agentFiles.mu.Unlock()
	if fi, e := os.Lstat(path); e == nil && fi.Mode().IsRegular() {
		return path, nil
	}
	if e = os.MkdirAll(dir, 0o700); e != nil {
		return "", e
	}
	s.onboard.mu.Lock()
	client := *s.onboard.client
	s.onboard.mu.Unlock()
	// The onboarding client allows 20 seconds; an archive can take longer.
	client.Timeout = 5 * time.Minute
	req, e := http.NewRequestWithContext(ctx, "GET", base+name, nil)
	if e != nil {
		return "", e
	}
	res, e := client.Do(req)
	if e != nil {
		return "", e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", fmt.Errorf("release answered %d", res.StatusCode)
	}
	tmp, e := os.CreateTemp(dir, ".dl-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(res.Body, maxAgentAsset+1))
	if e == nil {
		e = tmp.Sync()
	}
	if ce := tmp.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return "", e
	}
	if n > maxAgentAsset || (name == releaseSigName && n > 1024) || (name == "SHA256SUMS" && n > 1<<20) {
		return "", fmt.Errorf("release file too large")
	}
	if want != "" && hex.EncodeToString(h.Sum(nil)) != want {
		return "", fmt.Errorf("checksum mismatch")
	}
	if e = os.Rename(tmp.Name(), path); e != nil {
		return "", e
	}
	return path, nil
}

// handleAgentUpdateStatus records what the agent's root updater did.
func (s *Server) handleAgentUpdateStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if !s.peerRate.allow("upds-"+strconv.FormatInt(p.ID, 10), s.now()) {
		writeErr(w, http.StatusTooManyRequests, "too many status reports")
		return
	}
	var req struct {
		State  string `json:"state"`
		From   string `json:"from"`
		To     string `json:"to"`
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if readJSON(r, &req) != nil || !slices.Contains(agentStates, req.State) || req.State == "healthy" ||
		(req.From != "" && !releaseTag.MatchString(req.From)) || (req.To != "" && !releaseTag.MatchString(req.To)) {
		writeErr(w, 400, "invalid status")
		return
	}
	req.Reason = cleanReason(req.Reason)
	s.agentUpdMu.Lock()
	defer s.agentUpdMu.Unlock()
	st, e := s.loadAgentUpdate(r.Context())
	if e != nil {
		writeErr(w, 503, "try again")
		return
	}
	key := strconv.FormatInt(p.ID, 10)
	if old, ok := st.Peers[key]; ok && old.To == req.To && (req.State == "swapped" || req.State == "downloading") && (old.State == "healthy" || old.State == req.State) {
		// A repeated report (the updater re-sends "swapped" while it
		// waits) changes nothing, and never undoes "healthy".
		writeJSON(w, 200, map[string]string{})
		return
	}
	st.Peers[key] = agentPeerUpdate{State: req.State, From: req.From, To: req.To, Reason: req.Reason, At: s.now().UTC()}
	if req.State == "rolled-back" || req.State == "failed" {
		st.Requested = slices.DeleteFunc(st.Requested, func(id int64) bool { return id == p.ID })
	}
	if req.State == "rolled-back" && st.Mode == agentUpdateAuto && st.Paused == "" {
		st.Paused = p.Name + " rolled back " + req.To
	}
	if e = s.saveAgentUpdate(r.Context(), st); e != nil {
		writeErr(w, 503, "try again")
		return
	}
	switch req.State {
	case "swapped":
		s.event(r.Context(), "agent.update.swapped", p.Name, p.Name+" installed "+req.To+"; waiting for its first report")
	case "rolled-back":
		s.event(r.Context(), "agent.update.rolled_back", p.Name, p.Name+" rolled back "+req.To+": "+req.Reason)
	case "failed":
		s.event(r.Context(), "agent.update.failed", p.Name, p.Name+" could not update to "+req.To+": "+req.Reason)
	}
	writeJSON(w, 200, map[string]string{})
}

// cleanReason keeps a short, printable reason.
func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.ToValidUTF8(s, "?")
	for len(s) > 200 {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return strings.TrimSpace(s)
}

// agentReported marks a swapped peer healthy when it reports the new
// version. Called from ingest with the version of the observation.
func (s *Server) agentReported(ctx context.Context, p store.Peer, v string) {
	s.agentUpdMu.Lock()
	defer s.agentUpdMu.Unlock()
	st, e := s.loadAgentUpdate(ctx)
	if e != nil {
		return
	}
	key := strconv.FormatInt(p.ID, 10)
	entry, ok := st.Peers[key]
	if !ok || entry.State != "swapped" || entry.To != v {
		return
	}
	entry.State, entry.Reason, entry.At = "healthy", "", s.now().UTC()
	st.Peers[key] = entry
	st.Requested = slices.DeleteFunc(st.Requested, func(id int64) bool { return id == p.ID })
	if s.saveAgentUpdate(ctx, st) == nil {
		s.event(ctx, "agent.update.healthy", p.Name, p.Name+" runs "+v)
	}
}

// --- operator API ---

type agentUpdatePeerView struct {
	ID       int64            `json:"id"`
	Name     string           `json:"name"`
	Version  string           `json:"version"`
	LastSeen time.Time        `json:"last_seen"`
	Disabled bool             `json:"disabled"`
	Canary   bool             `json:"canary"`
	Request  bool             `json:"requested"`
	Behind   bool             `json:"behind"`
	Status   *agentPeerUpdate `json:"status,omitempty"`
}

func (s *Server) handleAgentUpdates(w http.ResponseWriter, r *http.Request) {
	s.agentUpdMu.Lock()
	st, e := s.loadAgentUpdate(r.Context())
	s.agentUpdMu.Unlock()
	if e != nil {
		writeErr(w, 503, "try again")
		return
	}
	peers, e := s.st.ListPeers(r.Context())
	if e != nil {
		writeErr(w, 500, "internal error")
		return
	}
	target, ok := agentTarget()
	out := []agentUpdatePeerView{}
	for _, p := range peers {
		if p.Role != store.RoleAgent {
			continue
		}
		v := agentUpdatePeerView{ID: p.ID, Name: p.Name, Version: p.Version, LastSeen: p.LastSeen, Disabled: p.Disabled, Canary: slices.Contains(st.Canary, p.ID), Request: slices.Contains(st.Requested, p.ID), Behind: ok && updater.Newer(target, p.Version)}
		if e, found := st.Peers[strconv.FormatInt(p.ID, 10)]; found {
			v.Status = &e
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"target": target, "release": ok, "mode": st.Mode, "paused": st.Paused, "peers": out})
}

// handleSetAgentUpdates changes the mode or resumes a paused rollout.
func (s *Server) handleSetAgentUpdates(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode     string `json:"mode"`
		Resume   bool   `json:"resume"`
		Password string `json:"password"`
	}
	if readJSON(r, &req) != nil || len(req.Password) > 1024 || (req.Mode != "" && req.Mode != agentUpdateOff && req.Mode != agentUpdateManual && req.Mode != agentUpdateAuto) {
		writeErr(w, 400, "invalid request")
		return
	}
	// Automatic rollout changes code on many hosts: ask for the password.
	if req.Mode == agentUpdateAuto || req.Resume {
		if !s.updateStepUp(w, r, req.Password) {
			return
		}
	} else if !adminUpdate(w, r) {
		return
	}
	s.agentUpdMu.Lock()
	defer s.agentUpdMu.Unlock()
	st, e := s.loadAgentUpdate(r.Context())
	if e != nil {
		writeErr(w, 503, "try again")
		return
	}
	if req.Mode != "" {
		st.Mode = req.Mode
	}
	if req.Resume {
		st.Paused = ""
		// Peers that rolled back get another try.
		target, _ := agentTarget()
		for k, p := range st.Peers {
			if p.To == target && (p.State == "rolled-back" || p.State == "failed") {
				delete(st.Peers, k)
			}
		}
	}
	if e = s.saveAgentUpdate(r.Context(), st); e != nil {
		writeErr(w, 503, "try again")
		return
	}
	u, _ := userFrom(r.Context())
	s.event(r.Context(), "agent.update.settings", u.Name, "agent updates: mode "+st.Mode+map[bool]string{true: ", rollout resumed", false: ""}[req.Resume])
	writeJSON(w, 200, map[string]string{})
}

// handleAgentPeerUpdate marks a peer as canary or asks it to update now.
func (s *Server) handleAgentPeerUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	var req struct {
		Canary   *bool  `json:"canary"`
		Update   bool   `json:"update"`
		Cancel   bool   `json:"cancel"`
		Password string `json:"password"`
	}
	if !ok || readJSON(r, &req) != nil || len(req.Password) > 1024 {
		writeErr(w, 400, "invalid request")
		return
	}
	if req.Update {
		if !s.updateStepUp(w, r, req.Password) {
			return
		}
	} else if !adminUpdate(w, r) {
		return
	}
	peers, e := s.st.ListPeers(r.Context())
	if e != nil {
		writeErr(w, 500, "internal error")
		return
	}
	i := slices.IndexFunc(peers, func(p store.Peer) bool { return p.ID == id && p.Role == store.RoleAgent })
	if i < 0 {
		writeErr(w, 404, "no such agent")
		return
	}
	s.agentUpdMu.Lock()
	defer s.agentUpdMu.Unlock()
	st, e := s.loadAgentUpdate(r.Context())
	if e != nil {
		writeErr(w, 503, "try again")
		return
	}
	without := func(list []int64) []int64 { return slices.DeleteFunc(list, func(x int64) bool { return x == id }) }
	if req.Canary != nil {
		st.Canary = without(st.Canary)
		if *req.Canary {
			st.Canary = append(st.Canary, id)
		}
	}
	if req.Update {
		st.Requested = append(without(st.Requested), id)
		// Forget a failed attempt; never an update that is in progress.
		if e := st.Peers[strconv.FormatInt(id, 10)]; e.State == "failed" || e.State == "rolled-back" {
			delete(st.Peers, strconv.FormatInt(id, 10))
		}
	}
	if req.Cancel {
		st.Requested = without(st.Requested)
	}
	if len(st.Canary) > maxAgentEntries || len(st.Requested) > maxAgentEntries {
		writeErr(w, 400, "too many peers")
		return
	}
	if e = s.saveAgentUpdate(r.Context(), st); e != nil {
		writeErr(w, 503, "try again")
		return
	}
	u, _ := userFrom(r.Context())
	if req.Update {
		s.event(r.Context(), "agent.update.requested", u.Name, "update requested for "+peers[i].Name)
	}
	writeJSON(w, 200, map[string]string{})
}

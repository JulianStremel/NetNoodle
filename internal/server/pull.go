package server

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JulianStremel/netnoodle/internal/pull"
	"github.com/JulianStremel/netnoodle/internal/store"
	"github.com/JulianStremel/netnoodle/internal/version"
)

// Pull mode settings (docs/design/pull-mode.md).
const (
	pullTick        = 30 * time.Second
	pullParallel    = 4
	pullMinInterval = time.Minute
	pullDefault     = time.Hour
	pairCodeTTL     = 24 * time.Hour
	pairRetry       = time.Minute
	pullRetryMax    = 15 * time.Minute
)

type pullState struct {
	mu         sync.Mutex
	transports map[string]pull.Transport
	clientFP   string // fingerprint of the pull client certificate
	inflight   map[int64]bool
	kick       chan struct{}
}

func newPullState() *pullState {
	return &pullState{transports: map[string]pull.Transport{}, inflight: map[int64]bool{}, kick: make(chan struct{}, 1)}
}

// SetPull installs the pull transports and the fingerprint of the client
// certificate that pull agents pin.
func (s *Server) SetPull(transports map[string]pull.Transport, clientFP string) {
	s.pull.mu.Lock()
	defer s.pull.mu.Unlock()
	s.pull.transports, s.pull.clientFP = transports, clientFP
}

func (s *Server) kickPull() {
	select {
	case s.pull.kick <- struct{}{}:
	default:
	}
}

// RunPull polls due pull peers until ctx ends.
func (s *Server) RunPull(ctx context.Context) {
	t := time.NewTicker(pullTick)
	defer t.Stop()
	sem := make(chan struct{}, pullParallel)
	for {
		if err := s.st.ExpireOnboard(ctx, s.now()); err != nil && ctx.Err() == nil {
			s.log.Warn("expire onboarding", "err", err)
		}
		s.pullDue(ctx, sem)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.pull.kick:
		}
	}
}

func (s *Server) pullDue(ctx context.Context, sem chan struct{}) {
	due, err := s.st.DuePullPeers(ctx, s.now())
	if err != nil {
		s.log.Error("pull: list peers", "err", err)
		return
	}
	for _, p := range due {
		s.pull.mu.Lock()
		busy := s.pull.inflight[p.ID]
		if !busy {
			s.pull.inflight[p.ID] = true
		}
		s.pull.mu.Unlock()
		if busy {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			// All slots are busy (slow agents). Try again at the next
			// tick instead of blocking the scheduler.
			s.pull.mu.Lock()
			delete(s.pull.inflight, p.ID)
			s.pull.mu.Unlock()
			return
		}
		go func() {
			defer func() {
				<-sem
				s.pull.mu.Lock()
				delete(s.pull.inflight, p.ID)
				s.pull.mu.Unlock()
			}()
			s.pullOne(ctx, p)
		}()
	}
}

// jitter returns d ±10 %.
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d/5)+1))
	if err != nil {
		return d
	}
	return d - d/10 + time.Duration(n.Int64())
}

// shortErr keeps stored error texts small.
func shortErr(err error) string {
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return msg
}

// pullOne pairs (if needed) and pulls one peer, and records the result.
func (s *Server) pullOne(ctx context.Context, p store.PullPeer) {
	s.pull.mu.Lock()
	tr := s.pull.transports[p.Transport]
	s.pull.mu.Unlock()
	now := s.now()
	fail := func(next time.Duration, err error) {
		_ = s.st.SetPullResult(ctx, p.ID, false, now, now.Add(next), shortErr(err))
	}
	if tr == nil {
		fail(pullRetryMax, fmt.Errorf("unknown transport %q", p.Transport))
		return
	}
	target := pull.Target{Name: p.Name, Address: p.Address, Pin: p.Pin}
	if p.Pin == "" {
		if p.PairCode == "" || now.After(p.PairExpires) {
			// Nothing to do until the operator makes a new code.
			fail(pullRetryMax, errors.New("not paired and the pairing code expired: make a new pairing code"))
			return
		}
		pin, err := tr.Pair(ctx, target, p.PairCode)
		if err != nil {
			fail(pairRetry, fmt.Errorf("pairing: %w", err))
			return
		}
		if err := s.st.SetPin(ctx, p.ID, p.PairCode, pin); err != nil {
			fail(pairRetry, errors.New("pairing: the code changed during pairing"))
			return
		}
		s.event(ctx, "peer.paired", p.Name, "pull agent "+p.Name+" paired, certificate "+pin)
		_ = s.st.ConnectOnboard(ctx, p.ID, s.now())
		target.Pin = pin
	}
	raw, err := tr.Pull(ctx, target)
	if err != nil {
		fail(min(max(p.Interval/4, pullMinInterval), pullRetryMax), err)
		return
	}
	if _, _, err := s.acceptObservation(ctx, p.Peer, raw); err != nil {
		fail(p.Interval, err)
		return
	}
	_ = s.st.TouchPeer(ctx, p.ID, now)
	_ = s.st.SetPullResult(ctx, p.ID, true, now, now.Add(jitter(p.Interval)), "")
}

// newPairCode returns 20 random bytes in base32 without padding.
func newPairCode() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

// --- operator API ---

type pullView struct {
	store.PullPeer
	Outdated bool   `json:"outdated"`
	Paired   bool   `json:"paired"`
	Interval string `json:"interval"`
}

func viewPull(p store.PullPeer) pullView {
	return pullView{PullPeer: p, Paired: p.Pin != "", Interval: p.Interval.String(), Outdated: version.Outdated(p.Version, version.Version)}
}

type pairInfo struct {
	Peer    pullView    `json:"peer"`
	Code    string      `json:"code"`
	Expires time.Time   `json:"expires"`
	Command string      `json:"command"`
	Install pullInstall `json:"install"`
}

// pullDownload is one release archive of nn-agent for a pull agent host.
type pullDownload struct {
	Platform string `json:"platform"`
	File     string `json:"file"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256,omitempty"`
}

// pullInstall describes the offline installation of a pull agent. The agent
// host never connects to the server: the operator copies the installer (and,
// without internet access, the release archive) to the host.
type pullInstall struct {
	Version   string         `json:"version"`
	Listen    string         `json:"listen"`
	AllowFrom string         `json:"allow_from,omitempty"`
	Checksums bool           `json:"checksums"`
	Linux     string         `json:"linux"`
	Windows   string         `json:"windows"`
	Downloads []pullDownload `json:"downloads"`
}

var pullPlatforms = []string{"linux-x86_64", "linux-aarch64", "linux-armv7", "windows-x86_64", "windows-arm64"}

// pullListen returns the address for nn-agent pair --listen. The agent binds
// an IP address; for a host name it listens on all addresses of the port.
func pullListen(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return net.JoinHostPort(ip.String(), port)
	}
	return "0.0.0.0:" + port
}

// pullAllowFrom guesses the server address that the agent sees: the IP
// address in the Host header of the operator's request, if it is one.
func pullAllowFrom(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || ip.Zone() != "" || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func (s *Server) pullInstall(r *http.Request, p store.PullPeer, fp string) pullInstall {
	in := pullInstall{Version: version.Version, Listen: pullListen(p.Address), AllowFrom: pullAllowFrom(r)}
	tag := version.Version
	var hashes map[string]string
	base := releaseBase + "/" + tag + "/"
	if releaseTag.MatchString(tag) {
		// The server is usually allowed to reach GitHub; the agent host
		// may not be. A short limit keeps the page responsive.
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		h, b, err := s.releaseHashes(ctx, tag)
		cancel()
		if err != nil {
			s.log.Warn("pull install: release checksums unavailable", "err", err)
		} else {
			hashes, base = h, b
		}
	} else {
		tag = "<release tag>"
	}
	var linuxSums, windowsSums []string
	for _, platform := range pullPlatforms {
		file, _, err := releaseAsset(tag, platform, "agent")
		if err != nil {
			continue
		}
		d := pullDownload{Platform: platform, File: file, URL: base + file, SHA256: hashes[file]}
		in.Downloads = append(in.Downloads, d)
		if d.SHA256 == "" {
			continue
		}
		if strings.HasPrefix(platform, "linux-") {
			linuxSums = append(linuxSums, d.SHA256)
		} else {
			windowsSums = append(windowsSums, d.SHA256)
		}
	}
	in.Checksums = len(linuxSums) > 0 && len(windowsSums) > 0
	if len(linuxSums) == 0 {
		linuxSums = []string{"<SHA-256 from SHA256SUMS>"}
	}
	if len(windowsSums) == 0 {
		windowsSums = []string{"<SHA-256 from SHA256SUMS>"}
	}
	linux := "sudo NN_PAIR_CODE=" + shellQuote(p.PairCode) + " sh install-pull.sh --version " + shellQuote(tag) +
		" --server-fingerprint " + shellQuote(fp) + " --listen " + shellQuote(in.Listen)
	windows := "$env:NN_PAIR_CODE=" + powershellQuote(p.PairCode) + "; powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-pull.ps1 -Version " + powershellQuote(tag) +
		" -ServerFingerprint " + powershellQuote(fp) + " -Listen " + powershellQuote(in.Listen)
	if in.AllowFrom != "" {
		linux += " --allow-from " + shellQuote(in.AllowFrom)
		windows += " -AllowFrom " + powershellQuote(in.AllowFrom)
	}
	for _, sum := range linuxSums {
		linux += " --sha256 " + shellQuote(sum)
	}
	windows += " -SHA256 " + powershellQuote(strings.Join(windowsSums, ",")) + "; Remove-Item Env:NN_PAIR_CODE"
	in.Linux, in.Windows = linux, windows
	return in
}

func (s *Server) pairInfo(r *http.Request, p store.PullPeer) pairInfo {
	s.pull.mu.Lock()
	fp := s.pull.clientFP
	s.pull.mu.Unlock()
	return pairInfo{
		Peer: viewPull(p), Code: p.PairCode, Expires: p.PairExpires,
		// The code goes in the environment, not on the command line, where
		// other local users could read it from the process list.
		Command: "NN_PAIR_CODE=" + p.PairCode + " nn-agent pair --server-fingerprint " + fp + " --listen " + pullListen(p.Address),
		Install: s.pullInstall(r, p, fp),
	}
}

func (s *Server) handleListPullPeers(w http.ResponseWriter, r *http.Request) {
	ps, err := s.st.ListPullPeers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]pullView, 0, len(ps))
	for _, p := range ps {
		out = append(out, viewPull(p))
	}
	s.pull.mu.Lock()
	fp := s.pull.clientFP
	s.pull.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"peers": out, "client_fingerprint": fp})
}

func (s *Server) handleCreatePullPeer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Address  string `json:"address"`
		Interval string `json:"interval"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	req.Name, req.Address = strings.TrimSpace(req.Name), strings.TrimSpace(req.Address)
	if !peerNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "name must match "+peerNameRE.String())
		return
	}
	if s.reserved[strings.ToLower(req.Name)] {
		writeErr(w, http.StatusConflict, "this name is reserved")
		return
	}
	if err := pull.ValidAddress(req.Address); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	interval := pullDefault
	if req.Interval != "" {
		d, err := time.ParseDuration(req.Interval)
		if err != nil || d < pullMinInterval || d > 7*24*time.Hour {
			writeErr(w, http.StatusBadRequest, "interval must be a duration from 1m to 168h")
			return
		}
		interval = d
	}
	now := s.now()
	p, err := s.st.CreatePullPeer(r.Context(), store.PullPeer{
		Peer:      store.Peer{Name: req.Name},
		Transport: "https", Address: req.Address, Interval: interval,
		PairCode: newPairCode(), PairExpires: now.Add(pairCodeTTL), NextPull: now.Add(pairRetry),
	}, HashToken(RandomToken(32)), now)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "a peer with this name exists already")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, _ := userFrom(r.Context())
	s.event(r.Context(), "peer.pull.created", u.Name, "pull agent "+p.Name+" at "+p.Address+" created")
	writeJSON(w, http.StatusOK, s.pairInfo(r, p))
}

func (s *Server) handleNewPairCode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	now := s.now()
	if err := s.st.SetPairCode(r.Context(), id, newPairCode(), now.Add(pairCodeTTL), now.Add(pairRetry)); err != nil {
		writeErr(w, http.StatusNotFound, "no such pull agent")
		return
	}
	p, err := s.st.GetPullPeer(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such pull agent")
		return
	}
	u, _ := userFrom(r.Context())
	s.event(r.Context(), "peer.pull.unpaired", u.Name, "pull agent "+p.Name+": new pairing code, pinned certificate removed")
	writeJSON(w, http.StatusOK, s.pairInfo(r, p))
}

func (s *Server) handlePullNow(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := s.st.SetNextPull(r.Context(), id, s.now()); err != nil {
		writeErr(w, http.StatusNotFound, "no such pull agent")
		return
	}
	s.kickPull()
	writeJSON(w, http.StatusOK, map[string]string{"id": strconv.FormatInt(id, 10)})
}

package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/JulianStremel/netnoodle/internal/store"
	"github.com/JulianStremel/netnoodle/internal/version"
)

const peerKey ctxKey = 2

var peerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func peerFrom(ctx context.Context) (store.Peer, bool) {
	p, ok := ctx.Value(peerKey).(store.Peer)
	return p, ok
}

// requirePeer accepts requests with a valid peer bearer token of one of
// the given roles.
func (s *Server) requirePeer(next http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok || tok == "" {
			writeErr(w, http.StatusUnauthorized, "bearer token required")
			return
		}
		p, err := s.st.PeerByToken(r.Context(), HashToken(tok))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			// A database or context error is not a bad token; do not make
			// the peer think its credentials are invalid.
			writeErr(w, http.StatusServiceUnavailable, "try again")
			return
		}
		if err != nil || p.Disabled {
			writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		allowed := false
		for _, role := range roles {
			if p.Role == role {
				allowed = true
			}
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, "role "+p.Role+" may not use this endpoint")
			return
		}
		if v := r.Header.Get("X-Netnoodle-Version"); v != "" {
			if len(v) > 128 {
				writeErr(w, 400, "version too long")
				return
			}
			if err := s.st.SetPeerVersion(r.Context(), p.ID, v); err != nil {
				writeErr(w, 503, "try again")
				return
			}
			p.Version = v
		}
		_ = s.st.TouchPeer(r.Context(), p.ID, s.now())
		next(w, r.WithContext(context.WithValue(r.Context(), peerKey, p)))
	}
}

var errReserved = errors.New("reserved name")

// handleEnroll exchanges a join token for a peer token.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JoinToken string `json:"join_token"`
		Name      string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	ip, now := clientIP(r), s.now()
	if !s.enrollLim.reserve(ip, now) {
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, wait a few minutes")
		return
	}
	if req.Name != "" && !peerNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "name must match "+peerNameRE.String())
		return
	}
	if s.reserved[strings.ToLower(req.Name)] {
		writeErr(w, http.StatusConflict, "this name is reserved")
		return
	}
	tok := RandomToken(32)
	// The effective name can come from the token; check it in the
	// enrollment transaction.
	allow := func(name string) error {
		if s.reserved[strings.ToLower(name)] {
			return errReserved
		}
		return nil
	}
	p, err := s.st.Enroll(r.Context(), HashToken(req.JoinToken), req.Name, HashToken(tok), now, allow)
	switch {
	case errors.Is(err, errReserved):
		writeErr(w, http.StatusConflict, "this name is reserved")
		return
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusUnauthorized, "invalid or expired join token")
		return
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "a peer with this name exists already")
		return
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.enrollLim.release(ip)
	s.event(r.Context(), "peer.enrolled", p.Name, "peer "+p.Name+" enrolled as "+p.Role+" from "+ip)
	answer := map[string]string{"name": p.Name, "role": p.Role, "token": tok}
	if p.Role == store.RoleActor {
		answer["order_key"], _ = s.orderKeyInfo()
	}
	writeJSON(w, http.StatusOK, answer)
}

// --- operator API for peers and join tokens ---

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	ps, err := s.st.ListPeers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]struct {
		store.Peer
		Outdated bool `json:"outdated"`
	}, 0, len(ps))
	for _, p := range ps {
		out = append(out, struct {
			store.Peer
			Outdated bool `json:"outdated"`
		}{p, version.Outdated(p.Version, version.Version)})
	}
	writeJSON(w, http.StatusOK, out)
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) handleSetPeerDisabled(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathID(r)
		if !ok {
			writeErr(w, http.StatusBadRequest, "bad id")
			return
		}
		if err := s.st.SetPeerDisabled(r.Context(), id, disabled); err != nil {
			writeErr(w, http.StatusNotFound, "no such peer")
			return
		}
		u, _ := userFrom(r.Context())
		verb := "enabled"
		if disabled {
			verb = "disabled"
		}
		s.event(r.Context(), "peer."+verb, u.Name, "peer #"+strconv.FormatInt(id, 10)+" "+verb)
		writeJSON(w, http.StatusOK, map[string]string{})
	}
}

// handleRemovePeer is POST /api/peers/{id}/remove. It removes a peer for
// good (docs/design/lifecycle.md, 5.3) and returns the command that removes
// the installation from the device.
func (s *Server) handleRemovePeer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var req struct {
		store.RemovePeerOptions
		Password string `json:"password"`
	}
	if readJSON(r, &req) != nil || len(req.Password) > 1024 || req.Name == "" || len(req.Name) > 255 || req.Created.IsZero() {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !s.updateStepUp(w, r, req.Password) {
		return
	}
	res, err := s.st.RemovePeer(r.Context(), id, req.RemovePeerOptions, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "no such peer")
		return
	case errors.Is(err, store.ErrActiveActions):
		writeErr(w, http.StatusConflict, "this actor has "+strconv.Itoa(res.ActiveActions)+" actions in effect; revert them on the Actions page first, or keep them")
		return
	case err != nil:
		writeErr(w, http.StatusServiceUnavailable, "try again")
		return
	}
	u, _ := userFrom(r.Context())
	summary := "peer " + res.Peer.Name + " (" + res.Peer.Role + ") removed"
	if res.ActiveActions > 0 {
		summary += "; " + strconv.Itoa(res.ActiveActions) + " actions stay in effect"
	}
	if res.DevicesRemoved > 0 {
		summary += "; " + strconv.Itoa(res.DevicesRemoved) + " devices deleted"
	}
	// The removal is committed; record it also if the client went away.
	s.event(context.WithoutCancel(r.Context()), "peer.removed", u.Name, summary)
	if res.Peer.Role == store.RoleActor {
		s.kickPlanner()
	}
	out := map[string]any{"result": res}
	origin, okOrigin := serverOrigin(r)
	if spki, err := s.installPins(); err == nil && okOrigin && peerNameRE.MatchString(res.Peer.Name) {
		server := origin.String()
		out["uninstall"] = map[string]string{
			"linux":   uninstallOneLiner(server, "linux", spki, s.fingerprint, res.Peer.Name),
			"windows": uninstallOneLiner(server, "windows", spki, s.fingerprint, res.Peer.Name),
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListJoinTokens(w http.ResponseWriter, r *http.Request) {
	js, err := s.st.ListJoinTokens(r.Context(), s.now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, js)
}

func (s *Server) handleCreateJoinToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role  string `json:"role"`
		Name  string `json:"name"`
		Uses  int    `json:"uses"`
		Hours int    `json:"hours"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	switch req.Role {
	case store.RoleSource, store.RoleAgent, store.RoleActor:
	default:
		writeErr(w, http.StatusBadRequest, "role must be source, agent or actor")
		return
	}
	if req.Name != "" && !peerNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "name must match "+peerNameRE.String())
		return
	}
	if s.reserved[strings.ToLower(req.Name)] {
		writeErr(w, http.StatusBadRequest, "this name is reserved (an in-process source uses it)")
		return
	}
	if req.Uses < 1 {
		req.Uses = 1
	}
	if req.Name != "" {
		req.Uses = 1 // a fixed name can enroll only once
	}
	if req.Hours < 1 || req.Hours > 24*30 {
		req.Hours = 24
	}
	tok := RandomToken(24)
	exp := s.now().Add(time.Duration(req.Hours) * time.Hour)
	id, err := s.st.CreateJoinToken(r.Context(), HashToken(tok), req.Role, req.Name, req.Uses, exp)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, _ := userFrom(r.Context())
	s.event(r.Context(), "jointoken.created", u.Name, "join token #"+strconv.FormatInt(id, 10)+" for role "+req.Role)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "token": tok, "expires": exp, "fingerprint": s.fingerprint})
}

func (s *Server) handleDeleteJoinToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := s.st.DeleteJoinToken(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{})
}

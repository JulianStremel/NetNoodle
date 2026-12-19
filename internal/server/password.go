package server

import (
	"net/http"
	"time"
	"unicode/utf8"
)

// Limits for a new operator password. bcrypt uses at most 72 bytes; a
// longer password would be cut silently, so it is refused instead.
const (
	minPasswordLen   = 12
	maxPasswordBytes = 72
)

// handleChangePassword lets the logged-in user set a new password. The
// current password is checked again (step-up). The change ends all
// sessions of the user; this client gets a fresh session right away.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if readJSON(r, &req) != nil || len(req.Current) > 1024 || len(req.New) > 1024 {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if utf8.RuneCountInString(req.New) < minPasswordLen || len(req.New) > maxPasswordBytes {
		writeErr(w, http.StatusBadRequest, "new password needs at least 12 characters and at most 72 bytes")
		return
	}
	if req.New == req.Current {
		writeErr(w, http.StatusBadRequest, "new password must differ from the current one")
		return
	}
	if !s.stepUp(w, r, req.Current) {
		return
	}
	u, _ := userFrom(r.Context())
	select {
	case s.bcryptSem <- struct{}{}:
	case <-r.Context().Done():
		return
	case <-time.After(10 * time.Second):
		writeErr(w, http.StatusServiceUnavailable, "busy, try again")
		return
	}
	h, err := HashPassword(req.New)
	<-s.bcryptSem
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid new password")
		return
	}
	// SetPassword also deletes every session of the user, including the
	// current one, so a stolen session cookie stops working.
	if err := s.st.SetPassword(r.Context(), u.ID, h); err != nil {
		s.log.Error("set password", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.event(r.Context(), "password.changed", u.Name, "password changed from "+clientIP(r)+"; other sessions ended")
	now := s.now()
	tok := RandomToken(32)
	exp := now.Add(s.cfg.SessionTTL.Duration)
	if err := s.st.CreateSession(r.Context(), HashToken(tok), u.ID, h, exp); err != nil {
		// The password is changed; the user only has to log in again
		// (for example after a parallel change from another session).
		s.clearSessionCookie(w)
		writeJSON(w, http.StatusOK, map[string]any{"user": u.Name, "relogin": true})
		return
	}
	s.setSessionCookie(w, tok, exp)
	writeJSON(w, http.StatusOK, map[string]any{"user": u.Name, "relogin": false})
}

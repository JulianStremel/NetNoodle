package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

// newBrowser returns a client with its own cookie jar (ts.Client() always
// returns the same client).
func newBrowser(ts *httptest.Server) *http.Client {
	c := *ts.Client()
	c.Jar, _ = cookiejar.New(nil)
	return &c
}

func changePassword(t *testing.T, c *http.Client, url, current, next string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"current": current, "new": next})
	res, err := c.Post(url+"/api/me/password", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &out)
	return res.StatusCode, out
}

func loginAs(t *testing.T, c *http.Client, url, pw string) int {
	t.Helper()
	return post(t, c, url+"/api/login", "application/json", fmt.Sprintf(`{"user":"admin","password":%q}`, pw)).StatusCode
}

func status(t *testing.T, c *http.Client, url string) int {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestChangePassword(t *testing.T) {
	ts, c, pw, s := newTestServerS(t)
	if loginAs(t, c, ts.URL, pw) != 200 {
		t.Fatal("login")
	}
	// A second browser with its own session.
	other := newBrowser(ts)
	if loginAs(t, other, ts.URL, pw) != 200 {
		t.Fatal("second login")
	}

	const next = "a-much-better-passphrase"
	code, out := changePassword(t, c, ts.URL, pw, next)
	if code != 200 || out["relogin"] != false {
		t.Fatalf("change = %d %v", code, out)
	}
	// This client keeps working with a fresh session.
	if got := status(t, c, ts.URL+"/api/me"); got != 200 {
		t.Fatalf("own session after change = %d", got)
	}
	// Every other session has ended.
	if got := status(t, other, ts.URL+"/api/me"); got != 401 {
		t.Fatalf("other session after change = %d, want 401", got)
	}
	// Old password no longer works, new one does.
	fresh := newBrowser(ts)
	if loginAs(t, fresh, ts.URL, pw) != 401 {
		t.Fatal("old password still accepted")
	}
	if loginAs(t, fresh, ts.URL, next) != 200 {
		t.Fatal("new password rejected")
	}
	ev, err := s.st.ListEvents(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ev {
		if e.Type == "password.changed" && e.Actor == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatal("no password.changed event")
	}
}

func TestChangePasswordRejects(t *testing.T) {
	ts, c, pw, _ := newTestServerS(t)

	// Without a session.
	if code, _ := changePassword(t, c, ts.URL, pw, "a-much-better-passphrase"); code != 401 {
		t.Fatalf("anonymous change = %d, want 401", code)
	}
	if loginAs(t, c, ts.URL, pw) != 200 {
		t.Fatal("login")
	}
	cases := []struct {
		name, current, next string
		want                int
	}{
		{"wrong current", "wrong-password", "a-much-better-passphrase", 403},
		{"too short", pw, "short", 400},
		{"too long", pw, strings.Repeat("x", 73), 400},
		{"same as current", pw, pw, 400},
	}
	for _, tc := range cases {
		if code, out := changePassword(t, c, ts.URL, tc.current, tc.next); code != tc.want {
			t.Errorf("%s: %d %v, want %d", tc.name, code, out, tc.want)
		}
	}
	// Unknown fields and non-JSON bodies are refused.
	if got := post(t, c, ts.URL+"/api/me/password", "application/json", `{"current":"x","new":"y","user":"other"}`).StatusCode; got != 400 {
		t.Errorf("unknown field = %d, want 400", got)
	}
	if got := post(t, c, ts.URL+"/api/me/password", "text/plain", `{}`).StatusCode; got != 415 {
		t.Errorf("text/plain = %d, want 415", got)
	}
	// Nothing changed: the original password still logs in.
	fresh := newBrowser(ts)
	if loginAs(t, fresh, ts.URL, pw) != 200 {
		t.Fatal("password changed by a rejected request")
	}
	if got := status(t, c, ts.URL+"/api/me"); got != 200 {
		t.Fatalf("session ended by a rejected request: %d", got)
	}
}

func TestChangePasswordLimitsGuessing(t *testing.T) {
	ts, c, pw, s := newTestServerS(t)
	if loginAs(t, c, ts.URL, pw) != 200 {
		t.Fatal("login")
	}
	for i := 0; i < s.limiter.maxFails; i++ {
		if code, _ := changePassword(t, c, ts.URL, "guess", "a-much-better-passphrase"); code != 403 {
			t.Fatalf("guess %d = %d, want 403", i, code)
		}
	}
	// The limit is reached: even the right password is refused for now.
	if code, _ := changePassword(t, c, ts.URL, pw, "a-much-better-passphrase"); code != 429 {
		t.Fatalf("after limit = %d, want 429", code)
	}
}

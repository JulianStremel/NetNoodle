package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/JulianStremel/netnoodle/internal/intel"
	"github.com/JulianStremel/netnoodle/internal/proto"
)

type errMatcher struct{ err error }

func (m errMatcher) Name() string { return "errm" }
func (m errMatcher) Match(context.Context, []proto.Component) ([]intel.Hit, error) {
	return nil, m.err
}

// A matcher that still loads its data defers the match. That is not a
// failure, and it must not show "match failed; check URL and settings".
func TestMatchDeviceNotReadyIsNoError(t *testing.T) {
	_, _, _, s := newTestServerS(t)
	id := seedDecisionDevice(t, s, 0)
	s.SetIntel([]intel.Matcher{errMatcher{fmt.Errorf("loading: %w", intel.ErrNotReady)}}, nil)
	if err := s.MatchDevice(context.Background(), id); err != nil {
		t.Fatalf("not-ready matcher: %v", err)
	}
	s.SetIntel([]intel.Matcher{errMatcher{errors.New("boom")}}, nil)
	if err := s.MatchDevice(context.Background(), id); err == nil || !strings.Contains(err.Error(), "match failed") {
		t.Fatalf("failing matcher: %v", err)
	}
}

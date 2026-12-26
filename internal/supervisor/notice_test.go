package supervisor

import (
	"strings"
	"testing"
	"time"

	"reclaim/internal/protocol"
	"reclaim/internal/space"
)

func TestReuseNotice(t *testing.T) {
	now := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
	c := newLeaseCache(func() time.Time { return now })
	c.replace([]protocol.LeaseInfo{
		{Space: "project", Kind: "sliding", Source: protocol.SourceLaunch, LastUsed: now, TTL: protocol.Duration(48 * time.Hour), Gen: 1},
		{Space: "home", Kind: "sliding", Source: protocol.SourcePrompt, LastUsed: now, TTL: protocol.Duration(10 * time.Minute), Gen: 2},
		{Space: "vault", Kind: "fixed", Source: protocol.SourcePrompt, GrantedAt: now, ExpiresAt: now.Add(80 * time.Second), TTL: protocol.Duration(2 * time.Minute), Gen: 3},
		{Space: "remote", Kind: "sliding", Source: protocol.SourceHold, LastUsed: now, HoldUntil: now.Add(2 * time.Hour), TTL: protocol.Duration(15 * time.Minute), Gen: 4},
	})
	if s, ok := c.reuseNotice(space.Project); ok {
		t.Errorf("project is opened at launch and needs no notice, got %q", s)
	}
	for sp, want := range map[space.Space]string{
		space.Home:   "10m unused",
		space.Vault:  "in 1m20s",
		space.Remote: "holding",
	} {
		s, ok := c.reuseNotice(sp)
		if !ok || !strings.Contains(s, want) || !strings.Contains(s, sp.Title()) {
			t.Errorf("%s: got %q %v, want it to mention %q", sp, s, ok, want)
		}
		if s, ok := c.reuseNotice(sp); ok {
			t.Errorf("%s: told twice: %q", sp, s)
		}
	}
	// A yes given during this session is not news.
	c.apply(protocol.LeaseUpdate{Open: true, Lease: protocol.LeaseInfo{Space: "home", Kind: "sliding", Source: protocol.SourcePrompt, LastUsed: now, TTL: protocol.Duration(10 * time.Minute), Gen: 9}})
	c.noNotice(space.Home)
	if s, ok := c.reuseNotice(space.Home); ok {
		t.Errorf("notice for a lease approved in this session: %q", s)
	}
}

func TestIsSnap(t *testing.T) {
	for _, c := range []struct {
		lexical, resolved string
		want              bool
	}{
		{"/snap/bin/firefox", "/usr/bin/snap", true},
		{"/home/u/bin/ff", "/usr/bin/snap", true},
		{"/usr/bin/snap", "/usr/bin/snap", false},               // the snap tool itself runs unconfined
		{"/snap/go/current/bin/go", "/snap/go/1/bin/go", false}, // run directly, not through snap-confine
		{"/usr/bin/git", "/usr/bin/git", false},
	} {
		if got := isSnap(c.lexical, c.resolved); got != c.want {
			t.Errorf("isSnap(%s, %s) = %v", c.lexical, c.resolved, got)
		}
	}
}

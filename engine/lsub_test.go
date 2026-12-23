package engine

import (
	"testing"

	"github.com/emersion/go-imap/v2"

	"github.com/brodyhoskins/mailcached/internal/enginetest"
)

// TestListLsub checks that without LIST-EXTENDED, subscriptions come from
// LSUB.
func TestListLsub(t *testing.T) {
	addr, u := enginetest.IMAPCaps(t, testLog, nil, imap.CapSet{imap.CapIMAP4rev1: {}})
	for _, name := range []string{"Sub", "Unsub"} {
		if err := u.Create(name, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.Subscribe("Sub"); err != nil {
		t.Fatal(err)
	}
	_, a := newTestEngineAt(t, addr)

	pc, err := a.conn(PriorityInteractive, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Release(nil)
	list, err := pc.List()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range list {
		got[f.Name] = f.Subscribed
	}
	want := map[string]bool{"INBOX": false, "Sub": true, "Unsub": false}
	for name, sub := range want {
		if s, ok := got[name]; !ok || s != sub {
			t.Errorf("%s: subscribed %v (listed %v), want %v", name, s, ok, sub)
		}
	}
}

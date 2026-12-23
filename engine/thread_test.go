package engine_test

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/brodyhoskins/mailcached/engine"
)

// threadProvider has an INBOX whose messages have the thread tokens in
// threads, by UID; tell says whether Sync reports them.
type threadProvider struct {
	fakeProvider
	mu      sync.Mutex
	threads map[imap.UID]string
	tell    bool
}

func (p *threadProvider) Conn(engine.Priority, string) (engine.Conn, error) {
	return threadConn{fakeConn{&p.fakeProvider}, p}, nil
}

func (p *threadProvider) Watch(func()) (engine.WatchConn, error) {
	return threadConn{fakeConn{&p.fakeProvider}, p}, nil
}

type threadConn struct {
	fakeConn
	p *threadProvider
}

func (c threadConn) Sync(name string, st engine.SyncState) (*engine.Delta, error) {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	n := imap.UID(len(c.p.threads))
	d := &engine.Delta{Present: map[imap.UID]bool{}, Validity: 1, Next: n + 1,
		FolderFlags: []imap.Flag{imap.FlagSeen}, PermanentFlags: []imap.Flag{imap.FlagSeen}}
	for u := imap.UID(1); u <= n; u++ {
		d.Present[u] = true
		thread := ""
		if c.p.tell {
			thread = c.p.threads[u]
		}
		if st.Validity != 1 || !st.Known(u) {
			hdr := fmt.Sprintf("Message-ID: <%d@thread>\r\n\r\n", u)
			d.Fresh = append(d.Fresh, engine.FreshMessage{UID: u, Date: time.Date(2026, 12, int(u), 0, 0, 0, 0, time.UTC),
				Size: 100, Header: []byte(hdr), Thread: thread})
		}
	}
	if st.Synced && st.Threadless != nil && c.p.tell {
		for _, u := range st.Threadless() {
			if d.Threads == nil {
				d.Threads = map[imap.UID]string{}
			}
			d.Threads[u] = c.p.threads[u]
		}
	}
	return d, nil
}

func newThreadAccount(t *testing.T, p *threadProvider, dir string) (*engine.Engine, *engine.Account) {
	t.Helper()
	st, err := engine.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng := &engine.Engine{
		Store: st,
		Route: func(login string) (engine.Upstream, bool) { return engine.Upstream{Provider: "fake"}, true },
		NewProvider: func(string, engine.Upstream, []string, func() string) (engine.Provider, bool) {
			return p, true
		},
		Cache: &engine.Cache{},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	t.Cleanup(eng.Close)
	a := eng.Account("alice@example.org")
	if err := a.Login("pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.MailboxFor("INBOX"); err != nil {
		t.Fatal(err)
	}
	return eng, a
}

// threadsOf returns each email's thread's emails, by the email's UID in
// INBOX, as UIDs.
func threadsOf(t *testing.T, a *engine.Account) map[imap.UID][]imap.UID {
	t.Helper()
	a.Lock()
	defer a.Unlock()
	uidOf := map[string]imap.UID{}
	for _, msg := range a.Mailbox("INBOX").Msgs() {
		uidOf[engine.EmailID(msg.Key())] = msg.UID()
	}
	out := map[imap.UID][]imap.UID{}
	for id, u := range uidOf {
		for _, e := range a.Thread(a.ThreadOf(id)) {
			out[u] = append(out[u], uidOf[e])
		}
	}
	return out
}

func TestThreads(t *testing.T) {
	p := &threadProvider{threads: map[imap.UID]string{1: "x", 2: "y", 3: "x"}, tell: true}
	dir := t.TempDir()
	eng, a := newThreadAccount(t, p, dir)
	want := map[imap.UID][]imap.UID{1: {1, 3}, 2: {2}, 3: {1, 3}}
	check := func(when string) {
		got := threadsOf(t, a)
		for u, w := range want {
			if !slices.Equal(got[u], w) {
				t.Errorf("%s: thread of %d = %v, want %v", when, u, got[u], w)
			}
		}
		a.Lock()
		n := len(a.ThreadIDs())
		a.Unlock()
		if n != 2 {
			t.Errorf("%s: %d threads, want 2", when, n)
		}
	}
	check("synced")

	// The threads are kept: after a restart, a provider that no longer
	// tells them changes nothing.
	eng.Close()
	p.mu.Lock()
	p.tell = false
	p.mu.Unlock()
	_, a = newThreadAccount(t, p, dir)
	check("reloaded")
}

// TestThreadBackfill checks that known messages get their threads when
// the provider starts telling them, and that the change log says which
// threads changed.
func TestThreadBackfill(t *testing.T) {
	p := &threadProvider{threads: map[imap.UID]string{1: "x", 2: "x"}}
	_, a := newThreadAccount(t, p, t.TempDir())
	if got := threadsOf(t, a); len(got[1]) != 1 || len(got[2]) != 1 {
		t.Fatalf("before: threads %v, want one email each", got)
	}
	a.Lock()
	state := a.State()
	before := map[string]bool{}
	for _, id := range a.ThreadIDs() {
		before[id] = true
	}
	a.Unlock()

	p.mu.Lock()
	p.tell = true
	p.mu.Unlock()
	if err := a.SyncNow("INBOX"); err != nil {
		t.Fatal(err)
	}
	got := threadsOf(t, a)
	if !slices.Equal(got[1], []imap.UID{1, 2}) || !slices.Equal(got[2], []imap.UID{1, 2}) {
		t.Fatalf("after: threads %v, want 1 and 2 together", got)
	}
	a.Lock()
	ch, err := a.Changes(engine.KindThread, state, 0)
	emails, eerr := a.Changes(engine.KindEmail, state, 0)
	a.Unlock()
	if err != nil || eerr != nil {
		t.Fatal(err, eerr)
	}
	if len(ch.Created) != 1 || len(ch.Destroyed) != 2 {
		t.Errorf("thread changes %+v, want 1 created and 2 destroyed", ch)
	}
	for _, id := range ch.Destroyed {
		if !before[id] {
			t.Errorf("destroyed %s, which did not exist", id)
		}
	}
	if len(emails.Updated) != 2 {
		t.Errorf("email changes %+v, want both updated", emails)
	}
}

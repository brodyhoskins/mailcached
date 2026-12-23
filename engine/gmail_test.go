package engine

import (
	"bufio"
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/emersion/go-imap/v2"
)

// fakeGmail is an IMAP server with Gmail's folders: label folders are
// views of All Mail, and selecting one is an error here, since Gmail mode
// never should.
type fakeGmail struct {
	t        *testing.T
	mu       sync.Mutex
	all      []*fgMsg
	trash    []*fgMsg
	next     uint32
	trashUID uint32
	modseq   uint64
	selected []string // every folder selected
	refused  []string // label folders selected
}

type fgMsg struct {
	uid    uint32
	labels []string
	flags  []string
	modseq uint64
	thread uint64
	n      int
}

const (
	fgAll   = "[Gmail]/All Mail"
	fgTrash = "[Gmail]/Trash"
)

var fgFolders = []struct{ name, attrs string }{
	{"INBOX", `\HasNoChildren`},
	{fgAll, `\HasNoChildren \All`},
	{fgTrash, `\HasNoChildren \Trash`},
	{"[Gmail]/Sent Mail", `\HasNoChildren \Sent`},
	{"Work", `\HasNoChildren`},
}

func (g *fakeGmail) add(thread uint64, labels ...string) *fgMsg {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.next++
	g.modseq++
	m := &fgMsg{uid: g.next, labels: labels, modseq: g.modseq, thread: thread, n: int(g.next)}
	g.all = append(g.all, m)
	return m
}

func (g *fakeGmail) labels(n int) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, m := range g.all {
		if m.n == n {
			l := slices.Clone(m.labels)
			slices.Sort(l)
			return l
		}
	}
	return nil
}

func (m *fgMsg) header() string {
	return fmt.Sprintf("Message-ID: <g%d@test>\r\nSubject: %d\r\nFrom: b@example.com\r\nDate: Mon, 02 Jan 2006 15:04:05 +0000\r\n\r\n", m.n, m.n)
}

func newFakeGmail(t *testing.T) (*fakeGmail, string) {
	g := &fakeGmail{t: t, next: 0, trashUID: 0}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go g.serve(c)
		}
	}()
	return g, l.Addr().String()
}

var (
	fgCmdRe    = regexp.MustCompile(`^(\S+) (?:(UID) )?(\S+) ?(.*)$`)
	fgArgRe    = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|\S+) ?(.*)$`)
	fgStoreRe  = regexp.MustCompile(`^(\S+) ([+-]?)(FLAGS|X-GM-LABELS)(\.SILENT)? \((.*)\)$`)
	fgItemRe   = regexp.MustCompile(`BODY\.PEEK\[([^\]]*)\]|[A-Z0-9.-]+`)
	fgChangeRe = regexp.MustCompile(`\(CHANGEDSINCE (\d+)\)`)
	fgListRe   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|[^\s()]+`)
)

func unquote(s string) string {
	if u, err := strconv.Unquote(s); err == nil && strings.HasPrefix(s, `"`) {
		return u
	}
	return s
}

func (g *fakeGmail) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	out := func(format string, a ...any) { fmt.Fprintf(w, format+"\r\n", a...) }
	out("* OK fake Gmail")
	w.Flush()
	sel := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		mt := fgCmdRe.FindStringSubmatch(line)
		if mt == nil {
			out("* BAD %q", line)
			w.Flush()
			continue
		}
		tag, cmd, rest := mt[1], strings.ToUpper(mt[3]), mt[4]
		g.mu.Lock()
		status := g.do(out, &sel, cmd, rest)
		g.mu.Unlock()
		if cmd == "IDLE" {
			out("+ idling")
			w.Flush()
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
		}
		if cmd == "LOGOUT" {
			out("* BYE")
		}
		out("%s %s", tag, status)
		w.Flush()
		if cmd == "LOGOUT" {
			return
		}
	}
}

// box returns the messages of a selectable folder (g.mu held).
func (g *fakeGmail) box(name string) (*[]*fgMsg, bool) {
	switch name {
	case fgAll:
		return &g.all, true
	case fgTrash:
		return &g.trash, true
	}
	return nil, false
}

func (g *fakeGmail) uids(set string, msgs []*fgMsg) []*fgMsg {
	var max uint32
	for _, m := range msgs {
		max = m.uid
	}
	num := func(s string) uint32 {
		if s == "*" {
			return max
		}
		n, _ := strconv.ParseUint(s, 10, 32)
		return uint32(n)
	}
	var out []*fgMsg
	for _, part := range strings.Split(set, ",") {
		lo, hi, ok := strings.Cut(part, ":")
		a, b := num(lo), num(lo)
		if ok {
			b = num(hi)
		}
		if a > b {
			a, b = b, a
		}
		for _, m := range msgs {
			if m.uid >= a && m.uid <= b && !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}
	return out
}

func quoteLabels(labels []string) string {
	q := make([]string, len(labels))
	for i, l := range labels {
		if strings.HasPrefix(l, `\`) {
			q[i] = l
		} else {
			q[i] = strconv.Quote(l)
		}
	}
	return "(" + strings.Join(q, " ") + ")"
}

func (g *fakeGmail) do(out func(string, ...any), sel *string, cmd, rest string) string {
	arg := func() string {
		m := fgArgRe.FindStringSubmatch(rest)
		if m == nil {
			return ""
		}
		rest = m[2]
		return unquote(m[1])
	}
	switch cmd {
	case "CAPABILITY":
		out("* CAPABILITY IMAP4rev1 X-GM-EXT-1 CONDSTORE UIDPLUS SPECIAL-USE LIST-EXTENDED IDLE")
	case "LOGIN", "NOOP", "IDLE", "LOGOUT", "ENABLE", "CLOSE", "UNSELECT":
	case "LIST":
		for _, f := range fgFolders {
			out(`* LIST (%s \Subscribed) "/" %q`, f.attrs, f.name)
		}
	case "STATUS":
		name := arg()
		msgs, ok := g.box(name)
		if !ok {
			g.refused = append(g.refused, "STATUS "+name)
			return "NO label folder"
		}
		next := g.next + 1
		if name == fgTrash {
			next = g.trashUID + 1
		}
		out(`* STATUS %q (MESSAGES %d UIDNEXT %d UIDVALIDITY 7 HIGHESTMODSEQ %d)`, name, len(*msgs), next, g.modseq)
	case "SELECT", "EXAMINE":
		name := arg()
		msgs, ok := g.box(name)
		if !ok {
			g.refused = append(g.refused, cmd+" "+name)
			*sel = ""
			return "NO label folder"
		}
		g.selected = append(g.selected, name)
		*sel = name
		next := g.next + 1
		if name == fgTrash {
			next = g.trashUID + 1
		}
		out(`* FLAGS (\Seen \Flagged \Deleted)`)
		out(`* OK [PERMANENTFLAGS (\Seen \Flagged \Deleted \*)] ok`)
		out(`* %d EXISTS`, len(*msgs))
		out(`* OK [UIDVALIDITY 7] ok`)
		out(`* OK [UIDNEXT %d] ok`, next)
		out(`* OK [HIGHESTMODSEQ %d] ok`, g.modseq)
		if cmd == "EXAMINE" {
			return "OK [READ-ONLY] done"
		}
		return "OK [READ-WRITE] done"
	case "FETCH":
		msgs, _ := g.box(*sel)
		if msgs == nil {
			return "BAD nothing selected"
		}
		set := arg()
		var since uint64
		if m := fgChangeRe.FindStringSubmatch(rest); m != nil {
			since, _ = strconv.ParseUint(m[1], 10, 64)
			rest = fgChangeRe.ReplaceAllString(rest, "")
		}
		items := fgItemRe.FindAllStringSubmatch(rest, -1)
		for _, m := range g.uids(set, *msgs) {
			if m.modseq <= since {
				continue
			}
			seq := slices.Index(*msgs, m) + 1
			parts := []string{fmt.Sprintf("UID %d", m.uid)}
			for _, it := range items {
				switch {
				case strings.HasPrefix(it[0], "BODY.PEEK["):
					data := m.header()
					if it[1] == "" {
						data += fmt.Sprintf("body %d\r\n", m.n)
					}
					parts = append(parts, fmt.Sprintf("BODY[%s] {%d}\r\n%s", it[1], len(data), data))
				case it[0] == "FLAGS":
					parts = append(parts, "FLAGS ("+strings.Join(m.flags, " ")+")")
				case it[0] == "MODSEQ":
					parts = append(parts, fmt.Sprintf("MODSEQ (%d)", m.modseq))
				case it[0] == "INTERNALDATE":
					parts = append(parts, `INTERNALDATE "02-Jan-2006 15:04:05 +0000"`)
				case it[0] == "RFC822.SIZE":
					parts = append(parts, fmt.Sprintf("RFC822.SIZE %d", len(m.header())+10))
				case it[0] == "X-GM-THRID":
					parts = append(parts, fmt.Sprintf("X-GM-THRID %d", m.thread))
				case it[0] == "X-GM-LABELS":
					parts = append(parts, "X-GM-LABELS "+quoteLabels(m.labels))
				}
			}
			out("* %d FETCH (%s)", seq, strings.Join(parts, " "))
		}
	case "SEARCH":
		msgs, _ := g.box(*sel)
		if msgs == nil {
			return "BAD nothing selected"
		}
		var u []string
		for _, m := range *msgs {
			u = append(u, strconv.Itoa(int(m.uid)))
		}
		out("* SEARCH %s", strings.Join(u, " "))
	case "STORE":
		msgs, _ := g.box(*sel)
		mt := fgStoreRe.FindStringSubmatch(rest)
		if msgs == nil || mt == nil {
			return "BAD store"
		}
		var vals []string
		for _, v := range fgListRe.FindAllString(mt[5], -1) {
			vals = append(vals, unquote(v))
		}
		for _, m := range g.uids(mt[1], *msgs) {
			list := &m.flags
			if mt[3] == "X-GM-LABELS" {
				list = &m.labels
			} else {
				// Gmail moves MODSEQ on flag changes, not always on label
				// changes.
				g.modseq++
				m.modseq = g.modseq
			}
			switch mt[2] {
			case "+":
				for _, v := range vals {
					if !slices.Contains(*list, v) {
						*list = append(*list, v)
					}
				}
			case "-":
				*list = slices.DeleteFunc(*list, func(x string) bool { return slices.Contains(vals, x) })
			default:
				*list = slices.Clone(vals)
			}
			if mt[4] == "" {
				seq := slices.Index(*msgs, m) + 1
				if mt[3] == "X-GM-LABELS" {
					out("* %d FETCH (UID %d X-GM-LABELS %s)", seq, m.uid, quoteLabels(m.labels))
				} else {
					out("* %d FETCH (UID %d FLAGS (%s) MODSEQ (%d))", seq, m.uid, strings.Join(m.flags, " "), m.modseq)
				}
			}
		}
	case "COPY":
		msgs, _ := g.box(*sel)
		set, dest := arg(), arg()
		if msgs == nil || dest != fgTrash {
			return "NO only to Trash here"
		}
		var src, dst []string
		for _, m := range g.uids(set, *msgs) {
			g.trashUID++
			c := *m
			c.uid, c.labels = g.trashUID, nil
			g.trash = append(g.trash, &c)
			src, dst = append(src, strconv.Itoa(int(m.uid))), append(dst, strconv.Itoa(int(c.uid)))
		}
		return fmt.Sprintf("OK [COPYUID 7 %s %s] done", strings.Join(src, ","), strings.Join(dst, ","))
	case "EXPUNGE":
		msgs, _ := g.box(*sel)
		if msgs == nil {
			return "BAD nothing selected"
		}
		for i := len(*msgs) - 1; i >= 0; i-- {
			if slices.Contains((*msgs)[i].flags, `\Deleted`) {
				out("* %d EXPUNGE", i+1)
				*msgs = slices.Delete(*msgs, i, i+1)
			}
		}
	default:
		g.t.Errorf("fake Gmail: unexpected %s %s", cmd, rest)
		return "BAD unknown"
	}
	return "OK done"
}

// folderKeys returns the cache keys of a folder's messages, sorted.
func folderKeys(a *Account, name string) []string {
	a.Lock()
	defer a.Unlock()
	m := a.Mailbox(name)
	if m == nil {
		return nil
	}
	var keys []string
	for _, msg := range m.Msgs() {
		keys = append(keys, msg.Key())
	}
	sort.Strings(keys)
	return keys
}

func TestGmailAllMail(t *testing.T) {
	g, addr := newFakeGmail(t)
	m1 := g.add(1, `\Inbox`)
	m2 := g.add(2, `\Inbox`, "Work")
	g.add(2, "Work")
	g.add(3) // archived: only in All Mail
	g.add(4, `\Sent`)
	_, a := newTestEngineAt(t, addr)

	for _, name := range []string{"INBOX", "Work", "[Gmail]/Sent Mail", fgAll, fgTrash} {
		if err := a.SyncNow(name); err != nil {
			t.Fatalf("sync %s: %v", name, err)
		}
	}
	counts := map[string]int{"INBOX": 2, "Work": 2, "[Gmail]/Sent Mail": 1, fgAll: 5, fgTrash: 0}
	for name, n := range counts {
		if got := len(folderKeys(a, name)); got != n {
			t.Errorf("%s has %d messages, want %d", name, got, n)
		}
	}
	// A message in two labels is one email, at the same All Mail UID.
	a.Lock()
	var inbox, work *Message
	for _, msg := range a.Mailbox("INBOX").Msgs() {
		if _, u := msg.AtProvider(); u == imap.UID(m2.uid) {
			inbox = msg
		}
	}
	for _, msg := range a.Mailbox("Work").Msgs() {
		if _, u := msg.AtProvider(); u == imap.UID(m2.uid) {
			work = msg
		}
	}
	a.Unlock()
	if inbox == nil || work == nil || inbox.Key() != work.Key() {
		t.Fatalf("message in INBOX and Work: %v, %v", inbox, work)
	}

	// Copying to a label folder adds the label; expunging from one
	// removes it.
	a.Lock()
	var one *Message
	for _, msg := range a.Mailbox("INBOX").Msgs() {
		if _, u := msg.AtProvider(); u == imap.UID(m1.uid) {
			one = msg
		}
	}
	a.Unlock()
	if _, _, err := a.Copy([]*Message{one}, "INBOX", "Work"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the Work label", func() bool { return slices.Contains(g.labels(m1.n), "Work") })
	a.Expunge(a.Mailbox("INBOX"), func(msg *Message) bool { return msg.Key() == inbox.Key() })
	eventually(t, "the Inbox label removed", func() bool { return !slices.Contains(g.labels(m2.n), `\Inbox`) })
	if l := g.labels(m2.n); !slices.Equal(l, []string{"Work"}) {
		t.Fatalf("labels of the expunged message %q, want Work", l)
	}

	// A new message, and the label changes, reach every view.
	g.add(5, `\Inbox`)
	for _, name := range []string{"INBOX", "Work", fgAll} {
		if err := a.SyncNow(name); err != nil {
			t.Fatal(err)
		}
	}
	counts = map[string]int{"INBOX": 2, "Work": 3, fgAll: 6}
	for name, n := range counts {
		eventually(t, fmt.Sprintf("%s with %d messages", name, n), func() bool {
			a.SyncNow(name)
			return len(folderKeys(a, name)) == n
		})
	}

	// Deleting from a label folder to Trash goes from All Mail.
	if _, _, err := a.Move(a.Mailbox("Work"), func(msg *Message) bool { return msg.Key() == work.Key() }, fgTrash); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the message in Trash", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.trash) == 1
	})

	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.refused) > 0 {
		t.Errorf("label folders opened: %q", g.refused)
	}
	for _, s := range g.selected {
		if s != fgAll && s != fgTrash {
			t.Errorf("selected %s", s)
		}
	}
}

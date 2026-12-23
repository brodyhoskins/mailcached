package engine

// Gmail mode: with X-GM-EXT-1, CONDSTORE and an \All folder, label
// folders are views of All Mail, as at Gmail itself. One read of All
// Mail (UIDs, flags, labels, threads) answers the sync of every label
// folder, where each would otherwise be selected and read on its own.
//
// A label folder's messages have their All Mail UIDs and All Mail's
// UIDVALIDITY, so an operation on one works on All Mail with the same
// UIDs. Only what is about labels changes: a copy to a label folder adds
// the label, a move adds one and removes the other, and an expunge
// removes the label. Trash and Spam are real folders, as Gmail keeps
// them out of All Mail. A copy or move from them, or an append, to a
// label folder goes to the real folder, and the message turns up in the
// view on the next sync.
//
// Switching a folder to a view changes its UIDVALIDITY: the engine reads
// it again once, and the cache keeps the messages' contents.

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/brodyhoskins/mailcached/internal/goimap/imapclient"
)

// gmailState is what Gmail mode knows of an account's All Mail.
type gmailState struct {
	mu sync.Mutex
	// all is the \All folder. labelOf gives the label of each view
	// folder, folderOf the view folder of each label.
	all      string
	labelOf  map[string]string
	folderOf map[string]string

	// All Mail as last read.
	validity     uint32
	next         imap.UID
	modseq       uint64
	msgs         map[imap.UID]*gmailMsg
	flags, perms []imap.Flag
	// refreshed is when the last read started, fullAt when every label
	// was last read (label changes may not move MODSEQ).
	refreshed, fullAt time.Time
	// headers keeps the sync fields of messages read for one view, for
	// the others.
	headers map[imap.UID][]byte
}

type gmailMsg struct {
	folders []string // the view folders the message is in
	flags   []imap.Flag
	modseq  uint64
	thread  string
	date    time.Time
	size    int64
}

// maxGmailHeaders caps gmailState.headers.
const maxGmailHeaders = 20000

// systemLabel gives the special-use folders' Gmail labels.
var systemLabel = map[imap.MailboxAttr]string{
	imap.MailboxAttrSent:      `\Sent`,
	imap.MailboxAttrDrafts:    `\Draft`,
	imap.MailboxAttrFlagged:   `\Starred`,
	imap.MailboxAttrImportant: `\Important`,
}

// noteFolders turns Gmail mode on or off from the folder list.
func (p *imapProvider) noteFolders(c *imapclient.Client, list []FolderInfo) {
	all := ""
	for _, f := range list {
		if f.Selectable && HasAttr(f.Attrs, imap.MailboxAttrAll) {
			all = f.Name
		}
	}
	if all == "" || !c.Caps().Has(capGmail) || !c.Caps().Has(imap.CapCondStore) {
		p.gm.Store(nil)
		return
	}
	labelOf, folderOf := map[string]string{}, map[string]string{}
	for _, f := range list {
		if !f.Selectable || f.Name == all || HasAttr(f.Attrs, imap.MailboxAttrTrash) || HasAttr(f.Attrs, imap.MailboxAttrJunk) {
			continue
		}
		label := f.Name
		if f.Name == "INBOX" {
			label = `\Inbox`
		}
		for attr, l := range systemLabel {
			if HasAttr(f.Attrs, attr) {
				label = l
			}
		}
		labelOf[f.Name] = label
		folderOf[strings.ToLower(label)] = f.Name
	}
	g := p.gm.Load()
	if g == nil {
		g = &gmailState{}
		p.gm.Store(g)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.all != all || !mapsEqual(g.labelOf, labelOf) {
		g.fullAt = time.Time{} // labels mean other folders now
	}
	g.all, g.labelOf, g.folderOf = all, labelOf, folderOf
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// gmail returns the Gmail state if name is a view folder (All Mail
// included); nil if it is a real one, or Gmail mode is off.
func (pc *imapConn) gmail(name string) *gmailState {
	g := pc.p.gm.Load()
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.labelOf[name]; ok || name == g.all {
		return g
	}
	return nil
}

// real returns the folder an operation on name selects: All Mail for a
// view.
func (pc *imapConn) real(name string) string {
	if g := pc.gmail(name); g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.all
	}
	return name
}

// foldersOf turns Gmail labels into view folders (g.mu held). Labels with
// no folder, hidden from IMAP, are left out.
func (g *gmailState) foldersOf(labels []string) []string {
	out := []string{}
	for _, l := range labels {
		if f, ok := g.folderOf[strings.ToLower(l)]; ok {
			out = append(out, f)
		}
	}
	return out
}

// in reports whether msg is in view folder name (g.mu held).
func (g *gmailState) in(m *gmailMsg, name string) bool {
	return name == g.all || slices.Contains(m.folders, name)
}

// refreshWindow is how recent a read of All Mail answers a sync, so a
// sweep of every label folder reads it once.
const refreshWindow = 2 * time.Second

// refresh reads All Mail, unless a read started at since or later
// (g.mu held). A read is cheap when nothing changed: one STATUS.
func (g *gmailState) refresh(pc *imapConn, since time.Time) error {
	if g.msgs != nil && !g.refreshed.Before(since) {
		return nil
	}
	start := time.Now()
	c := pc.c
	s, err := c.Status(g.all, &imap.StatusOptions{NumMessages: true, UIDNext: true, UIDValidity: true, HighestModSeq: true}).Wait()
	if err != nil {
		return err
	}
	full := g.msgs == nil || s.UIDValidity != g.validity || time.Since(g.fullAt) > fullFlagInterval
	if !full && s.UIDNext == g.next && s.NumMessages != nil && int(*s.NumMessages) == len(g.msgs) && s.HighestModSeq == g.modseq {
		g.refreshed = start
		return nil
	}
	sel, err := c.Select(g.all, &imap.SelectOptions{ReadOnly: true, CondStore: true}).Wait()
	if err != nil {
		pc.selected = ""
		return err
	}
	pc.selected, pc.readOnly = g.all, true
	g.flags, g.perms = sel.Flags, sel.PermanentFlags
	whole := &imap.FetchOptions{UID: true, Flags: true, ModSeq: true, InternalDate: true, RFC822Size: true}
	labels := imapclient.GmailFetchOptions{ThreadID: true, Labels: true}
	add := func(f *imapclient.FetchMessageBuffer) {
		g.msgs[f.UID] = &gmailMsg{folders: g.foldersOf(f.GmailLabels), flags: NonNil(f.Flags), modseq: f.ModSeq,
			thread: gmailThread(f.GmailThreadID), date: f.InternalDate, size: f.RFC822Size}
	}
	if full {
		g.msgs = map[imap.UID]*gmailMsg{}
		clear(g.headers)
		if sel.NumMessages > 0 {
			got, err := c.FetchGmail(imap.UIDSet{{Start: 1, Stop: 0}}, whole, labels).Collect()
			if err != nil {
				return err
			}
			for _, f := range got {
				add(f)
			}
		}
		g.fullAt = start
	} else {
		if sel.NumMessages > 0 {
			got, err := c.FetchGmail(imap.UIDSet{{Start: g.next, Stop: 0}}, whole, labels).Collect()
			if err != nil {
				return err
			}
			for _, f := range got {
				if f.UID >= g.next {
					add(f)
				}
			}
		}
		if g.next > 1 && sel.HighestModSeq != g.modseq {
			changed, err := c.FetchGmail(imap.UIDSet{{Start: 1, Stop: g.next - 1}},
				&imap.FetchOptions{UID: true, Flags: true, ModSeq: true, ChangedSince: g.modseq},
				imapclient.GmailFetchOptions{Labels: true}).Collect()
			if err != nil {
				return err
			}
			for _, f := range changed {
				if m := g.msgs[f.UID]; m != nil {
					m.folders, m.flags, m.modseq = g.foldersOf(f.GmailLabels), NonNil(f.Flags), f.ModSeq
				}
			}
		}
		if int(sel.NumMessages) != len(g.msgs) {
			res, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
			if err != nil {
				return err
			}
			present := map[imap.UID]bool{}
			for _, u := range res.AllUIDs() {
				present[u] = true
			}
			for u := range g.msgs {
				if !present[u] {
					delete(g.msgs, u)
					delete(g.headers, u)
				}
			}
		}
	}
	g.validity, g.next, g.modseq = sel.UIDValidity, sel.UIDNext, sel.HighestModSeq
	for u := range g.msgs {
		g.next = max(g.next, u+1)
	}
	g.refreshed = start
	return nil
}

// gmailSync is Sync for a view folder.
func (pc *imapConn) gmailSync(g *gmailState, name string, st SyncState) (*Delta, error) {
	start := time.Now()
	var threadless []imap.UID
	if st.Synced && st.Threadless != nil {
		threadless = st.Threadless()
		threadless = threadless[:min(len(threadless), maxThreadFetch)]
	}

	g.mu.Lock()
	since := start.Add(-refreshWindow)
	if st.Force {
		since = start
	}
	if err := g.refresh(pc, since); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	type snap struct {
		flags  []imap.Flag
		modseq uint64
		thread string
		date   time.Time
		size   int64
	}
	in := map[imap.UID]snap{}
	for u, m := range g.msgs {
		if g.in(m, name) {
			in[u] = snap{slices.Clone(m.flags), m.modseq, m.thread, m.date, m.size}
		}
	}
	threads := map[imap.UID]string{}
	for _, u := range threadless {
		if m := g.msgs[u]; m != nil && m.thread != "" {
			threads[u] = m.thread
		}
	}
	validity, next, modseq := g.validity, g.next, g.modseq
	flags, perms := slices.Clone(g.flags), slices.Clone(g.perms)
	g.mu.Unlock()

	reset := st.Validity != 0 && st.Validity != validity
	if !st.Force && !st.Stale && !st.RefetchFlags && st.Synced && !reset && st.Validity == validity &&
		st.Next == next && st.Count == len(in) && st.ModSeq == modseq && len(threads) == 0 {
		// A label may move between messages without moving MODSEQ.
		same := true
		for u := range in {
			if !st.Known(u) {
				same = false
				break
			}
		}
		if same {
			return &Delta{Unchanged: true}, nil
		}
	}
	d := &Delta{Reset: reset, Present: map[imap.UID]bool{}, Validity: validity, Next: next, ModSeq: modseq,
		FolderFlags: flags, PermanentFlags: perms, FullFlags: reset || st.RefetchFlags || st.ModSeq == 0}
	if len(threads) > 0 {
		d.Threads = threads
	}
	var fresh []imap.UID
	for u, m := range in {
		d.Present[u] = true
		switch {
		case reset || st.Validity == 0 || !st.Known(u):
			fresh = append(fresh, u)
		case d.FullFlags || m.modseq > st.ModSeq:
			d.Flags = append(d.Flags, FlagUpdate{u, m.flags})
		}
	}
	slices.Sort(fresh)
	headers, err := pc.gmailHeaders(g, fresh)
	if err != nil {
		return nil, err
	}
	for _, u := range fresh {
		h, ok := headers[u]
		if !ok {
			delete(d.Present, u) // gone meanwhile
			continue
		}
		m := in[u]
		d.Fresh = append(d.Fresh, FreshMessage{UID: u, Flags: m.flags, Date: m.date, Size: m.size, Header: h, Thread: m.thread})
	}
	return d, nil
}

// gmailHeaders returns the sync fields of All Mail messages, read once
// for all views.
func (pc *imapConn) gmailHeaders(g *gmailState, uids []imap.UID) (map[imap.UID][]byte, error) {
	out := map[imap.UID][]byte{}
	var need []imap.UID
	g.mu.Lock()
	for _, u := range uids {
		if h, ok := g.headers[u]; ok {
			out[u] = h
		} else {
			need = append(need, u)
		}
	}
	all := g.all
	g.mu.Unlock()
	if len(need) == 0 {
		return out, nil
	}
	if err := pc.sel(all, true); err != nil {
		return nil, err
	}
	section := pc.p.section()
	got, err := pc.c.Fetch(imap.UIDSetNum(need...), &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{section}}).Collect()
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.headers == nil || len(g.headers) > maxGmailHeaders {
		g.headers = map[imap.UID][]byte{}
	}
	for _, f := range got {
		if h := f.FindBodySection(section); h != nil {
			out[f.UID] = h
			g.headers[f.UID] = h
		}
	}
	return out, nil
}

// gmailLabels adds or removes the labels of view folders on All Mail
// messages, and notes the result.
func (pc *imapConn) gmailLabels(g *gmailState, uids []imap.UID, op imap.StoreFlagsOp, folders ...string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var labels []string
	for _, f := range folders {
		if l, ok := g.labelOf[f]; ok {
			labels = append(labels, l)
		}
	}
	if len(labels) == 0 {
		return nil
	}
	if err := pc.sel(g.all, false); err != nil {
		return err
	}
	got, err := pc.c.StoreGmailLabels(imap.UIDSetNum(uids...), op, labels, false).Collect()
	if err != nil {
		return err
	}
	// Seen at once, should the change not move MODSEQ.
	for _, f := range got {
		if m := g.msgs[f.UID]; m != nil && f.GmailLabels != nil {
			m.folders = g.foldersOf(f.GmailLabels)
		}
	}
	return nil
}

func sameUIDs(uids []imap.UID) map[imap.UID]imap.UID {
	out := make(map[imap.UID]imap.UID, len(uids))
	for _, u := range uids {
		out[u] = u
	}
	return out
}

// gmailCopy is Copy, or with move Move, when name or dest is a view
// folder. ok is false when neither is.
func (pc *imapConn) gmailCopy(name string, uids []imap.UID, dest string, move bool) (_ map[imap.UID]imap.UID, ok bool, err error) {
	src, dst := pc.gmail(name), pc.gmail(dest)
	switch {
	case src == nil && dst == nil:
		return nil, false, nil
	case src != nil && dst != nil:
		g := src
		g.mu.Lock()
		all := g.all
		g.mu.Unlock()
		if dest != all {
			if err := pc.gmailLabels(g, uids, imap.StoreFlagsAdd, dest); err != nil {
				return nil, true, err
			}
		}
		if move && name != all {
			if err := pc.gmailLabels(g, uids, imap.StoreFlagsDel, name); err != nil {
				return nil, true, err
			}
		}
		return sameUIDs(uids), true, nil
	case src != nil:
		// To Trash or Spam: from All Mail.
		var out map[imap.UID]imap.UID
		if move {
			out, err = pc.move(pc.real(name), uids, dest)
		} else {
			out, err = pc.copy(pc.real(name), uids, dest)
		}
		return out, true, err
	default:
		// From Trash or Spam to the real folder: the view finds it later.
		if move {
			_, err = pc.move(name, uids, dest)
		} else {
			_, err = pc.copy(name, uids, dest)
		}
		return nil, true, err
	}
}

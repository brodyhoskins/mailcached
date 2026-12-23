package imapproxy

// X-GM-EXT-1 (Gmail's IMAP extension) toward mail clients, for every
// provider. A message's labels are the folders that hold a copy of it:
// copies of one email in several folders are one email (engine.EmailID),
// whether the provider is Gmail, a JMAP server with several mailboxIds,
// or a plain IMAP server. Special-use folders are the system labels
// (\Inbox, \Sent, \Starred and so on), and the \All folder is no label.
// Like OBJECTID, it is done on the wire (objectid.go):
//
//   - FETCH X-GM-MSGID, X-GM-THRID and X-GM-LABELS. The IDs are numbers
//     made from the engine's email and thread IDs.
//   - SEARCH X-GM-MSGID, X-GM-THRID and X-GM-LABELS, which become UID
//     sets. X-GM-RAW (Gmail's search syntax) is not offered.
//   - STORE X-GM-LABELS: adding a label copies the message to its folder
//     (creating it), removing one expunges the copy there. The STORE goes
//     to go-imap with a placeholder flag, so it runs in command order, and
//     Session.Store does it. A change that would leave an email in no
//     folder is refused: at Gmail, removing \Trash from a message only in
//     the Trash would delete it.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"

	"github.com/brodyhoskins/mailcached/engine"
)

const capGmail = "X-GM-EXT-1"

var (
	gmSearchIDRe    = regexp.MustCompile(`(?i)\bX-GM-(MSGID|THRID) ([0-9]{1,20})\b`)
	gmSearchLabelRe = regexp.MustCompile(`(?i)\bX-GM-LABELS ("(?:[^"\\]|\\.)*"|[^\s()"]+)`)
	gmStoreRe       = regexp.MustCompile(`(?i)^ (\S+) ([+-]?)X-GM-LABELS(\.SILENT)? (.*?)\r?\n$`)
)

// systemLabels are Gmail's labels for special-use folders, besides \Inbox.
var systemLabels = []struct {
	label string
	attr  imap.MailboxAttr
}{
	{`\Sent`, imap.MailboxAttrSent},
	{`\Draft`, imap.MailboxAttrDrafts},
	{`\Starred`, imap.MailboxAttrFlagged},
	{`\Important`, imap.MailboxAttrImportant},
	{`\Trash`, imap.MailboxAttrTrash},
	{`\Spam`, imap.MailboxAttrJunk},
}

// labelFlag starts the placeholder flag a STORE X-GM-LABELS gets.
const labelFlag = "$X-Mailcached-Labels-"

// labelOp is a STORE X-GM-LABELS waiting for Session.Store.
type labelOp struct {
	op     imap.StoreFlagsOp
	labels []string
}

// gmailStore turns a STORE X-GM-LABELS into a STORE of a placeholder
// flag, and keeps the change for Session.Store (o.mu held). A STORE of
// anything else is returned as it is.
func (o *objectState) gmailStore(tag string, cmd, rest []byte) ([]byte, bool) {
	m := gmStoreRe.FindSubmatch(rest)
	if m == nil {
		return nil, false
	}
	labels, ok := parseLabels(string(m[4]))
	if !ok {
		return nil, false // go-imap answers BAD
	}
	op := imap.StoreFlagsSet
	switch string(m[2]) {
	case "+":
		op = imap.StoreFlagsAdd
	case "-":
		op = imap.StoreFlagsDel
	}
	o.labelN++
	flag := labelFlag + strconv.Itoa(o.labelN)
	if o.labelOps == nil {
		o.labelOps = map[string]*labelOp{}
	}
	o.labelOps[flag] = &labelOp{op: op, labels: labels}
	silent := len(m[3]) > 0
	if !silent {
		o.tags[tag] = &objectCmd{kind: "fetch", gmLabels: true}
	}
	return append(append([]byte{}, cmd...), fmt.Sprintf(" %s +FLAGS%s (%s)\r\n", m[1], m[3], flag)...), true
}

// takeLabelOp returns and forgets the change a placeholder flag stands for.
func (o *objectState) takeLabelOp(flag string) *labelOp {
	o.mu.Lock()
	defer o.mu.Unlock()
	op := o.labelOps[flag]
	delete(o.labelOps, flag)
	return op
}

// gmailSearch turns SEARCH X-GM-MSGID, X-GM-THRID and X-GM-LABELS into UID
// sets (o.mu held).
func gmailSearch(ids objectIDs, rest []byte) []byte {
	for _, re := range []*regexp.Regexp{gmSearchIDRe, gmSearchLabelRe} {
		found := outsideQuotes(rest, re)
		for i := len(found) - 1; i >= 0; i-- {
			loc := found[i]
			sm := re.FindSubmatch(rest[loc[0]:loc[1]])
			var uids []imap.UID
			if re == gmSearchIDRe {
				n, _ := strconv.ParseUint(string(sm[2]), 10, 64)
				uids = ids.uidsOfGmail(n, strings.EqualFold(string(sm[1]), "THRID"))
			} else if l, ok := parseLabels(string(sm[1])); ok && len(l) == 1 {
				uids = ids.uidsWithLabel(l[0])
			}
			set := "4294967295" // no message: a UID no folder reaches
			if len(uids) > 0 {
				set = imap.UIDSetNum(uids...).String()
			}
			rest = append(rest[:loc[0]:loc[0]], append([]byte("UID "+set), rest[loc[1]:]...)...)
		}
	}
	return rest
}

// gmailItems returns the X-GM items for a FETCH response.
func gmailItems(ids objectIDs, c *objectCmd, uid imap.UID) string {
	msgID, thrID, labels, ok := ids.gmailIDs(uid)
	if !ok {
		return ""
	}
	var b strings.Builder
	if c.gmMsgID {
		fmt.Fprintf(&b, "X-GM-MSGID %d ", msgID)
	}
	if c.gmThrID {
		fmt.Fprintf(&b, "X-GM-THRID %d ", thrID)
	}
	if c.gmLabels {
		b.WriteString("X-GM-LABELS (")
		for i, l := range labels {
			if i > 0 {
				b.WriteByte(' ')
			}
			if enc := encodeUTF7(l); strings.HasPrefix(l, `\`) || isAtom(enc) {
				b.WriteString(enc)
			} else {
				b.WriteString(quoteMailbox(l))
			}
		}
		b.WriteString(") ")
	}
	return b.String()
}

// isAtom reports whether s can be written as an IMAP atom, as Gmail
// writes plain labels.
func isAtom(s string) bool {
	if s == "" || strings.EqualFold(s, "NIL") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`(){%*"\]`, c) >= 0 {
			return false
		}
	}
	return true
}

// parseLabels reads a label or a parenthesized list of them: atoms
// (system labels start with "\") and quoted strings, folder names in
// modified UTF-7.
func parseLabels(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "(") {
		if !strings.HasSuffix(s, ")") {
			return nil, false
		}
		s = s[1 : len(s)-1]
	}
	out := []string{}
	for {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return out, true
		}
		var label string
		if s[0] == '"' {
			var b strings.Builder
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			if i == len(s) {
				return nil, false
			}
			label, s = b.String(), s[i+1:]
		} else {
			end := strings.IndexAny(s, ` ()"`)
			if end < 0 {
				end = len(s)
			}
			label, s = s[:end], s[end:]
			if label == "" {
				return nil, false
			}
		}
		if !strings.HasPrefix(label, `\`) {
			name, err := decodeUTF7(label)
			if err != nil {
				return nil, false
			}
			label = name
		}
		out = append(out, label)
	}
}

// --- The session's side ----------------------------------------------------

// gmailNumber makes a Gmail-style 63-bit ID from the hex of an engine ID.
func gmailNumber(id string) uint64 {
	n, _ := strconv.ParseUint(id[1:min(len(id), 16)], 16, 64)
	return n
}

// labelOf returns the label folder m stands for; "" for the \All folder.
func labelOf(m *engine.Mailbox) string {
	if m.Name() == "INBOX" {
		return `\Inbox`
	}
	if engine.HasAttr(m.Attrs(), imap.MailboxAttrAll) {
		return ""
	}
	for _, s := range systemLabels {
		if engine.HasAttr(m.Attrs(), s.attr) {
			return s.label
		}
	}
	return m.Name()
}

// folderOf returns the folder of a label, nil if there is none (lock
// held).
func folderOf(a *engine.Account, label string) *engine.Mailbox {
	if strings.EqualFold(label, `\Inbox`) || strings.EqualFold(label, "INBOX") {
		return a.Mailbox("INBOX")
	}
	if strings.HasPrefix(label, `\`) {
		for _, s := range systemLabels {
			if strings.EqualFold(label, s.label) {
				for _, m := range a.Mailboxes() {
					if engine.HasAttr(m.Attrs(), s.attr) {
						return m
					}
				}
			}
		}
		return nil
	}
	return a.Mailbox(label)
}

// labelsOf returns the labels of email id, sorted (lock held).
func labelsOf(a *engine.Account, id string) []string {
	var out []string
	for _, msg := range a.Email(id) {
		if m := a.Mailbox(msg.Box()); m != nil {
			if l := labelOf(m); l != "" && !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *Session) gmailIDs(uid imap.UID) (msgID, thrID uint64, labels []string, ok bool) {
	a, m := s.acct, s.mbox
	if a == nil || m == nil {
		return 0, 0, nil, false
	}
	a.Lock()
	defer a.Unlock()
	i, ok := m.Index(uid)
	if !ok {
		return 0, 0, nil, false
	}
	id := engine.EmailID(m.Msgs()[i].Key())
	thread := a.ThreadOf(id)
	if thread == "" {
		thread = "t" + id[1:]
	}
	return gmailNumber(id), gmailNumber(thread), labelsOf(a, id), true
}

func (s *Session) uidsOfGmail(n uint64, thread bool) []imap.UID {
	a, m := s.acct, s.mbox
	if a == nil || m == nil {
		return nil
	}
	a.Lock()
	defer a.Unlock()
	var out []imap.UID
	for _, msg := range m.Msgs() {
		id := engine.EmailID(msg.Key())
		if thread {
			if t := a.ThreadOf(id); t != "" {
				id = t
			}
		}
		if gmailNumber(id) == n {
			out = append(out, msg.UID())
		}
	}
	return out
}

func (s *Session) uidsWithLabel(label string) []imap.UID {
	a, m := s.acct, s.mbox
	if a == nil || m == nil {
		return nil
	}
	a.Lock()
	defer a.Unlock()
	f := folderOf(a, label)
	if f == nil {
		return nil
	}
	var out []imap.UID
	for _, msg := range m.Msgs() {
		for _, c := range a.Email(engine.EmailID(msg.Key())) {
			if c.Box() == f.Name() {
				out = append(out, msg.UID())
				break
			}
		}
	}
	return out
}

var errNoFolderLeft = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot,
	Text: "A message would be in no folder: add a label first"}

// storeLabels does a STORE X-GM-LABELS: copies to the folders of added
// labels, expunges from those of removed ones.
func (s *Session) storeLabels(w *imapserver.FetchWriter, numSet imap.NumSet, op *labelOp, silent bool) error {
	if s.mbox == nil {
		return errNotSelected
	}
	if s.readOnly {
		return errReadOnly
	}
	a := s.acct
	targets := s.targets(numSet)
	if len(targets) == 0 {
		return nil
	}

	// The folders named, created for new labels when adding.
	want := map[string]bool{}
	for _, l := range op.labels {
		a.Lock()
		f := folderOf(a, l)
		all := f != nil && engine.HasAttr(f.Attrs(), imap.MailboxAttrAll)
		a.Unlock()
		switch {
		case all:
			return &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot, Text: "The All folder is no label"}
		case f != nil:
			want[f.Name()] = true
		case op.op == imap.StoreFlagsDel:
		case strings.HasPrefix(l, `\`):
			return &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeNonExistent, Text: "No folder for label " + l}
		default:
			if err := a.CreateFolder(l, nil); err != nil {
				return passError(err)
			}
			want[engine.CanonicalName(l)] = true
		}
	}

	// What each email gains and loses, checked for all before any change.
	type change struct {
		msg         *engine.Message
		id          string
		add, remove []string
	}
	var changes []change
	seen := map[string]bool{}
	a.Lock()
	in := s.mbox.Name()
	for _, t := range targets {
		id := engine.EmailID(t.msg.Key())
		if seen[id] {
			continue
		}
		seen[id] = true
		have := map[string]bool{}
		for _, c := range a.Email(id) {
			have[c.Box()] = true
		}
		c := change{msg: t.msg, id: id}
		for f := range want {
			if !have[f] && op.op != imap.StoreFlagsDel {
				c.add = append(c.add, f)
			}
			if have[f] && op.op == imap.StoreFlagsDel {
				c.remove = append(c.remove, f)
			}
		}
		if op.op == imap.StoreFlagsSet {
			for f := range have {
				if m := a.Mailbox(f); m != nil && !want[f] && labelOf(m) != "" {
					c.remove = append(c.remove, f)
				}
			}
		}
		if len(have)+len(c.add)-len(c.remove) <= 0 {
			a.Unlock()
			return errNoFolderLeft
		}
		changes = append(changes, c)
	}
	a.Unlock()

	for _, c := range changes {
		for _, f := range c.add {
			if _, _, err := a.Copy([]*engine.Message{c.msg}, in, f); err != nil {
				return destinationError(err)
			}
		}
		for _, f := range c.remove {
			a.Lock()
			m := a.Mailbox(f)
			a.Unlock()
			if m != nil {
				a.Expunge(m, func(msg *engine.Message) bool { return engine.EmailID(msg.Key()) == c.id })
			}
		}
	}
	if silent {
		return nil
	}
	return s.writeFlags(w, targets)
}

// labelStore returns the change a STORE's placeholder flag stands for,
// nil for a STORE of real flags.
func (s *Session) labelStore(flags *imap.StoreFlags) *labelOp {
	if len(flags.Flags) != 1 || !strings.HasPrefix(string(flags.Flags[0]), labelFlag) {
		return nil
	}
	cc, ok := s.conn.NetConn().(*compressConn)
	if !ok {
		return nil
	}
	return cc.obj.takeLabelOp(string(flags.Flags[0]))
}

package engine

import (
	"cmp"
	"slices"

	"github.com/emersion/go-imap/v2"
)

// An email's thread comes from the provider's thread ID on any of its
// copies. Without one, the email is a thread of its own, with the
// email's hash: "t" in place of "e".

// threadID returns the thread ID for the provider's thread token, or for
// email id alone when token is "".
func (a *Account) threadID(token, id string) string {
	if token == "" {
		return "t" + id[1:]
	}
	return "t" + hashKey("thread", a.login, token)[:24]
}

// rethread updates the threads of the emails of msgs (a.mu held).
func (a *Account) rethread(added, removed []*Message) {
	seen := map[string]bool{}
	for _, l := range [][]*Message{added, removed} {
		for _, msg := range l {
			id := EmailID(msg.key)
			if seen[id] {
				continue
			}
			seen[id] = true
			a.rethreadEmail(id)
		}
	}
}

func (a *Account) rethreadEmail(id string) {
	var now string
	if msgs := a.emails[id]; len(msgs) > 0 {
		token := ""
		for _, msg := range msgs {
			if msg.thread != "" {
				token = msg.thread
				break
			}
		}
		now = a.threadID(token, id)
	}
	was := a.threadOf[id]
	if now == was {
		return
	}
	if was != "" {
		if delete(a.threads[was], id); len(a.threads[was]) == 0 {
			delete(a.threads, was)
		}
		a.log.touch(KindThread, was, false)
	}
	if now == "" {
		delete(a.threadOf, id)
		return
	}
	if a.threads[now] == nil {
		a.threads[now] = map[string]bool{}
	}
	a.threads[now][id] = true
	a.threadOf[id] = now
	a.log.touch(KindThread, now, false)
	if was != "" {
		// Its threadId changed, and so may its folders' thread counts.
		a.log.touch(KindEmail, id, false)
		for _, msg := range a.emails[id] {
			if m := a.boxes[msg.box]; m != nil {
				a.log.touch(KindMailbox, m.jmapID, true)
			}
		}
	}
}

// setThread gives msg the provider's thread token t, if it has none yet
// (a.mu held).
func (a *Account) setThread(msg *Message, t string, tx *storeTx) {
	if t == "" || msg.thread == t {
		return
	}
	msg.thread = t
	tx.putMessage(msg)
	if msg.box != "" {
		a.rethreadEmail(EmailID(msg.key))
	}
}

// threadless returns the provider's UIDs in folder name of messages with
// no thread token.
func (a *Account) threadless(name string) []imap.UID {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.boxes[name]
	if m == nil {
		return nil
	}
	var out []imap.UID
	for u, msg := range m.atP {
		if msg.thread == "" {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return out
}

// ThreadOf returns the thread ID of email id, "" if there is no such
// email (lock held).
func (a *Account) ThreadOf(id string) string { return a.threadOf[id] }

// Thread returns the email IDs of thread id, oldest first; nil if there
// is no such thread (lock held).
func (a *Account) Thread(id string) []string {
	set := a.threads[id]
	if set == nil {
		return nil
	}
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	slices.SortFunc(out, func(x, y string) int {
		return cmp.Or(a.emails[x][0].date.Compare(a.emails[y][0].date), cmp.Compare(x, y))
	})
	return out
}

// ThreadIDs returns every thread's ID, in no order (lock held).
func (a *Account) ThreadIDs() []string {
	out := make([]string, 0, len(a.threads))
	for id := range a.threads {
		out = append(out, id)
	}
	return out
}

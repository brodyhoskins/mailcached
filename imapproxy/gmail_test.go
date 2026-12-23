package imapproxy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	gmLabelsRe = regexp.MustCompile(`X-GM-LABELS \(([^)]*)\)`)
	gmMsgIDRe  = regexp.MustCompile(`X-GM-MSGID ([0-9]+)`)
	gmThrIDRe  = regexp.MustCompile(`X-GM-THRID ([0-9]+)`)
)

func TestGmailLabels(t *testing.T) {
	e := newEnv(t)
	up := login(t, e.provider, nil)
	appendMsg(t, up, "INBOX", withID(plain(bob, "One", "1"), "<gm-1@test>"))
	appendMsg(t, up, "INBOX", withID(plain(bob, "Two", "2"), "<gm-2@test>"))
	if err := up.Create("Archive", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	rc := dialRaw(t, e.proxy)
	rc.ok(fmt.Sprintf("LOGIN %q %q", alice, password))
	if caps := rc.ok("CAPABILITY"); !strings.Contains(caps[0], "X-GM-EXT-1") {
		t.Fatalf("capabilities %q", caps)
	}
	rc.ok("SELECT INBOX")
	fetched := rc.ok("FETCH 1:* (FLAGS X-GM-MSGID X-GM-THRID X-GM-LABELS)")
	if len(fetched) != 2 {
		t.Fatalf("FETCH %q", fetched)
	}
	first, second := find(t, gmMsgIDRe, fetched[0]), find(t, gmMsgIDRe, fetched[1])
	if first == second || first == "0" {
		t.Fatalf("X-GM-MSGID %s and %s", first, second)
	}
	if find(t, gmThrIDRe, fetched[0]) == find(t, gmThrIDRe, fetched[1]) {
		t.Fatalf("two threads, one X-GM-THRID: %q", fetched)
	}
	if l := find(t, gmLabelsRe, fetched[0]); l != `\Inbox` {
		t.Fatalf("labels %q, want \\Inbox", l)
	}

	// Adding labels copies, creating the folder a new label needs.
	stored := rc.ok(`STORE 1 +X-GM-LABELS (Archive "New Label")`)
	if l := find(t, gmLabelsRe, stored...); l != `Archive "New Label" \Inbox` {
		t.Fatalf("labels after adding %q", l)
	}
	if list := strings.Join(rc.ok(`LIST "" *`), "\n"); !strings.Contains(list, `"New Label"`) {
		t.Fatalf("no folder for the new label: %s", list)
	}
	if res := rc.ok("SEARCH X-GM-LABELS Archive"); !slices.Equal(res, []string{"* SEARCH 1"}) {
		t.Fatalf("SEARCH X-GM-LABELS %q", res)
	}
	if res := rc.ok("SEARCH X-GM-MSGID " + second); !slices.Equal(res, []string{"* SEARCH 2"}) {
		t.Fatalf("SEARCH X-GM-MSGID %q", res)
	}

	// Removing one, silently.
	if res := rc.ok(`STORE 1 -X-GM-LABELS.SILENT (Archive)`); len(res) != 0 {
		t.Fatalf("silent STORE answered %q", res)
	}
	if l := find(t, gmLabelsRe, rc.ok("FETCH 1 X-GM-LABELS")...); l != `"New Label" \Inbox` {
		t.Fatalf("labels after removing %q", l)
	}

	// A message is never left in no folder, and a system label needs its
	// folder.
	if _, status := rc.do(`STORE 2 -X-GM-LABELS (\Inbox)`); !strings.HasPrefix(status, "NO [CANNOT]") {
		t.Fatalf("removing the last label: %s", status)
	}
	if _, status := rc.do(`STORE 2 +X-GM-LABELS (\Starred)`); !strings.HasPrefix(status, "NO [NONEXISTENT]") {
		t.Fatalf("label without a folder: %s", status)
	}

	// Setting the labels removes the others: the message leaves INBOX.
	res := rc.ok(`UID STORE 1 X-GM-LABELS ("New Label")`)
	if !slices.ContainsFunc(res, func(l string) bool { return strings.HasSuffix(l, " EXPUNGE") }) {
		t.Fatalf("no EXPUNGE after leaving INBOX: %q", res)
	}
	rc.ok(`SELECT "New Label"`)
	if l := find(t, gmLabelsRe, rc.ok("FETCH 1 X-GM-LABELS")...); l != `"New Label"` {
		t.Fatalf("labels after setting %q", l)
	}

	// The provider gets the same changes.
	eventually(t, "the label changes at the provider", func() bool {
		return numIn(t, up, "New Label") == 1 && numIn(t, up, "Archive") == 0 && numIn(t, up, "INBOX") == 1
	})
}

func TestParseLabels(t *testing.T) {
	for in, want := range map[string][]string{
		`(\Inbox Work "With space" "Q\"uote")`: {`\Inbox`, "Work", "With space", `Q"uote`},
		`Work`:                                 {"Work"},
		`()`:                                   {},
		`(&AOk-t&AOk-)`:                        {"été"},
	} {
		got, ok := parseLabels(in)
		if !ok || !slices.Equal(got, want) {
			t.Errorf("parseLabels(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{`(Work`, `("open)`} {
		if _, ok := parseLabels(in); ok {
			t.Errorf("parseLabels(%q) accepted", in)
		}
	}
}

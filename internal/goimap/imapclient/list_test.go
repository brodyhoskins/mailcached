package imapclient_test

import (
	"reflect"
	"testing"

	"github.com/emersion/go-imap/v2"
)

func TestList(t *testing.T) {
	client, server := newClientServerPair(t, imap.ConnStateAuthenticated)
	defer client.Close()
	defer server.Close()

	options := imap.ListOptions{
		ReturnStatus: &imap.StatusOptions{
			NumMessages: true,
		},
	}
	mailboxes, err := client.List("", "%", &options).Collect()
	if err != nil {
		t.Fatalf("List() = %v", err)
	}

	if len(mailboxes) != 1 {
		t.Fatalf("List() returned %v mailboxes, want 1", len(mailboxes))
	}
	mbox := mailboxes[0]

	wantNumMessages := uint32(1)
	want := &imap.ListData{
		Delim:   '/',
		Mailbox: "INBOX",
		Status: &imap.StatusData{
			Mailbox:     "INBOX",
			NumMessages: &wantNumMessages,
		},
	}
	if !reflect.DeepEqual(mbox, want) {
		t.Errorf("got %#v but want %#v", mbox, want)
	}
}

func TestLsub(t *testing.T) {
	client, server := newClientServerPair(t, imap.ConnStateAuthenticated)
	defer client.Close()
	defer server.Close()

	for _, name := range []string{"Sub", "Unsub"} {
		if err := client.Create(name, nil).Wait(); err != nil {
			t.Fatalf("Create(%q) = %v", name, err)
		}
	}
	if err := client.Subscribe("Sub").Wait(); err != nil {
		t.Fatalf("Subscribe() = %v", err)
	}

	mailboxes, err := client.Lsub("", "*").Collect()
	if err != nil {
		t.Fatalf("Lsub() = %v", err)
	}
	var names []string
	for _, mbox := range mailboxes {
		names = append(names, mbox.Mailbox)
	}
	if !reflect.DeepEqual(names, []string{"Sub"}) {
		t.Errorf("Lsub() = %v, want [Sub]", names)
	}
}

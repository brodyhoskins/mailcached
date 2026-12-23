package imapclient_test

import (
	"bufio"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/brodyhoskins/mailcached/internal/goimap/imapclient"
	"github.com/emersion/go-imap/v2"
)

func TestFetchGmail(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	client := imapclient.New(clientConn, nil)
	defer client.Close()

	gotCmd := make(chan string, 1)
	go func() {
		br := bufio.NewReader(serverConn)
		serverConn.Write([]byte("* OK [CAPABILITY IMAP4rev1 X-GM-EXT-1] ready\r\n"))
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		gotCmd <- line
		tag, _, _ := strings.Cut(line, " ")
		serverConn.Write([]byte("* 1 FETCH (UID 7 X-GM-MSGID 1278455344230334865 X-GM-THRID 1266894439832287888 " +
			"X-GM-LABELS (\\Inbox \\Sent Work \"With space\" &AOk-t&AOk-))\r\n" +
			tag + " OK done\r\n"))
	}()

	msgs, err := client.FetchGmail(imap.UIDSetNum(7), nil, imapclient.GmailFetchOptions{
		MsgID: true, ThreadID: true, Labels: true,
	}).Collect()
	if err != nil {
		t.Fatalf("FetchGmail() = %v", err)
	}
	if cmd := <-gotCmd; !strings.Contains(cmd, "X-GM-MSGID") || !strings.Contains(cmd, "X-GM-THRID") ||
		!strings.Contains(cmd, "X-GM-LABELS") {
		t.Errorf("command %q lacks a Gmail item", cmd)
	}
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}
	m := msgs[0]
	if m.UID != 7 || m.GmailMsgID != 1278455344230334865 || m.GmailThreadID != 1266894439832287888 {
		t.Errorf("got UID %d, msgid %d, thrid %d", m.UID, m.GmailMsgID, m.GmailThreadID)
	}
	want := []string{"\\Inbox", "\\Sent", "Work", "With space", "été"}
	if !reflect.DeepEqual(m.GmailLabels, want) {
		t.Errorf("labels %q, want %q", m.GmailLabels, want)
	}
}

func TestStoreGmailLabels(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	client := imapclient.New(clientConn, nil)
	defer client.Close()

	gotCmd := make(chan string, 1)
	go func() {
		br := bufio.NewReader(serverConn)
		serverConn.Write([]byte("* OK [CAPABILITY IMAP4rev1 X-GM-EXT-1] ready\r\n"))
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		gotCmd <- line
		tag, _, _ := strings.Cut(line, " ")
		serverConn.Write([]byte("* 1 FETCH (X-GM-LABELS (\\Inbox Work) UID 7)\r\n" + tag + " OK done\r\n"))
	}()

	msgs, err := client.StoreGmailLabels(imap.UIDSetNum(7), imap.StoreFlagsAdd, []string{"\\Inbox", "Work", "With space"}, false).Collect()
	if err != nil {
		t.Fatalf("StoreGmailLabels() = %v", err)
	}
	if cmd := <-gotCmd; !strings.HasSuffix(cmd, `UID STORE 7 +X-GM-LABELS (\Inbox "Work" "With space")`+"\r\n") {
		t.Errorf("command %q", cmd)
	}
	if len(msgs) != 1 || msgs[0].UID != 7 || !reflect.DeepEqual(msgs[0].GmailLabels, []string{"\\Inbox", "Work"}) {
		t.Errorf("got %+v", msgs)
	}
}

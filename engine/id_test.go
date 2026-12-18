package engine

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/brodyhoskins/mailcached/config"
	"github.com/emersion/go-imap/v2"
)

// TestLoginServerIDList checks that a provider answering ID with a list
// does not break the login. go-imap beta.10 fails to parse that reply.
func TestLoginServerIDList(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotID := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "* OK [CAPABILITY IMAP4rev1 ID] ready\r\n")
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			tag, cmd, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
			if strings.HasPrefix(cmd, "ID ") {
				gotID <- cmd
				fmt.Fprint(conn, `* ID ("name" "Cyrus" "version" "3.0")`+"\r\n")
			}
			fmt.Fprintf(conn, "%s OK done\r\n", tag)
		}
	}()

	u := Upstream{Addr: ln.Addr().String(), TLS: config.TLSNone, Timeout: 5 * time.Second}
	c, _, _, err := u.login("", "alice", "secret", &imap.IDData{Name: "mailcached", Version: "1.0"}, nil, nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer c.Close()
	select {
	case cmd := <-gotID:
		if want := `ID ("name" "mailcached" "version" "1.0")`; cmd != want {
			t.Fatalf("sent %q, want %q", cmd, want)
		}
	default:
		t.Fatal("no ID sent")
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatalf("NOOP after login: %v", err)
	}
}

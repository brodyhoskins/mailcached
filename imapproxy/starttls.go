package imapproxy

// STARTTLS done by the wrapper, so that it sees the protocol in the clear
// after it, as with implicit TLS, and COMPRESS, OBJECTID, CONDSTORE,
// NOTIFY and X-GM-EXT-1 work on a STARTTLS port too. go-imap never sees
// STARTTLS: to it the connection is plain, and it takes logins on it
// (InsecureAuth), so the wrapper refuses them until TLS is on. Before TLS
// the capabilities list STARTTLS and LOGINDISABLED, and no AUTH=.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"regexp"
	"time"
)

var (
	starttlsCmdRe = regexp.MustCompile(`(?i)^(\S+) STARTTLS\r?\n$`)
	authMechRe    = regexp.MustCompile(`(?i)(^| )AUTH=\S+`)
	tagRe         = regexp.MustCompile(`^(\S+) `)
)

// handshakeTimeout limits a STARTTLS handshake.
var handshakeTimeout = 30 * time.Second

// preTLSCaps rewrites a capability list for a connection before TLS.
func preTLSCaps(line []byte) []byte {
	m := capListRe.FindIndex(line)
	if m == nil {
		return line
	}
	rest := bytes.TrimLeft(authMechRe.ReplaceAll(line[m[1]:], nil), " ")
	out := append([]byte{}, line[:m[1]]...)
	out = append(out, "STARTTLS LOGINDISABLED "...)
	return append(out, rest...)
}

// beforeTLS reports whether the connection waits for STARTTLS.
func (c *compressConn) beforeTLS() bool { return c.starttls != nil && !c.tlsOn }

// startTLS answers a STARTTLS and does the handshake (readLoop). Input
// the client sent after the command, in the clear, ends the connection:
// it could be an attacker's, injected before TLS (CVE-2011-0411).
func (c *compressConn) startTLS(tag string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.br.Buffered() > 0 {
		return errors.New("input after STARTTLS")
	}
	if _, err := io.WriteString(c.out, tag+" OK Begin TLS negotiation now\r\n"); err != nil {
		return err
	}
	tc := tls.Server(c.Conn, c.starttls)
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return err
	}
	c.wire = tc
	c.br = bufio.NewReader(tc)
	c.in = c.br
	if c.inject != nil {
		c.inject.w = tc
	} else {
		c.out = tc
	}
	c.tlsOn = true
	return nil
}

// refuseLogin answers a LOGIN or AUTHENTICATE before TLS, and drops the
// literals the client sends without waiting (LITERAL+). A synchronizing
// literal gets no go-ahead: the client stops at the refusal.
func (c *compressConn) refuseLogin(line []byte) error {
	tag := "*"
	if m := tagRe.FindSubmatch(line); m != nil {
		tag = string(m[1])
	}
	for {
		n := literalSize(line)
		if n == 0 || !bytes.HasSuffix(bytes.TrimRight(line, "\r\n"), []byte("+}")) {
			break
		}
		if n > maxLine {
			return errors.New("literal too long")
		}
		if _, err := io.CopyN(io.Discard, c.in, n); err != nil {
			return err
		}
		var err error
		if line, err = readLine(c.in); err != nil {
			return err
		}
	}
	return c.reply(tag + " NO [PRIVACYREQUIRED] Use STARTTLS before logging in")
}

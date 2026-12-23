package imapproxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/brodyhoskins/mailcached/engine"
)

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func newStartTLSEnv(t *testing.T) *env {
	return newEnvConf(t, nil, func(_ *engine.Engine, b *Server) { b.TLSConfig = testTLSConfig(t) })
}

func TestStartTLS(t *testing.T) {
	e := newStartTLSEnv(t)
	c, err := net.Dial("tcp", e.proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	rc := &rawClient{t: t, c: c, r: bufio.NewReader(c)}
	greeting, err := rc.r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for _, caps := range []string{greeting, rc.ok("CAPABILITY")[0]} {
		if !strings.Contains(caps, "STARTTLS") || !strings.Contains(caps, "LOGINDISABLED") || strings.Contains(caps, "AUTH=") {
			t.Fatalf("capabilities before TLS %q", caps)
		}
	}

	// No login in the clear, the password in a LITERAL+ literal included.
	if _, status := rc.do(fmt.Sprintf("LOGIN %q %q", alice, password)); !strings.HasPrefix(status, "NO [PRIVACYREQUIRED]") {
		t.Fatalf("LOGIN before TLS: %s", status)
	}
	fmt.Fprintf(c, "x LOGIN {%d+}\r\n%s %q\r\n", len(alice), alice, password)
	if line, _ := rc.r.ReadString('\n'); !strings.HasPrefix(line, "x NO [PRIVACYREQUIRED]") {
		t.Fatalf("LOGIN with a literal before TLS: %q", line)
	}
	if _, status := rc.do("AUTHENTICATE PLAIN"); !strings.HasPrefix(status, "NO [PRIVACYREQUIRED]") {
		t.Fatalf("AUTHENTICATE before TLS: %s", status)
	}

	rc.ok("STARTTLS")
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	rc = &rawClient{t: t, c: tc, r: bufio.NewReader(tc)}
	caps := rc.ok("CAPABILITY")[0]
	if strings.Contains(caps, "STARTTLS") || strings.Contains(caps, "LOGINDISABLED") || !strings.Contains(caps, "AUTH=PLAIN") {
		t.Fatalf("capabilities after TLS %q", caps)
	}
	if _, status := rc.do("STARTTLS"); strings.HasPrefix(status, "OK") {
		t.Fatalf("second STARTTLS: %s", status)
	}
	rc.ok(fmt.Sprintf("LOGIN %q %q", alice, password))
	if caps := rc.ok("CAPABILITY")[0]; !strings.Contains(caps, "X-GM-EXT-1") || !strings.Contains(caps, "OBJECTID") {
		t.Fatalf("capabilities after login %q", caps)
	}
	rc.ok("SELECT INBOX")
	rc.ok("FETCH 1:* (X-GM-LABELS EMAILID)")
}

// TestStartTLSInjection checks that input sent in the clear after
// STARTTLS, which an attacker could have added, ends the connection.
func TestStartTLSInjection(t *testing.T) {
	e := newStartTLSEnv(t)
	c, err := net.Dial("tcp", e.proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "a STARTTLS\r\nb LOGIN %q %q\r\n", alice, password)
	rest, _ := io.ReadAll(r)
	if strings.Contains(string(rest), "a OK") {
		t.Fatalf("STARTTLS with input after it answered %q", rest)
	}
}

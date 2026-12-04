package krb5_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/krb5"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

// The initiator against MIT's own gss-server: a real KDC issues the ticket, our
// Client obtains it and builds the AP-REQ, MIT's acceptor opens it and answers
// with the AP-REP we verify, and a message goes over sealed and comes back as a
// MIC. A stand-in acceptor built from the same reading of RFC 4121 as the
// initiator could only confirm that reading. Fixture and skip rules: see
// judge_test.go.
//
// Sample-protocol flag bits not named there: TOKEN_ENCRYPTED = 0x40.
const (
	tokContextNext = 0x10
	tokEncrypted   = 0x40
)

func TestOurInitiatorAgainstMITAcceptor(t *testing.T) {
	ktPath, service := fixture(t)
	realm := os.Getenv("KRB5_TEST_REALM")
	if realm == "" {
		realm = "FLEET.TEST"
	}
	port := os.Getenv("KRB5_TEST_PORT")
	if port == "" {
		port = "8888"
	}
	skt, err := keytab.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	// MIT's acceptor canonicalises the host in its service name through the
	// resolver, so "nfs@localhost" becomes nfs/<fqdn> and a ticket for
	// nfs/localhost is then "not for us". Prefer the fully qualified host
	// kdc.sh registered; fall back to any host of the service.
	var host string
	for _, e := range skt.Entries {
		if len(e.Principal.Components) != 2 || e.Principal.Components[0] != service {
			continue
		}
		h := e.Principal.Components[1]
		if host == "" || (strings.Contains(h, ".") && !strings.HasPrefix(h, "localhost")) {
			host = h
		}
	}
	if host == "" {
		t.Fatalf("no %s/<host> in %s", service, ktPath)
	}

	// gss-server on a free port, with the service keytab.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gp := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	logPath := filepath.Join(t.TempDir(), "gss-server.log")
	cmd := exec.Command("pkgx", "+kerberos.org", "--", "gss-server", "-port", itoa(gp), "-once", "-verbose",
		"-keytab", ktPath, "-logfile", logPath, service+"@"+host)
	cmd.Env = append(os.Environ(), "KRB5_KTNAME=FILE:"+ktPath)
	var srvOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &srvOut, &srvOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	cl, err := krb5.NewClient(krb5.ClientConfig{Realm: realm, KDCs: []string{"127.0.0.1:" + port}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tgt, err := cl.TGTWithPassword(ctx, "alice", "alicepw")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := cl.ServiceTicket(ctx, tgt, service+"/"+host)
	if err != nil {
		t.Fatal(err)
	}
	in, err := cl.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}

	var conn net.Conn
	for deadline := time.Now().Add(15 * time.Second); ; {
		if conn, err = net.Dial("tcp", "127.0.0.1:"+itoa(gp)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gss-server never listened: %v\n%s", err, serverLog(&srvOut, logPath))
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	rd := bufio.NewReader(conn)

	// gss-client opens with an empty NOOP|CONTEXT_NEXT token announcing that a
	// context follows; gss-server drops the connection without it.
	if err := sendToken(conn, tokNoop|tokContextNext, nil); err != nil {
		t.Fatal(err)
	}
	if err := sendToken(conn, tokContext, in.Token()); err != nil {
		t.Fatal(err)
	}
	_, rep, err := recvToken(rd)
	if err != nil {
		t.Fatalf("no reply from MIT: %v\n%s", err, serverLog(&srvOut, logPath))
	}
	ictx, err := in.Finish(rep)
	if err != nil {
		t.Fatalf("MIT's AP-REP refused: %v\n%s", err, serverLog(&srvOut, logPath))
	}
	if !strings.HasPrefix(ictx.Principal(), "alice@") {
		t.Errorf("principal %q", ictx.Principal())
	}

	msg := []byte("bonjour la flotte")
	sealed, err := ictx.Seal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendToken(conn, tokData|tokWrapped|tokEncrypted|tokSendMIC, sealed); err != nil {
		t.Fatal(err)
	}
	fl, mic, err := recvToken(rd)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("no MIC from MIT: %v\n%s", err, serverLog(&srvOut, logPath))
	}
	if err != nil || fl&tokMIC == 0 {
		t.Fatalf("MIT answered flags %#x, err %v\n%s", fl, err, serverLog(&srvOut, logPath))
	}
	if err := ictx.VerifyMIC(msg, mic); err != nil {
		t.Errorf("MIT's MIC does not verify: %v", err)
	}
	// and an integrity-only token (no confidentiality) is read by MIT too
	w, err := ictx.Wrap(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendToken(conn, tokData|tokWrapped|tokSendMIC, w); err != nil {
		t.Fatal(err)
	}
	fl, mic, err = recvToken(rd)
	if err != nil || fl&tokMIC == 0 {
		t.Fatalf("MIT answered flags %#x, err %v\n%s", fl, err, serverLog(&srvOut, logPath))
	}
	if err := ictx.VerifyMIC(msg, mic); err != nil {
		t.Errorf("MIT's MIC over the wrapped message: %v", err)
	}
	_ = conn.Close()
	t.Logf("our initiator opened a context with MIT gss-server as %s", ictx.Principal())
}

// serverLog is what gss-server said: its output plus its log file, since the
// sample writes its errors to the latter.
func serverLog(out *bytes.Buffer, path string) string {
	b, _ := os.ReadFile(path)
	return out.String() + string(b)
}

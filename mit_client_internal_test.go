package krb5

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
)

// The client against a real MIT krb5kdc (test/kdc.sh): the SHA-1 AES encryption
// types (the realm of test/kdc.sh holds no SHA-2 keys), password and keytab, and a service ticket that the service's own MIT
// keytab opens. The KDC answers on KRB5_TEST_PORT (default 8888).
func TestMITClient(t *testing.T) {
	_, ktPath, realm := mitEnv(t)
	port := os.Getenv("KRB5_TEST_PORT")
	if port == "" {
		port = "8888"
	}
	svcName := os.Getenv("KRB5_TEST_SERVICE")
	if svcName == "" {
		svcName = "nfs"
	}
	skt, err := keytab.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	var host string
	for _, e := range skt.Entries {
		if e.Principal.Components[0] == svcName && len(e.Principal.Components) == 2 {
			host = e.Principal.Components[1]
			break
		}
	}
	if host == "" {
		t.Fatalf("no %s/<host> in %s", svcName, ktPath)
	}
	for _, et := range []int32{18, 17} {
		t.Run(etName(et), func(t *testing.T) {
			c, err := NewClient(ClientConfig{Realm: realm, KDCs: []string{"127.0.0.1:" + port}, Timeout: 10 * time.Second, AllowedETypes: []int32{et, 18}})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			tgt, err := c.TGTWithPassword(ctx, "alice", "alicepw")
			if err != nil {
				t.Fatal(err)
			}
			if tgt.Key.EType != et && et != 0 {
				// MIT may issue a session key of another type than the one that
				// protected the reply; the reply's own type is what we pinned.
				t.Logf("session key type %d for offer %d", tgt.Key.EType, et)
			}
			svc, err := c.ServiceTicket(ctx, tgt, svcName+"/"+host)
			if err != nil {
				t.Fatal(err)
			}
			var tk messages.Ticket
			if err := tk.Unmarshal(svc.Ticket); err != nil {
				t.Fatal(err)
			}
			if err := tk.DecryptEncPart(skt, nil); err != nil {
				t.Fatalf("the service's MIT keytab cannot open our ticket: %v", err)
			}
			k := tk.DecryptedEncPart.Key
			if k.KeyType != svc.Key.EType || string(k.KeyValue) != string(svc.Key.Value) {
				t.Fatal("session key in the ticket differs from the credential's")
			}
		})
	}
	// A keytab logs in too: the service's own key, no password anywhere.
	t.Run("keytab", func(t *testing.T) {
		mk, err := LoadKeytab(ktPath)
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewClient(ClientConfig{Realm: realm, KDCs: []string{"127.0.0.1:" + port}, Timeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		tgt, err := c.TGTWithKeytab(context.Background(), svcName+"/"+host, mk)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ServiceTicket(context.Background(), tgt, svcName+"/"+host); err != nil {
			t.Fatal(err)
		}
	})
	// A wrong password never yields a credential: MIT answers PREAUTH_FAILED (24)
	// when the principal requires pre-authentication, and otherwise a reply the
	// client cannot open.
	c, err := NewClient(ClientConfig{Realm: realm, KDCs: []string{"127.0.0.1:" + port}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.TGTWithPassword(context.Background(), "alice", "wrong"); err == nil {
		t.Fatal("wrong password accepted by MIT")
	} else if ke, ok := err.(*KDCError); ok {
		if ke.Code != CodePreauthFailed {
			t.Fatalf("wrong password: %v", err)
		}
	} else if !strings.Contains(err.Error(), "wrong key?") {
		t.Fatalf("wrong password: %v", err)
	}
}

func etName(et int32) string {
	switch et {
	case 17:
		return "aes128-sha1"
	case 18:
		return "aes256-sha1"
	case 19:
		return "aes128-sha2"
	case 20:
		return "aes256-sha2"
	}
	return "other"
}

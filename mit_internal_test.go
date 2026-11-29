package krb5

import (
	"os"
	"strings"
	"testing"
	"time"
)

// mitEnv returns the paths test/kdc.sh wrote, or skips. KRB5_REQUIRE_JUDGE
// turns the skip into a failure, as in judge_test.go.
func mitEnv(t *testing.T) (ccache, keytab, realm string) {
	t.Helper()
	ccache = strings.TrimPrefix(os.Getenv("KRB5CCNAME"), "FILE:")
	keytab, realm = os.Getenv("KRB5_TEST_KEYTAB"), os.Getenv("KRB5_TEST_REALM")
	if ccache == "" || keytab == "" || realm == "" {
		if os.Getenv("KRB5_REQUIRE_JUDGE") != "" {
			t.Fatal("KRB5CCNAME, KRB5_TEST_KEYTAB and KRB5_TEST_REALM must be set")
		}
		t.Skip("no MIT realm (run test/kdc.sh)")
	}
	return
}

// A ccache written by MIT kinit is read by us; so is the keytab MIT ktadd
// wrote. The oracle is MIT itself: the principal, the TGT's name and the
// enctype are what `klist -e` prints for the same file.
func TestMITCCacheAndKeytab(t *testing.T) {
	ccPath, ktPath, realm := mitEnv(t)
	cc, err := LoadCCache(ccPath)
	if err != nil {
		t.Fatal(err)
	}
	if cc.Version != 4 || cc.Default.String() != "alice@"+realm {
		t.Fatalf("version %d default %s", cc.Version, cc.Default)
	}
	tgt, err := cc.Lookup("krbtgt/"+realm+"@"+realm, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(tgt.Ticket) < 100 || tgt.Ticket[0] != 0x61 { // APPLICATION 1 Ticket
		t.Fatalf("ticket does not look like a DER Ticket: % x", tgt.Ticket[:min(8, len(tgt.Ticket))])
	}
	switch tgt.Key.EType {
	case 17, 18, 19, 20:
	default:
		t.Fatalf("etype %d", tgt.Key.EType)
	}
	if n := len(tgt.Key.Value); n != 16 && n != 32 {
		t.Fatalf("key length %d", n)
	}
	t.Logf("TGT etype %d, ends %s, flags %#x, %d credentials", tgt.Key.EType, tgt.EndTime, tgt.TicketFlags, len(cc.Credentials))

	kt, err := LoadKeytab(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(kt.Entries) == 0 || kt.Entries[0].KVNO == 0 || kt.Entries[0].Principal.Realm != realm {
		t.Fatalf("%+v", kt.Entries)
	}
	t.Logf("keytab: %d entries, first %s kvno %d etype %d", len(kt.Entries), kt.Entries[0].Principal, kt.Entries[0].KVNO, kt.Entries[0].Key.EType)
}

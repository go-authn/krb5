package krb5

import (
	"errors"
	"testing"
	"time"
)

// Two contexts opened in the same microsecond with one ticket must not accept
// each other's AP-REP.
func TestAPRepDoesNotCrossContextsInOneMicrosecond(t *testing.T) {
	f, c, svc := svcCred(t)
	at := time.Now().UTC()
	c.cfg.Now = func() time.Time { return at }
	in1, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	in2, err := c.Initiate(svc)
	if err != nil {
		t.Fatal(err)
	}
	if in1.ctime.Equal(in2.ctime) && in1.cusec == in2.cusec {
		t.Fatalf("two initiators share the stamp %s/%d", in1.ctime, in1.cusec)
	}
	_, rep1, err := New(f.svcKT).Accept(in1.Token())
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err := in2.Finish(rep1); ctx != nil || !errors.Is(err, ErrMutualAuth) {
		t.Fatalf("the second initiator took the first one's AP-REP: ctx=%v err=%v", ctx != nil, err)
	}
	if ctx, err := in1.Finish(rep1); err != nil || ctx == nil {
		t.Fatalf("the first initiator refused its own AP-REP: %v", err)
	}
}

func TestUniqueStamp(t *testing.T) {
	// The last stamp is process-wide: put it back, or every later initiator
	// would be stamped in 2031.
	stampMu.Lock()
	saved := stampLast
	stampLast = time.Time{}
	stampMu.Unlock()
	t.Cleanup(func() {
		stampMu.Lock()
		stampLast = saved
		stampMu.Unlock()
	})
	base := time.Date(2031, 1, 2, 3, 4, 5, 999999000, time.UTC)
	a := uniqueStamp(base)
	if !a.Equal(base) {
		t.Fatalf("a later time was moved: %s, want %s", a, base)
	}
	b := uniqueStamp(base) // the same microsecond
	if !b.Equal(base.Add(time.Microsecond)) || b.Nanosecond()/1000 != 0 || b.Second() != 6 {
		t.Fatalf("the same microsecond gave %s, want the next one, across the second", b)
	}
	c := uniqueStamp(base.Add(-time.Millisecond)) // a small step back stays unique
	if !c.After(b) {
		t.Fatalf("a small clock step back gave %s, not after %s", c, b)
	}
	d := uniqueStamp(c.Add(time.Hour))
	if !d.Equal(c.Add(time.Hour)) {
		t.Fatalf("a later time was moved: %s", d)
	}
	if got := uniqueStamp(d.Add(500 * time.Nanosecond)); !got.After(d) {
		t.Fatalf("a sub-microsecond advance gave %s, not after %s", got, d)
	}
}

// A clock that was ahead and is corrected must not leave later stamps in the
// future: they would be refused with KRB_AP_ERR_SKEW.
func TestUniqueStampRecoversFromAClockThatWasAhead(t *testing.T) {
	stampMu.Lock()
	saved := stampLast
	stampLast = time.Time{}
	stampMu.Unlock()
	t.Cleanup(func() {
		stampMu.Lock()
		stampLast = saved
		stampMu.Unlock()
	})
	now := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	uniqueStamp(now.Add(time.Hour)) // the clock was an hour ahead
	got := uniqueStamp(now)         // and has been corrected
	if !got.Equal(now) {
		t.Fatalf("after the clock was corrected the stamp is %s, want %s", got, now)
	}
	// Still unique among a burst at the corrected time.
	if next := uniqueStamp(now); !next.After(got) || next.Sub(now) > stampMaxLead {
		t.Fatalf("burst stamp %s: want just after %s", next, got)
	}
}

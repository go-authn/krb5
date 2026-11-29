package krb5

import (
	"testing"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

// BenchmarkCCache compares our parser with gokrb5's on the same bytes
// (a v4 cache with two credentials). Run with -cpu 1 -count N, interleaved.
func BenchmarkCCacheOurs(b *testing.B) {
	data := goodCCache(4)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		if _, err := ParseCCache(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCCacheGokrb5(b *testing.B) {
	data := goodCCache(4)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		var c credentials.CCache
		if err := c.Unmarshal(data); err != nil {
			b.Fatal(err)
		}
	}
}

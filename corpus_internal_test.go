package krb5

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// writeCorpus stores seeds in the `go test fuzz v1` format under
// testdata/fuzz/<target>, so the committed corpus runs on every `go test`.
// It runs only with KRB5_WRITE_CORPUS=1; the files are then committed.
func writeCorpus(t *testing.T, target string, seeds map[string][]byte) {
	t.Helper()
	if os.Getenv("KRB5_WRITE_CORPUS") == "" {
		t.Skip("set KRB5_WRITE_CORPUS=1 to regenerate the corpus")
	}
	dir := filepath.Join("testdata", "fuzz", target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, b := range seeds {
		body := fmt.Sprintf("go test fuzz v1\n[]byte(%s)\n", strconv.Quote(string(b)))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWriteCorpusFiles(t *testing.T) {
	cc3, cc4, kt := goodCCache(3), goodCCache(4), goodKeytab()
	writeCorpus(t, "FuzzParseCCache", map[string][]byte{
		"v3": cc3, "v4": cc4, "v4-trunc": cc4[:len(cc4)/2], "v3-huge-count": append(append([]byte(nil), cc3[:20]...), 0xff, 0xff, 0xff, 0xff),
		"header-only": {5, 4, 0, 0}, "v1": {5, 1, 0, 0, 0, 0},
	})
	writeCorpus(t, "FuzzParseKeytab", map[string][]byte{
		"good": kt, "trunc": kt[:len(kt)/2], "hole-huge": {5, 2, 0x80, 0, 0, 1}, "v1": {5, 1, 4, 0, 0, 0, 1, 0},
	})
}

package main

import (
	"bytes"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const realFile = "../../testdata/CaseFolding.txt"

// The committed table is exactly what the generator writes from the committed file.
func TestGeneratedTableIsCurrent(t *testing.T) {
	out := filepath.Join(t.TempDir(), "t.go")
	if err := run(realFile, out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	want := committedTable(t)
	if !bytes.Equal(got, want) {
		t.Fatal("casefold_table.go is stale: run go generate")
	}
	if !strings.Contains(string(got), `const caseFoldVersion = "17.0.0"`) {
		t.Fatal("version not read from the header")
	}
}

// committedTable reads casefold_table.go with LF line endings: a Windows
// checkout may have turned them into CRLF (git autocrlf), the generator writes LF.
func committedTable(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../casefold_table.go")
	if err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

func write(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunRefusals(t *testing.T) {
	real, _ := os.ReadFile(realFile)
	good := string(real)
	dir := t.TempDir()
	for name, c := range map[string]struct{ in, out string }{
		"missing input":  {filepath.Join(dir, "nope"), filepath.Join(dir, "o.go")},
		"not the file":   {write(t, "# hello\n0041; C; 0061;\n"), filepath.Join(dir, "o.go")},
		"bad code point": {write(t, good+"ZZZZ; C; 0061;\n"), filepath.Join(dir, "o.go")},
		"bad mapping":    {write(t, good+"0041; C; QQ;\n"), filepath.Join(dir, "o.go")},
		"unwritable out": {realFile, filepath.Join(dir, "no", "such", "dir", "o.go")},
		"line too long":  {write(t, good+strings.Repeat("x", 1<<20)+"\n"), filepath.Join(dir, "o.go")},
	} {
		err := run(c.in, c.out)
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if name == "missing input" && (err == nil || !strings.Contains(err.Error(), "nope")) {
			t.Errorf("a missing input must be reported by os.Open, naming the file: %v", err)
		}
	}
	formatSource = func([]byte) ([]byte, error) { return nil, os.ErrInvalid }
	defer func() { formatSource = format.Source }()
	if err := run(realFile, filepath.Join(dir, "f.go")); err != os.ErrInvalid {
		t.Errorf("a formatting failure must be returned: %v", err)
	}
	formatSource = format.Source
	// statuses S and T are not C+F and are skipped
	p := write(t, good+"0041; S; 0061;\n0042; T; 0062;\n0043; C\nno semicolons\n")
	out := filepath.Join(dir, "ok.go")
	if err := run(p, out); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(out)
	if !bytes.Equal(a, committedTable(t)) {
		t.Fatal("S and T lines changed the table")
	}
}

func TestRealMain(t *testing.T) {
	if realMain(nil) != 2 {
		t.Fatal("usage status")
	}
	dir := t.TempDir()
	if realMain([]string{realFile, filepath.Join(dir, "x.go"), "extra"}) != 2 {
		t.Fatal("three arguments are a usage error")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.go")); err == nil {
		t.Fatal("a usage error must not write")
	}
	if realMain([]string{filepath.Join(dir, "nope"), filepath.Join(dir, "o.go")}) != 1 {
		t.Fatal("failure status")
	}
	if realMain([]string{realFile, filepath.Join(dir, "o.go")}) != 0 {
		t.Fatal("success status")
	}
	var code int
	osExit = func(c int) { code = c }
	defer func() { osExit = os.Exit }()
	old := os.Args
	os.Args = []string{"gencasefold"}
	defer func() { os.Args = old }()
	main()
	if code != 2 {
		t.Fatalf("main exit %d", code)
	}
}

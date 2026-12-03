package scim

import (
	"net/http"
	"testing"
	"unicode"
)

// A userName cannot start with a combining mark (Mn, Mc, Me): D145 and
// strings.EqualFold disagree on such a string, so the server refuses it.
var combiningFirst = []string{
	"ͅ",           // U+0345 alone
	"́ͅͅ",         // marks only
	"́" + "alice", // acute first
	"ः" + "alice", // Mc: devanagari sign visarga
	"⃝" + "alice", // Me: combining enclosing circle
	"́ͅ" + "Ί",    // the fuzz-found input family
}

func TestValidUserNameRefusesACombiningMarkFirst(t *testing.T) {
	for _, n := range combiningFirst {
		if validUserName(n) {
			t.Errorf("%q starts with a combining mark and must be refused", n)
		}
	}
	// A mark after a base, a letter first and a non-mark symbol first stay valid.
	for _, n := range []string{"é", "aliceͅ", "ᾳ", "Ά", "alͅice", "+1", "é"} {
		if !validUserName(n) {
			t.Errorf("%q must be accepted", n)
		}
	}
	// The classes are exactly Mn, Mc, Me.
	for _, r := range []rune{0x0300, 0x0345, 0x0903, 0x20dd} {
		if !unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) {
			t.Fatalf("U+%04X is not a mark", r)
		}
	}
}

func TestPostUserWithACombiningMarkFirstIs400(t *testing.T) {
	for _, n := range combiningFirst {
		s := &Server{Backend: NewMemory()}
		if code, body := postUser(s, n); code != http.StatusBadRequest {
			t.Errorf("POST userName %q: %d %s, want 400", n, code, body)
		}
	}
	s := &Server{Backend: NewMemory()}
	if code, _ := postUser(s, "é"); code != http.StatusCreated {
		t.Errorf("a mark after a base: %d, want 201", code)
	}
}

// TestFoldKeyFuzzFoundPair: the exact input FuzzFoldKey's oracle used to fail
// on. validUserName refuses it, so the keys need not match; checkFold skips it.
func TestFoldKeyFuzzFoundPair(t *testing.T) {
	a, b := "́ͅ", "Ί"
	if validUserName(a) {
		t.Fatalf("%q must be refused by validUserName", a)
	}
	if !startsWithMark(a) || startsWithMark(b) {
		t.Fatal("startsWithMark")
	}
	checkFold(t, a, b) // skipped, must not fail
}

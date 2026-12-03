package scim

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// scanTaken is the old O(N) implementation of userNameTaken, kept as the
// oracle for the index. It applies the specification itself (D145, from
// CaseFolding.txt: specEqual in foldkey_test.go), sharing no case folding with
// foldKey.
func scanTaken(t testing.TB, m *Memory, name, except string) bool {
	for id, u := range m.users {
		if id != except && specEqual(t, u.UserName, name) {
			return true
		}
	}
	return false
}

// checkIndex fails if names is not exactly the fold of the stored userNames.
func checkIndex(t *testing.T, m *Memory) {
	t.Helper()
	if len(m.names) != len(m.users) {
		t.Fatalf("index has %d entries for %d users", len(m.names), len(m.users))
	}
	for id, u := range m.users {
		if got := m.names[foldKey(u.UserName)]; got != id {
			t.Fatalf("user %q (%q) indexed as %q", id, u.UserName, got)
		}
	}
}

// foldAlphabet: ASCII, the letters whose case orbits have more than two
// members (k/K/Kelvin sign, s/S/long s, the sigmas, the Dz digraphs,
// micro/Mu), dotted and dotless i, a multi-byte letter, invalid bytes, and the
// iota-subscript family with its combining marks.
var foldAlphabet = []string{"a", "A", "k", "K", "K", "s", "S", "ſ", "σ", "ς", "Σ",
	"Ǆ", "ǅ", "ǆ", "µ", "μ", "Μ", "i", "I", "İ", "ı", "é", "É",
	"-", "@", "1", "\xff", "\xfe", "ß", "ẞ",
	"ẘ", "w", "W", "̊", "⁰", "0",
	"ᾳ", "α", "ι", "Ι", "ᾼ", "Α", "ͅ", "ά", "Ά", "ᾴ", "̇"}

func TestFoldKeyMatchesEqualFold(t *testing.T) {
	var all []string
	var gen func(prefix string, n int)
	gen = func(prefix string, n int) {
		all = append(all, prefix)
		if n == 0 {
			return
		}
		for _, a := range foldAlphabet {
			gen(prefix+a, n-1)
		}
	}
	gen("", 2)
	short := append([]string{""}, foldAlphabet...)
	for _, a := range all {
		checkOne(t, a)
		for _, b := range short {
			checkFold(t, a, b)
			checkFold(t, b, a)
		}
	}
	t.Logf("%d names, %d pairs", len(all), 2*len(all)*len(short))
}

// TestFoldKeyAllocations: the ASCII shortcut costs one allocation at most.
func TestFoldKeyAllocations(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { _ = foldKey("alice.Smith") }); n > 1 {
		t.Fatalf("foldKey on an ASCII name: %v allocations, want at most 1", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = foldKey("ａlice.Smith") }); n > 8 {
		t.Fatalf("foldKey on a non-ASCII name: %v allocations", n)
	}
}

// TestFoldKeyTakesTheASCIIFastPath: an ASCII name never reaches the full
// chain, any other name does (the two give the same key for ASCII, so the
// allocation counts cannot tell them apart; the onSlowPath seam can).
func TestFoldKeyTakesTheASCIIFastPath(t *testing.T) {
	var hits int
	onSlowPath = func() { hits++ }
	defer func() { onSlowPath = nil }()
	for _, s := range []string{"", "alice", "Alice.Smith", "\x7f"} {
		foldKey(s)
	}
	if hits != 0 {
		t.Fatalf("ASCII names took the slow path %d times", hits)
	}
	for _, s := range []string{"é", "alicé", "ａlice", "a\x80", "\xff"} {
		foldKey(s)
	}
	if hits != 5 {
		t.Fatalf("non-ASCII names took the slow path %d times, want 5", hits)
	}
}

// TestMemoryIndexAgainstScan drives random creates, replaces and deletes and
// asks, before each write, whether the index and the old scan agree on every
// candidate name; after each write the index must be exactly the stored
// names.
func TestMemoryIndexAgainstScan(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(1, 2))
	m := NewMemory()
	name := func() string {
		var b strings.Builder
		for i := rng.IntN(3) + 1; i > 0; i-- {
			b.WriteString(foldAlphabet[rng.IntN(len(foldAlphabet))])
		}
		return b.String()
	}
	ids := func() string { return fmt.Sprintf("u%d", rng.IntN(12)) }
	for step := 0; step < 20000; step++ {
		id, n := ids(), name()
		for _, probe := range []string{n, strings.ToUpper(n), strings.ToLower(n)} {
			for _, except := range []string{"", id} {
				if m.userNameTaken(probe, except) != scanTaken(t, m, probe, except) {
					t.Fatalf("step %d: %q except %q: index %v, scan %v", step, probe, except, m.userNameTaken(probe, except), scanTaken(t, m, probe, except))
				}
			}
		}
		_, exists := m.users[id]
		wantConflict := func(except string) bool { return scanTaken(t, m, n, except) }
		switch op := rng.IntN(4); {
		case op == 0: // create, also over an existing id (the old name is released)
			want := wantConflict("")
			err := m.CreateUser(ctx, User{ID: id, UserName: n})
			if want != errors.Is(err, ErrConflict) || err != nil && !want {
				t.Fatalf("step %d create %q: %v, scan says conflict=%v", step, n, err, want)
			}
		case op == 1 && exists: // replace
			want := wantConflict(id)
			err := m.ReplaceUser(ctx, User{ID: id, UserName: n}, "")
			if want != errors.Is(err, ErrConflict) || err != nil && !want {
				t.Fatalf("step %d replace %q: %v, scan says conflict=%v", step, n, err, want)
			}
		case op == 2 && exists: // delete
			if err := m.DeleteUser(ctx, id); err != nil {
				t.Fatal(err)
			}
		case op == 3 && exists: // stale replace changes nothing
			if err := m.ReplaceUser(ctx, User{ID: id, UserName: n}, `W/"stale"`); !errors.Is(err, ErrPrecondition) {
				t.Fatalf("stale replace: %v", err)
			}
		}
		checkIndex(t, m)
	}
	if len(m.users) == 0 {
		t.Fatal("the run never held a user")
	}
}

// Through the HTTP layer: PATCH renames, PUT back, conflicts, DELETE frees a name.
func TestMemoryIndexThroughServer(t *testing.T) {
	c, mem := newClient(t)
	const sch = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]`
	_, a, _ := c.do("POST", "/Users", `{`+sch+`,"userName":"Alice"}`)
	_, b, _ := c.do("POST", "/Users", `{`+sch+`,"userName":"bob"}`)
	c.want(409, "POST", "/Users", `{`+sch+`,"userName":"ALICE"}`)
	aid, bid := a["id"].(string), b["id"].(string)
	patch := func(id, name string) int {
		got, _, _ := c.do("PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"`+name+`"}]}`)
		return got
	}
	if got := patch(bid, "aLiCe"); got != 409 {
		t.Fatalf("patch onto a taken name: %d", got)
	}
	if got := patch(aid, "carol"); got != 200 {
		t.Fatalf("patch rename: %d", got)
	}
	if got := patch(bid, "ALICE"); got != 200 {
		t.Fatalf("the old name is free after a rename: %d", got)
	}
	c.want(409, "POST", "/Users", `{`+sch+`,"userName":"Carol"}`)
	c.want(204, "DELETE", "/Users/"+aid, "")
	c.want(201, "POST", "/Users", `{`+sch+`,"userName":"CAROL"}`)
	checkIndex(t, mem)
}

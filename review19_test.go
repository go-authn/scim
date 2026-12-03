package scim

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// narrowing is a Backend that keeps Memory's uniqueness and narrows a list by
// Filter.Equality as the Backend doc requires: with UserNameKey, the one key
// (a database would hold it in an indexed column). Narrowing with
// strings.EqualFold or lower(x) = lower(?) instead breaks the contract: it
// drops "ａlice" for userName eq "alice", which the Server cannot add back.
type narrowing struct{ *Memory }

func (b narrowing) ListUsers(ctx context.Context, f *Filter) ([]User, error) {
	all, err := b.Memory.ListUsers(ctx, nil)
	if err != nil || f == nil {
		return all, err
	}
	attr, want, ok := f.Equality()
	if !ok || attr != "username" {
		return all, nil
	}
	var out []User
	for _, u := range all {
		if UserNameKey(u.UserName) == UserNameKey(want) {
			out = append(out, u)
		}
	}
	return out, nil
}

// R1: the 409 loop the PR closes on Memory is closed on a Backend that narrows
// by Equality with the exported key (a Backend that narrows by plain case
// insensitivity is outside the contract: the Server cannot add back what it
// left out, so the key is exported and the Backend doc says MUST).
func TestReview19NarrowingBackendStillLoopsOn409(t *testing.T) {
	s := &Server{Backend: narrowing{NewMemory()}}
	if code, body := postUser(s, "ａlice"); code != http.StatusCreated {
		t.Fatalf("POST: %d %s", code, body)
	}
	if code, _ := postUser(s, "alice"); code != http.StatusConflict {
		t.Fatalf("POST alice: %d, want 409", code)
	}
	if n := listCount(t, s, `userName eq "alice"`); n != 1 {
		t.Errorf("409 on POST, yet userName eq finds %d users, want 1", n)
	}
}

// lowerUnique is a Backend whose uniqueness is RFC 7643's "case insensitive"
// and no more (a UNIQUE index on lower(user_name)), listing everything.
type lowerUnique struct{ *Memory }

func (b lowerUnique) CreateUser(ctx context.Context, u User) error {
	b.Memory.mu.Lock()
	defer b.Memory.mu.Unlock()
	for _, o := range b.Memory.users {
		if strings.EqualFold(o.UserName, u.UserName) {
			return ErrConflict
		}
	}
	b.Memory.users[u.ID] = u
	return nil
}

func (b lowerUnique) ListUsers(ctx context.Context, _ *Filter) ([]User, error) {
	b.Memory.mu.RLock()
	defer b.Memory.mu.RUnlock()
	var out []User
	for _, u := range b.Memory.users {
		out = append(out, u)
	}
	return out, nil
}

// R2: on such a Backend one userName eq must not answer with two identities
// (an IdP that links on that lookup would pick one): it refuses, see
// TestReview19aRefusesTwoAccountsUnderOneKey.
func TestReview19EqRefusesOnACaseInsensitiveBackend(t *testing.T) {
	s := &Server{Backend: lowerUnique{NewMemory()}}
	for _, n := range []string{"ａlice", "alice"} {
		if code, body := postUser(s, n); code != http.StatusCreated {
			t.Fatalf("POST %q: %d %s", n, code, body)
		}
	}
	if got := listNames(t, s, `userName eq "alice"`); got.code != http.StatusInternalServerError {
		t.Errorf("userName eq on a unique attribute: %d with %d accounts, want 500", got.code, got.total)
	}
}

// R3: the key is applied to any attribute NAMED userName: an extension
// attribute and a sub-attribute inside a value filter, which back no
// uniqueness rule and which the PR says keep lower-casing.
func TestReview19KeyLeaksToOtherAttributesNamedUserName(t *testing.T) {
	res := map[string]any{
		"userName":                 "bob",
		"urn:example:ext:2.0:User": map[string]any{"userName": "ａlice"},
		"emails":                   []any{map[string]any{"value": "x@y", "userName": "ａlice"}},
	}
	for _, src := range []string{
		`urn:example:ext:2.0:User:userName eq "alice"`,
		`emails[userName eq "alice"]`,
	} {
		f, err := ParseFilter(src)
		if err != nil {
			t.Fatal(err)
		}
		if f.Match(res) {
			t.Errorf("%s matched by the userName key, on an attribute that is not the core userName", src)
		}
	}
}

// R4: off the index path the literal's key is recomputed for every stored
// user: one request costs N full D145 chains of a literal of up to 4 KiB.
func TestReview19LiteralKeyComputedPerUser(t *testing.T) {
	const users = 2000
	s := &Server{Backend: NewMemory()}
	for i := range users {
		postUser(s, "user"+strconv.Itoa(i)) // ASCII: the stored side takes the fast path
	}
	lit := strings.Repeat("ﷺ", 1340) // 4020 bytes, each rune 18 runes in NFKD
	filter := `userName eq "` + lit + `" or id eq "x"`
	if len(filter) > MaxFilterBytes {
		t.Fatal(len(filter))
	}
	slow := 0
	onSlowPath = func() { slow++ }
	defer func() { onSlowPath = nil }()
	t0 := time.Now()
	if n := listCount(t, s, filter); n != 0 {
		t.Fatal(n)
	}
	t.Logf("one request, %d users: %d slow-path keys, %v", users, slow, time.Since(t0))
	if slow > 1 {
		t.Errorf("the literal's key was computed %d times for one request, want 1", slow)
	}
}

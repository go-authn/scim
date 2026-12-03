package scim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// A Backend with weaker uniqueness can hold two accounts for one key: the
// Server answers one userName eq with the oldest (ties: the lowest id).
func TestServerUserNameEqReturnsTheOldestOfTwo(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		ida, idb string
		ta, tb   time.Time
		wantID   string
	}{
		{"older wins over lower id", "a", "b", t0.Add(time.Hour), t0, "b"},
		{"older wins, other order", "b", "a", t0, t0.Add(time.Hour), "b"},
		{"tie: lowest id", "b", "a", t0, t0, "a"},
		{"tie: lowest id, other order", "a", "b", t0, t0, "a"},
	} {
		m := NewMemory()
		for _, u := range []User{
			{ID: c.ida, UserName: "ａlice", Meta: Meta{Created: c.ta}},
			{ID: c.idb, UserName: "alice", Meta: Meta{Created: c.tb}},
		} {
			m.users[u.ID] = u
		}
		s := &Server{Backend: lowerUnique{m}}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/Users?filter="+url.QueryEscape(`userName eq "alice"`), nil))
		var r struct {
			Resources []struct {
				ID string `json:"id"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || len(r.Resources) != 1 || r.Resources[0].ID != c.wantID {
			t.Errorf("%s: %s, want only %s", c.name, w.Body.String(), c.wantID)
		}
	}
}

// Every string operator on userName works on UserNameKey of both sides, for
// the 10 pairs of filterPairs (stored p[0], looked up p[1], one key).
func TestFilterUserNameEveryOperatorUsesTheKey(t *testing.T) {
	type c struct {
		name   string
		stored func(string) string
		lit    func(string) string
		op     string
		want   bool
	}
	same := func(s string) string { return s }
	pre := func(s string) string { return s + "zz" }
	suf := func(s string) string { return "zz" + s }
	mid := func(s string) string { return "zz" + s + "zz" }
	a := func(s string) string { return s + "a" }
	b := func(s string) string { return s + "b" }
	cases := []c{
		{"eq", same, same, "eq", true},
		{"ne", same, same, "ne", false},
		{"sw", pre, same, "sw", true},
		{"ew", suf, same, "ew", true},
		{"co", mid, same, "co", true},
		{"co absent", same, mid, "co", false},
		{"ge equal", same, same, "ge", true},
		{"le equal", same, same, "le", true},
		{"gt equal", same, same, "gt", false},
		{"lt equal", same, same, "lt", false},
		{"gt above", b, a, "gt", true},
		{"ge above", b, a, "ge", true},
		{"lt above", b, a, "lt", false},
		{"le above", b, a, "le", false},
		{"lt below", a, b, "lt", true},
		{"le below", a, b, "le", true},
		{"gt below", a, b, "gt", false},
	}
	for _, p := range filterPairs {
		for _, tc := range cases {
			src := "userName " + tc.op + " " + strconv.Quote(tc.lit(p[1]))
			f, err := ParseFilter(src)
			if err != nil {
				t.Fatal(err)
			}
			res := map[string]any{"userName": tc.stored(p[0])}
			if got := f.Match(res); got != tc.want {
				t.Errorf("%s: stored %q, filter %s: %v, want %v", tc.name, tc.stored(p[0]), src, got, tc.want)
			}
		}
	}
}

// The attribute named in full (RFC 7644 §3.10: names are case-insensitive)
// takes the key; an extension's userName and a userName inside a value filter
// are other attributes and keep lower-casing.
func TestFilterUserNameQualifiedAndValueFilters(t *testing.T) {
	res := map[string]any{
		"userName":                 "ａlice",
		"urn:example:ext:2.0:User": map[string]any{"userName": "ａlice"},
		"emails":                   []any{map[string]any{"value": "x@y", "userName": "ａlice"}},
	}
	for src, want := range map[string]bool{
		`urn:ietf:params:scim:schemas:core:2.0:User:userName sw "a"`:     true,
		`URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:USERNAME co "lic"`:   true,
		`urn:ietf:params:scim:schemas:core:2.0:User:USERNAME eq "ALICE"`: true,
		`USERNAME eq "alice"`:                                                    true,
		`urn:example:ext:2.0:User:userName eq "alice"`:                           false,
		`urn:example:ext:2.0:User:userName sw "a"`:                               false,
		`emails[userName eq "alice"]`:                                            false,
		`emails[value eq "x@y" and userName sw "a"]`:                             false,
		`urn:ietf:params:scim:schemas:core:2.0:User:emails[userName eq "alice"]`: false,
	} {
		f, err := ParseFilter(src)
		if err != nil {
			t.Fatal(src, err)
		}
		if got := f.Match(res); got != want {
			t.Errorf("%s: %v, want %v", src, got, want)
		}
	}
}

// The literal's key is computed once per compare node (at parse time), not
// once per stored user. The seam counts exactly.
func TestFilterLiteralKeyComputedOncePerNode(t *testing.T) {
	slow := 0
	onSlowPath = func() { slow++ }
	defer func() { onSlowPath = nil }()
	f, err := ParseFilter(`userName eq "ａlice" or userName sw "ａb" and id eq "x"`)
	if err != nil {
		t.Fatal(err)
	}
	if slow != 2 {
		t.Fatalf("parse computed %d keys for 2 userName literals, want 2", slow)
	}
	slow = 0
	for range 100 {
		f.Match(map[string]any{"userName": "bob", "id": "y"}) // ASCII stored: no slow path
	}
	if slow != 0 {
		t.Errorf("matching 100 users computed %d keys of the literal, want 0", slow)
	}
}

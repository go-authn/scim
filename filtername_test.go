package scim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// Pairs (stored, looked up) that share a D145 key: POST of the second answers
// 409 beside the first, so the filter must find the first.
var filterPairs = [][2]string{
	{"⁰", "0"},         // superscript zero
	{"ϲ", "Σ"},         // lunate sigma, capital sigma
	{"ａlice", "alice"}, // fullwidth a
	{"ſ", "s"},         // long s
	{"ᾳ", "αι"},        // iota subscript, review A
	{"ß", "ss"},        // sharp s
	{"ﬁ", "FI"},        // fi ligature
	{"İ", "i̇"},        // dotted capital I
	{"ᾴ", "Άͅ"},        // review B
	{"áͅ", "Áͅ"},     // marks in the other order: NFD sorts them
}

func listCount(t *testing.T, s *Server, filter string) int {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/Users?filter="+url.QueryEscape(filter), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %q: %d %s", filter, w.Code, w.Body.String())
	}
	var r struct {
		TotalResults int `json:"totalResults"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r.TotalResults
}

func TestFilterUserNameEqFindsWhatPostRefuses(t *testing.T) {
	for _, p := range filterPairs {
		s := &Server{Backend: NewMemory()}
		if code, body := postUser(s, p[0]); code != http.StatusCreated {
			t.Fatalf("POST %q: %d %s", p[0], code, body)
		}
		if code, _ := postUser(s, p[1]); code != http.StatusConflict {
			t.Fatalf("POST %q beside %q: %d, want 409", p[1], p[0], code)
		}
		q := strconv.Quote(p[1])
		for _, f := range []string{
			"userName eq " + q,                   // the index lookup
			"userName eq " + q + ` or id eq "x"`, // the match on each user
			"not (userName ne " + q + ")",        // ne is eq's negation
			"urn:ietf:params:scim:schemas:core:2.0:User:userName eq " + q,
		} {
			if n := listCount(t, s, f); n != 1 {
				t.Errorf("stored %q, filter %s: %d results, want 1", p[0], f, n)
			}
		}
		if n := listCount(t, s, "userName eq "+strconv.Quote("zzz")); n != 0 {
			t.Errorf("a name that is not stored matched %d users", n)
		}
	}
}

// ne is the negation of the same comparison: it excludes the D145-equal user
// and keeps the others.
func TestFilterUserNameNe(t *testing.T) {
	s := &Server{Backend: NewMemory()}
	postUser(s, "ａlice")
	postUser(s, "bob")
	if n := listCount(t, s, `userName ne "alice"`); n != 1 {
		t.Errorf("ne alice: %d users, want 1 (bob)", n)
	}
	if n := listCount(t, s, `userName ne "carol"`); n != 2 {
		t.Errorf("ne carol: %d users, want 2", n)
	}
	if n := listCount(t, s, `userName ne "ALICE" and userName ne "bob"`); n != 0 {
		t.Errorf("ne ALICE and ne bob: %d users, want 0", n)
	}
}

// A string comparison never matches a value that is not a string.
func TestFilterStringOperatorOnANonStringValue(t *testing.T) {
	s := &Server{Backend: NewMemory()}
	w := httptest.NewRecorder()
	body := `{"schemas":["` + UserSchema + `"],"userName":"dora","active":true}`
	s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/Users", strings.NewReader(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("POST: %d %s", w.Code, w.Body.String())
	}
	if n := listCount(t, s, `active co ""`); n != 0 {
		t.Errorf("a string operator matched a boolean: %d", n)
	}
}

// Attributes other than userName keep simple lower-casing: no uniqueness rule
// rests on them. (userName's own operators: TestFilterUserNameEveryOperatorUsesTheKey.)
func TestFilterOtherAttributesStayLowerCase(t *testing.T) {
	s := &Server{Backend: NewMemory()}
	postUser(s, "Alice")
	if n := listCount(t, s, `userName sw "ali"`); n != 1 {
		t.Errorf("sw: %d", n)
	}
	if n := listCount(t, s, "userName co \"ａ\""); n != 1 {
		t.Errorf("co on userName uses the key: %d, want 1", n)
	}
	if n := listCount(t, s, "displayName co \"ａ\""); n != 0 {
		t.Errorf("co on another attribute is not compatibility-folded: %d", n)
	}
}

func BenchmarkListUsersUserNameEq(b *testing.B) {
	m := NewMemory()
	s := &Server{Backend: m}
	for i := range 2000 {
		postUser(s, "user"+strconv.Itoa(i)+"é")
	}
	f, err := ParseFilter("userName eq \"USER1999É\"")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if us, _ := m.ListUsers(b.Context(), f); len(us) != 1 {
			b.Fatal("not found")
		}
	}
}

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

type listed struct {
	code  int
	total int
	names []string
	body  string
}

func listNames(t *testing.T, s *Server, filter string) listed {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/Users?filter="+url.QueryEscape(filter), nil))
	var r struct {
		TotalResults int `json:"totalResults"`
		Resources    []struct {
			UserName string `json:"userName"`
		}
	}
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	out := listed{code: w.Code, total: r.TotalResults, body: w.Body.String()}
	for _, u := range r.Resources {
		out.names = append(out.names, u.UserName)
	}
	return out
}

// twoUnderOneKey: a weaker Backend holding the look-alike first, then alice.
func twoUnderOneKey(t *testing.T) (*Server, *[]error) {
	t.Helper()
	var logged []error
	s := &Server{Backend: lowerUnique{NewMemory()}, ErrorLog: func(err error) { logged = append(logged, err) }}
	for _, n := range []string{"ａlice", "alice"} {
		if code, body := postUser(s, n); code != http.StatusCreated {
			t.Fatalf("POST %q: %d %s", n, code, body)
		}
	}
	return s, &logged
}

// S1 (A round 2): two accounts under one key are never answered with one of
// them (the oldest was the look-alike): the list refuses with 500, says
// nothing in the body, and the log names the ids, not the names.
func TestReview19aRefusesTwoAccountsUnderOneKey(t *testing.T) {
	s, logged := twoUnderOneKey(t)
	got := listNames(t, s, `userName eq "alice"`)
	if got.code != http.StatusInternalServerError || len(got.names) != 0 {
		t.Fatalf("code %d, names %q, want 500 and no account", got.code, got.names)
	}
	if strings.Contains(got.body, "alice") || strings.Contains(got.body, "ａ") {
		t.Errorf("the body discloses a name: %s", got.body)
	}
	if len(*logged) != 1 {
		t.Fatalf("ErrorLog got %d entries, want 1", len(*logged))
	}
	msg := (*logged)[0].Error()
	if strings.Contains(msg, "alice") || strings.Contains(msg, "ａ") {
		t.Errorf("the log names a userName: %s", msg)
	}
	for _, id := range userIDs(t, s) {
		if !strings.Contains(msg, id) {
			t.Errorf("the log does not name id %s: %s", id, msg)
		}
	}
}

func userIDs(t *testing.T, s *Server) []string {
	t.Helper()
	us, err := s.Backend.ListUsers(t.Context(), nil)
	if err != nil || len(us) != 2 {
		t.Fatal(err, len(us))
	}
	return []string{us[0].ID, us[1].ID}
}

// S2: the refusal is on the matched set, not on the filter's spelling: every
// shape that matches both accounts refuses; a shape that matches one does not.
func TestReview19aRefusalDoesNotDependOnTheSpelling(t *testing.T) {
	s, _ := twoUnderOneKey(t)
	for _, f := range []string{
		`userName eq "alice"`,
		`userName eq "alice" and userName pr`,
		`userName eq "alice" or id eq "none"`,
		`not (userName ne "alice")`,
		`userName ge "alice" and userName le "alice"`,
		`userName pr`,
		`userName co "lic"`,
		`userName sw "a" and not (userName eq "bob")`,
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "ALICE"`,
	} {
		if got := listNames(t, s, f); got.code != http.StatusInternalServerError || got.total != 0 {
			t.Errorf("%s: %d with %d accounts, want 500", f, got.code, got.total)
		}
	}
	for _, f := range []string{`userName eq "bob"`, `id eq "none"`, `displayName pr`} {
		if got := listNames(t, s, f); got.code != http.StatusOK || got.total != 0 {
			t.Errorf("%s matches nobody: %d with %d accounts, want 200 and 0", f, got.code, got.total)
		}
	}
	// A page of one is not a way round: the check is on the whole match.
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/Users?count=1&filter="+url.QueryEscape(`userName pr`), nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("count=1: %d, want 500", w.Code)
	}
}

// Distinct keys are not a violation: two users matched by one filter list.
func TestReview19aDistinctUsersListNormally(t *testing.T) {
	s := &Server{Backend: lowerUnique{NewMemory()}, ErrorLog: func(error) { t.Error("logged") }}
	postUser(s, "ａlice")
	postUser(s, "bob")
	if got := listNames(t, s, `userName pr`); got.code != http.StatusOK || got.total != 2 {
		t.Errorf("%d with %d accounts, want 200 and 2", got.code, got.total)
	}
}

// Users with no userName at all share no key: two of them matched by one
// filter are not a duplicate.
func TestReview19aUsersWithoutUserNameAreNotDuplicates(t *testing.T) {
	m := NewMemory()
	m.users["a"] = User{ID: "a"}
	m.users["b"] = User{ID: "b"}
	s := &Server{Backend: m, ErrorLog: func(error) { t.Error("logged") }}
	if got := listNames(t, s, `userName pr or id pr`); got.code != http.StatusOK || got.total != 2 {
		t.Errorf("%d with %d accounts, want 200 and 2", got.code, got.total)
	}
}

// S3: the stored name's key is computed once per user per request, however
// many userName clauses the filter has: at most users + literals.
func TestReview19aStoredKeyComputedOncePerUser(t *testing.T) {
	const users = 500
	s := &Server{Backend: NewMemory()}
	for i := range users {
		if code, body := postUser(s, strconv.Itoa(i)+strings.Repeat("ﷺ", 80)); code != http.StatusCreated {
			t.Fatalf("POST: %d %s", code, body)
		}
	}
	var b strings.Builder
	clauses := 0
	for b.Len()+22 < MaxFilterBytes {
		if clauses > 0 {
			b.WriteString(" and ")
		}
		b.WriteString(`userName ne "a"`)
		clauses++
	}
	slow := 0
	onSlowPath = func() { slow++ }
	defer func() { onSlowPath = nil }()
	got := listNames(t, s, b.String())
	t.Logf("one request, %d users, %d clauses: %d slow-path keys (code %d, total %d)", users, clauses, slow, got.code, got.total)
	if got.code != http.StatusOK || got.total != users {
		t.Fatalf("code %d total %d", got.code, got.total)
	}
	if slow > users {
		t.Errorf("%d keys computed for %d users in one request, want at most one per user (literals are ASCII)", slow, users)
	}
}

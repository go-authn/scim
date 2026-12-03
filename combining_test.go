package scim

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// D145 is the definition of uniqueness. NFD reorders marks and strings.EqualFold
// does not, so on these pairs EqualFold is true and the keys differ. The key is
// right and the EqualFold implication is what does not hold (checkFold rule 1
// is limited to NFD-stable inputs).
var equalFoldDiffers = [][2]string{
	{"áͅ", "aΊ"}, // iota subscript before / after the acute
}

func TestFoldKeyEqualFoldDiffers(t *testing.T) {
	for _, p := range equalFoldDiffers {
		a, b := p[0], p[1]
		if !strings.EqualFold(a, b) {
			t.Errorf("%q %q: EqualFold must be true for this pair", a, b)
		}
		if foldKey(a) == foldKey(b) {
			t.Errorf("%q %q: D145 keeps them apart, keys are equal", a, b)
		}
		if specEqual(t, a, b) {
			t.Errorf("%q %q: the D145 oracle says equal", a, b)
		}
		checkFold(t, a, b) // all four rules hold: (1) is stated on the NFD/NFKD spellings, not the raw strings
	}
}

// TestFoldKeyFuzzFoundPair: the pair FuzzFoldKey found. It used to fail the
// EqualFold implication; the key was right, the oracle was not.
func TestFoldKeyFuzzFoundPair(t *testing.T) {
	a, b := "́ͅ", "Ί"
	if !validUserName("a" + a) {
		t.Fatal("a name with marks after a base must be valid")
	}
	checkFold(t, a, b)
}

// A name that starts with a combining mark is a valid userName for the
// server and, above all, a stored one stays editable: an IdP deprovisions with
// PATCH active=false, and that must not fail on the name.
func TestStoredUserWithACombiningMarkFirstCanBePatched(t *testing.T) {
	for _, name := range []string{"ͅ", "́alice", "ःalice", "⃝alice"} {
		m := NewMemory()
		u := User{ID: "id-1", UserName: name, Schemas: []string{UserSchema}}
		if err := m.CreateUser(context.Background(), u); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		s := &Server{Backend: m}
		body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/Users/"+u.ID, strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("PATCH active=false on %q: %d %s", name, w.Code, w.Body.String())
		}
		got, err := m.GetUser(context.Background(), u.ID)
		if err != nil || got.Enabled() {
			t.Errorf("%q: still active (%v)", name, err)
		}
	}
}

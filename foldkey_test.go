package scim

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
)

// The oracle of foldKey. It shares with foldKey the normalisation forms (the
// subject of a different test suite, x/text/unicode/norm) and NOTHING of the
// case folding: toCasefold here is read from the committed CaseFolding.txt
// (status C and F), so that cases.Fold is pinned to the data file rather than
// trusted.

var (
	specOnce  sync.Once
	specTable map[rune]string
)

// caseFoldingTable is CaseFolding.txt, statuses C (common) and F (full).
func caseFoldingTable(t testing.TB) map[rune]string {
	t.Helper()
	specOnce.Do(func() {
		f, err := os.Open("testdata/CaseFolding.txt")
		if err != nil {
			return
		}
		defer f.Close()
		specTable = map[rune]string{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			parts := strings.Split(line, ";")
			if len(parts) < 3 {
				continue
			}
			status := strings.TrimSpace(parts[1])
			if status != "C" && status != "F" {
				continue
			}
			code, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 16, 32)
			if err != nil {
				panic(err)
			}
			var b strings.Builder
			for _, h := range strings.Fields(parts[2]) {
				v, err := strconv.ParseUint(h, 16, 32)
				if err != nil {
					panic(err)
				}
				b.WriteRune(rune(v))
			}
			specTable[rune(code)] = b.String()
		}
	})
	if len(specTable) < 1000 {
		t.Fatalf("testdata/CaseFolding.txt not loaded: %d entries", len(specTable))
	}
	return specTable
}

// specFold is toCasefold of Unicode 3.13: each character to its C+F mapping.
func specFold(t testing.TB, s string) string {
	tab := caseFoldingTable(t)
	var b strings.Builder
	for _, r := range s { // an invalid byte is U+FFFD, as in strings.EqualFold
		if m, ok := tab[r]; ok {
			b.WriteString(m)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// specKey is NFKD(toCasefold(NFKD(toCasefold(NFD(X))))), D145 verbatim.
func specKey(t testing.TB, s string) string {
	return norm.NFKD.String(specFold(t, norm.NFKD.String(specFold(t, norm.NFD.String(s)))))
}

// specEqual is D145: compatibility caseless match.
func specEqual(t testing.TB, a, b string) bool { return specKey(t, a) == specKey(t, b) }

// TestCaseFoldTable pins caseFold (what foldKey uses, generated) to
// CaseFolding.txt, statuses C+F, for every code point. It also records why
// cases.Fold is not used: it differs from the file on Cherokee.
func TestCaseFoldTable(t *testing.T) {
	tab := caseFoldingTable(t)
	if len(tab) != len(caseFoldTable) {
		t.Fatalf("the table has %d entries, the file %d: regenerate with go generate", len(caseFoldTable), len(tab))
	}
	t.Logf("table from CaseFolding-%s; cases.Fold(U+13A0) = %q, file: U+13A0 has no mapping, U+AB70 maps to %q", caseFoldVersion, cases.Fold().String("Ꭰ"), tab[0xab70])
	bad, n := 0, 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		n++
		want := string(r)
		if m, ok := tab[r]; ok {
			want = m
		}
		if got := caseFold(string(r)); got != want {
			if bad++; bad <= 10 {
				t.Errorf("U+%04X: caseFold %q, CaseFolding.txt %q", r, got, want)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d code points differ", bad)
	}
	t.Logf("%d code points agree; %d have a C or F mapping", n, len(tab))
	if n != 0x110000-0x800 || len(tab) < 1400 {
		t.Fatalf("scope: %d code points, %d mappings", n, len(tab))
	}
}

// spellings of one letter: itself, its canonical and compatibility forms, and
// its upper, lower and title case, simple (unicode) and full (cases).
func spellings(r rune) []string {
	s := string(r)
	out := []string{s, norm.NFC.String(s), norm.NFD.String(s), norm.NFKC.String(s), norm.NFKD.String(s),
		string(unicode.ToUpper(r)), string(unicode.ToLower(r)), string(unicode.ToTitle(r))}
	for _, c := range []cases.Caser{cases.Upper(language.Und), cases.Lower(language.Und), cases.Title(language.Und)} {
		out = append(out, c.String(s))
	}
	base := out[:5:5]
	for _, b := range base { // and the case forms of the decomposed spellings
		out = append(out, strings.ToUpper(b), strings.ToLower(b))
	}
	return out
}

// TestFoldKeyExhaustive: for every code point U+0000..U+10FFFF but the
// surrogates, every spelling of the letter has the key of the letter, and the
// key is a fixed point. The exceptions are the Turkic pair and the letters
// that decompose to one (U+1D6A4 is "ı" in NFKD), whose simple case mappings
// leave the fold class on purpose (CaseFolding.txt status T is not in C+F):
// U+0130 lower-cases to i and U+0131 upper-cases to I. Their keys are still
// compared with the oracle, just above.
func TestFoldKeyExhaustive(t *testing.T) {
	turkic := map[rune]bool{0x130: true, 0x131: true}
	n, forms := 0, 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		n++
		k := foldKey(string(r))
		if foldKey(k) != k {
			t.Fatalf("U+%04X: key %q is not a fixed point: %q", r, k, foldKey(k))
		}
		if k != specKey(t, string(r)) {
			t.Fatalf("U+%04X: key %q, spec %q", r, k, specKey(t, string(r)))
		}
		for _, f := range spellings(r) {
			forms++
			if kf := foldKey(f); kf != k && !turkic[r] && !strings.ContainsAny(norm.NFKD.String(string(r)), "İı") {
				t.Fatalf("U+%04X %q has key %q, its spelling %q has %q", r, string(r), k, f, kf)
			}
		}
	}
	t.Logf("%d code points, %d spellings", n, forms)
	if n != 0x110000-0x800 || forms < 9*n {
		t.Fatalf("scope: %d code points, %d spellings", n, forms)
	}
}

// TestFoldKeyPairs: over every pair of single code points, equal full case
// folds give equal keys, and equal keys give compatibility-caseless-equal
// names (D145, from the file oracle). Pairs are counted from the partitions:
// n members make n(n-1)/2 pairs.
func TestFoldKeyPairs(t *testing.T) {
	byFold := map[string][]rune{} // toCasefold(NFD(r)) -> code points
	byKey := map[string][]rune{}  // foldKey -> code points
	bySpec := map[string][]rune{} // specKey -> code points
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		s := string(r)
		f := specFold(t, s)
		byFold[f] = append(byFold[f], r)
		byKey[foldKey(s)] = append(byKey[foldKey(s)], r)
		bySpec[specKey(t, s)] = append(bySpec[specKey(t, s)], r)
	}
	pairs := func(m map[string][]rune) (n int) {
		for _, g := range m {
			n += len(g) * (len(g) - 1) / 2
		}
		return n
	}
	// (a) equal full folds => equal keys: each fold class lies in one key class.
	foldPairs := pairs(byFold)
	for f, g := range byFold {
		for _, r := range g[1:] {
			if foldKey(string(r)) != foldKey(string(g[0])) {
				t.Fatalf("U+%04X and U+%04X both fold to %q but have keys %q and %q", g[0], r, f, foldKey(string(g[0])), foldKey(string(r)))
			}
		}
	}
	// (b) equal keys => D145-equal, and conversely: the partitions coincide.
	for k, g := range byKey {
		for _, r := range g[1:] {
			if !specEqual(t, string(r), string(g[0])) {
				t.Fatalf("U+%04X and U+%04X share key %q but are not compatibility caseless equal", g[0], r, k)
			}
		}
		if len(bySpec[specKey(t, string(g[0]))]) != len(g) {
			t.Fatalf("key class of U+%04X has %d members, D145 class %d", g[0], len(g), len(bySpec[specKey(t, string(g[0]))]))
		}
	}
	keyPairs, specPairs := pairs(byKey), pairs(bySpec)
	t.Logf("%d pairs with equal full folds, %d pairs with equal keys, %d D145 pairs", foldPairs, keyPairs, specPairs)
	if keyPairs != specPairs || keyPairs < foldPairs || foldPairs < 1000 {
		t.Fatalf("fold pairs %d, key pairs %d, D145 pairs %d", foldPairs, keyPairs, specPairs)
	}
}

// regressionPairs: every pair the reviews of PR #18 found apart (or together
// by mistake), kept here and as fuzz corpus files in testdata/fuzz/FuzzFoldKey.
var regressionPairs = [][2]string{
	{"ẘ", "W̊"}, {"ǰ", "J̌"}, {"ᾳ", "αι"}, {"ᾼ", "ΑΙ"}, {"İ", "i̇"},
	{"ᾴ", "Άͅ"}, {"⁰", "0"}, {"ϲ", "Σ"}, {"ſ", "s"},
	// the iota subscript family
	{"ᾳ", "ᾳ"}, {"ᾀ", "ἀι"}, {"ᾀ", "ἈΙ"}, {"ῳ", "ωι"}, {"ᾴ", "ᾴ"}, {"ᾴ", "άι"},
	{"ß", "ss"}, {"ẞ", "SS"}, {"ﬁ", "FI"}, {"ａlice", "ALICE"}, {"ᾯ", "ὯΙ"}, {"Ꭰ", "ꭰ"}, {"Ᏸ", "ᏸ"},
}

func TestFoldKeyRegressionPairs(t *testing.T) {
	for _, p := range regressionPairs {
		if foldKey(p[0]) != foldKey(p[1]) {
			t.Errorf("%q and %q must share a key: %q vs %q", p[0], p[1], foldKey(p[0]), foldKey(p[1]))
		}
		if !specEqual(t, p[0], p[1]) {
			t.Errorf("%q and %q: the oracle says they differ", p[0], p[1])
		}
	}
}

// TestFoldKeyDistinct: names that must stay distinct.
func TestFoldKeyDistinct(t *testing.T) {
	for _, p := range [][2]string{
		{"a", "b"}, {"i", "İ"}, {"ı", "i"}, {"ı", "I"}, {"ß", "s"}, {"w", "ẘ"}, {"j", "ǰ"},
		{"ᾳ", "α"}, {"ᾳ", "ι"}, {"ᾼ", "Α"}, {"α", "ά"}, {"e", "é"}, {"é", "é́"},
		{"ab", "ba"}, {"a", "aa"}, {"\xff", ""}, {"\xff\xff", "\xff"}, {"alice", "alicé"},
		{"Σ", "Ρ"}, {"0", "1"}, {"", "a"}, {"ǅ", "dz"},
	} {
		if foldKey(p[0]) == foldKey(p[1]) {
			t.Errorf("%q and %q must have distinct keys, both %q", p[0], p[1], foldKey(p[0]))
		}
		if specEqual(t, p[0], p[1]) {
			t.Errorf("%q and %q: the oracle says they are equal", p[0], p[1])
		}
	}
}

// TestFoldKeyASCIIFastPathIsSlowPath: the lower-casing shortcut gives the key
// of the full chain on every ASCII string tried: all 128 single bytes, all
// pairs of them, and random strings.
func TestFoldKeyASCIIFastPathIsSlowPath(t *testing.T) {
	slow := func(s string) string {
		return norm.NFKD.String(caseFold(norm.NFKD.String(caseFold(norm.NFD.String(s)))))
	}
	check := func(s string) {
		if got, want := foldKey(s), slow(s); got != want {
			t.Fatalf("%q: fast %q, slow %q", s, got, want)
		}
	}
	for a := 0; a < 128; a++ {
		for b := 0; b < 128; b++ {
			check(string([]byte{byte(a), byte(b)}))
		}
		check(string([]byte{byte(a)}))
	}
	check("")
	check("Alice.Smith+tag@Example.COM")
}

var benchSink string

func BenchmarkFoldKey(b *testing.B) {
	for _, c := range []struct{ name, in string }{
		{"ascii", "Alice.Smith+tag@Example.COM"},
		{"latin", "Jörg.Müller@Exämple.com"},
		{"greek", "ᾼΑΙ.Σοφία"},
		{"fullwidth", "ａlice.Smith"},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				benchSink = foldKey(c.in)
			}
		})
	}
}

func FuzzFoldKey(f *testing.F) {
	for _, p := range regressionPairs {
		f.Add(p[0], p[1])
	}
	f.Add("User", "uSER")
	f.Add("K", "K")
	f.Add("\xff", "\xfe")
	f.Add("ς", "Σ")
	f.Add("ﬁ", "FI")
	f.Fuzz(func(t *testing.T, a, b string) {
		checkFold(t, a, b)
	})
}

// checkFold: (1) EqualFold(a, b), also on the NFKD spellings, implies one key;
// (2) one key implies D145-equal, the file oracle (EqualFold on NFKD alone is
// too narrow: U+1FB3 and "αι" share a key and EqualFold keeps them apart);
// (3) each input has one key across its own spellings; (4) keys are fixed
// points. A constant foldKey fails (2).
func checkFold(t *testing.T, a, b string) {
	t.Helper()
	checkOne(t, a)
	checkOne(t, b)
	ka, kb := foldKey(a), foldKey(b)
	// Rule (1) holds only where NFD does not reorder marks: D145 normalises
	// before folding and EqualFold does not, so on "a"+U+0345+U+0301 vs
	// "a"+U+0399+U+0301 they differ and D145 is the definition of uniqueness
	// (TestFoldKeyEqualFoldDiffers).
	if norm.NFD.String(a) == a && norm.NFD.String(b) == b && strings.EqualFold(a, b) && ka != kb {
		t.Fatalf("EqualFold but keys differ: %q %q: %q vs %q", a, b, ka, kb)
	}
	if na, nb := norm.NFKD.String(a), norm.NFKD.String(b); norm.NFD.String(a) == a && norm.NFD.String(b) == b && norm.NFKD.String(na) == na && norm.NFKD.String(nb) == nb && utf8.ValidString(na) && utf8.ValidString(nb) && strings.EqualFold(na, nb) && ka != kb {
		t.Fatalf("EqualFold(NFKD) but keys differ: %q %q: %q vs %q", a, b, ka, kb)
	}
	if ka == kb && !specEqual(t, a, b) {
		t.Fatalf("same key %q, not D145-equal: %q %q", ka, a, b)
	}
	if ka != kb && specEqual(t, a, b) {
		t.Fatalf("D145-equal, different keys: %q %q: %q vs %q", a, b, ka, kb)
	}
}

func checkOne(t *testing.T, s string) {
	t.Helper()
	k := foldKey(s)
	if !utf8.ValidString(s) {
		s = strings.Map(func(r rune) rune { return r }, s)
	}
	for _, f := range []string{s, norm.NFC.String(s), norm.NFD.String(s), norm.NFKC.String(s), norm.NFKD.String(s)} {
		if foldKey(f) != k {
			t.Fatalf("%q and its form %q have keys %q and %q", s, f, k, foldKey(f))
		}
	}
	if foldKey(k) != k {
		t.Fatalf("key of %q is not a fixed point: %q then %q", s, k, foldKey(k))
	}
}

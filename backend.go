package scim

import (
	"context"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Backend stores Users and Groups. The Server assigns ids, timestamps and
// versions, validates input and applies PATCH; the Backend keeps what it is
// given and enforces what only it can see: uniqueness (ErrConflict), that a
// member exists (InvalidValue), and that a replaced resource is still the
// version that was read (ErrPrecondition).
//
// List methods receive the filter, or nil. A Backend may use it to narrow
// the result (Filter.Equality names the cheap cases), or ignore it: the
// Server applies the filter exactly to whatever comes back.
//
// userName: the Backend MUST use UserNameKey, and only it, both to decide that
// a userName is taken (ErrConflict) and to narrow a list by a userName
// Filter.Equality. Plain case-insensitive uniqueness or narrowing disagrees
// with the Server: a narrowing that drops "ａlice" for the filter
// userName eq "alice" leaves a name POST refuses (409) unfindable, and a
// uniqueness that stores both makes one userName eq match two accounts (the
// Server then refuses the list with a 500 and logs the ids, see Server). A Backend that does not want to compute the key returns everything.
type Backend interface {
	CreateUser(ctx context.Context, u User) error
	// GetUser returns a user with Groups filled in, or ErrNotFound.
	GetUser(ctx context.Context, id string) (User, error)
	// ReplaceUser stores u if the stored user's Meta.Version is ifVersion.
	ReplaceUser(ctx context.Context, u User, ifVersion string) error
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context, f *Filter) ([]User, error)

	CreateGroup(ctx context.Context, g Group) error
	GetGroup(ctx context.Context, id string) (Group, error)
	ReplaceGroup(ctx context.Context, g Group, ifVersion string) error
	DeleteGroup(ctx context.Context, id string) error
	ListGroups(ctx context.Context, f *Filter) ([]Group, error)
}

// ConditionalDeleter is implemented by a Backend that can delete a resource
// only if it is still at the version the client's If-Match named (ErrPrecondition
// otherwise). Without it, DELETE with If-Match checks the version and then
// deletes in two steps, and a write landing between them is deleted unseen.
type ConditionalDeleter interface {
	DeleteUserIf(ctx context.Context, id, ifVersion string) error
	DeleteGroupIf(ctx context.Context, id, ifVersion string) error
}

// Memory is a Backend in memory: tests, and the reference for writing
// another. userName is unique without regard to case (RFC 7643 §4.1.1),
// group display names are not unique, members must exist, and deleting a
// user or group removes it from every group.
type Memory struct {
	mu     sync.RWMutex
	users  map[string]User
	groups map[string]Group
	// names maps foldKey(userName) to the id of the user that holds it. It
	// holds exactly the users in m.users (one entry each, userName being
	// unique). CreateUser, ReplaceUser and removeUser are the only writers
	// of m.users and keep the two together (TestMemoryIndexAgainstScan).
	names map[string]string
}

// NewMemory returns an empty Memory backend.
func NewMemory() *Memory {
	return &Memory{users: map[string]User{}, groups: map[string]Group{}, names: map[string]string{}}
}

// UserNameKey is the key of a userName: two names are the same name, for
// uniqueness and for the filter, exactly when their keys are equal. It is the
// ONLY key a Backend may use for userName uniqueness (ErrConflict) and for
// narrowing a list by Filter.Equality: a Backend that compares by plain case
// insensitivity (lower(x) = lower(?), strings.EqualFold) disagrees with the
// Server, which finds a name POST refused and applies this key to every
// string operator on userName (sw, ew and co match parts of the key, not whole
// characters of the name as written: one character may fold to several).
// Narrow with UserNameKey (an indexed column
// holding the key) or return everything. See foldKey for the definition.
func UserNameKey(s string) string { return foldKey(s) }

// foldKey maps a userName to its compatibility caseless key (Unicode 3.13
// D145): two names have one key exactly when they are compatibility caselessly
// equal. D145 is the definition of uniqueness here. It is NOT a superset of
// strings.EqualFold: NFD reorders marks (U+0345 goes after U+0301), so
// "a"+U+0345+U+0301 and "a"+U+0399+U+0301 are EqualFold-equal yet have
// different keys, and the key follows D145 (TestFoldKeyEqualFoldDiffers). ASCII
// names, the common case, are lower-cased: full case folding of an ASCII
// letter is its lower-case letter and NFD and NFKD leave ASCII alone, so the
// fast path gives the key of the slow path (TestFoldKeyASCIIFastPathIsSlowPath).
//
// Spellings a person reads as one name -- a fullwidth "ａlice" and "alice",
// "ﬁ" and "fi", "ᾳ" and "αι" -- share one key.
// RFC 7643 §4.1.1 only says userName MUST be unique and "is case insensitive";
// it names no normalisation, so this is the service provider's policy, and
// the server refuses the characters that NFKC cannot make comparable
// (format characters, leading and trailing white space: validUser).
func foldKey(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	// Compatibility caseless matching, Unicode 3.13 D145, exactly:
	// NFKD(toCasefold(NFKD(toCasefold(NFD(X))))). toCasefold is FULL case
	// folding (CaseFolding.txt, status C+F: "ᾳ" folds to "αι", "ß" to "ss"),
	// from the generated table below (pinned to the file by
	// TestCaseFoldTable). Both folds and both decompositions are
	// needed: U+0345 ("ͅ") and the characters that decompose to it, or whose
	// fold produces a mark, change what the NEXT normalisation reorders, so a
	// shorter chain misses spellings (ᾴ and Ά+U+0345). D145 as written is a
	// total function of the NFD-equivalence class and of nothing else, so no
	// fixed-point loop is needed; TestFoldKeyExhaustive asserts that the key is
	// a fixed point for every code point and every spelling.
	//
	// The key is in NFKD, not NFKC: D145 compares NFKD strings, and a
	// recomposed string would be one more place for two spellings to part.
	// Bytes that are not UTF-8 count as U+FFFD each, as in strings.EqualFold.
	if onSlowPath != nil {
		onSlowPath()
	}
	if !utf8.ValidString(s) {
		s = replaceInvalid(s)
	}
	return norm.NFKD.String(caseFold(norm.NFKD.String(caseFold(norm.NFD.String(s)))))
}

// onSlowPath is a test seam, nil in production: the ASCII fast path and the
// full chain give the same key, so only a hook can tell which one ran.
var onSlowPath func()

// replaceInvalid writes U+FFFD for each byte that is not part of a valid
// UTF-8 sequence (ranging over a string yields one U+FFFD per such byte).
func replaceInvalid(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		b.WriteRune(r)
	}
	return b.String()
}

//go:generate go run ./internal/gencasefold testdata/CaseFolding.txt casefold_table.go

// caseFold is toCasefold, full case folding: every character with a C or F
// mapping in CaseFolding.txt is replaced by it (casefold_table.go, generated).
// golang.org/x/text/cases.Fold is not used: it maps Cherokee to lower case
// where CaseFolding.txt maps it to upper case. A string with nothing to fold is
// returned as it is.
func caseFold(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if s[i] >= 0x80 {
			break
		}
		if 'A' <= s[i] && s[i] <= 'Z' {
			return caseFoldFrom(s, i)
		}
	}
	for j, r := range s[i:] {
		if _, ok := foldOf(r); ok {
			return caseFoldFrom(s, i+j)
		}
	}
	return s
}

// caseFoldFrom folds s, of which s[:i] needs no folding.
func caseFoldFrom(s string, i int) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:i])
	for _, r := range s[i:] {
		if to, ok := foldOf(r); ok {
			b.WriteString(to)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// foldOf is the C or F mapping of r.
func foldOf(r rune) (string, bool) {
	lo, hi := 0, len(caseFoldTable)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if caseFoldTable[m].from < r {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo < len(caseFoldTable) && caseFoldTable[lo].from == r {
		return caseFoldTable[lo].to, true
	}
	return "", false
}

// userNameTaken reports whether another user than except has the name.
func (m *Memory) userNameTaken(name, except string) bool {
	id, ok := m.names[foldKey(name)]
	return ok && id != except
}

func (m *Memory) removeUser(u User) {
	delete(m.names, foldKey(u.UserName))
	delete(m.users, u.ID)
}

func (m *Memory) CreateUser(_ context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := foldKey(u.UserName)
	if _, taken := m.names[key]; taken {
		return ErrConflict
	}
	u.Groups = nil
	if old, ok := m.users[u.ID]; ok { // same id, other name: the old name is released
		delete(m.names, foldKey(old.UserName))
	}
	m.users[u.ID] = u
	m.names[key] = u.ID
	return nil
}

// withGroups fills a user's groups (direct memberships).
func (m *Memory) withGroups(u User) User {
	u.Groups = nil
	for _, g := range m.groups {
		for _, mem := range g.Members {
			if mem.Value == u.ID {
				u.Groups = append(u.Groups, Ref{Value: g.ID, Display: g.DisplayName, Type: "direct"})
			}
		}
	}
	slices.SortFunc(u.Groups, func(a, b Ref) int { return strings.Compare(a.Value, b.Value) })
	return u
}

func (m *Memory) GetUser(_ context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return m.withGroups(u), nil
}

func (m *Memory) ReplaceUser(_ context.Context, u User, ifVersion string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.users[u.ID]
	if !ok {
		return ErrNotFound
	}
	if cur.Meta.Version != ifVersion {
		return ErrPrecondition
	}
	// A name that is still the user's own cannot conflict and leaves the
	// index as it is; only a rename touches it.
	if curKey, key := foldKey(cur.UserName), foldKey(u.UserName); curKey != key {
		if _, taken := m.names[key]; taken {
			return ErrConflict
		}
		delete(m.names, curKey)
		m.names[key] = u.ID
	}
	u.Groups = nil
	m.users[u.ID] = u
	return nil
}

func (m *Memory) DeleteUser(ctx context.Context, id string) error {
	return m.DeleteUserIf(ctx, id, "")
}

// DeleteUserIf deletes the user if its version is ifVersion ("" for any).
func (m *Memory) DeleteUserIf(_ context.Context, id, ifVersion string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	if ifVersion != "" && u.Meta.Version != ifVersion {
		return ErrPrecondition
	}
	m.removeUser(u)
	m.dropMember(id)
	return nil
}

func (m *Memory) dropMember(id string) {
	for gid, g := range m.groups {
		kept := g.Members[:0:0]
		for _, mem := range g.Members {
			if mem.Value != id {
				kept = append(kept, mem)
			}
		}
		if len(kept) != len(g.Members) {
			g.Members = kept
			m.groups[gid] = g
		}
	}
}

func (m *Memory) ListUsers(_ context.Context, f *Filter) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if attr, want, ok := hint(f, "username", "externalid", "id"); ok {
		var out []User
		if attr == "username" {
			// The uniqueness index is keyed by foldKey (D145), the key the filter
			// compares with (compareOne): one lookup, not a key per user.
			if id, ok := m.names[foldKey(want)]; ok {
				out = append(out, m.withGroups(m.users[id]))
			}
			return out, nil
		}
		for _, u := range m.users {
			if attr == "externalid" && u.ExternalID == want || attr == "id" && u.ID == want {
				out = append(out, m.withGroups(u))
			}
		}
		return out, nil
	}
	// One pass over the memberships, not one per user.
	byUser := map[string][]Ref{}
	for _, g := range m.groups {
		for _, mem := range g.Members {
			byUser[mem.Value] = append(byUser[mem.Value], Ref{Value: g.ID, Display: g.DisplayName, Type: "direct"})
		}
	}
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		u.Groups = byUser[u.ID]
		slices.SortFunc(u.Groups, func(a, b Ref) int { return strings.Compare(a.Value, b.Value) })
		out = append(out, u)
	}
	return out, nil
}

// checkMembers resolves each member to a user or group and fills its type.
func (m *Memory) checkMembers(g *Group) error {
	for i, mem := range g.Members {
		switch {
		case m.users[mem.Value].ID != "":
			g.Members[i].Type = "User"
		case m.groups[mem.Value].ID != "" && mem.Value != g.ID:
			g.Members[i].Type = "Group"
		default:
			return InvalidValue("member " + mem.Value + " does not exist")
		}
	}
	return nil
}

func (m *Memory) CreateGroup(_ context.Context, g Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g.Members = slices.Clone(g.Members)
	if err := m.checkMembers(&g); err != nil {
		return err
	}
	m.groups[g.ID] = g
	return nil
}

func (m *Memory) GetGroup(_ context.Context, id string) (Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.groups[id]
	if !ok {
		return Group{}, ErrNotFound
	}
	g.Members = slices.Clone(g.Members)
	return g, nil
}

func (m *Memory) ReplaceGroup(_ context.Context, g Group, ifVersion string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.groups[g.ID]
	if !ok {
		return ErrNotFound
	}
	if cur.Meta.Version != ifVersion {
		return ErrPrecondition
	}
	g.Members = slices.Clone(g.Members)
	if err := m.checkMembers(&g); err != nil {
		return err
	}
	m.groups[g.ID] = g
	return nil
}

func (m *Memory) DeleteGroup(ctx context.Context, id string) error {
	return m.DeleteGroupIf(ctx, id, "")
}

// DeleteGroupIf deletes the group if its version is ifVersion ("" for any).
func (m *Memory) DeleteGroupIf(_ context.Context, id, ifVersion string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return ErrNotFound
	}
	if ifVersion != "" && g.Meta.Version != ifVersion {
		return ErrPrecondition
	}
	delete(m.groups, id)
	m.dropMember(id)
	return nil
}

func (m *Memory) ListGroups(_ context.Context, f *Filter) ([]Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	attr, want, narrow := hint(f, "displayname", "externalid", "id")
	out := make([]Group, 0, len(m.groups))
	for _, g := range m.groups {
		if narrow && !(attr == "displayname" && strings.EqualFold(g.DisplayName, want) ||
			attr == "externalid" && g.ExternalID == want || attr == "id" && g.ID == want) {
			continue
		}
		g.Members = slices.Clone(g.Members)
		out = append(out, g)
	}
	return out, nil
}

// hint extracts the single top-level equality of a filter, if any, so that a
// list can skip what cannot match. The Server applies the whole filter again,
// so a hint only has to be a superset of the answer. Only the attributes
// named in allowed are narrowed; others return everything.
func hint(f *Filter, allowed ...string) (attr, value string, ok bool) {
	if f == nil {
		return "", "", false
	}
	attr, value, ok = f.Equality()
	if !ok || !slices.Contains(allowed, attr) {
		return "", "", false
	}
	return attr, value, true
}

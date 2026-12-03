# Changelog

## Unreleased

### Added
- `UserNameKey(string) string`: the one key a `Backend` must use for `userName`
  uniqueness and for narrowing by `Filter.Equality` (documented on `Backend`
  and in the README). If a Backend with weaker
  uniqueness holds two users under one key and a list filter that reads
  `userName` matches both, the Server refuses with 500 and sends both ids (never
  the names) to `ErrorLog`: no filter shape answers with a subset, and no rule
  picks one account for the caller. The stored name's key is computed once per
  user per request, not once per `userName` clause.

### Fixed
- Every string operator on the core `userName` (`sw ew co gt ge lt le`, not
  only `eq`/`ne`) compares `UserNameKey` of both sides, so `ａlice` is found by
  `sw "a"` as by `eq "alice"`. An extension's `userName` and a `userName` in a
  value filter keep lower-casing; `urn:ietf:params:scim:schemas:core:2.0:User:userName`
  is the core attribute.
- The literal's key is computed once, at parse time, not once per stored user.
- `filter=userName eq X` compares with the uniqueness key (foldKey, D145), not
  by lower-casing: a name a POST refuses with 409 (`ａlice` beside `alice`,
  `ſ` beside `s`) is now found by the filter, so a client that looks a user up
  before creating it no longer loops on 409. On `Memory`, that filter is one
  index lookup instead of a key per stored user.

### Security
- `userName` uniqueness is Unicode compatibility caseless matching, exactly
  (Unicode 3.13 D145: `NFKD(toCasefold(NFKD(toCasefold(NFD(X)))))`, full case
  folding from CaseFolding.txt). Before, the key was NFKC plus simple case
  folding, so `ᾳ` and `αι`, `ᾼ` and `ΑΙ`, `İ` and `i`+U+0307, `ᾴ` and
  `Ά`+U+0345, and every iota-subscript (U+0345) pair were distinct users, and
  so were `ß` and `ss`. A custom `Backend` should use the same definition.
- **Upgrade:** names that used to be distinct can now share a key, so
  replaying stored users into `Memory` at start-up (CreateUser over existing
  data) can return `ErrConflict` for them; resolve those names before
  upgrading.

## v0.4.0

### Security
- `attributes` and `excludedAttributes` are bounded: more than 64 paths is
  refused (400 `invalidValue`), on a list, on `POST /.search` and on a single
  resource. Every item of a page was projected through the whole list, so a
  1 MiB body naming an attribute tens of thousands of times cost a page's worth
  of parsing per request. A client that sent more than 64 paths gets a 400 now.

## v0.3.0

### Security
- `userName` look-alikes were distinct users: `"alice "`, `" alice"`, a name
  with U+200B, U+202E or a soft hyphen, and a fullwidth `ａlice` were all
  created (201) beside `alice`, because uniqueness was `strings.EqualFold` alone
  and only control characters (Cc) were refused. RFC 7643 §4.1.1 requires only
  a non-empty, unique, case-insensitive `userName` and names no normalisation,
  so this is the server's policy: `userName` now refuses format characters (Cf)
  anywhere and white space at either end (400 `invalidValue`), and `Memory`
  compares uniqueness (create, rename, and the `userName eq` narrowing) on NFKC
  plus case fold, so compatibility variants and composed/decomposed spellings
  are one name (409).
- **Upgrade:** a client that sends a `userName` with a leading or trailing
  space, or with a zero-width joiner/non-joiner or another Cf character (some
  Persian and Indic names use them), is now answered 400. Users already stored
  under such names stay readable but cannot be re-saved without cleaning the
  name. A custom `Backend` should apply the same NFKC + fold to its uniqueness
  check; the module now depends on `golang.org/x/text` (unicode/norm).

## v0.2.1

### Fixed
- `GET` with `If-None-Match` now follows RFC 7232 §3.2: a list of entity-tags
  (several header lines too) answers 304 when any of them matches by weak
  comparison (`"x"` matches `W/"x"`), `*` answers 304 for any existing resource,
  and a header that is not valid `If-None-Match` is ignored. The 304 carries the
  `ETag` (RFC 7232 §4.1); it did not. Fuzz target `FuzzIfNoneMatch`. (#7)

### Performance
- `Memory` checks `userName` uniqueness through an index instead of scanning
  every user: loading N users is O(N), not O(N^2) `EqualFold` calls. The index
  key is the `unicode.SimpleFold` orbit minimum of each rune, which is exactly
  `strings.EqualFold`'s equivalence (tests against the old scan as oracle;
  `FuzzFoldKey`). Create, replace (PUT and PATCH) and delete keep it consistent.
  `BenchmarkMemoryLoad10k` (create + replace 10,000 users): 119,030 allocations
  per run, 98,959 before (the index costs one key per create and rename); the
  100 million `EqualFold` calls are gone. (#6)
- A list with a filter that cannot be answered from an index matches it on a
  map holding only the top-level attributes the filter names, and builds whole
  objects for the page. `BenchmarkListFilterCo10k` (10,000 users): 361,095 to
  162,695 allocations per request (36.1 to 16.3 per user). Equivalence is
  tested for 50 filters and random ones (`TestFilterOnSelectedMap*`,
  `FuzzFilterOnSelectedMap`). (#5)

## v0.2.0

Audit, fuzz, chaos and performance pass.

### Fixed
- A PATCH or PUT without `If-Match` that lost a race with another writer was
  answered 412 although the client asked for no precondition. It is now redone
  on the newer version (at most 32 times); with `If-Match` the answer is still
  412. Twenty-four concurrent PATCHes now all land (nine of them failed before).
- `DELETE` with `If-Match` checked the version and deleted in two steps: a write
  landing between them was deleted unseen. A Backend implementing the new
  `ConditionalDeleter` closes the gap; `Memory` does.
- Removing a member (or any element) through a filter that matches nothing is a
  success, not 400 `noTarget` (RFC 7644 §3.5.2.2).
- A PATCH without a path applied its keys in map order; `name` and
  `name.givenName` in one object gave a different resource from run to run. Keys
  are applied in sorted order.
- `BearerAuth` refused `bearer <token>`; the scheme name is case-insensitive
  (RFC 7235 §2.1).
- `startIndex` or `count` beyond an `int` was a 400 on 32-bit targets and a
  clamped page on 64-bit ones; both clamp.

### Added
- `Server.ReadTimeout` (default 30 s): a request body that takes longer to
  arrive is cut off with a 400, whatever the surrounding `http.Server` does.
- `ConditionalDeleter`, `Memory.DeleteUserIf`, `Memory.DeleteGroupIf`.
- Fuzz targets `FuzzPatchPath` and `FuzzPatchThenDecode`; tests for concurrent
  writers (`-race`), Backend failure atomicity and opacity, the filter worst
  case, filter values as data, and password never returned.

### Performance
- Users and groups become JSON objects directly instead of by marshal and
  decode; a list without a filter builds objects for the page only; `Memory`
  narrows `userName`/`externalId`/`id`/`displayName` equality and computes
  memberships in one pass. 10,000 users, per list request: page 789,417 to
  14,952 allocations; `userName eq` 797,979 to 90; full-scan filter 818,847 to
  361,098.

## v0.1.1
Minimum Go version 1.27.3.

## v0.1.0
First release.

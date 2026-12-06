# Bundled golang.org/x/text

This directory contains the minimal `golang.org/x/text` package closure used
by `http2/internal/idna`:

- `transform`
- `secure/bidirule`
- `unicode/bidi`
- `unicode/norm`

The sources are copied from `golang.org/x/text@v0.44.0`, commit
`6070ac32abcdd1670599eeb3ee4d513c8184a513`. The only source changes are import
path rewrites to this internal package tree.

Only the Unicode 17 tables are included because this module requires Go 1.27.
The `tables15.0.0.go`, generator, and test files are intentionally omitted.
`http2/internal/idna` follows the same policy and includes only its Unicode 17
tables.

The upstream `LICENSE` and `PATENTS` files are preserved alongside the sources.

## Updating

Download the target module version and copy the production files listed below,
then rewrite `golang.org/x/text/` imports to
`github.com/phuslu/chrometls/http2/internal/xtext/`. Do not copy generator or
test files. Update the version and commit in this document and run:

```sh
go test ./...
go mod tidy
```

```text
transform/transform.go
secure/bidirule/bidirule.go
unicode/bidi/bidi.go
unicode/bidi/bracket.go
unicode/bidi/core.go
unicode/bidi/prop.go
unicode/bidi/tables17.0.0.go
unicode/bidi/trieval.go
unicode/norm/composition.go
unicode/norm/forminfo.go
unicode/norm/input.go
unicode/norm/iter.go
unicode/norm/normalize.go
unicode/norm/readwriter.go
unicode/norm/tables17.0.0.go
unicode/norm/transform.go
unicode/norm/trie.go
```

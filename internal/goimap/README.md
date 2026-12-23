# go-imap client copy

This directory holds a copy of the `imapclient` package of
[go-imap](https://github.com/emersion/go-imap) and the internal packages that
it imports. The copy lets mailcached change the client before upstream
accepts the change. The rest of go-imap, including the `imap` types in the
exported API of mailcached, comes from upstream through `go.mod`. Modules
that import mailcached therefore need no `replace` directive.

Do not edit the copied files. Put each change in `patches/` as a numbered
patch file, then run the script:

```sh
make go-imap
```

The script copies the client from the go-imap version in `go.mod`, rewrites
its import paths, applies the patches in order, and writes the version to
`UPSTREAM`. To move to a new upstream release, give the version:

```sh
internal/goimap/update.sh v2.0.0-beta.11
```

If a patch fails to apply, update it against the new release. When upstream
merges a change, delete its patch. CI runs the script and fails if the result
differs from the committed copy.

To make a patch, change a scratch copy of this directory and run
`diff -ruN` from its parent, so that paths start with `a/` and `b/` for
`patch -p1`.

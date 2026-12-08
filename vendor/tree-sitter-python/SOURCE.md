# tree-sitter-python grammar (vendored)

Python grammar for `web-tree-sitter`, used by `src/rules/python/` (T-E1, T-E2, T-E5). MIT license: see `LICENSE`.

| | |
|---|---|
| Version | 0.25.0 |
| File | `tree-sitter-python.wasm` (457,883 bytes) |
| SHA-256 | `16108b50df4ee9a30168794252ab55e7c93bfc5765d7fa0aa3e335752c515f47` |
| Source 1 | GitHub release asset: https://github.com/tree-sitter/tree-sitter-python/releases/download/v0.25.0/tree-sitter-python.wasm |
| Source 2 | npm tarball `tree-sitter-python@0.25.0` (`npm pack`, no install, no scripts), file `package/tree-sitter-python.wasm` |

Both sources were downloaded independently on 2026-12-08 and are byte-identical.

The hash is pinned in `src/rules/python/grammar.ts`; the worker refuses a file with any other hash (the file is
then not analyzed: INCOMPLETE). To update: download from both sources, compare, then change the version and hash
here and in `grammar.ts` in one commit.

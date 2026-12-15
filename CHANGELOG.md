# Changelog

Threat IDs refer to [THREAT_MODEL.md](THREAT_MODEL.md).

## 0.2.0 — 2026-12-15

### Added

- **Registry downloads** (T-D1–D3): `--online npm:<name>[@<version>]` and `--online pypi:<name>[==<version>]`
  download a package into memory and scan it. Both the prefix and `--online` are required; local paths never
  touch the network. HTTPS to the registry hosts only (redirects included), public addresses only, and the
  archive must match the registry's SHA-512 (npm) or SHA-256 (PyPI): a mismatch is `BLOCK`.
- **Time bombs and environment checks** (T-E10, T-E11): dangerous code behind a fixed date (`*.time-bomb`,
  block), behind CI or sandbox checks (`*.environment-gated`, review), and code that looks for containers,
  virtual machines or analysis tools (`*.sandbox-detection`, review), in JavaScript, Python and shell.
- **Dependencies** (T-E13, partial): install scripts (`preinstall`, `install`, `postinstall`, `binding.gyp`),
  dependencies from git, URLs, local paths or other package indexes, and versions without any bound (`*`,
  `latest`), from `package.json` and `requirements*.txt` (`deps.*`, review).
- `pyproject.toml` `name` and `description` count as claims (T-E15).

### Changed

- Local files and directories that change while they are read are refused (`extract.changed-during-read`,
  INCOMPLETE): size and change times are checked before and after each read, and directories must still be
  the same and reached without links (T-C7).
- Copying the whole environment with `os.environ.items()` / `.values()` comprehensions counts as an
  environment dump (T-E15).

### Known limits

- See the README: no proxy or private registries for `--online`; `pyproject.toml` dependencies, `setup.py`
  hooks and known-malicious-package lookups are not checked yet.

## 0.1.1 — 2026-12-09

- Releases are published only from the GitHub Actions release workflow, with a provenance attestation (T-H2).

## 0.1.0 — 2026-12-09

- First release: claims vs behavior (T-E15), multilingual prompt injection (T-E8, T-E9), hidden content
  (T-E6, T-E7), shell, JavaScript and Python rules, safe in-memory archive extraction and limits.

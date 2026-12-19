# Changelog

All notable changes to scope-check. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## 0.2.1 - 2026-12-19

### Added

- A not-listed target that is the apex of an in-scope wildcard (`example.com` when only
  `*.example.com` is listed) now explains why, and says to ask the program before testing it.
  `--json` output has a matching `hint` field.

## 0.2.0 - 2026-12-10

### Added

- Targets on stdin are read from recon tool output: only the first field of each line is used, and
  color codes, quotes and trailing commas are stripped.
- `--bounty-only` accepts only targets whose scope entry pays a bounty.
- The same place is checked once, however it's spelled (case, default port, trailing dot).
- A summary line with the counts, on stderr; `-q` silences it.
- JSON output has an `accepted` field.

### Changed

- Exit code `0` now means every target was accepted, which with `--bounty-only` also requires a bounty.

## 0.1.0 - 2026-12-09

### Added

- Check URLs, hostnames and IPs against a HackerOne scope CSV or a plain list, with three verdicts:
  `in-scope`, `out-of-scope` and `not-listed`, and the entry that decided each one.
- Wildcards at any subdomain depth or inside one label, path-scoped entries, scheme and port, CIDR
  ranges and IPv6.
- `--filter` for pipelines, `--json` with bounty eligibility and instructions, `--list` to see how the
  scope file was read, and exit codes for scripts.

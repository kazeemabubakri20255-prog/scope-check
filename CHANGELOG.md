# Changelog

All notable changes to scope-check. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## 0.1.0 - 2026-12-09

### Added

- Check URLs, hostnames and IPs against a HackerOne scope CSV or a plain list, with three verdicts:
  `in-scope`, `out-of-scope` and `not-listed`, and the entry that decided each one.
- Wildcards at any subdomain depth or inside one label, path-scoped entries, scheme and port, CIDR
  ranges and IPv6.
- `--filter` for pipelines, `--json` with bounty eligibility and instructions, `--list` to see how the
  scope file was read, and exit codes for scripts.

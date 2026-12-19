# scope-check

[![CI](https://github.com/kazeemabubakri20255-prog/scope-check/actions/workflows/ci.yml/badge.svg)](https://github.com/kazeemabubakri20255-prog/scope-check/actions/workflows/ci.yml)

Check whether a URL, hostname or IP address is in a bug bounty program's scope **before** you test it.

Testing an asset that isn't in scope can break a program's rules, get a report closed, or worse.
scope-check reads the program's scope (HackerOne's scope CSV, or a plain list) and gives each target
one of three answers, with the entry that decided it:

| Verdict | Meaning |
| --- | --- |
| `in-scope` | Matches an in-scope entry and no out-of-scope entry. |
| `out-of-scope` | Matches an entry the program lists as out of scope. |
| `not-listed` | Matches nothing. Treat it as out of scope. |

```text
$ scope-check -s examples/scope.csv https://app.example.com/login shop.legacy.example.com \
    https://api.example.org/v1/users 203.0.113.5
in-scope     https://app.example.com/login  (in-scope entry *.example.com) [bounty, max critical]
out-of-scope shop.legacy.example.com  (out-of-scope entry *.legacy.example.com)
not-listed   https://api.example.org/v1/users  (matches no scope entry)
in-scope     203.0.113.5  (in-scope entry 203.0.113.0/28) [no bounty, max medium]
```

No dependencies beyond Python 3.10+. Nothing is sent over the network: scope-check never resolves
or contacts the targets it checks.

## Install

```bash
git clone https://github.com/kazeemabubakri20255-prog/scope-check
cd scope-check
pip install .
```

## Usage

```bash
scope-check -s scope.csv TARGET [TARGET ...]   # check targets
cat hosts.txt | scope-check -s scope.csv        # or one per line on stdin
cat hosts.txt | scope-check -s scope.csv --filter > in-scope.txt
httpx -l hosts.txt | scope-check -s scope.csv --filter --bounty-only
scope-check -s scope.csv --list                 # show how the scope file was read
```

| Option | Description |
| --- | --- |
| `-s, --scope FILE` | Scope file (required). A `.csv` file or one whose first line names an `identifier` column is read as CSV; anything else as a plain list. |
| `--filter` | Print only in-scope targets, one per line, for piping into other tools. |
| `--bounty-only` | Accept only targets whose scope entry is eligible for a bounty. Needs a CSV with `eligible_for_bounty`. |
| `-q, --quiet` | Don't print the summary line. |
| `--json` | Print every decision, with the matching entry's bounty eligibility, max severity and instructions. |
| `--list` | Print the in-scope, out-of-scope and unmatched entries, then exit. |
| `--no-color` | Plain output. |

Exit codes: `0` every target is accepted, `1` at least one is not (or couldn't be parsed), `2` error.

### Recon output

Targets on stdin can come straight from other tools. Only the first field of each line is used, so
lines like `https://a.example.com [200] [Login]` from httpx work as they are, and color codes, quotes
and trailing commas are ignored. Blank lines and lines starting with `#` are skipped.

The same place is checked once, however it's written: `https://A.example.com`, `https://a.example.com:443/`
and `https://a.example.com.` are one target. `http://` and `https://` count as different targets.

A summary goes to stderr, so it never mixes with `--filter` or `--json` output:

```text
2 in scope, 1 of them without a bounty, 2 out of scope, 1 not listed, 1 duplicate skipped
```

### Scope files

**HackerOne CSV.** On a program's scope page, download the scope as CSV. scope-check reads the
`identifier` (or `asset_identifier`), `asset_type`, `eligible_for_submission`, `eligible_for_bounty`,
`max_severity` and `instruction` columns, separated by commas or semicolons. Entries with
`eligible_for_submission` set to `false` are out of scope. See [`examples/scope.csv`](examples/scope.csv).

**Plain list.** One entry per line, `#` starts a comment and `!` marks an out-of-scope entry. Useful for
programs on other platforms or scope written in a policy page. See [`examples/scope.txt`](examples/scope.txt).

```text
*.example.com
example.com
https://api.example.org/v2
203.0.113.0/28
!status.example.com      # third-party status page
```

## How matching works

The rules are conservative on purpose. When in doubt, a target is not in scope.

- **Out-of-scope entries win.** If a target matches both, it's out of scope, whatever order the
  entries are in.
- **`*.example.com` covers subdomains at any depth, not `example.com` itself.** Programs differ on
  whether a wildcard includes the apex, so the apex must be listed on its own. When it isn't,
  the result says so: `not-listed example.com (matches no scope entry; *.example.com covers
  subdomains only, not the apex example.com; ask the program before testing it)`. A `*` inside a label,
  as in `api-*.example.com`, matches within that one label.
- **Hosts match exactly**, after lowercasing, removing a trailing dot and converting international
  names to their `xn--` form. `example.com.evil.net` and `evilexample.com` don't match `example.com`.
- **Paths match whole segments.** `https://api.example.org/v2` covers `/v2` and `/v2/users`, not `/v20`.
- **Scheme and port** in an entry must match when the target gives them too.
- **CIDR ranges and IPs** match IP targets only. A hostname is never resolved to see whether it
  falls in a listed range, because being hosted there doesn't put it in scope.
- **Assets that aren't URLs** (mobile apps, source code, hardware, free-text entries) never match.
  `--list` shows them so you can check those by hand.

## Limits

scope-check answers one question: does this target appear in the scope you gave it? It doesn't read
the program's policy, so it can't tell you which kinds of testing are allowed, which vulnerability
types are excluded, or about rate limits and special instructions. Read the program's rules before
testing, and check the `instruction` field shown in `--json` output. Scope changes: download it again
before each session.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

## License

MIT

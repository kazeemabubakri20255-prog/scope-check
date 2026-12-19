"""Load a bug bounty program's scope and decide whether a target falls inside it.

The decision is deliberately conservative:

- An out-of-scope entry always wins over an in-scope one, because exclusions are carve-outs.
- ``*.example.com`` covers subdomains of example.com, not example.com itself. Programs differ on
  this, so the apex has to be listed on its own.
- A hostname is never resolved to an IP to match a CIDR entry. Being hosted inside a listed range
  doesn't put a domain in scope.
- Anything that can't be parsed (mobile apps, source code, hardware, free text) never matches.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}
_HOSTNAME = re.compile(
    r"(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*"
)

# HackerOne asset types that describe something a URL or IP can point at.
WEB_TYPES = {"URL", "DOMAIN", "WILDCARD", "API", "CIDR", "IP_ADDRESS"}


class ScopeError(ValueError):
    """The scope file could not be read or understood."""


class Verdict(str, Enum):
    IN_SCOPE = "in-scope"
    OUT_OF_SCOPE = "out-of-scope"  # matched an exclusion
    NOT_LISTED = "not-listed"  # matched nothing: treat as out of scope


# ---- targets -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    raw: str
    host: str  # lowercased, IDNA-encoded, no trailing dot; bare IP for IP targets
    scheme: str | None
    port: int | None  # explicit or implied by the scheme
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None


def _normalise_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def target_from_line(line: str) -> str | None:
    """The target in one line of recon output, or None for blank and comment lines.

    Tools like httpx print extra columns after the URL (``https://a.example.com [200] [Login]``),
    sometimes with color codes, so the first whitespace-separated field is the target.
    """
    text = _ANSI.sub("", line).strip()
    if not text or text.startswith("#"):
        return None
    return text.split()[0].strip("\"',;")


def parse_target(raw: str) -> Target:
    text = raw.strip()
    if not text:
        raise ValueError("empty target")
    parts = urlsplit(text if "://" in text else f"//{text}")
    if not parts.hostname:
        raise ValueError(f"no host in {raw!r}")
    scheme = parts.scheme.lower() or None
    try:
        port = parts.port
    except ValueError as e:
        raise ValueError(f"bad port in {raw!r}") from e
    if port is None and scheme:
        port = DEFAULT_PORTS.get(scheme)
    host = _normalise_host(parts.hostname)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if not _HOSTNAME.fullmatch(host):
            raise ValueError(f"not a valid hostname: {raw!r}") from None
    return Target(raw=text, host=host, scheme=scheme, port=port, path=parts.path or "/", ip=ip)


# ---- rules ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Asset:
    """One scope entry, as listed by the program."""

    identifier: str
    asset_type: str
    in_scope: bool
    bounty: bool | None = None
    max_severity: str = ""
    instruction: str = ""
    line: int = 0


@dataclass(frozen=True)
class Rule:
    asset: Asset
    kind: str  # "host", "wildcard", "network"
    host: str = ""
    pattern: re.Pattern[str] | None = field(default=None, compare=False)
    scheme: str | None = None
    port: int | None = None
    path: str = ""
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def matches(self, t: Target) -> bool:
        if self.kind == "network":
            return t.ip is not None and self.network is not None and t.ip in self.network
        if self.kind == "host":
            if t.host != self.host:
                return False
        elif self.pattern is None or not self.pattern.fullmatch(t.host):
            return False
        if self.scheme and t.scheme and t.scheme != self.scheme:
            return False
        if self.port and t.port and t.port != self.port:
            return False
        return not self.path or _path_within(t.path, self.path)


def _path_within(path: str, prefix: str) -> bool:
    """/api/v1/users is within /api/v1 and /api/v1/; /api/v10 is not within /api/v1."""
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def _wildcard_regex(pattern: str) -> re.Pattern[str]:
    labels = pattern.split(".")
    out = []
    if labels[0] == "*":
        # Leading "*." covers any depth of subdomain, but not the apex.
        out.append(r"(?:[a-z0-9_-]+\.)+")
        labels = labels[1:]
    out.append(r"\.".join(re.escape(label).replace(r"\*", r"[a-z0-9_-]*") for label in labels))
    return re.compile("".join(out))


def build_rule(asset: Asset) -> Rule | None:
    """Turn an asset into a matching rule, or None if it isn't something a URL can point at."""
    ident = asset.identifier.strip()
    atype = asset.asset_type.upper()
    if atype and atype not in WEB_TYPES:
        return None
    if not ident or " " in ident:
        return None

    if atype in {"CIDR", "IP_ADDRESS", ""}:
        try:
            return Rule(asset, "network", network=ipaddress.ip_network(ident, strict=False))
        except ValueError:
            if atype in {"CIDR", "IP_ADDRESS"}:
                return None

    parts = urlsplit(ident if "://" in ident else f"//{ident}")
    raw_host = parts.netloc.rsplit("@", 1)[-1]
    host_part = raw_host.split(":", 1)[0] if not raw_host.startswith("[") else raw_host
    if not host_part:
        return None
    scheme = parts.scheme.lower() or None
    try:
        port = parts.port
    except ValueError:
        return None
    path = parts.path if parts.path not in ("", "/") else ""
    if "*" in host_part:
        host = _normalise_host(host_part.replace("*", "wildcardplaceholder")).replace(
            "wildcardplaceholder", "*"
        )
        return Rule(
            asset, "wildcard", pattern=_wildcard_regex(host), host=host, scheme=scheme, port=port, path=path
        )
    host = _normalise_host(host_part.strip("[]"))
    try:
        ip = ipaddress.ip_address(host)
        if not path and not port:
            return Rule(asset, "network", network=ipaddress.ip_network(ip))
    except ValueError:
        pass
    return Rule(asset, "host", host=host, scheme=scheme, port=port, path=path)


# ---- scope ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    target: str
    verdict: Verdict
    asset: Asset | None  # the entry that decided it
    parsed: Target | None = field(default=None, compare=False, repr=False)
    hint: str = ""  # extra advice for a not-listed target, e.g. a wildcard that skips the apex

    @property
    def key(self) -> tuple:
        """Two targets with the same key are the same place: used to drop duplicates."""
        t = self.parsed
        return (self.target,) if t is None else (t.scheme, t.host, t.port, t.path)

    @property
    def reason(self) -> str:
        if self.asset is None:
            return "matches no scope entry" + (f"; {self.hint}" if self.hint else "")
        side = "out-of-scope entry" if self.verdict is Verdict.OUT_OF_SCOPE else "in-scope entry"
        return f"{side} {self.asset.identifier}"


@dataclass
class Scope:
    included: list[Rule]
    excluded: list[Rule]
    unsupported: list[Asset]  # listed by the program, but not something a URL can match

    @property
    def knows_bounties(self) -> bool:
        """True if any in-scope entry says whether it pays a bounty."""
        return any(r.asset.bounty is not None for r in self.included)

    def check(self, raw: str) -> Decision:
        t = parse_target(raw)
        for rule in self.excluded:
            if rule.matches(t):
                return Decision(t.raw, Verdict.OUT_OF_SCOPE, rule.asset, t)
        for rule in self.included:
            if rule.matches(t):
                return Decision(t.raw, Verdict.IN_SCOPE, rule.asset, t)
        return Decision(t.raw, Verdict.NOT_LISTED, None, t, hint=self._apex_hint(t))

    def _apex_hint(self, t: Target) -> str:
        """Hunters often assume *.example.com covers example.com. It doesn't here, so say why."""
        for rule in self.included:
            if rule.kind == "wildcard" and rule.host == f"*.{t.host}":
                return (
                    f"{rule.host} covers subdomains only, not the apex {t.host}; "
                    "ask the program before testing it"
                )
        return ""


def _from_assets(assets: list[Asset]) -> Scope:
    scope = Scope([], [], [])
    for a in assets:
        rule = build_rule(a)
        if rule is None:
            scope.unsupported.append(a)
        elif a.in_scope:
            scope.included.append(rule)
        else:
            scope.excluded.append(rule)
    return scope


# ---- loading -------------------------------------------------------------------------------------


def _bool(value: str | None) -> bool | None:
    if value is None or value.strip() == "":
        return None
    v = value.strip().lower()
    if v in {"true", "yes", "1", "y"}:
        return True
    if v in {"false", "no", "0", "n"}:
        return False
    raise ScopeError(f"expected true or false, got {value!r}")


def parse_csv(text: str) -> list[Asset]:
    """HackerOne's scope CSV: identifier, asset_type, eligible_for_submission, eligible_for_bounty, ..."""
    try:
        dialect = csv.Sniffer().sniff(text.split("\n", 1)[0], delimiters=",;")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    fields = {(f or "").strip().lower() for f in reader.fieldnames or []}
    id_col = (
        "identifier"
        if "identifier" in fields
        else "asset_identifier"
        if "asset_identifier" in fields
        else None
    )
    if id_col is None:
        raise ScopeError("CSV has no 'identifier' or 'asset_identifier' column")
    assets = []
    for n, row in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        if not row.get(id_col):
            continue
        try:
            submission = _bool(row.get("eligible_for_submission"))
            bounty = _bool(row.get("eligible_for_bounty"))
        except ScopeError as e:
            raise ScopeError(f"line {n}: {e}") from e
        assets.append(
            Asset(
                identifier=row[id_col],
                asset_type=row.get("asset_type", ""),
                in_scope=submission is not False,
                bounty=bounty,
                max_severity=row.get("max_severity", ""),
                instruction=row.get("instruction", ""),
                line=n,
            )
        )
    return assets


def parse_text(text: str) -> list[Asset]:
    """One entry per line. '#' starts a comment; a leading '!' marks an exclusion."""
    assets = []
    for n, line in enumerate(text.splitlines(), start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        excluded = entry.startswith("!")
        assets.append(
            Asset(identifier=entry.lstrip("!").strip(), asset_type="", in_scope=not excluded, line=n)
        )
    return assets


def load(path: str | Path) -> Scope:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as e:
        raise ScopeError(f"cannot read {path}: {e.strerror}") from e
    first = text.lstrip().split("\n", 1)[0].lower()
    is_csv = str(path).lower().endswith(".csv") or "identifier" in first
    assets = parse_csv(text) if is_csv else parse_text(text)
    if not assets:
        raise ScopeError(f"{path} lists no scope entries")
    return _from_assets(assets)

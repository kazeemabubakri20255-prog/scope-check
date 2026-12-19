from pathlib import Path

import pytest

from scope_check.scope import (
    Asset,
    ScopeError,
    Verdict,
    _from_assets,
    build_rule,
    load,
    parse_csv,
    parse_target,
    parse_text,
    target_from_line,
)

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def scope_of(*lines: str):
    return _from_assets(parse_text("\n".join(lines)))


def verdict(scope, target):
    return scope.check(target).verdict


# ---- targets


@pytest.mark.parametrize(
    ("raw", "host", "port", "path"),
    [
        ("https://App.Example.com/login?x=1", "app.example.com", 443, "/login"),
        ("example.com", "example.com", None, "/"),
        ("example.com.", "example.com", None, "/"),
        ("http://example.com:8080/a", "example.com", 8080, "/a"),
        ("api.example.com/v2/users", "api.example.com", None, "/v2/users"),
        ("https://user@app.example.com/", "app.example.com", 443, "/"),
        ("http://[2001:db8::1]/", "2001:db8::1", 80, "/"),
        ("https://bücher.example/", "xn--bcher-kva.example", 443, "/"),
    ],
)
def test_parse_target(raw, host, port, path):
    t = parse_target(raw)
    assert (t.host, t.port, t.path) == (host, port, path)


@pytest.mark.parametrize("raw", ["", "   ", "https://", "exa mple.com", "http://example.com:99999/"])
def test_bad_targets_are_rejected(raw):
    with pytest.raises(ValueError):
        parse_target(raw)


# ---- matching


def test_wildcard_covers_subdomains_at_any_depth_but_not_the_apex():
    s = scope_of("*.example.com")
    assert verdict(s, "a.example.com") is Verdict.IN_SCOPE
    assert verdict(s, "a.b.example.com") is Verdict.IN_SCOPE
    assert verdict(s, "example.com") is Verdict.NOT_LISTED


@pytest.mark.parametrize(
    "lookalike", ["evilexample.com", "example.com.evil.net", "a.example.co", "https://example.com@evil.net/"]
)
def test_lookalikes_do_not_match(lookalike):
    s = scope_of("*.example.com", "example.com")
    assert verdict(s, lookalike) is Verdict.NOT_LISTED


def test_wildcard_inside_a_label():
    s = scope_of("api-*.example.com")
    assert verdict(s, "api-eu.example.com") is Verdict.IN_SCOPE
    assert verdict(s, "api.example.com") is Verdict.NOT_LISTED
    assert verdict(s, "x.api-eu.example.com") is Verdict.NOT_LISTED


def test_exclusion_beats_inclusion_whatever_the_order():
    s = scope_of("!admin.example.com", "*.example.com")
    d = s.check("https://admin.example.com/")
    assert d.verdict is Verdict.OUT_OF_SCOPE
    assert d.asset.identifier == "admin.example.com"
    assert verdict(s, "deep.admin.example.com") is Verdict.IN_SCOPE  # only the exact host is excluded


def test_path_scoped_entry_respects_segment_boundaries():
    s = scope_of("https://api.example.org/v2")
    assert verdict(s, "https://api.example.org/v2") is Verdict.IN_SCOPE
    assert verdict(s, "https://api.example.org/v2/users") is Verdict.IN_SCOPE
    assert verdict(s, "https://api.example.org/v20") is Verdict.NOT_LISTED
    assert verdict(s, "https://api.example.org/") is Verdict.NOT_LISTED


def test_scheme_and_port_in_an_entry_must_match_when_the_target_has_them():
    s = scope_of("https://app.example.com:8443")
    assert verdict(s, "https://app.example.com:8443/") is Verdict.IN_SCOPE
    assert verdict(s, "https://app.example.com/") is Verdict.NOT_LISTED  # port 443
    assert verdict(s, "http://app.example.com:8443/") is Verdict.NOT_LISTED
    assert verdict(s, "app.example.com") is Verdict.IN_SCOPE  # no scheme or port given


def test_cidr_and_single_ip():
    s = scope_of("203.0.113.0/28", "198.51.100.7", "2001:db8::/32")
    assert verdict(s, "203.0.113.15") is Verdict.IN_SCOPE
    assert verdict(s, "203.0.113.16") is Verdict.NOT_LISTED
    assert verdict(s, "http://198.51.100.7:8080/") is Verdict.IN_SCOPE
    assert verdict(s, "[2001:db8::5]") is Verdict.IN_SCOPE


def test_hostnames_are_never_resolved_to_match_a_cidr():
    s = scope_of("0.0.0.0/0")
    assert verdict(s, "example.com") is Verdict.NOT_LISTED


def test_non_web_assets_never_match():
    assert build_rule(Asset("com.example.android", "GOOGLE_PLAY_APP_ID", True)) is None
    assert build_rule(Asset("Any other domain owned by us", "OTHER", True)) is None
    assert build_rule(Asset("not a cidr", "CIDR", True)) is None


# ---- loading


def test_hackerone_csv_example():
    s = load(EXAMPLES / "scope.csv")
    assert [r.asset.identifier for r in s.included] == [
        "*.example.com",
        "example.com",
        "https://api.example.org/v2",
        "203.0.113.0/28",
    ]
    assert [r.asset.identifier for r in s.excluded] == ["status.example.com", "*.legacy.example.com"]
    assert [a.identifier for a in s.unsupported] == ["com.example.android"]
    d = s.check("https://app.example.com/")
    assert (d.asset.bounty, d.asset.max_severity) == (True, "critical")


def test_text_and_csv_examples_agree():
    csv_scope, txt_scope = load(EXAMPLES / "scope.csv"), load(EXAMPLES / "scope.txt")
    for target in [
        "a.example.com",
        "example.com",
        "status.example.com",
        "x.legacy.example.com",
        "https://api.example.org/v2/a",
        "https://api.example.org/v1",
        "203.0.113.3",
        "evil.com",
    ]:
        assert verdict(csv_scope, target) is verdict(txt_scope, target), target


def test_semicolon_separated_csv_and_asset_identifier_column():
    assets = parse_csv("asset_identifier;asset_type;eligible_for_submission\n*.example.com;WILDCARD;false\n")
    assert assets == [Asset("*.example.com", "WILDCARD", in_scope=False, line=2)]


def test_missing_submission_column_means_in_scope():
    assert parse_csv("identifier\nexample.com\n")[0].in_scope is True


def test_bad_boolean_names_the_line():
    with pytest.raises(ScopeError, match="line 3"):
        parse_csv("identifier,eligible_for_bounty\na.com,true\nb.com,maybe\n")


def test_csv_without_identifier_column_is_an_error():
    with pytest.raises(ScopeError, match="identifier"):
        parse_csv("host,type\na.com,URL\n")


def test_empty_scope_file_is_an_error(tmp_path):
    p = tmp_path / "scope.txt"
    p.write_text("# nothing here\n\n")
    with pytest.raises(ScopeError, match="no scope entries"):
        load(p)


def test_missing_file_is_an_error(tmp_path):
    with pytest.raises(ScopeError, match="cannot read"):
        load(tmp_path / "nope.csv")


def test_csv_with_byte_order_mark(tmp_path):
    p = tmp_path / "scope.csv"
    p.write_bytes("﻿identifier,asset_type\nexample.com,URL\n".encode())
    assert verdict(load(p), "example.com") is Verdict.IN_SCOPE


# ---- recon output


@pytest.mark.parametrize(
    ("line", "target"),
    [
        ("https://a.example.com [200] [Login] [nginx]", "https://a.example.com"),
        ("\x1b[32mhttps://a.example.com\x1b[0m [\x1b[33m200\x1b[0m]", "https://a.example.com"),
        ("a.example.com", "a.example.com"),
        ("  a.example.com:8443  ", "a.example.com:8443"),
        ('"https://a.example.com/x?y=1",', "https://a.example.com/x?y=1"),
        ("", None),
        ("   ", None),
        ("# comment", None),
    ],
)
def test_target_from_line(line, target):
    assert target_from_line(line) == target


def test_same_place_has_the_same_key():
    s = scope_of("*.example.com")
    keys = {
        s.check(t).key
        for t in ["https://A.example.com/", "https://a.example.com:443/", "https://a.example.com."]
    }
    assert len(keys) == 1
    assert s.check("http://a.example.com/").key != s.check("https://a.example.com/").key


def test_apex_of_a_wildcard_gets_a_hint():
    scope = _from_assets([Asset("*.example.com", "WILDCARD", True)])
    d = scope.check("https://example.com/login")
    assert d.verdict is Verdict.NOT_LISTED
    assert "not the apex example.com" in d.reason


def test_no_apex_hint_for_unrelated_or_deeper_targets():
    scope = _from_assets([Asset("*.example.com", "WILDCARD", True)])
    assert scope.check("other.org").hint == ""
    assert scope.check("a.b.example.com").verdict is Verdict.IN_SCOPE
    assert scope.check("a.b.example.com").hint == ""


def test_no_apex_hint_when_the_apex_is_excluded():
    scope = _from_assets([Asset("*.example.com", "WILDCARD", True), Asset("example.com", "URL", False)])
    d = scope.check("example.com")
    assert d.verdict is Verdict.OUT_OF_SCOPE and d.hint == ""

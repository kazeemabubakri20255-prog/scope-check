import io
import json
from pathlib import Path

from scope_check import cli

SCOPE = str(Path(__file__).resolve().parents[1] / "examples" / "scope.csv")


def run(capsys, *argv, stdin=None, monkeypatch=None):
    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = cli.main(["-s", SCOPE, "--no-color", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def test_all_in_scope_exits_zero(capsys):
    code, out, _ = run(capsys, "a.example.com", "example.com")
    assert code == cli.EXIT_ALL_IN
    assert [line.split()[0] for line in out.splitlines()] == ["in-scope", "in-scope"]


def test_any_target_out_of_scope_exits_one(capsys):
    code, out, _ = run(capsys, "a.example.com", "status.example.com")
    assert code == cli.EXIT_SOME_OUT
    assert "out-of-scope status.example.com  (out-of-scope entry status.example.com)" in out


def test_filter_reads_stdin_and_prints_only_in_scope(capsys, monkeypatch):
    stdin = "# recon output\na.example.com\nstatus.example.com\n\nevil.com\nhttps://api.example.org/v2/x\n"
    code, out, _ = run(capsys, "--filter", stdin=stdin, monkeypatch=monkeypatch)
    assert out.splitlines() == ["a.example.com", "https://api.example.org/v2/x"]
    assert code == cli.EXIT_SOME_OUT


def test_json_output(capsys):
    _, out, _ = run(capsys, "--json", "203.0.113.4", "evil.com")
    rows = json.loads(out)
    assert rows[0]["verdict"] == "in-scope"
    assert rows[0]["entry"] == {
        "identifier": "203.0.113.0/28",
        "asset_type": "CIDR",
        "bounty": False,
        "max_severity": "medium",
        "instruction": "Staging hosts.",
    }
    assert rows[1] == {
        "target": "evil.com",
        "verdict": "not-listed",
        "accepted": False,
        "reason": "matches no scope entry",
        "hint": None,
        "entry": None,
    }


def test_invalid_target_is_skipped_and_counts_as_not_in_scope(capsys):
    code, out, err = run(capsys, "a.example.com", "exa mple.com")
    assert "skipped" in err
    assert code == cli.EXIT_SOME_OUT


def test_list_shows_entries_it_cannot_match(capsys):
    code, out, _ = run(capsys, "--list")
    assert code == cli.EXIT_ALL_IN
    assert "check these by hand" in out and "com.example.android" in out


def test_scope_error_exits_two(capsys, tmp_path):
    bad = tmp_path / "s.csv"
    bad.write_text("host\nexample.com\n")
    assert cli.main(["-s", str(bad), "example.com"]) == cli.EXIT_ERROR
    assert "scope error" in capsys.readouterr().err


def test_no_targets_exits_two(capsys, monkeypatch):
    code, _, err = run(capsys, stdin="", monkeypatch=monkeypatch)
    assert code == cli.EXIT_ERROR and "no targets" in err


def test_bounty_only_drops_in_scope_targets_without_a_bounty(capsys):
    # 203.0.113.0/28 is in scope but not eligible for a bounty in the example scope.
    code, out, err = run(capsys, "--bounty-only", "a.example.com", "203.0.113.4")
    lines = out.splitlines()
    assert lines[0].startswith("in-scope") and "no bounty" not in lines[0]
    assert lines[1].endswith("<- no bounty, skipped")
    assert code == cli.EXIT_SOME_OUT
    assert "1 of them without a bounty" in err


def test_bounty_only_with_filter(capsys, monkeypatch):
    code, out, _ = run(
        capsys, "--bounty-only", "--filter", stdin="a.example.com\n203.0.113.4\n", monkeypatch=monkeypatch
    )
    assert out.splitlines() == ["a.example.com"]


def test_bounty_only_needs_bounty_information(capsys):
    txt = str(Path(SCOPE).with_name("scope.txt"))
    assert cli.main(["-s", txt, "--bounty-only", "a.example.com"]) == cli.EXIT_ERROR
    assert "eligible_for_bounty" in capsys.readouterr().err


def test_duplicates_are_checked_once(capsys, monkeypatch):
    stdin = "https://a.example.com [200]\nhttps://A.example.com:443/ [301]\nhttp://a.example.com [200]\n"
    code, out, err = run(capsys, "--filter", stdin=stdin, monkeypatch=monkeypatch)
    assert out.splitlines() == ["https://a.example.com", "http://a.example.com"]
    assert "1 duplicate skipped" in err
    assert code == cli.EXIT_ALL_IN


def test_summary_goes_to_stderr_and_quiet_silences_it(capsys):
    _, out, err = run(capsys, "a.example.com", "status.example.com", "evil.com")
    assert err.strip() == "1 in scope, 1 out of scope, 1 not listed"
    assert "in scope," not in out
    _, _, err = run(capsys, "-q", "a.example.com")
    assert err == ""

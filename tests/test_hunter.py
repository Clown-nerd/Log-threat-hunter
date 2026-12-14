from datetime import datetime, timezone
from pathlib import Path

from log_threat_hunter.core import Event, detect, format_json, format_table, load_rules, parse_file, parse_line

ROOT = Path(__file__).resolve().parents[1]
RULES = load_rules(ROOT / "rules")


def event(minute, second, ip="192.0.2.1", *, outcome="failure", source="auth", user="alice", url="", status=None):
    return Event(datetime(2026, 12, 14, 10, minute, second, tzinfo=timezone.utc), ip,
                 source, outcome, user, url, status)


def test_parse_auth_failure():
    parsed = parse_line("Dec 14 10:00:01 host sshd[1]: Failed password for bob from 192.0.2.8 port 2222 ssh2", "auth", year=2026)
    assert parsed and parsed.outcome == "failure" and parsed.username == "bob" and parsed.source_ip == "192.0.2.8"


def test_parse_auth_success():
    parsed = parse_line("Dec 14 10:00:01 host sshd[1]: Accepted publickey for bob from 192.0.2.8 port 2222 ssh2", "auth", year=2026)
    assert parsed and parsed.outcome == "success"


def test_parse_invalid_user_as_failure():
    parsed = parse_line("Dec 14 10:00:01 host sshd[1]: Invalid user guest from 192.0.2.8 port 2222", "auth", year=2026)
    assert parsed and parsed.outcome == "failure" and parsed.username == "guest"


def test_parse_apache_access():
    parsed = parse_line('192.0.2.5 - - [14/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 12', "web")
    assert parsed and parsed.status == 404 and parsed.url == "/x"


def test_unrecognized_and_blank_lines_are_ignored():
    assert parse_line("", "auth") is None
    assert parse_line("not a log line", "web") is None


def test_parse_sample_files():
    assert len(parse_file(ROOT / "samples/auth.log", "auth", year=2026)) == 11
    assert len(parse_file(ROOT / "samples/access.log", "web")) == 12


def test_rules_folder_has_six_yaml_rules():
    assert len(RULES) == 6


def test_brute_force_at_threshold():
    events = [event(0, i) for i in (1, 2, 3, 4, 5)]
    found = detect(events, RULES)
    assert any(a.rule_name == "SSH brute force" for a in found)


def test_below_brute_force_threshold_does_not_alert():
    assert not any(a.rule_name == "SSH brute force" for a in detect([event(0, i) for i in (1, 2, 3, 4)], RULES))


def test_success_after_failures_alerts():
    events = [event(0, i) for i in range(5)] + [event(1, 0, outcome="success")]
    assert any(a.rule_name == "Successful SSH login after failures" for a in detect(events, RULES))


def test_web_patterns_and_404_scanner():
    events = [event(0, i, ip="198.51.100.4", source="web", url=f"/nope{i}", status=404) for i in range(10)]
    events += [event(1, 0, source="web", url="/q?id=1%20UNION%20SELECT%20x", status=200),
               event(1, 1, source="web", url="/file?x=%2e%2e%2fetc", status=404)]
    names = {a.rule_name for a in detect(events, RULES)}
    assert {"High-rate HTTP 404 scanning", "SQL injection probe", "Path traversal probe"} <= names


def test_password_spray_and_output_formats():
    events = [event(0, i, ip="203.0.113.4", user=f"user{i}") for i in range(5)]
    alerts = detect(events, RULES)
    assert any(a.rule_name == "SSH password spraying" for a in alerts)
    assert '"technique_id"' in format_json(alerts)
    assert "SOURCE IP" in format_table(alerts)

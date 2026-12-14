from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source_ip: str
    source: str
    outcome: str = ""
    username: str = ""
    url: str = ""
    status: int | None = None
    raw: str = ""


@dataclass(frozen=True)
class Alert:
    timestamp: str
    source_ip: str
    rule_name: str
    severity: str
    technique_id: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


MONTHS = {name: i for i, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}
AUTH_FAILURE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+", re.I)
AUTH_SUCCESS = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port \d+", re.I)
AUTH_INVALID = re.compile(r"Invalid user (\S+) from (\S+)", re.I)
AUTH_FAILURE_GENERIC = re.compile(r"authentication failure;.*?rhost=(\S+).*?(?:user=(\S+))?", re.I)
APACHE = re.compile(r'^(\S+) \S+ \S+ \[([^]]+)\] "([^\"]*)" (\d{3}) (?:\d+|-)')
NGINX = re.compile(r'^(\S+) - - \[([^]]+)\] "([^\"]*)" (\d{3}) (?:\d+|-)')


def _time(value: str, *, apache: bool = False, year: int | None = None) -> datetime:
    if apache:
        dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    else:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.strptime(value, "%b %d %H:%M:%S")
            dt = dt.replace(year=year or datetime.now().year, tzinfo=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_line(line: str, source: str, *, year: int | None = None) -> Event | None:
    """Parse one sshd/auth.log, Nginx combined, or Apache combined line."""
    line = line.strip()
    if not line:
        return None
    if source.lower() in {"auth", "auth.log", "syslog"}:
        match = AUTH_FAILURE.search(line)
        outcome = "failure"
        username = ""
        ip = ""
        if match:
            username, ip = match.groups()
        else:
            match = AUTH_SUCCESS.search(line)
            if match:
                username, ip = match.groups()
                outcome = "success"
            else:
                match = AUTH_INVALID.search(line)
                if match:
                    username, ip = match.groups()
                    outcome = "failure"
                else:
                    match = AUTH_FAILURE_GENERIC.search(line)
                    if not match:
                        return None
                    ip, username = match.groups()
                    username = username or ""
        # Syslog timestamp is the first three fields; tolerate an ISO timestamp too.
        iso = re.match(r"^(\d{4}-\d\d-\d\d[T ]\S+)", line)
        stamp = iso.group(1) if iso else " ".join(line.split()[:3])
        return Event(_time(stamp, year=year), ip, "auth", outcome, username, raw=line)
    match = APACHE.match(line) or NGINX.match(line)
    if not match:
        return None
    ip, stamp, request, status = match.groups()
    pieces = request.split()
    url = pieces[1] if len(pieces) > 1 else ""
    return Event(_time(stamp, apache=True), ip, "web", url=url, status=int(status), raw=line)


def parse_file(path: str | Path, source: str, *, year: int | None = None) -> list[Event]:
    with Path(path).open(encoding="utf-8", errors="replace") as handle:
        return [event for line in handle if (event := parse_line(line, source, year=year)) is not None]


def load_rules(directory: str | Path) -> list[dict[str, Any]]:
    rules = []
    for path in sorted(Path(directory).glob("*.y*ml")):
        with path.open(encoding="utf-8") as handle:
            rule = yaml.safe_load(handle)
        if not isinstance(rule, dict) or not {"name", "type", "severity", "technique_id"} <= rule.keys():
            raise ValueError(f"Invalid rule file: {path}")
        rules.append(rule)
    return rules


def detect(events: Iterable[Event], rules: list[dict[str, Any]]) -> list[Alert]:
    ordered = sorted(events, key=lambda e: e.timestamp)
    alerts: list[Alert] = []
    failures: dict[str, deque[Event]] = defaultdict(deque)
    web_404: dict[str, deque[Event]] = defaultdict(deque)
    spray: dict[str, deque[Event]] = defaultdict(deque)
    last_trigger: set[tuple[str, str, str]] = set()

    def emit(rule: dict[str, Any], event: Event) -> None:
        alerts.append(Alert(event.timestamp.isoformat().replace("+00:00", "Z"), event.source_ip,
                           rule["name"], rule["severity"], rule["technique_id"]))

    for event in ordered:
        for rule in rules:
            kind = rule["type"]
            p = rule.get("parameters", {})
            if kind == "ssh_brute_force" and event.source == "auth" and event.outcome == "failure":
                q = failures[event.source_ip]
                q.append(event)
                cutoff = event.timestamp - timedelta(minutes=p.get("window_minutes", 5))
                while q and q[0].timestamp < cutoff:
                    q.popleft()
                key = (rule["name"], event.source_ip, event.timestamp.isoformat())
                if len(q) >= p.get("threshold", 5) and key not in last_trigger:
                    emit(rule, event); last_trigger.add(key)
            elif kind == "login_after_failures" and event.source == "auth" and event.outcome == "success":
                q = failures[event.source_ip]
                cutoff = event.timestamp - timedelta(minutes=p.get("window_minutes", 10))
                recent = [e for e in q if e.timestamp >= cutoff]
                if len(recent) >= p.get("threshold", 5):
                    emit(rule, event)
            elif kind == "url_pattern" and event.source == "web":
                if re.search(p["pattern"], event.url, re.I):
                    emit(rule, event)
            elif kind == "http_404_rate" and event.source == "web" and event.status == 404:
                q = web_404[event.source_ip]
                q.append(event)
                cutoff = event.timestamp - timedelta(minutes=p.get("window_minutes", 1))
                while q and q[0].timestamp < cutoff:
                    q.popleft()
                if len(q) == p.get("threshold", 10):
                    emit(rule, event)
            elif kind == "password_spray" and event.source == "auth" and event.outcome == "failure":
                q = spray[event.source_ip]
                q.append(event)
                cutoff = event.timestamp - timedelta(minutes=p.get("window_minutes", 10))
                while q and q[0].timestamp < cutoff:
                    q.popleft()
                users = {e.username for e in q if e.username}
                if len(users) >= p.get("distinct_users", 5) and len(users) == p.get("distinct_users", 5):
                    emit(rule, event)
    return alerts


def format_table(alerts: Iterable[Alert]) -> str:
    headers = ("TIMESTAMP", "SOURCE IP", "RULE", "SEVERITY", "MITRE TECHNIQUE")
    rows = [[a.timestamp, a.source_ip, a.rule_name, a.severity, a.technique_id] for a in alerts]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) if rows else len(headers[i]) for i in range(len(headers))]
    line = " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    sep = "-+-".join("-" * w for w in widths)
    return "\n".join([line, sep, *(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))) for row in rows)])


def format_json(alerts: Iterable[Alert]) -> str:
    return json.dumps([a.as_dict() for a in alerts], indent=2)

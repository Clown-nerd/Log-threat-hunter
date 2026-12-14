# log-threat-hunter

`log-threat-hunter` is a Python 3.11 command-line tool that parses Linux `auth.log` SSH events and Nginx/Apache combined access logs, then evaluates YAML rules. Alerts include a UTC timestamp, source IP, rule name, severity, and MITRE ATT&CK technique ID. Results can be printed as a readable table or JSON.

## Install

```sh
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
```

The runtime dependency is PyYAML. Pytest is only needed to run the test suite.

## Run

From the repository root:

```sh
log-threat-hunter --auth samples/auth.log --web samples/access.log --year 2026
log-threat-hunter --auth /var/log/auth.log --web /var/log/nginx/access.log --format json
```

Repeat `--auth` or `--web` to analyze multiple files. Classic syslog auth timestamps omit a year; pass `--year` to set it explicitly. Without it, the current year is used. Access log timestamps retain their logged UTC offset and output is normalized to UTC. Unrecognized lines are skipped. Use `--rules PATH` to select another directory of YAML files. Run tests with `python -m pytest`.

The bundled sample files contain only addresses reserved for documentation: `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`. They are synthetic and do not represent real hosts or incidents.

## Detection rules

Each YAML file supplies a `name`, `type`, `severity`, `technique_id`, and optional `parameters`. Thresholds are inclusive and windows are measured backward from the event that reaches the threshold. Rule files are loaded in filename order.

| Rule | Behavior | ATT&CK | False-positive risks |
|---|---|---|---|
| SSH brute force | Five failed SSH authentication events from one IP within five minutes. | T1110, Brute Force | A user with a stale password, a broken automation credential, or a shared NAT gateway can create a burst. |
| Successful SSH login after failures | A successful SSH login from an IP with at least five failures in the previous ten minutes. | T1078, Valid Accounts | Password typos immediately followed by a correct password, especially behind a shared egress IP, can look like account compromise. |
| SQL injection probe | URL query/path contains common `UNION SELECT`, `SELECT ... FROM`, or quote-based boolean payload forms. | T1190, Exploit Public-Facing Application | Security scanners, encoded examples, or legitimate search strings may match. This is a pattern indicator, not proof of exploitation. |
| Path traversal probe | URL contains common literal or percent-encoded `../` and `..\` forms. | T1190, Exploit Public-Facing Application | Authorized vulnerability scanners and applications that accept file paths can generate matches; normalization and double-encoding may affect coverage. |
| High-rate HTTP 404 scanning | Ten 404 responses from one IP in one minute. | T1595, Active Scanning | Broken links, crawlers, monitoring checks, or many users behind a proxy may produce many 404s. |
| SSH password spraying | Failed SSH logins for five distinct usernames from one IP in ten minutes. | T1110.003, Password Spraying | Identity discovery checks, legitimate admin scripts, or shared NAT traffic can touch many usernames. |

Tune each rule's YAML parameters to suit local traffic. This is a lightweight log triage tool: it does not validate source addresses, correlate identities across NAT, decode every URL encoding scheme, or establish that a matched request succeeded.

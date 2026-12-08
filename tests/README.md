# Test data

All events in this folder are synthetic. I wrote them by hand to look like the log source a rule targets. They are not exports from any real system. They contain no real people, hosts, companies or addresses.

Values I used:

- Domains: contoso.com, example.com, example.net, example.org
- IPs: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737)
- Users: made-up names such as alex.rivera or `CONTOSO\alex.example`
- Hashes: SHA-256 of short placeholder strings, not of real files

## Layout

Each rule `rules/<area>/<name>.yml` has a folder `tests/<name>/` with:

- `positive.json`: a list of events. Every event must match the rule.
- `negative.json`: a list of events. No event may match the rule. I wrote these as near misses where I could: same field with a different value, a similar command that is benign, or the same process with a lower access mask.

`scripts/run_tests.py` checks both conditions and fails on a missing file, an unmatched positive event, or a matched negative event.

## Event shapes

Events are flat JSON objects, one object per event.

| Rule area | Shape I used |
|---|---|
| Exchange (m365 / exchange) | Row of the Sentinel OfficeActivity table. `Parameters` is a string holding the cmdlet parameters as compact JSON, `[{"Name":"ForwardTo","Value":"..."}]`. I have not checked this exact string form against a live tenant. |
| Entra audit and sign-in | Row of the Sentinel AuditLogs and SigninLogs tables. `ResultType` in SigninLogs is a string, `"0"` for success. |
| Windows | Sysmon event 1 (process creation) and event 10 (process access) with the field names of the Sysmon schema. System event 7045 and Security event 1102 with the EventData names. |
| Linux auditd | One auditd `PATH` record per event, with its key=value fields as JSON keys. A real audit event has several records (SYSCALL, CWD, PATH). The rule only needs the PATH record. |
| Linux process creation | Sysmon for Linux event 1, which uses the same schema as Sysmon on Windows. |
| Web server | Fields named as in the Sigma web server taxonomy: `c-ip`, `cs-method`, `c-uri`, `sc-status`, `cs-user-agent`. An Apache combined log line has to be parsed into these names first. `c-uri` is the request path and query string, `cs-method` and `sc-status` come from the request line and the status code. |

## What the runner does and does not check

The runner loads each rule's events into an in-memory SQLite table and runs the SQL that pySigma generates from the rule. The logsource of the rule is not evaluated. The events are assumed to come from the logsource the rule names. Because the events are written by the same person who wrote the rules, a pass shows that the rule logic does what I meant. It does not show that real logs look like this.

<div align="center">
  <img src="assets/argos-banner.svg" width="100%" alt="ARGOS — local defensive log monitoring, an original crimson and silver hundred-eyed guardian-inspired illustration">
  <h3>See the signal. Follow the evidence.</h3>
  <p>A dependency-free defensive log triage dashboard for learning how security monitoring rules turn structured events into reviewable alerts.</p>
  <p><code>JavaScript</code> &nbsp; <code>Node.js</code> &nbsp; <code>NDJSON</code> &nbsp; <code>Local-only</code> &nbsp; <code>MIT</code></p>
</div>

---

## About ARGOS

Named for Argos Panoptes, the vigilant guardian of Greek mythology, ARGOS is a small, deliberately transparent security-monitoring lab. It parses structured event records, runs deterministic rules with configurable thresholds, and presents the exact evidence behind each alert.

It is designed for defensive analysis of explicitly authorized, sanitized datasets and the fictional training fixture included in this repository. It does not connect to external systems, scan networks, test credentials or perform offensive actions.

## Dashboard

<img src="assets/dashboard-preview.jpg" alt="Actual ARGOS local dashboard showing 62 fictional events, five alerts, eight example source IPs, event activity and alert severity" width="100%">

<details>
<summary><strong>View the actual alert investigation interface</strong></summary>

<img src="assets/triage-preview.jpg" alt="Actual ARGOS alert queue and evidence timeline for a fictional successful login after five failures" width="100%">

</details>

*Screenshots from the working application, using only the included fictional fixture.*

| Capability | Behavior |
| :--- | :--- |
| **Local event ingestion** | Select an NDJSON/JSONL file from your machine. Accepts the documented schema, rejects malformed lines safely, and reports bounded validation errors. |
| **Rule-based detection** | Correlates repeated authentication failures and success following failures within a configurable window; surfaces supplied high/critical severity records. |
| **Evidence-first triage** | Select an alert to inspect its rule, source, host, account, time window, and matching events in chronological order. |
| **Search and filters** | Filter alerts and events independently by severity, event kind, and text; paginated tables prevent huge DOM renders. |
| **Honest visualizations** | Event counts, distinct sources, critical alerts, time buckets, and severity breakdowns are calculated from loaded records. |
| **Privacy by design** | Browser-memory-only analysis. No remote ingestion, telemetry, external JavaScript, cookies, persistent application storage, or exported real logs. |

### Three detection rules

| Rule | Trigger | Alert severity |
| :--- | :--- | :--- |
| Repeated authentication failures | At least the configured number of failures from the same **source IPv4 / host / account** inside an inclusive rolling time window. | Medium |
| Success after failures | A successful authentication follows the configured failure count for the same group within that window. A success clears the consumed failure history. | High |
| Elevated severity event | The input record already has a high or critical severity label. This rule surfaces the supplied label, rather than independently proving a threat. | High or critical |

Repeated-failure alerts use a per-group cooldown equal to the analysis window. A successful login clears that group's failure history and cooldown. Default settings: **5 failures within 10 minutes**, configurable from 2–100 failures and 1–1440 minutes. The engine uses the timestamps in the data, not the current computer clock.

## Run locally

Requires **Node.js 20 or newer**. No runtime dependencies, API keys, account, Docker or setup service are required.

```bash
git clone https://github.com/Rivalic/argos.git
cd argos
npm start
```

Open <strong>http://127.0.0.1:4173</strong> in your browser. The server binds only to loopback and serves the local application files. Use the exact numeric URL printed in the terminal: the server requires a single Host header matching `127.0.0.1:<port>` and rejects other hosts (including `localhost`) before route or method processing. All log parsing and rule evaluation happen in the browser, not on the server.

Use a different local port if necessary:

```bash
node server.mjs 4180
```

## Try the fictional lab

The dashboard initially loads the included training fixture: **62 events, 8 example source addresses, 5 alerts, 1 critical alert** at the default rule settings. The five alerts include two repeated-failure alerts, one successful sign-in after failures, and two explicitly elevated severity records.

Every sample host ends in the reserved `.example` domain. All source addresses belong to the RFC 5737 documentation ranges. The data is simulated; none of it represents a real host, person, customer, incident or compromise.

1. Choose a different threshold/window and apply the rules.
2. Filter events by authentication failure or search for the fictional account `demo.admin`.
3. Select an alert to inspect its matched records.
4. Import [the demo fixture](fixtures/demo.ndjson) or prepare your own **authorized, sanitized** NDJSON.
5. Clear the dataset when finished. The application stores no log history across page reloads.

## Data format

Use one JSON object per line. Blank lines are allowed; unknown fields and invalid records are rejected. Input is capped at **1 MiB UTF-8 and 5,000 nonblank records**.

```json
{"ts":"2026-03-06T08:35:00Z","host":"portal.training.example","sourceIp":"192.0.2.44","kind":"auth_failure","username":"demo.admin","severity":"low","message":"Simulated authentication failure for a fictional training account."}
```

| Field | Format |
| :--- | :--- |
| `ts` | Valid UTC ISO 8601 timestamp ending in Z; optional 1–3 fractional seconds |
| `host` | 1–100 hostname characters: letters, digits, periods, underscores and hyphens |
| `sourceIp` | IPv4 address in canonical dotted-decimal form |
| `kind` | `auth_failure`, `auth_success`, `security_event` or `system_event` |
| `username` | Optional string, maximum 80 characters |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `message` | Nonempty string, maximum 512 characters |

Username and message evidence must be well-formed Unicode. The parser rejects C0/C1 controls (U+0000-U+001F, U+007F-U+009F); Arabic Letter Mark and LTR/RTL marks (U+061C, U+200E/U+200F); Unicode line/paragraph separators and bidi embedding/override controls (U+2028-U+202E); bidi isolates and deprecated formatting controls (U+2066-U+206F); and lone UTF-16 surrogates. Invalid records are rejected rather than silently stripped or rewritten. Ordinary right-to-left text, multilingual characters, valid surrogate pairs, and ZWJ/ZWNJ shaping are preserved.

Records with invalid fields are skipped with line-numbered reasons, without echoing invalid content. An oversized file is rejected as a whole. Valid data from mixed files can still be inspected; an import with no valid events leaves the current dataset unchanged. Local import does not send the file or filename to a server.

## Architecture

```text
Fictional fixture or user-selected NDJSON
                    |
            Schema validation
                    |
        Chronological normalized events
                    |
       Deterministic correlation rules
             /                  \
      Event table            Alert queue
             \                  /
               Evidence / metrics
```

- `engine.mjs`: validation, normalization, correlation and evidence.
- `sample.mjs`: deterministic synthetic generator.
- `fixtures/demo.ndjson`: ready-to-import fictional sample.
- `app.mjs`: dashboard state, rendering, filters, pagination and local file import.
- `server.mjs`: loopback-only static HTTP server, no data endpoints.
- `tests/`: Node's built-in test runner for boundary cases, rules and view-model calculations.

## Verify

```bash
npm test
```

The 29-test automated suite exercises parsing, invalid/oversized inputs, thresholds and inclusive window boundaries, source/host/account grouping, cooldown, post-failure success, supplied severity, deterministic ordering, real sample counts, filtering, pagination, and chart bucket totals. It also checks rejection of unsafe evidence formatting and ill-formed Unicode, and enforces the numeric loopback Host, content and method boundaries. The desktop browser verification exercised real filters, rule changes, alert evidence, local file import, rejected input, clear/reload and no external page requests, with layout checks at 360, 768 and 1440 pixels.

## Limitations & responsible use

ARGOS is an educational defensive prototype, **not a production SIEM, threat-intelligence system, fraud detector, or automated incident-response tool**. Alerts identify patterns in supplied records, not an attacker's identity or proven compromise. Repeated failures can be harmless; a successful login after failures is not conclusive evidence of unauthorized access.

The schema supports IPv4 and four event kinds; native log-format adapters, live collectors, distributed correlation, authenticated storage, policy management and production operational hardening are intentionally out of scope. No external network scanning, credential testing, remediation, data exfiltration, or monitoring of unauthorized systems is included.

Use fictional or sanitized logs whenever possible. Even local browser memory can contain sensitive data from files that you choose to load; clear the dataset or close the tab after use. No secret or personal information belongs in this repository.

## License

[MIT](LICENSE). The source code, dashboard design, vector artwork and fictional dataset are original to this project.
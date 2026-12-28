# HTTP Log Analysis with Splunk

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=760&lines=HTTP+Telemetry+Investigation;SPL+Queries+and+Dashboards;Web+Threat+Hunting+Practice" alt="Animated project tagline" />
</p>

<p align="center">
  <img alt="Splunk" src="https://img.shields.io/badge/SIEM-Splunk-000000?logo=splunk" />
  <img alt="Data" src="https://img.shields.io/badge/Telemetry-Zeek--style%20HTTP-blue" />
  <img alt="Sample" src="https://img.shields.io/badge/Sample-3%2C000%20events-2F855A" />
</p>

A hands-on Splunk exercise using Zeek-style HTTP records to explore web requests, response codes, user agents, requested URIs and response-body sizes.

<p align="center">
  <img width="900" alt="Example HTTP investigation search result" src="https://github.com/user-attachments/assets/e93bd239-e1aa-4e44-8c86-3c08ea63652f" />
</p>

## Project contents

| File | Purpose |
|---|---|
| [http_logs.json](http_logs.json) | HTTP sample data (NDJSON: one JSON object per line) |
| [README.md](README.md) | Ingestion steps, investigation queries and scope notes |

**Scope clarification:** despite the repository name containing “SSH-HTTP”, the committed dataset in this repository is HTTP-only. It does not include a separate SSH log file or a cross-source SSH/HTTP correlation dataset.

## Dataset profile

| Measure | Observed value |
|---|---:|
| Records | 3,000 |
| Unique client IPs | 50 |
| Event labels | 7 |
| HTTP 200 responses | 2,256 |
| HTTP 4xx responses | 459 |
| HTTP 5xx responses | 285 |

The sample includes GET, POST, OPTIONS, CONNECT, DELETE and PUT methods, plus dataset labels such as `Large Transfer`, `Suspicious Agent`, `Suspicious Uri` and `Unexpected Method`.

These `event_type` values are supplied with the data. Use them for inventory and comparison, not as the sole evidence that an independent detection rule works.

## Quick start

1. Open Splunk Web → **Settings → Add Data → Upload**.
2. Upload `http_logs.json`.
3. Set the source type to JSON and use an index such as `http_lab`.
4. Confirm fields including `id.orig_h`, `id.resp_h`, `method`, `uri`, `status_code`, `user_agent` and `resp_body_len`.

Verification:

```spl
index=http_lab sourcetype=_json
| head 10
```

## Investigation queries

### 1. Most active HTTP clients

```spl
index=http_lab sourcetype=_json
| stats count AS requests by id.orig_h
| sort - requests
| head 10
```

### 2. Server errors (5xx)

```spl
index=http_lab sourcetype=_json
| where status_code>=500 AND status_code<600
| stats count AS server_errors by status_code
| sort - server_errors
```

### 3. Large response bodies

```spl
index=http_lab sourcetype=_json
| where resp_body_len>500000
| table _time id.orig_h id.resp_h uri status_code resp_body_len
| sort - resp_body_len
```

A large response is a review lead; compare it with the requested resource and normal application behaviour before treating it as possible exfiltration.

### 4. Review suspicious-URI candidates

```spl
index=http_lab sourcetype=_json
| search uri IN ("/admin", "/shell.php", "/etc/passwd")
| stats count by uri id.orig_h
| sort - count
```

Adjust the candidate paths to your environment. A request to a sensitive-looking URI does not establish whether access succeeded or whether a compromise occurred.

### 5. Review user-agent patterns

```spl
index=http_lab sourcetype=_json
| stats count by user_agent
| sort - count
| head 20
```

User-Agent strings are client-controlled and can be spoofed. Correlate with URI, response, frequency and other telemetry.

## Investigation workflow

1. Verify ingestion and inspect the extracted fields.
2. Establish a baseline for request methods, status codes, clients and paths.
3. Review large responses, unusual methods and sensitive-URI requests.
4. Check whether the server returned an error, redirect or successful response.
5. Correlate relevant client addresses with DNS, firewall, proxy and endpoint data.
6. Document what the logs confirm and what remains unknown.

## Scope and limitations

- The repository contains 3,000 Zeek-style HTTP sample records, not a live web traffic feed.
- The supplied event labels can be useful for dataset exploration, but they are not independent detection ground truth.
- IP addresses may represent proxies, NAT gateways or shared egress points.
- A large response, suspicious path or scripted User-Agent is not proof of data exfiltration or exploitation.
- The repository does not include a separate SSH dataset, dashboard XML or production alert configuration.

## References

- [Splunk Search Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
- [Zeek HTTP Log Reference](https://docs.zeek.org/en/current/reference/logs/http.html)
- [MITRE ATT&CK](https://attack.mitre.org/)

Maintained by [Praharsh Kumar](https://github.com/praharshkumar23) as a practical Splunk investigation lab.

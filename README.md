<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=780&lines=HTTP+Log+Analysis;Web+Threat+Investigation;Splunk+SPL" alt="Animated project tagline" />
</p>

<div align="center">

# 🌐 HTTP Log Analysis using Splunk

<img width="638" height="193" alt="image" src="https://github.com/user-attachments/assets/0944d89c-51dd-4489-a997-d8c6432a5407" />

![Splunk](https://img.shields.io/badge/SIEM-Splunk-orange)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-blue)
![Logs](https://img.shields.io/badge/Logs-HTTP%20%7C%20JSON-green)
![Zeek](https://img.shields.io/badge/Source-Zeek-lightgrey)
![Status](https://img.shields.io/badge/Project-Completed-success)

*A hands-on SIEM project for analyzing HTTP traffic, detecting anomalies, and identifying suspicious web activity using Splunk.*

---
</div>

## 🎯 Objective

This project aims to:

- Ingest and analyze HTTP logs using Splunk
- Detect client-side (4xx) and server-side (5xx) HTTP errors
- Identify suspicious User-Agents and URI access attempts
- Detect large file transfers that may indicate data exfiltration
- Gain practical experience using Splunk SPL (Search Processing Language)

---

## Quick Navigation

- [Objective](#objective)
- [Tools & Technologies](#tools-technologies)
- [Lab Setup](#lab-setup)
- [Data Ingestion Steps](#data-ingestion-steps)
- [Lab Tasks & SPL Queries](#lab-tasks-spl-queries)
- [Security Insights](#security-insights)
- [Future Enhancements](#future-enhancements)
- [Learning Outcomes](#learning-outcomes)
- [Conclusion](#conclusion)
- [Beginner-Friendly Terms & Investigation Guide](#beginner-friendly-terms-investigation-guide)
- [Related SOC Projects](#related-soc-projects)
- [Maintainer & Learning Notes](#maintainer-learning-notes)

## 🧰 Tools & Technologies

- **SIEM Tool:** Splunk Enterprise
- **Log Format:** Zeek-style HTTP logs (JSON)
- **Index:** `http_lab`
- **Sourcetype:** `json` or `zeek:http`

---

## 🖥️ Lab Setup

### ✅ Prerequisites

- Splunk installed and accessible via Splunk Web
- HTTP log file in JSON format (`http_logs.json`)

---

> **Verified dataset profile:** The committed `http_logs.json` contains 3,000 HTTP records across 50 unique client IPs. It includes GET (1,346), POST (1,353), OPTIONS (77), CONNECT (77), DELETE (74) and PUT (73) methods. The seven `event_type` values are labels supplied in the dataset, not independent detection results. This repository snapshot contains no separate SSH log file, so the evidence here supports HTTP analysis only.

## 📥 Data Ingestion Steps

1. Open **Splunk Web**
<img width="1919" height="962" alt="1" src="https://github.com/user-attachments/assets/14992741-bee9-4142-8d69-a1bd08fcc589" />

2. Navigate to **Settings → Add Data**
<img width="1919" height="958" alt="2" src="https://github.com/user-attachments/assets/6ea0d83f-6695-42ad-8007-1317612f456c" />

3. Select **Upload**
<img width="1919" height="960" alt="3" src="https://github.com/user-attachments/assets/95345951-45b2-406a-8333-5f9d0d5447c1" />
<img width="1919" height="962" alt="4" src="https://github.com/user-attachments/assets/40911cbb-315d-4ca1-806e-5a2733277dfe" />


4. Upload the file `http_logs.json`
<img width="1919" height="1079" alt="5" src="https://github.com/user-attachments/assets/87919ea9-97c4-43cd-8c68-346c0fb30da1" />
<img width="1919" height="962" alt="6" src="https://github.com/user-attachments/assets/b51282bd-14b9-46c4-80e8-5190dab04c1a" />

5. Configure the following:
   - **Source type:** `json` (or create `zeek:http`)
   - **Index:** `http_lab` (recommended)
<img width="1919" height="963" alt="7" src="https://github.com/user-attachments/assets/3e3322e5-5341-4d05-9e02-55a21f497dc0" />
<img width="1919" height="961" alt="8" src="https://github.com/user-attachments/assets/55d76e0d-1f31-46d1-8048-6eeea35c1e18" />
<img width="1919" height="963" alt="9" src="https://github.com/user-attachments/assets/71960a2e-c134-447c-b632-7ef1cede49d4" />
<img width="1919" height="965" alt="10" src="https://github.com/user-attachments/assets/01631597-847e-41d3-9dc1-5fef2c16e415" />
<img width="1919" height="960" alt="11" src="https://github.com/user-attachments/assets/4952ae2c-91bd-42b1-84e9-2fba5ed360de" />
<img width="1919" height="962" alt="12" src="https://github.com/user-attachments/assets/d11de988-f9b5-4c56-a312-4912251bf86f" />

6. Complete the upload and confirm that data is indexed
<img width="1919" height="962" alt="13" src="https://github.com/user-attachments/assets/9b4da24a-7cf0-4919-a43b-30287ef181e9" />
<img width="1919" height="960" alt="14" src="https://github.com/user-attachments/assets/ca2599e0-8e74-4fa3-90a9-1997013508a3" />

---

## 🔍 Lab Tasks & SPL Queries

### 🔹 Task 1: Find the Top 10 Client IPs Generating Web Traffic

```spl
index=http_lab
| stats count by "id.orig_h"
| sort -count
| head 10
````

**Purpose:**
Identifies the most active client IPs generating HTTP traffic.
<img width="1919" height="961" alt="15" src="https://github.com/user-attachments/assets/e93bd239-e1aa-4e44-8c86-3c08ea63652f" />

---

### 🔹 Task 2: Count the Number of Server Errors (HTTP 5xx)

```spl
index=http_lab status_code>=500 status_code<600
| stats count as server_errors
```

**Purpose:**
Detects backend or server-side application errors.
<img width="1919" height="960" alt="16" src="https://github.com/user-attachments/assets/6d8703f2-c29b-4f05-a177-01708d406ff4" />

---

### 🔹 Task 3: Identify Suspicious / Scripted User-Agents

```spl
index=http_lab 
user_agent IN ("sqlmap/1.5.1", "curl/7.68.0", "python-requests/2.25.1", "botnet-checker/1.0")
| stats count by user_agent
```

**Purpose:**
Surfaces client-supplied User-Agent strings that may indicate scripted activity. User-Agent values are easy to spoof and are not proof of a tool or attacker.
<img width="1919" height="963" alt="17" src="https://github.com/user-attachments/assets/db11f260-3b29-4932-be97-78cec8fb364a" />

---

### 🔹 Task 4: Detect Large File Transfers (> 500 KB)

```spl
index=http_lab resp_body_len>500000
| table ts "id.orig_h" "id.resp_h" uri resp_body_len
| sort -resp_body_len
```

**Purpose:**
Surfaces large HTTP response bodies for review. A large response is not proof of data exfiltration; validate the requested resource, user, destination and business context.
<img width="1919" height="963" alt="18" src="https://github.com/user-attachments/assets/4584c2c1-dceb-4e45-8559-27d0ba358415" />

---

### 🔹 Task 5: Detect Suspicious URI Access Attempts

```spl
index=http_lab 
uri IN ("/admin","/shell.php","/etc/passwd")
| stats count by uri, "id.orig_h"
```

**Purpose:**
Surfaces requests for sensitive-looking paths. Check the response code and server-side evidence; a request does not prove that the resource existed or that access succeeded.
<img width="1919" height="940" alt="19" src="https://github.com/user-attachments/assets/e80c1ebf-8322-4b7b-8d68-9ee7680c9232" />

---

## 🚨 Security Insights

Use this lab to practise investigating:

* Requests to sensitive-looking paths such as `/admin`, `/shell.php` and `/etc/passwd`.
* User-Agent values associated with scripted tools.
* Unusual request methods and HTTP error responses.
* Large response bodies that need contextual review.

These are investigation leads in a synthetic sample, not confirmed malicious activity.

---

## 📊 Future Enhancements

* Create Splunk alerts for:

  * Repeated HTTP 5xx errors
  * Large file transfers
  * Suspicious User-Agents
* Build dashboards for:

  * HTTP status trends
  * Top URIs and IPs
* Integrate threat intelligence feeds

---

## 🧠 Learning Outcomes

By completing this project, you have:

* Learned how to ingest and analyze HTTP logs in Splunk
* Gained hands-on experience with SPL queries
* Improved skills in web traffic monitoring and threat detection
* Strengthened SIEM and SOC analyst fundamentals

---

## ⭐ Conclusion

This project demonstrates how Splunk can be used to analyze HTTP traffic and detect security anomalies using log data. It is ideal for students and professionals pursuing careers in **Cybersecurity, SOC Analysis, and Blue Team Operations**.

---

🚀 *A strong portfolio project for cybersecurity and SIEM-focused roles.*

```





## Beginner-Friendly Terms & Investigation Guide

| Term | Plain-English meaning |
|---|---|
| **HTTP log** | A record of requests made to a website or web application and the responses returned by the server. |
| **SSH log** | A record of remote login activity using the Secure Shell protocol, commonly on TCP port 22. |
| **HTTP status code** | The server's response category: 2xx success, 3xx redirect, 4xx client request issue, and 5xx server error. |
| **Authentication** | Checking a user's identity before allowing access. |
| **Brute-force attempt** | Repeated password or credential guessing. |
| **Timestamp** | The date and time when an event was recorded. Confirm timezone settings before correlating different sources. |
| **Source IP** | The address recorded as the origin of a connection or request. It may represent a proxy or shared gateway. |
| **Correlation** | Connecting events from HTTP and SSH logs to see whether they form a related sequence. |
| **Attack timeline** | A chronological summary of activity, used to explain what happened and when. |
| **Splunk SPL** | The search language used to filter, group, count, and visualize events in Splunk. |
| **False positive** | An alert that looks suspicious but is explained by legitimate activity. |

### How to read the results

A web request followed by failed SSH logins from the same IP can be worth investigating, but it does not prove the same actor performed both actions. Check timestamps, host context, NAT or proxy details, and other available evidence before drawing a conclusion.


---

## Related SOC Projects

- [Web Traffic Dashboard with Splunk](https://github.com/praharshkumar23/Splunk-Dashboard-for-Web-Traffic-Logs) — Apache access-log dashboard and response-code analysis.
- [Multi-Source Log Correlation Lab](https://github.com/praharshkumar23/SOC-Multi-Source-Log-Correlation-Lab) — correlate web activity with Linux authentication and firewall logs.
- [SSH Log Analysis with Splunk](https://github.com/praharshkumar23/SSH-Log-Analysis-using-Splunk) — a separate SSH authentication investigation dataset.
- [SOC Analyst Playbooks](https://github.com/praharshkumar23/soc-analyst-playbooks) — investigation steps and reusable L1 triage templates.

## Maintainer & Learning Notes

Official references: [Splunk Search Reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference) · [Zeek HTTP Log Reference](https://docs.zeek.org/en/current/reference/logs/http.html) · [MITRE ATT&CK](https://attack.mitre.org/).

Maintained by **Praharsh Kumar** as part of an entry-level cybersecurity and technical learning portfolio. This README is written to help beginners understand the purpose of the project and the terms used in it.

When reusing any dataset, screenshot, sample log, code, or other third-party material, keep the original author's credit and follow the source project's license. Existing source references in this README are retained.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)

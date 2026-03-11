# SOC Alert Workflow

## Overview

This document describes the workflow followed by a Security Operations Center (SOC) analyst when a detection rule triggers an alert in Splunk.

The workflow ensures that alerts are validated, investigated, and escalated when necessary.

---

## Step 1 — Alert Triggered

A detection rule identifies suspicious activity and generates an alert in Splunk.

Examples of triggers include:

- Multiple failed login attempts
- Authentication failures during unusual hours
- Suspicious user behavior

The alert typically contains:

- Hostname
- User account
- Timestamp
- Detection rule name

---

## Step 2 — Alert Validation

The SOC analyst verifies whether the alert represents legitimate activity or a potential security issue.

Validation steps include:

- Confirm logs are coming from a trusted source
- Verify timestamps
- Ensure the log data is not corrupted
- Identify whether the activity could be normal system behavior

---

## Step 3 — Context Gathering

The analyst collects additional information about the event.

Key information includes:

- Source IP address
- Target host
- User account involved
- Event type
- Time of activity

---

## Step 4 — Event Correlation

The analyst searches for related events in Splunk.

Relevant Windows Event IDs include:

- **4625** — Failed Login
- **4624** — Successful Login
- **4672** — Special Privileges Assigned

Example Splunk search:

```spl
index=windows host=<hostname>
```

Correlating events helps determine whether the activity is part of a larger attack pattern.

---

## Step 5 — Threat Assessment

The analyst evaluates whether the activity is malicious.

Indicators of suspicious behavior include:

- Multiple failed login attempts in a short time
- Authentication attempts during unusual hours
- Privileged account activity
- Suspicious source IP addresses

---

## Step 6 — Response Decision

Based on the investigation findings, the analyst determines the appropriate response.

Possible actions include:

- Closing the alert as a false positive
- Escalating the incident to the security team
- Blocking the malicious IP address
- Resetting compromised credentials
- Monitoring the affected system

---

## Step 7 — Incident Escalation

If malicious activity is confirmed, the incident is escalated to the incident response team.

The escalation report typically includes:

- Timeline of events
- Indicators of compromise
- Affected systems
- Recommended mitigation steps
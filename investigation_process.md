# Security Investigation Process

## Overview

This document outlines the investigation process performed when a Splunk alert indicates suspicious authentication activity.

The goal of the investigation is to determine whether the activity represents a real security threat.

---

## Step 1 — Identify the Affected Host

Determine which system generated the alert.

Key fields to review:

- Hostname
- Source IP address
- User account
- Timestamp

Example Splunk query:

```spl
index=windows host=<hostname>
```

---

## Step 2 — Review Failed Authentication Events

Check for repeated login failures.

Relevant event:

**Event ID 4625 — Failed Login**

Example search:

```spl
index=windows EventCode=4625
```

Indicators of suspicious activity include:

- High number of login failures
- Same IP attempting multiple logins
- Rapid authentication attempts

---

## Step 3 — Check for Successful Login

Determine whether the attacker eventually logged in.

Relevant event:

**Event ID 4624 — Successful Login**

Important field:

Logon Type

Logon Type **10** indicates Remote Desktop access.

Example search:

```spl
index=windows EventCode=4624
```

---

## Step 4 — Check for Privileged Access

Determine whether elevated privileges were assigned.

Relevant event:

**Event ID 4672 — Special Privileges Assigned**

Example search:

```spl
index=windows EventCode=4672
```

---

## Step 5 — Build the Attack Timeline

Construct a timeline of the events.

Example pattern:

```
4625 → Multiple failed login attempts
4624 → Successful login detected
4672 → Privileged access assigned
```

This pattern may indicate a successful brute-force compromise.

---

## Step 6 — Assess Impact

Evaluate the potential impact of the activity.

Questions considered:

- Was an account compromised?
- Were administrative privileges obtained?
- Did the attacker access sensitive systems?

---

## Step 7 — Document Findings

All findings should be documented in an incident report including:

- Timeline of events
- Indicators of compromise
- Affected systems
- Mitigation actions taken
# Night-Time Failed Login Detection

## Description

This detection rule identifies suspicious authentication failures occurring during night hours.

Login attempts during off-hours may indicate automated brute-force attacks or malicious login attempts when administrators are less likely to monitor systems.

---

## Detection Query

```spl
index=windows EventCode=4625
| eval hour_of_day=strftime(_time,"%H")
| where hour_of_day>=0 AND hour_of_day<=6
| stats count by host
| where count>=5
| eval status="Highly Suspicious"
```

---

## Detection Logic

1. Search Windows failed login events using **Event ID 4625**.
2. Extract the hour from the event timestamp using `strftime`.
3. Identify login attempts occurring between **00:00 and 06:00**.
4. Count failed login attempts per host.
5. Flag activity when failures exceed **5 attempts**.
6. Mark the status as **Highly Suspicious**.

---

## Security Significance

Multiple failed login attempts during night hours may indicate:

- Automated password guessing attacks
- Brute-force authentication attempts
- Suspicious login behavior

Monitoring authentication activity during unusual hours helps detect early signs of account compromise.

---

## MITRE ATT&CK Mapping

**T1110 – Brute Force**

---

## Investigation Guidance

When this detection triggers an alert, analysts should:

1. Identify the affected host.
2. Check the source IP address of the login attempts.
3. Investigate related authentication events:
   - Event ID **4624** – Successful Login
   - Event ID **4672** – Privileged Login
4. Determine whether the activity resulted in account compromise.
5. Take remediation actions such as blocking malicious IP addresses or resetting credentials.
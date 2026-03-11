# Splunk Alert Triage & Detection Engineering

## Project Overview

This project demonstrates how a Security Operations Center (SOC) analyst builds detection rules and performs alert triage using Splunk SIEM.

The goal of the project is to detect suspicious authentication behavior and simulate a SOC investigation workflow.

---

## Lab Environment

- **SIEM Tool:** Splunk Enterprise  
- **Log Source:** Windows Security Event Logs  
- **Operating Systems:** Windows, Linux  
- **Tools Used:** Splunk, Event Viewer, Virtual Machines  

---

## Detection Scenario

The detection rule identifies suspicious authentication failures occurring during night hours.

Attackers often perform brute-force login attempts during late night hours when administrators are less likely to monitor systems.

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

This query detects **five or more failed login attempts between midnight and 6 AM**.

---

## False Positive Reduction

To reduce alert noise, detection queries were tuned to filter service accounts and expected administrative activity.

Service accounts often generate automated authentication events that can trigger unnecessary alerts.

---

## Alert Configuration

The detection rule is converted into a Splunk alert with the following configuration:

- **Alert Type:** Scheduled  
- **Schedule:** Every 5 minutes  
- **Trigger Condition:** Number of Results > 0  
- **Alert Suppression:** 30 minutes  
- **Notification:** Email (optional)

---

## SOC Investigation

When the alert triggers, the SOC analyst investigates related authentication events including:

- **Event ID 4625** – Failed Login  
- **Event ID 4624** – Successful Login  
- **Event ID 4672** – Privileged Login  

These events help determine whether a brute-force attack resulted in account compromise.

---

## MITRE ATT&CK Mapping

- **T1110 – Brute Force**

---

## Skills Demonstrated

- SIEM Monitoring  
- Splunk SPL Query Development  
- Detection Engineering  
- SOC Alert Triage  
- Security Event Investigation
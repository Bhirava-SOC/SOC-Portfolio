# Brute Force Attack Detection (SOC Lab)

## Objective
Detect repeated failed login attempts on a Windows system and identify brute force behavior using authentication logs.

---

## Environment
- Windows 10 VM (Event Viewer enabled)
- SIEM tool (Splunk / Microsoft Sentinel / ELK)
- Windows Event Logs

---

## Data Sources
- Event ID 4625 → Failed login attempts
- Event ID 4624 → Successful login attempts
- Event ID 4672 → Privileged logins

---

## Attack Simulation
Multiple failed login attempts were generated on a Windows machine to simulate a brute force attack scenario. This produced repeated authentication failure logs in a short time window.

---

## Detection Logic
A brute force attempt is identified when:
- Multiple failed logins occur from the same IP or user
- Threshold exceeds 5 attempts within a 5-minute window

---

## SIEM Query Example (Splunk)

index=windows EventCode=4625
| bin _time span=5m
| stats count by src_ip, user, _time
| where count > 5

---

## Alternate Query (KQL - Microsoft Sentinel)

SecurityEvent
| where EventID == 4625
| summarize count() by IpAddress, Account, bin(TimeGenerated, 5m)
| where count_ > 5

---

## Outcome
- Successfully identified brute force login patterns
- Generated alerts based on threshold detection
- Demonstrated ability to analyze authentication logs in SOC environment

---

## Key Skills Demonstrated
- Windows Event Log Analysis
- SIEM Querying (Splunk / KQL)
- Threat Detection
- Incident Identification
- SOC Monitoring Techniques

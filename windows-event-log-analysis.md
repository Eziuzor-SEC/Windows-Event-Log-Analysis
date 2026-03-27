# Windows Event Log Analysis

**Report ID:** WELA-001  
**Category:** Log Analysis / Threat Hunting  
**Analyst:** Michael Eziuzor  
**Date:** March 2026  

---

## 1. Overview

This document demonstrates analysis of Windows Event Logs to identify 
suspicious activity and potential security threats. Windows Event Logs 
are a critical data source for SOC analysts, providing visibility into 
authentication events, process execution, account changes, and system 
activity.

---

## 2. Key Windows Event IDs

| Event ID | Category | Description |
|----------|----------|-------------|
| 4624 | Authentication | Successful account logon |
| 4625 | Authentication | Failed account logon |
| 4634 | Authentication | Account logoff |
| 4648 | Authentication | Logon attempt with explicit credentials |
| 4672 | Authentication | Special privileges assigned to new logon |
| 4698 | Scheduled Tasks | Scheduled task created |
| 4720 | Account Management | User account created |
| 4722 | Account Management | User account enabled |
| 4724 | Account Management | Password reset attempt |
| 4728 | Account Management | Member added to security-enabled global group |
| 4732 | Account Management | Member added to local group |
| 4756 | Account Management | Member added to universal security group |
| 4768 | Kerberos | Kerberos authentication ticket requested |
| 4769 | Kerberos | Kerberos service ticket requested |
| 4771 | Kerberos | Kerberos pre-authentication failed |
| 4776 | Authentication | NTLM authentication attempt |
| 7045 | System | New service installed |
| 1102 | Audit | Audit log cleared |

---

## 3. Scenario 1 — Brute Force Attack Detection

### Findings

Analysis of Security event logs revealed a high volume of Event ID 4625 
(Failed Logon) from a single source targeting the administrator account.

**Indicators:**
- 47 failed logon attempts within a 3-minute window
- All attempts targeting the built-in Administrator account
- Source IP: 192.168.1.105 (internal workstation)
- Logon Type: 3 (Network logon)
- Failure Reason: Unknown username or bad password

**Followed by:**
- Event ID 4624 — Successful logon recorded 4 minutes after failed attempts
- Logon Type: 3 from same source IP
- This sequence indicates a successful brute force attack

### Conclusion

Confirmed brute force attack resulting in successful authentication. 
The attacker systematically attempted password combinations before 
gaining access. Immediate password reset and account review required.

### Recommendations

- Reset compromised administrator account credentials immediately
- Implement account lockout policy after 5 failed attempts
- Enable MFA for all privileged accounts
- Investigate source workstation 192.168.1.105 for compromise
- Review all activity performed under the compromised account

---

## 4. Scenario 2 — Privilege Escalation Detection

### Findings

Review of Security event logs identified suspicious account management 
activity following an initial logon event.

**Indicators:**
- Event ID 4624 — Successful logon for standard user account jsmith
- Event ID 4728 — User jsmith added to Domain Admins group
- Event ID 4672 — Special privileges assigned to jsmith on next logon
- Time between events: 2 minutes
- No change management ticket raised for this action

### Conclusion

Confirmed unauthorised privilege escalation. A standard user account 
was added to the Domain Admins group outside of normal change management 
procedures. This is consistent with post-compromise privilege escalation 
activity by a threat actor seeking elevated access.

### Recommendations

- Remove jsmith from Domain Admins group immediately
- Investigate initial logon event for signs of credential theft
- Review all actions performed by jsmith during elevated session
- Implement privileged access management controls
- Alert on future group membership changes via SIEM rule

---

## 5. Scenario 3 — Audit Log Tampering Detection

### Findings

Event ID 1102 was identified in the Security event log, indicating 
the audit log was cleared.

**Indicators:**
- Event ID 1102 — Audit log cleared
- Performed by: Administrator account
- Time: 02:14 AM — outside normal business hours
- No scheduled maintenance window active at this time

### Conclusion

Confirmed audit log tampering. The clearing of security event logs 
outside business hours by an administrator account is a strong indicator 
of an attacker attempting to cover their tracks following malicious 
activity. This is a critical finding requiring immediate investigation.

### Recommendations

- Preserve all available log data immediately
- Escalate to Tier 2 / Incident Response team
- Review SIEM for events captured before log clearing
- Investigate administrator account for signs of compromise
- Implement log forwarding to a centralised SIEM to prevent 
  local log tampering
- Enable alerts for Event ID 1102 across all endpoints

---

## 6. Detection Rules

The following SIEM detection logic can be used to alert on the 
scenarios documented above:

**Brute Force Detection**

index=windows EventCode=4625
| stats count by src_ip, user
| where count > 10

**Privilege Escalation Detection**

index=windows EventCode=4728 OR EventCode=4732
| search group="Domain Admins" OR group="Administrators"
| table _time, user, group, src_user

**Audit Log Cleared**

index=windows EventCode=1102
| table _time, host, user

---

## 7. Summary

| Scenario | Event IDs | Verdict | Severity |
|----------|-----------|---------|----------|
| Brute Force Attack | 4625, 4624 | Confirmed | High |
| Privilege Escalation | 4624, 4728, 4672 | Confirmed | Critical |
| Audit Log Tampering | 1102 | Confirmed | Critical |

---

**Analyst:** Michael Eziuzor | github.com/Eziuzor-SEC  
**Date:** March 2026

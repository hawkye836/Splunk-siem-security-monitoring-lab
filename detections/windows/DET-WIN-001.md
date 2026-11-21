# DET-WIN-001: Windows Multiple Failed Login Detection

## 1. Detection Overview

| Attribute | Details |
|---|---|
| Detection ID | DET-WIN-001 |
| Detection Name | Windows Multiple Failed Login Attempts |
| Platform | Windows |
| SIEM | Splunk Enterprise |
| Data Source | Windows Security Event Logs |
| Event ID | 4625 |
| Detection Category | Authentication Monitoring |
| Severity | Medium |
| Status | Implemented and tested in home lab |
| MITRE ATT&CK | T1110 – Brute Force |

## 2. Detection Objective

Identify Windows user accounts generating three or more failed authentication attempts within a 15-minute search window.

Repeated authentication failures may indicate password guessing, brute-force attempts, misconfigured applications, or users entering incorrect credentials.

This detection identifies suspicious authentication patterns. It does not independently confirm malicious activity.

## 3. Data Source

Windows Security Event Log.

**Relevant Windows Event ID: 4625**

Event ID 4625 is generated when an account logon attempt fails.

Important investigation fields include:

- Account Name
- Account Domain
- Workstation Name
- Source Network Address
- Logon Type
- Failure Reason
- Status
- SubStatus
- Event Timestamp

Field availability depends on the Windows event and Splunk field extraction.

## 4. SPL Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-15m
| stats count as failed_attempts by Account_Name
| where failed_attempts >= 3
```

## 5. SPL Query Explanation

### Initial Search

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-15m
```

Retrieves Windows Security Event ID 4625 records from the main index within the previous 15 minutes.

### Aggregation

```spl
| stats count as failed_attempts by Account_Name
```

Counts failed authentication events for each account.

### Threshold

```spl
| where failed_attempts >= 3
```

Filters the results to accounts with at least three failed attempts.

## 6. Detection Logic

The detection follows three main stages:

1. Collect failed Windows authentication events.
2. Group matching events by account name.
3. Identify accounts with three or more failures.

The resulting events require further investigation to establish whether the activity is malicious.

## 7. Testing and Validation

The detection was tested using generated failed Windows login attempts in the personal home lab.

Validation included:

- Generating failed authentication events.
- Confirming Event ID 4625 was collected.
- Verifying events were indexed in Splunk.
- Running the SPL search.
- Checking account-level failed login counts.
- Confirming results against the configured threshold.

## 8. False Positive Considerations

Potential legitimate causes include:

- Users repeatedly entering incorrect passwords.
- Applications using outdated credentials.
- Scheduled tasks with expired passwords.
- Services attempting authentication with incorrect credentials.

Additional context should be examined before classifying an event as an attack.

## 9. Investigation Recommendations

When the detection triggers, investigate:

1. Which account generated the failures?
2. Which endpoint recorded the events?
3. What source IP address is associated with the attempts?
4. Were the failures distributed across multiple accounts?
5. Were there successful logins after the failures?
6. What were the Windows logon types and failure status codes?

Correlating these details improves investigation accuracy.

## 10. MITRE ATT&CK Mapping

**Technique:** T1110 – Brute Force

Repeated failed authentication attempts can be associated with brute-force behavior.

The mapping represents a potential behavior pattern, not proof that the technique was used.

## 11. Known Limitations

- Detection currently groups events by account name only.
- Source IP addresses are not included in the aggregation.
- The threshold is fixed at three failed attempts.
- The search does not distinguish between different logon types.
- Repeated failures do not necessarily indicate malicious behavior.

## 12. Future Improvements

- Include source IP address in detection results.
- Correlate failed logins with subsequent successful logins.
- Investigate repeated failures across multiple accounts.
- Add risk-based severity assessment.
- Improve alert scheduling and trigger conditions.
- Map additional authentication behaviors to MITRE ATT&CK.

---

**Project:** Splunk SIEM Security Monitoring Lab
**Detection ID:** DET-WIN-001
**Status:** Implemented and tested in personal home lab

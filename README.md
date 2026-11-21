# Splunk-Based SIEM Security Monitoring Lab

**Project Type:** Cybersecurity Home Lab / SIEM / Security Monitoring
**Status:** Work in Progress
**Primary Platform:** Splunk Enterprise

## 1. Project Overview

This project focuses on building a practical Security Information and Event Management (SIEM) environment using Splunk Enterprise, Windows, and Linux virtual machines.

The objective is to collect endpoint security logs, centralize them in Splunk, develop security detection rules, investigate suspicious activities, and create security monitoring dashboards.

This is an ongoing project. New detection capabilities, investigations, and monitoring features will be added as the lab evolves.

## 2. Project Objectives

- Centralize Windows and Linux security logs.
- Configure Splunk Universal Forwarders for log collection.
- Develop SPL-based security detections.
- Monitor authentication activities and suspicious events.
- Investigate potential security incidents.
- Create security monitoring dashboards and alerts.
- Map relevant detections to MITRE ATT&CK.
- Document practical cybersecurity investigations.

## 3. Lab Architecture

The lab consists of three virtual machines.

| Machine | Operating System | Purpose |
|---|---|---|
| SIEM Server | Kali Linux | Splunk Enterprise |
| Endpoint 1 | Windows 10 | Windows security event collection |
| Endpoint 2 | Ubuntu Linux | Linux system and authentication monitoring |

### Data Collection Architecture

Windows and Ubuntu endpoints use Splunk Universal Forwarders to send event data to the central Splunk Enterprise instance.

Splunk Enterprise indexes the received events and makes them available for searching, monitoring, and investigation.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM and centralized log analysis |
| Splunk Universal Forwarder | Endpoint log collection |
| Kali Linux | SIEM server environment |
| Windows 10 | Windows endpoint monitoring |
| Ubuntu Linux | Linux endpoint monitoring |
| SPL | Security searches and detections |
| PowerShell | Windows event investigation |
| Git and GitHub | Version control and project documentation |

## 5. Implemented Capabilities

### 5.1 Centralized Log Collection

- Installed Splunk Enterprise on Kali Linux.
- Installed Splunk Universal Forwarder on Windows.
- Installed and configured Splunk Universal Forwarder on Ubuntu.
- Configured Splunk receiving services.
- Configured Windows event log collection.
- Investigated forwarder connectivity and forwarding status.

### 5.2 Windows Security Event Monitoring

Configured Windows event log inputs for:

- Security
- System
- Application

Windows Security events are indexed in the `main` index.

Important events investigated include:

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4634 | Account logged off |
| 4648 | Logon using explicit credentials |
| 4672 | Special privileges assigned to a new logon |

### 5.3 Multiple Failed Login Detection

**Detection Objective:** Identify accounts generating three or more failed login attempts within a 15-minute search window.

**Data Source:** Windows Security Event Logs
**Event ID:** 4625
**Detection Category:** Authentication Monitoring
**Threshold:** 3 failed attempts
**Search Window:** 15 minutes
**MITRE ATT&CK Candidate Mapping:** T1110 – Brute Force

#### SPL Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-15m
| stats count as failed_attempts by Account_Name
| where failed_attempts >= 3
```

#### Detection Explanation

1. Retrieves Windows failed authentication events.
2. Filters events to the previous 15 minutes.
3. Groups events by account name.
4. Counts failed login attempts for each account.
5. Displays accounts with three or more failed attempts.

#### Alert Configuration

**Alert Name:** Windows - Multiple Failed Logins

**Description:** Detects accounts with three or more failed login attempts within 15 minutes.

**Scheduling:** Cron Schedule.

This detection was tested using failed Windows login attempts in the lab.

## 6. Repository Structure

```text
splunk-siem-security-monitoring-lab/
│
├── README.md
├── .gitignore
├── CHANGELOG.md
│
├── architecture/
├── configuration/
├── detections/
│   ├── windows/
│   └── linux/
├── dashboards/
├── alerts/
├── investigations/
├── screenshots/
├── reports/
└── mitre-attack/
```

## 7. Development Roadmap

The following capabilities are planned for future development:

- Successful login following repeated failed attempts.
- Suspicious PowerShell execution detection.
- Windows account creation monitoring.
- Privilege escalation monitoring.
- Linux SSH authentication monitoring.
- Linux suspicious activity detection.
- Security monitoring dashboards.
- Improved alerting and correlation.
- Incident investigation documentation.
- MITRE ATT&CK detection mapping.
- Vulnerability-related security monitoring.
- Python-based security automation.

## 8. Project Documentation

Detailed configuration guides, detection queries, investigation reports, and screenshots will be maintained in their respective repository directories.

Only sanitized configuration examples and security evidence will be published.

## 9. Disclaimer

This project is developed in an isolated personal cybersecurity lab for educational and defensive security monitoring purposes.

No real-world systems are targeted.

---

**Project Status:** Actively Developing

**Maintained as a continuous cybersecurity learning and portfolio project.**

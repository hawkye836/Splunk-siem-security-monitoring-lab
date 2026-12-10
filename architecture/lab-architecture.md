# Splunk SIEM Home Lab — Architecture

## 1. Project Overview

This project demonstrates the deployment of a centralized Security Information and Event Management (SIEM) environment using Splunk Enterprise and Splunk Universal Forwarders.

The environment is designed to collect, search, and analyze endpoint logs for security monitoring, incident investigation, and detection engineering practice.

## 2. Lab Components

| Component | Operating System | Purpose |
|---|---|---|
| SIEM Server | Kali Linux | Hosts Splunk Enterprise for centralized log analysis |
| Windows Endpoint | Windows 10 | Generates Windows Security, System, and Application events |
| Linux Endpoint | Ubuntu | Provides a Linux environment for log collection and analysis |
| Log Forwarders | Splunk Universal Forwarder | Forward configured endpoint logs to the SIEM server |

## 3. Architecture

```text
                 SPLUNK SIEM HOME LAB

               +----------------------+
               |      Kali Linux      |
               |  Splunk Enterprise   |
               |  Central SIEM Server |
               +-----------+----------+
                           ^
                           |
                  Forwarded Log Data
                           |
              +------------+------------+
              |                         |
    +---------+---------+     +---------+---------+
    |    Windows 10 VM  |     |      Ubuntu VM    |
    |  Splunk Universal |     |  Splunk Universal |
    |      Forwarder    |     |      Forwarder    |
    +-------------------+     +-------------------+
```

This diagram represents the lab's intended architecture. Each endpoint's active forwarding status should be verified independently.

## 4. Windows Log Collection

The Windows Universal Forwarder is configured to collect events from:

- Windows Security
- Windows System
- Windows Application

Security events of particular interest include:

| Event ID | Description |
|---|---|
| 4624 | Successful account logon |
| 4625 | Failed account logon |

These events support authentication monitoring and investigation of suspicious login activity.

## 5. Log Ingestion and Processing

The log collection workflow consists of the following stages:

1. An endpoint generates an operating system event.
2. The Splunk Universal Forwarder reads the configured event source.
3. The forwarder transmits the event to the configured Splunk receiver.
4. Splunk Enterprise processes and indexes the received event.
5. Analysts investigate the indexed data using Search Processing Language (SPL).
6. Detection searches and alerts identify activity that meets defined conditions.

## 6. Security Monitoring

The lab currently includes a documented Windows failed-login detection:

**DET-WIN-001 — Multiple Failed Login Attempts**

This detection identifies accounts with three or more failed logon events within a fifteen-minute search window.

The current SPL logic is documented in:

`detections/windows/failed-login-detection.spl`

## 7. Validation

Before describing an endpoint as actively forwarding logs, validate:

- Universal Forwarder service status.
- Configured forwarding destination.
- Connectivity to the Splunk receiver.
- Presence of recent events in Splunk.
- Correct event timestamps, source types, and indexes.

## 8. Planned Improvements

- Document and validate Ubuntu log ingestion.
- Add a successful-login-after-failures detection.
- Create dashboards for authentication monitoring.
- Add investigation reports with sanitized evidence.
- Map applicable detection techniques to MITRE ATT&CK.
- Maintain version-controlled detection and configuration documentation.

## 9. Security and Privacy

This repository is intended for educational and portfolio purposes.

Credentials, authentication tokens, private keys, and sensitive raw logs must not be committed.

Published screenshots and configuration examples should be reviewed and sanitized before the repository is made public.

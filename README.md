# Splunk-SOC-Threat-Detection-Lab
End-to-end SIEM threat detection and incident investigation lab using Splunk Enterprise, Sysmon, and Windows Event Logs to detect brute-force and privilege escalation attacks.

# Active Directory & Endpoint Threat Detection Lab (Splunk + Sysmon)

![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202022%20%7C%20Kali%20Linux-blue)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-green)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20%7C%20Windows%20Security%20Logs-orange)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)

## Overview

This repository documents an end-to-end purple-team detection engineering lab built to simulate adversary post-exploitation and credential access techniques against an Active Directory Domain Controller (`DC-01.NagLab.local`), ingest endpoint telemetry into Splunk Enterprise, and author actionable SPL (Search Processing Language) detection rules mapped to the MITRE ATT&CK framework.

### Key Objectives
* Configure granular Windows Audit Policies and Sysmon process-creation telemetry on a Windows Server 2022 Domain Controller.
* Simulate three common adversary techniques from an isolated Kali Linux attack host and local administrative shells.
* Author, tune, and validate SPL detection queries to eliminate false negatives caused by log field extraction differences and multi-value attributes.
* Document triage workflows, decoded payload verification, and defensive remediation steps for SOC Tier 1/Tier 2 investigation.

---

## Lab Architecture

All virtual machines run on an isolated VirtualBox NAT network (`10.0.2.0/24`):

| Hostname | Role | OS | IP Address | Key Services / Tools |
| :--- | :--- | :--- | :--- | :--- |
| **`DC-01.NagLab.local`** | Domain Controller & SIEM Server | Windows Server 2022 | `10.0.2.x` | Active Directory DS, Splunk Enterprise, Sysmon |
| **`kali`** | Adversary Simulation Host | Kali Linux | `10.0.2.15` | CrackMapExec (`cme`), Impacket, Base64/UTF-16LE tools |

---

### Telemetry Ingestion Verification
Before executing attack simulations, endpoint telemetry ingestion into Splunk Enterprise was verified across Windows Security, System, and Sysmon Operational channels (`5,719` total events indexed):

```spl
index=main | stats count by sourcetype
```

![Splunk Telemetry Ingestion Verification](screenshots/Splunk_01.png)

## Adversary Simulations & Splunk Detections

### 1. SMB Password Brute-Force Attack
* **MITRE ATT&CK Technique:** [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/)
* **Log Source:** Windows Security Event Log (`EventCode=4625` – An account failed to log on)
* **Attack Simulation:** Executed automated SMB authentication attempts against the domain `Administrator` account from Kali Linux (`10.0.2.15`) using CrackMapExec, generating **56 failed logon events**.

#### Detection Query (SPL)
```spl
index=main EventCode=4625
| stats count as failed_attempts, values(Account_Name) as targeted_accounts by Source_Network_Address, Failure_Reason
| where failed_attempts > 5
```
#### Detection Evidence
* **Observed Source IP:** `10.0.2.15`
* **Targeted Account:** `Administrator`
* **Volume:** `56` failed authentication attempts within a single burst window.

![Attack 1 SMB Brute-Force Detection](screenshots/Splunk_02.png)

#### SOC Triage & Remediation
* **Triage:** Verify whether `10.0.2.15` belongs to an authorized vulnerability scanner or administrative jump host. Inspect `Sub_Status` codes (`0xC000006A` for bad password vs. `0xC0000064` for non-existent user) to distinguish password spraying from targeted brute-forcing.
* **Mitigation:** Enforce Account Lockout Thresholds via Group Policy, disable legacy SMBv1, and restrict SMB (TCP/445) access to administrative subnets.

---

### 2. Encoded PowerShell Execution
* **MITRE ATT&CK Technique:** [T1059.001 – Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
* **Log Source:** Sysmon Operational Log (`EventCode=1` – Process Creation)
* **Attack Simulation:** Executed a UTF-16LE Base64-encoded reconnaissance payload (`whoami /all`) via `powershell.exe -EncodedCommand` to simulate adversary command obfuscation.

```cmd
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand dwBoAG8AYQBtAGkAIAAvAGEAbABsAA==
```

#### Detection Query (SPL)
```spl
index=main "*Sysmon*" EventCode=1 "powershell.exe" "dwBoAG8AYQBtAGkAIAAvAGEAbABsAA=="
| dedup CommandLine
| table _time, ComputerName, User, ParentImage, Image, CommandLine
| transpose 0 column_name="Field"
| rename "row 1" as "Detected_Value"
```
*(Note: For broad production hunting across any encoded payload, replace the literal Base64 string with `("-EncodedCommand" OR "-enc")`.)*

#### Detection Evidence
* **Parent Process:** `C:\Windows\System32\cmd.exe`
* **Spawned Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
* **Decoded Payload:** `whoami /all` (Verified via UTF-16LE Base64 decoding: `echo "<base64>" | base64 -d | iconv -f UTF-16LE`)

![Attack 2 Encoded PowerShell Detection](screenshots/Splunk_03.png)

#### SOC Triage & Remediation
* **Triage:** Decode the Base64 string immediately to determine whether the script performs host enumeration, credential dumping, or external C2 download cradles. Review `ParentImage` to identify suspicious parent processes (e.g., Office macros, `cmd.exe`, or WMI).
* **Mitigation:** Enable PowerShell Script Block Logging (`EventCode=4104`), enforce Constrained Language Mode via AppLocker/WDAC, and alert on non-administrative use of `-EncodedCommand`.

---

### 3. Rogue Local Administrator Account Creation (Persistence)
* **MITRE ATT&CK Technique:** [T1136.001 – Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
* **Log Source:** Sysmon Operational Log (`EventCode=1` – Process Creation tracking `net.exe` / `net1.exe`) & Windows Security Log (`EventCode=4720` / `4732`)
* **Attack Simulation:** Created a masqueraded service account (`svc_backup`) and added it to the privileged `Administrators` group to establish persistent administrative access.

```cmd
net user svc_backup P@ssw0rd12345! /add
net localgroup Administrators svc_backup /add
```

#### Detection Query (SPL)
```spl
index=main "*Sysmon*" EventCode=1 Image="*\\net1.exe" "svc_backup"
| dedup CommandLine
| table _time, ComputerName, User, ParentImage, Image, CommandLine
```

#### Detection Evidence
* **Sub-Process Behavior:** Windows `net.exe` spawns child process `C:\Windows\System32\net1.exe` to execute account and group modifications, providing high-fidelity command-line telemetry even before native Security audit subcategories are tuned.
* **Observed Commands:** `net1 user svc_backup ... /add` followed by `net1 localgroup Administrators svc_backup /add`.

![Attack 3 Local Admin Persistence Detection](screenshots/Splunk_04.png)

#### SOC Triage & Remediation
* **Triage:** Confirm whether an approved change-management ticket exists for `svc_backup`. Audit the account's logon history (`EventCode=4624`) and remove unauthorized accounts (`net user svc_backup /delete`).
* **Mitigation:** Enable Advanced Audit Policy subcategories (`Audit User Account Management` and `Audit Security Group Management`) across all servers via GPO to ensure redundant `EventCode=4720` and `4732` telemetry alongside Sysmon.

---

## Engineering Challenges & Lessons Learned

1. **Multi-Value Field Extraction in Windows Event Logs:** On `EventCode=4625`, Splunk extracts `Account_Name` as a multi-value field (capturing both the machine account and the targeted user). Using `values(Account_Name)` inside `stats` preserved both values without dropping events.
2. **Process Tree Visibility (`net.exe` vs. `net1.exe`):** Monitoring `net1.exe` in Sysmon `EventCode=1` captures the exact arguments passed during user and group creation even when legacy Windows Security audit policies are not yet enabled.
3. **Log Deduplication & Triage Formatting:** Using `dedup` prevented duplicate alerts from overlapping Windows event channels, while `transpose` converted long `CommandLine` strings into vertical key-value tables for unambiguous analyst review.

---


## Repository Structure

```text
├── README.md
├── spl-queries/
│   ├── t1110_smb_bruteforce.spl
│   ├── t1059_001_encoded_powershell.spl
│   └── t1136_001_local_admin_creation.spl
└── screenshots/
    ├── Splunk_01.png
    ├── Splunk_02.png
    ├── Splunk_03.png
    └── Splunk_04.png
```

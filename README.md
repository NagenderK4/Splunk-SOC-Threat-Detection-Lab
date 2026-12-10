# Active Directory & Endpoint Threat Detection Lab (Splunk + Sysmon)

![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202022%20%7C%20Kali%20Linux-blue)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise%2010.6.2.5-green)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20%7C%20Windows%20Security%20Logs-orange)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)

## Overview

This repository documents an end-to-end purple-team detection engineering lab built to simulate adversary credential access, obfuscated execution, and persistence techniques against an Active Directory Domain Controller (`DC-01.NagLab.local`), ingest endpoint telemetry into Splunk Enterprise, and author actionable SPL (Search Processing Language) detection rules mapped to the MITRE ATT&CK framework.

### Key Objectives
* Configure granular Windows Audit Policies and Sysmon process-creation telemetry on a Windows Server 2022 Domain Controller.
* Simulate three common adversary techniques from an isolated Kali Linux attack host and administrative shells.
* Author, tune, and validate generalizable SPL detection rules using structured sourcetypes, time-window aggregation, and multi-value field extraction handling.
* Document triage workflows, decoded payload verification, and defensive remediation steps for SOC Tier 1/Tier 2 investigation.

---

## Lab Architecture & Telemetry Setup

All virtual machines run on an isolated VirtualBox NAT network (`10.0.2.0/24`):

| Hostname | Role | OS | IP Address | Key Services / Tools |
| :--- | :--- | :--- | :--- | :--- |
| **`DC-01.NagLab.local`** | Domain Controller & SIEM Server | Windows Server 2022 | `10.0.2.x` | Active Directory DS, Splunk Enterprise `10.6.2.5`, Sysmon |
| **`kali`** | Adversary Simulation Host | Kali Linux | `10.0.2.15` | CrackMapExec (`cme`), Impacket, Base64/UTF-16LE tools |

> **Architecture Note:** In this lab, Splunk Enterprise runs directly on `DC-01` and ingests local Windows Event Logs via native Splunk local Windows Event Log inputs (`inputs.conf`). In a production enterprise environment, Domain Controllers run lightweight **Splunk Universal Forwarders (UF)** that forward telemetry over TLS to dedicated, isolated Splunk Indexers and Search Heads.

### Telemetry & Configuration Details
* **SIEM Platform:** Splunk Enterprise `10.6.2.5` (Local Windows Event Log inputs indexed into `index=main`)
* **Sysmon Configuration:** Installed Sysinternals Sysmon (`Microsoft-Windows-Sysmon/Operational`) configured with a community standard baseline (SwiftOnSecurity `sysmonconfig-export.xml`) to log Process Creation (`EventCode=1`) with full command-line and parent-process context while filtering benign OS noise.
* **Windows Event Channels Indexed:**
  * `WinEventLog:Microsoft-Windows-Sysmon/Operational` (`3,449` baseline events)
  * `WinEventLog:Security` (`1,167` baseline events)
  * `WinEventLog:System` (`1,103` baseline events)

### Telemetry Ingestion Verification
Before executing attack simulations, endpoint telemetry ingestion into Splunk Enterprise was verified across Windows Security, System, and Sysmon Operational channels (`5,719` total events indexed):

```spl
index=main | stats count by sourcetype
```

![Splunk Telemetry Ingestion Verification](screenshots/Splunk_01.png)

---

## Adversary Simulations & Splunk Detections

### 1. SMB Password Brute-Force Attack
* **MITRE ATT&CK Technique:** [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/)
* **Log Source:** Windows Security Event Log (`sourcetype="WinEventLog:Security"`, `EventCode=4625` – An account failed to log on)
* **Attack Simulation:** Executed automated SMB authentication attempts against the domain `Administrator` account from Kali Linux (`10.0.2.15`) using CrackMapExec, generating **56 failed logon events** within a 5-minute burst window.

#### Production Detection Query (SPL)
```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| bin _time span=5m
| stats count as failed_attempts, values(Account_Name) as targeted_accounts by _time, Source_Network_Address, Failure_Reason
| where failed_attempts > 5
```

#### Detection Evidence
* **Observed Source IP:** `10.0.2.15`
* **Targeted Account:** `Administrator`
* **Volume:** `56` failed authentication attempts within a single 5-minute burst window.

![Attack 1 SMB Brute-Force Detection](screenshots/Splunk_02.png)

#### SOC Triage & Remediation
* **Triage:** Verify whether `10.0.2.15` belongs to an authorized vulnerability scanner or administrative jump host. Inspect `Sub_Status` codes (`0xC000006A` for bad password vs. `0xC0000064` for non-existent user) to distinguish password spraying from targeted brute-forcing.
* **Mitigation:** Enforce Account Lockout Thresholds via Group Policy, disable legacy SMBv1, and restrict SMB (TCP/445) access to administrative subnets.

---

### 2. Encoded PowerShell Execution
* **MITRE ATT&CK Technique:** [T1059.001 – Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
* **Log Source:** Sysmon Operational Log (`sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"`, `EventCode=1` – Process Creation)
* **Attack Simulation:** Executed a UTF-16LE Base64-encoded reconnaissance payload (`whoami /all`) via `powershell.exe -EncodedCommand` to simulate adversary command obfuscation.

```cmd
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand dwBoAG8AYQBtAGkAIAAvAGEAbABsAA==
```

#### Production Detection Query (SPL)
```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe" (CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*")
| dedup CommandLine
| table _time, ComputerName, User, ParentImage, Image, CommandLine
```
*(Note: During lab validation, the search returned two related process-creation events—the encoded `powershell.exe` launch and its child reconnaissance process `whoami.exe /all`—formatted vertically with `| transpose 0 column_name="Field" | rename "row 1" as "Detected_Value"` as shown below.)*

#### Detection Evidence
* **Encoded Launcher Event (`row 2`):** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` invoked with `-NoProfile -ExecutionPolicy Bypass -EncodedCommand dwBoAG8AYQBtAGkAIAAvAGEAbABsAA==`
* **Child Reconnaissance Process (`Detected_Value`):** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` spawned `C:\Windows\System32\whoami.exe` with `"C:\Windows\system32\whoami.exe" /all`
* **Decoded Payload:** `whoami /all` (Confirmed both via UTF-16LE Base64 decoding: `echo "<base64>" | base64 -d | iconv -f UTF-16LE` and directly via child process telemetry)

![Attack 2 Encoded PowerShell Detection](screenshots/Splunk_03.png)

#### SOC Triage & Remediation
* **Triage:** Decode the Base64 string immediately to determine whether the script performs host enumeration, credential dumping, or external C2 download cradles. Review `ParentImage` to identify suspicious parent processes (e.g., Office macros, `cmd.exe`, or WMI).
* **Mitigation:** Enable PowerShell Script Block Logging (`EventCode=4104`), enforce Constrained Language Mode via AppLocker/WDAC, and alert on non-administrative use of `-EncodedCommand`.

---

### 3. Rogue Privileged Account Creation (Persistence)
* **MITRE ATT&CK Technique:** [T1136.002 – Create Account: Domain Account](https://attack.mitre.org/techniques/T1136/002/)
* **Log Source:** Sysmon Operational Log (`sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"`, `EventCode=1` tracking `net.exe` / `net1.exe`) & Windows Security Log (`sourcetype="WinEventLog:Security"`, `EventCode=4732`)
* **Attack Simulation:** Created a masqueraded service account (`svc_backup`) on the Domain Controller and added it to the privileged `Administrators` group to establish persistent administrative access (because `DC-01` is an Active Directory Domain Controller with no local SAM database, `net user /add` provisions a domain account, mapping to `T1136.002`).

```cmd
REM Throwaway lab credential used for isolated simulation only; account deleted post-test
net user svc_backup P@ssw0rd123! /add
net localgroup Administrators svc_backup /add
```

#### Production Detection Query (SPL)
* **Primary Process-Creation Rule (Sysmon `EventCode=1`):**
```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe") CommandLine="*/add*" (CommandLine="*user*" OR CommandLine="*localgroup*administrators*" OR CommandLine="*group*domain admins*")
| dedup CommandLine
| table _time, ComputerName, User, ParentImage, Image, CommandLine
```

* **Complementary Privileged Group Audit Rule (Windows Security `EventCode=4732`):**
```spl
index=main sourcetype="WinEventLog:Security" EventCode=4732
| table _time, EventCode, Account_Name, Group_Name
```
*(Note: Windows Security `EventCode=4732` [A member was added to a security-enabled local group] provides high-fidelity identity telemetry whenever an account is added to a privileged group such as `Administrators`, complementing Sysmon `EventCode=1` process creation logs.)*

#### Detection Evidence
* **Process Creation (`Splunk_04.png`):** Windows `net.exe` spawned child process `C:\Windows\System32\net1.exe` executing `net1 user svc_backup ... /add` followed by `net1 localgroup Administrators svc_backup /add`.
* **Privileged Group Audit Telemetry (`Splunk_05.png`):** Windows Security logs confirmed `EventCode=4732` (addition of `svc_backup` to the privileged `Administrators` group). Account was removed post-validation via `net user svc_backup /delete`.

![Attack 3 Sysmon Process Detection](screenshots/Splunk_04.png)

![Attack 3 Windows Security Audit Detection](screenshots/Splunk_05.png)

#### SOC Triage & Remediation
* **Triage:** Confirm whether an approved change-management ticket exists for the newly created account. Correlate Sysmon `EventCode=1` with Windows Security `EventCode=4732`, audit logon activity (`EventCode=4624`), and delete unauthorized accounts (`net user <account> /delete`).
* **Mitigation:** Enforce Tier-0 administrative access controls on Domain Controllers, restrict `Account Operators` and `Administrators` group membership, and configure real-time SIEM alerts on `EventCode=4720`, `4728`, and `4732`.

---

## Engineering Challenges & Lessons Learned

1. **Multi-Value Field Extraction in Classic Windows Event Logs:** On `EventCode=4625` and `4732` in classic `WinEventLog:Security` format, Splunk extracts `Account_Name` as a multi-value field (capturing both the subject/actor account and the target account). Using `values(Account_Name)` inside `stats` or inspecting the multi-value list preserves both values without dropping events.
2. **Process Tree Visibility (`net.exe` vs. `net1.exe`) & Defense-in-Depth Correlation:** Monitoring both `net.exe` and `net1.exe` in Sysmon `EventCode=1` captures the exact command-line arguments passed during account and group creation, while correlating with native Domain Controller Security logs (`EventCode=4732`) ensures coverage even if an attacker bypasses CLI tools via PowerShell AD cmdlets or LDAP APIs.
3. **Structured Sourcetype Filtering & Time Bucketing:** Replacing broad text wildcards (`"*Sysmon*"`) with explicit `sourcetype` filters and adding `bin _time span=5m` dramatically reduces search overhead and accurately isolates high-velocity brute-force bursts from normal failed logins.

---

## Repository Structure

```text
├── README.md
├── spl-queries/
│   ├── t1110_smb_bruteforce.spl
│   ├── t1059_001_encoded_powershell.spl
│   └── t1136_002_privileged_account_creation.spl
└── screenshots/
    ├── Splunk_01.png
    ├── Splunk_02.png
    ├── Splunk_03.png
    ├── Splunk_04.png
    └── Splunk_05.png
```

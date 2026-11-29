# Wireshark Network Forensics

Packet-capture investigations done in Wireshark. Each folder has a write-up covering what I found, how I found it, the filters I used and screenshots of the evidence.

| Investigation | Scenario | Status |
|---|---|---|
| [Tomcat Takeover](tomcat-takeover/) | A web server is scanned, brute-forced, backdoored with a malicious WAR file, and given cron persistence | ✅ Complete |
| [PsExec Hunt](psexec-hunt/) | An attacker uses stolen credentials and PsExec to move laterally to two Windows hosts over SMB (ADMIN$ / IPC$) | ✅ Complete |

## About the data

These are training labs from [CyberDefenders](https://cyberdefenders.org/). The packet captures belong to CyberDefenders and are **not** included in this repo. Download them from the lab pages if you want to follow along.

## Tools

Wireshark (display filters, Follow TCP Stream, Statistics → Conversations, SMB2/NTLMSSP dissection, custom columns) · ipinfo.io for IP geolocation · MITRE ATT&CK for technique mapping

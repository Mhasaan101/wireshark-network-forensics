# PsExec Hunt: Lateral Movement over SMB

**Lab:** [CyberDefenders: PsExec Hunt](https://cyberdefenders.org/blueteam-ctf-challenges/psexec-hunt/) (training lab)
**Tool:** Wireshark
**Capture:** `psexec-hunt.pcapng`, 40,294 packets

## Summary

An attacker working from **10.0.0.130** used stolen credentials and Microsoft's **PsExec** admin tool to move laterally across a Windows network over SMB (TCP 445):

1. Authenticated to **10.0.0.133** with NTLM as the user **`ssales`**.
2. Connected to the **`ADMIN$`** share on **SALES-PC (10.0.0.133)** and copied **`PSEXESVC.exe`** into `C:\Windows`.
3. Used the **`IPC$`** share (named pipes and DCE/RPC) to create and run the PsExec service.
4. About four minutes later, repeated the same steps on **MARKETING-PC (10.0.0.131)**.

The whole sequence fits the textbook PsExec pattern: **authenticate → `ADMIN$` (copy the service) → `IPC$` (start and talk to it) → move to the next host.**

## Lab answers

| # | Question | Answer | Evidence |
|---|---|---|---|
| 1 | Attacker's initial IP | `10.0.0.130` | Statistics → Conversations; SMB Session Setup Requests from .130 (packet 130) |
| 2 | Hostname of the first pivot | `SALES-PC` | NTLMSSP_CHALLENGE from 10.0.0.133, Target Info (packet 339) |
| 3 | Username used | `ssales` | `NTLMSSP_AUTH, User: \ssales` (the only named account; anonymous attempts were denied) |
| 4 | Service executable | `PSEXESVC.exe` | SMB2 Create Request/Response, `File: PSEXESVC.exe` (packet 145) |
| 5 | Share used to install the service | `ADMIN$` | Tree Connect to `\\10.0.0.133\ADMIN$` (packet 138), just before the file is created |
| 6 | Share used for communication | `IPC$` | Tree Connect to `\\10.0.0.133\IPC$`; named pipes for service control |
| 7 | Hostname of the second pivot | `MARKETING-PC` | NTLMSSP_CHALLENGE from 10.0.0.131, Target Info (packet 38514) |

## Timeline

| Time (s) | Event | Packets |
|---|---|---|
| 283.37 | First conversation from 10.0.0.130 to 10.0.0.133 on TCP 445 | Conversations, stream 7 |
| 283.41 | SMB Session Setup (NTLM) from .130 to .133 | 130 → 133 |
| 283.41 | Tree Connect to `\\10.0.0.133\ADMIN$` | 138 → 139 |
| ~283.4 | `PSEXESVC.exe` created on SALES-PC through ADMIN$ | 145 |
| ~283.5 | `IPC$` connection; DCE/RPC bind used to create and start the service | 339 |
| 284.4+ | Repeated SMB sessions to SALES-PC: anonymous NTLM attempts (`User: \`) rejected with `STATUS_ACCESS_DENIED`, alongside authenticated sessions as `ssales` | 532+ |
| 510.85 | Attacker reconnects to SALES-PC (`ADMIN$` / `IPC$`) | 38470 → 38473 |
| 534.41 | First conversation from 10.0.0.130 to **10.0.0.131** (second pivot) | Conversations, stream 9 |
| 534.44 | NTLM challenge from .131 reveals hostname **MARKETING-PC** | 38514 |
| 536.5+ | Tree Connects to `\\10.0.0.131\ADMIN$` and `IPC$`; `PSEXESVC.exe` created on MARKETING-PC | 38537+, 39706+ |

## How PsExec shows up on the wire

| Step | What PsExec does | What you see in Wireshark |
|---|---|---|
| Authenticate | Logs in to the target with a valid account | SMB2 Session Setup with `NTLMSSP_NEGOTIATE → CHALLENGE → AUTH` |
| Copy the service | Writes `PSEXESVC.exe` to `C:\Windows` | Tree Connect `\\target\ADMIN$`, then SMB2 Create `PSEXESVC.exe` |
| Start the service | Asks the Service Control Manager to create and start it | Tree Connect `\\target\IPC$`, DCE/RPC bind (service control) |
| Run commands | Sends input and output through named pipes | Continued SMB2 traffic over `IPC$` |

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access / Defense Evasion | T1078 Valid Accounts | Authenticated as `ssales` |
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | `ADMIN$` and `IPC$` connections to two hosts |
| Lateral Movement | T1570 Lateral Tool Transfer | `PSEXESVC.exe` copied to each target |
| Execution | T1569.002 Service Execution | PsExec service created and started over IPC$ |

## Indicators of compromise

| Type | Value |
|---|---|
| Attacker host | `10.0.0.130` |
| Compromised hosts | `10.0.0.133` (SALES-PC), `10.0.0.131` (MARKETING-PC) |
| Account | `ssales` |
| File | `PSEXESVC.exe` (written to `ADMIN$` = `C:\Windows`) |
| Shares | `ADMIN$`, `IPC$` |
| Protocol / port | SMB2 over TCP 445 |

## Detection ideas

- **Windows Event ID 7045** (new service installed) with a service named `PSEXESVC` on several hosts in a short window.
- **Event ID 5145** (network share access) for `ADMIN$` from a workstation rather than an admin jump box.
- **Event ID 4624, logon type 3** (network logon) for the same account across multiple machines within minutes.
- Network rule: SMB2 Create requests for `PSEXESVC.exe`, or any `.exe` written to `ADMIN$`.
- Splunk-style hunt: `index=wineventlog EventCode=7045 Service_Name=PSEXESVC | stats count dc(host) by Service_Name`

## Recommendations

- **Reset the `ssales` password** and review how it was stolen. Check for reuse across systems.
- **Restrict admin shares:** limit who can write to `ADMIN$`, and block workstation-to-workstation SMB with host firewalls.
- **Use LAPS or unique local admin passwords** so one credential does not unlock many machines.
- **Allow PsExec only from approved admin hosts**, and alert on it anywhere else.
- **Investigate both pivot hosts** (SALES-PC and MARKETING-PC) for what the attacker ran through the service.

## Wireshark filters I used

```
smb2.cmd == 1                                              # Session Setup (logins)
ntlmssp.messagetype == 0x00000003                          # NTLM AUTH, shows the username
ntlmssp.messagetype == 0x00000002 && ip.src == 10.0.0.133  # NTLM CHALLENGE, target hostname
smb2.cmd == 5 && smb2.filename contains "exe"              # Create requests for executables
smb2.cmd == 3                                              # Tree Connect (which shares)
```

Also: **Statistics → Conversations** to find the source host and the order of targets (Rel Start column).

## What I learned

- **Order matters.** The Rel Start column in Conversations showed which host was hit first (.133 at ~283 s, .131 at ~534 s).
- **Hostnames hide in NTLM.** The target's own NetBIOS name is in the NTLM CHALLENGE (Target Info). In the hex view it looks spaced out, like `S·A·L·E·S·-·P·C`, because Windows stores it as UTF-16.
- **Not every login is the attacker's real account.** Anonymous NTLM attempts (`User: \`) were rejected with `STATUS_ACCESS_DENIED`; the account that actually worked was `ssales`.
- **ADMIN$ vs IPC$:** `ADMIN$` holds files (the service executable), while `IPC$` carries named pipes for control and communication.
- **Tip:** keep the **Info** column visible. My profile was still set up for the HTTP lab, and the SMB details only made sense once Info was back.

## Screenshots

| | |
|---|---|
| ![Conversations](screenshots/01_conversations.png) **1.** Statistics → Conversations: .130 talks to .133 then .131 | ![Session setup](screenshots/02_session_setup_from_130.png) **2.** Session Setup Request from 10.0.0.130 (packet 130) |
| ![ssales](screenshots/03_ntlm_login_ssales.png) **3.** Anonymous attempts denied; `User: \ssales` authenticates | ![SALES-PC](screenshots/04_hostname_sales_pc.png) **4.** NTLM challenge from .133 reveals SALES-PC |
| ![PSEXESVC](screenshots/05_psexesvc_exe_created.png) **5.** SMB2 Create for `PSEXESVC.exe` | ![Shares](screenshots/06_admin_ipc_tree_connects.png) **6.** Tree Connects to `ADMIN$` and `IPC$` on both hosts |
| ![MARKETING-PC](screenshots/07_hostname_marketing_pc.png) **7.** NTLM challenge from .131 reveals MARKETING-PC | |

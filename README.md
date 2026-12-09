# Wazuh Home Lab, Part 3: Tuning, Adversary Simulation, and Alert Investigation

**Author:** asil

**Follows:** wazuh_lab_part2.md (archive, endpoint telemetry, the UpDive split, the first two custom rules)
**Companion file:** wazuh_lab_part3_investigation.md, the step-by-step investigation of everything these tests generated, told as one attack chain.

**Status at the end of Part 3:**
- Two noisy level-15 rules tuned out (100110, 100111).

- Atomic Red Team installed on agent-windows; first techniques run: Defender tampering, framework download/install, Registry Run-key persistence (with cleanup).
- The resulting activity fully investigated (companion file), producing a detection backlog (§6–§7).


---




## 1. Objective

Part 2 made the endpoints collect what an investigation needs. Part 3 has two goals:

1. **Prove the detections** by running real attacker techniques (Atomic Red Team) against agent-windows and checking what Wazuh catches, what it misses, and what it over-reports.
2. **Learn to investigate** the resulting alerts: validate them against the raw data, find who and what was behind them, build a timeline and reach a verdict. That work is in `wazuh_lab_part3_investigation.md`.

A deliberate principle throughout: **tune the noise before simulating**, so the test results aren't buried, and **record context outside the SIEM** (what was run, and when), because that context is what separates an authorised test from an attack.

---

## 2. Phase H: Pre-simulation tuning

### 2.1 Why

Rule **92213** (*"Executable file dropped in folder commonly used by malware"*, **level 15**, the maximum) fired constantly for two harmless reasons. Atomic Red Team is PowerShell-driven and triggers both, so without tuning the highest-severity alert in the lab would be meaningless noise during every test.
![App Screenshot](images/Screenshot%202026-12-07%20145319.png)

The two benign patterns, confirmed from `data.win.eventdata.targetFilename`:

| Pattern | Program (`image`) | Cause |
|---|---|---|
| `…\AppData\Local\Temp\1\__PSScriptPolicyTest_<random>.<random>.ps1` | `powershell.exe` | PowerShell writes this on every start to test the execution policy |
| `…\Temp\<GUID>\DismHost.exe`, `*Provider.dll`, `ServicingCommon.dll` (25+ files) | `C:\Windows\System32\cleanmgr.exe` | Disk Cleanup unpacking DISM servicing components |

### 2.2 The backslash rule (critical for all Windows field matching)

In Wazuh, Windows path fields are stored with **doubled backslashes** (`C:\\Tools\\Sysmon\\…`), because the agent escapes each one. This showed up twice:
- An archive search `*CurrentVersion\\Run*` returned nothing even though the event existed; `*CurrentVersion*Run*` worked.
- Rule fields must account for it.

Both tuning rules below use `\\+` ("one or more backslashes") in PCRE2 so they match regardless.

> **Lesson:** an empty search result is something to explain (often the backslash escaping), not proof that an event didn't happen.

### 2.3 Rule 100110, PowerShell execution-policy test file

```xml
  <!-- Tuning: harmless PowerShell execution-policy test file (was 92213, level 15) -->
  <rule id="100110" level="0">
    <if_sid>92213</if_sid>
    <field name="win.eventdata.targetFilename" type="pcre2">(?i)\\+AppData\\+Local\\+Temp\\+(\d+\\+)?__PSScriptPolicyTest_[a-z0-9]+\.[a-z0-9]+\.ps1$</field>
    <field name="win.eventdata.image" type="pcre2">(?i)\\+(System32|SysWOW64)\\+WindowsPowerShell\\+v1\.0\\+powershell\.exe$</field>
    <description>Tuned: PowerShell execution-policy test file (benign 92213)</description>
  </rule>
```
![App Screenshot](images/Screenshot%202026-12-07%20145935.png)
- Child of 92213 at **level 0**: when both conditions match, this rule is used instead, and no alert shows. The event is still archived.
- **Both** conditions required: the exact `__PSScriptPolicyTest_*.ps1` name in `Temp`, **and** that `powershell.exe` wrote it. Any other dropped executable still raises 92213 at level 15.
- `SysWOW64` included because the 32-bit Wazuh agent runs 32-bit PowerShell for its SCA checks.
- **Residual risk:** an attacker who knew the rule could name a malicious `.ps1` to match and write it with PowerShell. Accepted, because the match is this one exact pattern only.

### 2.4 Rule 100111, Disk Cleanup DISM components

Investigated before writing: the `image` behind the 25-file burst was **`C:\Windows\System32\cleanmgr.exe`**. This is treated carefully because `cleanmgr` / `SilentCleanup` with DISM DLLs in a temp folder is a known **UAC-bypass** technique (MITRE **T1548.002**), where a malicious `DismCore.dll` is planted by the *attacker's* process.

```xml
  <!-- Tuning: Disk Cleanup (cleanmgr.exe) unpacking DISM components (was 92213, level 15) -->
  <rule id="100111" level="0">
    <if_sid>92213</if_sid>
    <field name="win.eventdata.image" type="pcre2">(?i)^C:\\+Windows\\+System32\\+cleanmgr\.exe$</field>
    <field name="win.eventdata.targetFilename" type="pcre2">(?i)\\+AppData\\+Local\\+Temp\\+[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\\+(Dism\w*|\w*Prov(ider)?|ServicingCommon)\.(dll|exe)$</field>
    <description>Tuned: Disk Cleanup unpacking DISM components (benign 92213)</description>
  </rule>
```
- Suppresses **only** when the writer is `cleanmgr.exe` itself. If any other process drops those same files, 92213 still fires at level 15, which is exactly the UAC-bypass case.

### 2.5 Applying and testing

```bash
sudo nano /var/ossec/etc/rules/local_rules.xml     # add both rules inside <group name="local,windows,">
sudo /var/ossec/bin/wazuh-analysisd -t && echo "RULES OK"
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager | grep Active
```

Testing (real events, since `wazuh-logtest` can't reproduce Windows events):
- **100110:** opened new PowerShell windows → `rule.id: 92213` in alerts had no new hits, while `data.win.eventdata.targetFilename: *PSScriptPolicyTest*` in the archive did. ✅
- **100111:** added on 9 Dec (it was missed on 7 Dec). Tested by running `schtasks /run /tn "\Microsoft\Windows\DiskCleanup\SilentCleanup"`. Result at 12:04 on 9 Dec: **30 `cleanmgr.exe` file-creation events in the archive** (`DismHost.exe`, `WimProvider.dll`, `VhdProvider.dll`, …) **with no rule ID**, and **no 92213** in alerts. ✅ Proven.

> **Pitfall repeated from Part 2:** a passing `analysisd -t` does **not** load the rules. Only a manager restart does.

---

## 3. Phase I: Readiness check and baseline

### 3.1 Disk space

```bash
df -h /
```
→ `57G total, 24G used, 31G free, 45%`. In Dev Tools:
```
GET _cat/indices/wazuh-*?v&s=store.size:desc&h=index,docs.count,store.size
```
Largest indices: `wazuh-archives-4.x-2026.12.07` 22.5 MB (11,940 docs), `wazuh-alerts-4.x-2026.12.07` 3.5 MB. The whole archive was about 24 MB. Conclusion: plenty of headroom; retention can wait (still an open item).

### 3.2 Pre-simulation checklist

| Item | Status |
|---|---|
| Disk / retention | ✅ 31 GB free |
| 92213 noise | ✅ Rules 100110 / 100111 |
| Baseline of normal activity | ⏳ Dashboard tab, top rules, 15 quiet minutes |
| Snapshots `pre-atomic` on agent-windows **and** the Wazuh server | ⏳ |
| Linux endpoints powered off | ⏳ `sudo poweroff` on wazuh-linux and the UpDive VM, keeping the **server** running |

### 3.3 Which VMs run during Windows tests

| VM | IP | During tests |
|---|---|---|
| Wazuh server (`server`) | 192.168.211.10 | 🟢 on (collects/analyses) |
| agent-windows | 192.168.211.30 | 🟢 on (target) |
| wazuh-linux (`wazuh`) | 192.168.211.21 | 🔴 off |
| UpDive Linux VM (`agent`) | 192.168.211.20 | 🔴 off |

Reasons: free host RAM/CPU (a soft lockup occurred in Part 1), and cleaner results (wazuh-linux's steady 80792 command alerts removed). With 32 GB+ of host RAM they can stay on, with `agent.name: agent-windows` added to every search.

---

## 4. Phase J: Atomic Red Team deployment

All on agent-windows, PowerShell (Admin). **Record the start time of every test** (`Get-Date -Format "HH:mm:ss"`) — this external context is what later separates "authorised test" from "attack".

### 4.1 The per-test loop

```
Note the time → read the test (-ShowDetails) → run it → search alerts → (nothing? search archive) → record → clean up
```
Results log columns: `# | Technique/test | Start time | Alerts (rule/level) | Archive only? | Gap type | Notes`.

### 4.2 Test #1, Defender tampering (T1562.001)

Relaxing Defender is itself an attacker action, so it counts as the first test.
```powershell
Get-Date -Format "HH:mm:ss"                                    # 15:13:50
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
Set-MpPreference -DisableRealtimeMonitoring $true
Get-MpPreference | Select-Object DisableRealtimeMonitoring, ExclusionPath   # True / {C:\AtomicRedTeam}
```
**Alerts** (channel `Microsoft-Windows-Windows Defender/Operational`):

| Time | Rule | Level | Description |
|---|---|---|---|
| 15:14:02 / :03 | 62154 ×2 | 5 | Antimalware platform feature configuration changed (the exclusion) |
| 15:14:09 | 62152 | 5 | Antivirus real-time protection is disabled |

**Finding:** ✅ detected, but **level 5 is too low**. Antivirus being disabled should be level 10–12 — a tuning candidate.

→ Investigated in the companion file, steps 1–3.

### 4.3 Test #2, install Atomic Red Team

```powershell
Get-Date -Format "HH:mm:ss"                                    # 15:40:00
Set-ExecutionPolicy Bypass -Scope Process -Force
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force                        # prompts to install the NuGet provider → Y
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest T1547.001 -ShowDetailsBrief                   # lists tests 1–21
```
**Alerts (15:40–15:44), a realistic "storm":** ~96 total, 18 at level ≥ 12.

| Rule | Level | Count | Meaning |
|---|---|---|---|
| 92213 | 15 | many | PowerShell dropping `.dll`/`.ps1`/`.exe` into Temp: unpacking the **powershell-yaml** module, on-the-fly `Add-Type` compilation (`nboscwlu.dll`), and the Atomics library (`AtomicTest.exe`) |
| 91822 | 12 | several | PowerShell `Invoke-Command` running sub-scripts |
| 92203 | 6 | several | Executable created by PowerShell under `C:\AtomicRedTeam\…` |
| 67027 | 3 | many | Process creation (4688) |

**Verdict:** **legitimate, expected true positive** (authorised install). But without the recorded start time and command, this is indistinguishable from *an attacker downloading tooling with PowerShell and unpacking executables named after attack tools*. That is the central lesson of the phase (§5).

→ Investigated in the companion file, steps 4–9 (incl. the agent queue overflow during this burst).

> **Reminder:** run the `Import-Module` line in every new PowerShell window before `Invoke-AtomicTest`.

### 4.4 Test #3, T1547.001-1 Registry Run key

```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1 -ShowDetails        # Executor: command_prompt; REG ADD HKCU\...\Run "Atomic Red Team"
Get-Date -Format "HH:mm:ss"                                    # 15:51:24
Invoke-AtomicTest T1547.001 -TestNumbers 1                     # The operation completed successfully. Exit code: 0
```
**Alerts** (`rule.mitre.id: T1547.001`, and `agent.name: agent-windows` for the full window):

| Time | Rule | Level | Description |
|---|---|---|---|
| 15:52:44 | 91822 | 12 | PowerShell Invoke-Command (the test harness) |
| 15:52:52.683 | 92052 | 4 | Windows command prompt started by an abnormal process (powershell → cmd) |
| 15:52:52.699 | 92041 | 10 | Value added to registry key has Base64-like pattern |
| 15:52:52.731 | 92302 | 6 | Registry entry to be executed on next logon modified using reg.exe (MITRE T1547.001) |

Cleanup:
```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup           # 15:56:41, a second cmd via powershell (92052)
```
**Verdict:** ✅ true positive (authorised). Persistence was really created, then removed.

→ Investigated in the companion file, steps 10–13.

> **Correction (9 Dec):** the times in this table are Wazuh **arrival** times. The events happened about a minute earlier: Run key set at **15:51:50.346**, cleanup at **15:55:54** (not 15:56:41). See the companion file, §6.

> **Search pitfall:** `data.win.eventdata.targetObject: *CurrentVersion\\Run*` returned nothing in the archive (backslash escaping). Use `*CurrentVersion*Run*`.

---

## 5. Lessons learned (lab work)

Investigation lessons are in the companion file (§9). These are about building, tuning and testing:

1. **Tune before you simulate.** One level-15 rule (92213) firing on benign PowerShell and Disk Cleanup would have buried every test result.
2. **Windows path fields are stored with doubled backslashes.** Match with `\\+` in rules; use `*A*B*` rather than `*A\\B*` in searches. An empty result is usually this, not absence.
3. **A level-0 child rule suppresses an alert without losing the event.** It still lands in the archive.
4. **Scope tuning tightly.** 100111 suppresses only when `cleanmgr.exe` is the writer, so the UAC-bypass variant of the same files still alerts.
5. **Record context outside the SIEM.** Write down the start time and command of every test, and the cleanup time. The investigation could only call the activity "authorised" because of that log.
6. **Severity is a finding too.** Antivirus disabled (62152) at level 5 is a tuning gap.
7. **A passing `analysisd -t` is not a loaded rule.** Restart the manager.
8. **`wazuh-logtest` can't reproduce Windows events** (no `EventChannel` tag); test Windows rules with real events.
9. **A burst of activity can overflow the agent's queue** (rules 202/203/205). Size `client_buffer` for test bursts *before* running noisy techniques, or evidence can be lost exactly when it matters.
10. **Test runs delay telemetry.** After the overflow, events arrived up to ~1 minute late. Wait a couple of minutes after a test before concluding "no alert".
11. **Prove a tuning rule live.** 100110 was confirmed during the install storm: the event is in the archives, with no 92213 alert.

---

## 6. Detection coverage so far

| # | Technique / action | MITRE | Detected? | Key rules | Note |
|---|---|---|---|---|---|
| 1 | Defender: exclusion + real-time off | T1562.001 | ✅ | 62154, 62152 | severity too low (L5) |
| 2 | Download + install (PowerShell cradle) | T1059.001, T1105 | ✅ (noisy) | 92213, 91822, 92203 | expected TP; context-dependent |
| 3 | Registry Run key persistence | T1547.001 | ✅ | 92302, 92041, 92052 | 92302 only L6; 92041 regex matches any `reg add … /d` |
| 3b | Run key value **deleted** (cleanup) | T1547.001 / T1070 | ❌ rule gap | — (Sysmon 12 archive only) | new rule needed |
| 2b | PowerShell DNS / connections to code-hosting sites | T1105 | ❌ rule gap | — (Sysmon 22 / 3 archive only) | new rule candidate |
| 2c | `hostname` / `whoami` by script | T1082, T1033 | ⚠️ partial | 4688 / 67027 (L3) | low-level only |
| — | Agent buffer overflow | — | ✅ | 202 / 203 / 205 | collection risk during bursts |

Custom rules in force (from Parts 2–3):

| ID | Level | Parent | Purpose |
|---|---|---|---|
| 100100 | 8 | 60103 | Scheduled task deleted (4699) |
| 100101 | 12 | 61644 | Sysmon configuration changed |
| 100110 | 0 | 92213 | Suppress PowerShell execution-policy test file |
| 100111 | 0 | 92213 | Suppress Disk Cleanup DISM unpacking |

---

---

## 7. Open items

- [x] ~~Prove rule 100111~~ → 9 Dec 12:04 (§2.5).
- [x] ~~Explain 92066 / 92021 / 92201~~ → the Wazuh agent's own SCA checks (companion file §5.2); tuning rule still to write.
- [x] ~~Investigate Tests 1–3~~ → `wazuh_lab_part3_investigation.md`.
- [ ] **Fill in the screenshots** in the companion file (📷 boxes S-01 … S-34).
- [ ] Confirm the two remaining [Likely] items there: the connection IPs (S-11) and the cleanup `reg.exe` logon session (S-30).
- [ ] **Detection backlog** (companion file §8), as rules 100120+:
  - 62152 → level 12 + MITRE T1562.001
  - Defender exclusion added (5007 `Exclusions`) → level 10
  - Correlation: Defender change → PowerShell download → Run-key write → level 15
  - PowerShell DNS to code-hosting sites
  - Executable written into an AV-excluded folder
  - 92302 → level 10/12
  - Run-key deletion (Sysmon 12 DeleteValue)
  - 92041 Base64 regex fix
  - 92217 servicing tuning (`MsMpEng.exe` / `TiWorker.exe`)
  - SCA false positives (`parentImage` = `wazuh-agent.exe`)
- [ ] Raise the agent `client_buffer` for the windows group; repeat the install test and confirm no 203.
- [ ] Continue T1547.001 and the rest of the first technique set: T1053.005, T1136.001, T1003.001, T1087.001.
- [ ] Carried over: any remaining 92213 variants; Sysmon-stopped test (rule 100102); index retention; record host hardware.

---

## 8. Next steps

1. **Finish the screenshots** in the companion file.
2. **Implement the detection backlog** and the buffer change, then re-run Tests 1–3 and prove each new rule fires (and the deletion is now alerted).
3. **Continue Atomic Red Team.** For every technique: note the time → run → check alerts → check the archive → investigate in the same step-by-step way. For every "no alert": rule gap (write a rule) or collection gap (fix auditing).
4. **Build the detection-coverage report** as the deliverable of the simulation phase.
5. **Phase 2, Kali:** Hydra brute force against wazuh-linux and the UpDive VM (SIEM comparison), nmap (expected mostly invisible to host-based monitoring), and Wazuh Active Response to block the attacker automatically.

# MITRE ATT&CK + MITRE D3FEND Hunt Query Pack

Purpose: map common MITRE ATT&CK tradecraft to relevant MITRE D3FEND defensive concepts, then provide hunt queries for:

- Splunk SPL
- CrowdStrike Falcon LogScale / CQL-style hunting
- Microsoft Defender Advanced Hunting KQL

> Status: hunt pack / analyst starter content, not production-ready detections. Validate field names, indexes, sourcetypes, data model acceleration, allowlists, and expected admin tooling before turning these into scheduled alerts.

---

## Query Assumptions

### Splunk

The Splunk examples use the Splunk Common Information Model where possible:

- `datamodel=Endpoint.Processes`
- `datamodel=Endpoint.Filesystem`
- `datamodel=Endpoint.Registry`
- `datamodel=Authentication`

If your Splunk data is not CIM-normalised, replace the data model searches with your relevant `index=... sourcetype=...` and field names.

Common CIM fields used:

- `Processes.process_name`
- `Processes.process`
- `Processes.parent_process_name`
- `Processes.dest`
- `Processes.user`
- `Processes.process_id`
- `Processes.parent_process_id`
- `Filesystem.file_name`
- `Filesystem.file_path`
- `Registry.registry_path`
- `Registry.registry_value_name`
- `Authentication.user`
- `Authentication.src`
- `Authentication.dest`

### CrowdStrike

The CrowdStrike examples assume Falcon telemetry in LogScale / Next-Gen SIEM style syntax.

Common fields used:

- `#event_simpleName=ProcessRollup2`
- `ImageFileName`
- `CommandLine`
- `ParentBaseFileName`
- `ComputerName`
- `UserName`
- `aid`
- `TargetProcessId`
- `SHA256HashData`
- `#event_simpleName=DnsRequest`
- `DomainName`
- `#event_simpleName=NetworkConnectIP4`
- `RemoteAddressIP4`
- `RemotePort`

Field names can vary by dataset, parser, and Falcon package. Adjust as needed.

### Microsoft Defender Advanced Hunting

The Microsoft Defender examples are for Defender XDR Advanced Hunting / Microsoft Defender for Endpoint, not Sentinel.

Common tables used:

- `DeviceProcessEvents`
- `DeviceNetworkEvents`
- `DeviceRegistryEvents`
- `DeviceFileEvents`
- `DeviceLogonEvents`
- `DeviceEvents`

---

## Coverage Index

| ATT&CK tactic | ATT&CK technique | D3FEND alignment | Hunt theme |
|---|---|---|---|
| Execution | T1059.001 PowerShell | D3-SEA, D3-PSA, D3-PLA | Suspicious encoded or evasive PowerShell |
| Persistence / Privilege Escalation | T1053.005 Scheduled Task | D3-SICA, D3-PSA, D3-PLA | Suspicious scheduled task creation |
| Defense Evasion | T1218 Signed Binary Proxy Execution | D3-PSA, D3-PLA, D3-EAL | LOLBin proxy execution |
| Credential Access | T1003.001 LSASS Memory | D3-CH, D3-PA, D3-SCA | LSASS access / dump behaviour |
| Command and Control | T1105 Ingress Tool Transfer | D3-NTA, D3-OTF, D3-FCOA | Download utilities writing payloads |
| Discovery | T1082 / T1087 / T1069 Discovery | D3-PSA, D3-PLA, D3-RAPA | Discovery command clusters |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | D3-SICA, D3-FIM, D3-SFA | Registry and startup persistence |
| Defense Evasion | T1562.001 Impair Defenses | D3-PM, D3-PSA, D3-SCA | Defender/security control tampering |
| Lateral Movement | T1047 Windows Management Instrumentation | D3-PLA, D3-NTA, D3-CAA | WMI remote execution indicators |
| Exfiltration / C2 | T1041 Exfiltration Over C2 Channel | D3-NTA, D3-OTF, D3-NTPM | Suspicious archive creation followed by outbound connection |

---

# 1. Suspicious PowerShell Execution

## ATT&CK

- Tactic: Execution
- Technique: T1059.001 - Command and Scripting Interpreter: PowerShell

## D3FEND Alignment

- D3-SEA - Script Execution Analysis
- D3-PSA - Process Spawn Analysis
- D3-PLA - Process Lineage Analysis

## Hunt Logic

Look for PowerShell launched with encoded commands, hidden windows, execution policy bypass, base64 decoding, download cradle behaviour, or suspicious parent processes such as Office, browsers, archive tools, or script hosts.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("powershell.exe","pwsh.exe","powershell_ise.exe")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(enc|encodedcommand|frombase64string|downloadstring|invoke-expression|iex|bypass|hidden|noprofile|nop|w hidden)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// Suspicious PowerShell command-line usage
#event_simpleName=ProcessRollup2
| ImageFileName=/\\(?:powershell|pwsh|powershell_ise)\.exe$/i
| CommandLine=/(?i)(-enc|-encodedcommand|frombase64string|downloadstring|invoke-expression|\biex\b|executionpolicy\s+bypass|-nop|-noprofile|-w\s+hidden|windowstyle\s+hidden)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "powershell_ise.exe")
| where ProcessCommandLine has_any (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "invoke-expression", "iex", "executionpolicy bypass",
    "-nop", "-noprofile", "-w hidden", "windowstyle hidden"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

---

# 2. Suspicious Scheduled Task Creation

## ATT&CK

- Tactic: Persistence / Privilege Escalation / Execution
- Technique: T1053.005 - Scheduled Task/Job: Scheduled Task

## D3FEND Alignment

- D3-SICA - System Init Config Analysis
- D3-PSA - Process Spawn Analysis
- D3-PLA - Process Lineage Analysis

## Hunt Logic

Look for `schtasks.exe` creating tasks that execute from user-writable paths, contain script interpreters, run as SYSTEM, or are created by unexpected parents.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="schtasks.exe"
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(/create|/change)") 
  AND match(lower(process), "(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|appdata|programdata|temp|users\\\\public|system)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// Suspicious scheduled task creation or modification
#event_simpleName=ProcessRollup2
| ImageFileName=/\\schtasks\.exe$/i
| CommandLine=/(?i)(\/create|\/change)/
| CommandLine=/(?i)(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|appdata|programdata|\\temp\\|users\\public|system)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceProcessEvents
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has_any ("/create", "/change")
| where ProcessCommandLine has_any (
    "powershell", "cmd.exe", "wscript", "cscript", "mshta",
    "rundll32", "regsvr32", "appdata", "programdata",
    "\\temp\\", "users\\public", "system"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId
| order by Timestamp desc
```

---

# 3. LOLBin Proxy Execution

## ATT&CK

- Tactic: Defense Evasion / Execution
- Technique: T1218 - System Binary Proxy Execution
- Related sub-techniques: Rundll32, Regsvr32, Mshta, InstallUtil, MSBuild, Regasm, Regsvcs

## D3FEND Alignment

- D3-PSA - Process Spawn Analysis
- D3-PLA - Process Lineage Analysis
- D3-EAL - Executable Allowlisting

## Hunt Logic

Look for signed Windows binaries executing scripts, DLL exports, remote URLs, scriptlet files, user-writable paths, or suspicious parent-child relationships.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("rundll32.exe","regsvr32.exe","mshta.exe","installutil.exe","msbuild.exe","regasm.exe","regsvcs.exe")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(http://|https://|javascript:|vbscript:|scrobj\.dll|\.sct|\.hta|appdata|programdata|users\\\\public|temp)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// LOLBin proxy execution with remote content, scriptlets, or user-writable paths
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)\\(rundll32|regsvr32|mshta|installutil|msbuild|regasm|regsvcs)\.exe$/
| CommandLine=/(?i)(http:\/\/|https:\/\/|javascript:|vbscript:|scrobj\.dll|\.sct|\.hta|appdata|programdata|users\\public|\\temp\\)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
let LolBins = dynamic(["rundll32.exe","regsvr32.exe","mshta.exe","installutil.exe","msbuild.exe","regasm.exe","regsvcs.exe"]);
DeviceProcessEvents
| where FileName in~ (LolBins)
| where ProcessCommandLine has_any (
    "http://", "https://", "javascript:", "vbscript:",
    "scrobj.dll", ".sct", ".hta", "appdata",
    "programdata", "users\\public", "\\temp\\"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

---

# 4. LSASS Credential Dumping Indicators

## ATT&CK

- Tactic: Credential Access
- Technique: T1003.001 - OS Credential Dumping: LSASS Memory

## D3FEND Alignment

- D3-CH - Credential Hardening
- D3-PA - Process Analysis
- D3-SCA - System Call Analysis

## Hunt Logic

Look for tools and commands commonly associated with LSASS dumping, including `procdump`, `comsvcs.dll` MiniDump abuse, direct `lsass.exe` references, and output files with `.dmp`.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(lsass\.exe|procdump|comsvcs\.dll|rundll32.*minidump|sekurlsa|nanodump|dumpert|\.dmp)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// LSASS dumping indicators in process command lines
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(lsass\.exe|procdump|comsvcs\.dll|rundll32.*minidump|sekurlsa|nanodump|dumpert|\.dmp)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any (
    "lsass.exe", "procdump", "comsvcs.dll", "MiniDump",
    "sekurlsa", "nanodump", "dumpert", ".dmp"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

---

# 5. Download Utility Payload Transfer

## ATT&CK

- Tactic: Command and Control
- Technique: T1105 - Ingress Tool Transfer

## D3FEND Alignment

- D3-NTA - Network Traffic Analysis
- D3-OTF - Outbound Traffic Filtering
- D3-FCOA - File Content Analysis

## Hunt Logic

Look for native utilities downloading remote content, especially to user-writable paths. Common utilities include PowerShell, `certutil`, `bitsadmin`, `curl`, `wget`, and `mshta`.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","curl.exe","wget.exe","mshta.exe")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(http://|https://|ftp://|downloadstring|invoke-webrequest|iwr|start-bitstransfer|urlcache|split|transfer)")
  AND match(lower(process), "(appdata|programdata|users\\\\public|downloads|desktop|temp|\.exe|\.dll|\.ps1|\.hta|\.vbs)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// Download utility usage writing likely payloads
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)\\(powershell|pwsh|certutil|bitsadmin|curl|wget|mshta)\.exe$/
| CommandLine=/(?i)(http:\/\/|https:\/\/|ftp:\/\/|downloadstring|invoke-webrequest|\biwr\b|start-bitstransfer|urlcache|split|transfer)/
| CommandLine=/(?i)(appdata|programdata|users\\public|downloads|desktop|\\temp\\|\.exe|\.dll|\.ps1|\.hta|\.vbs)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
let DownloadTools = dynamic(["powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","curl.exe","wget.exe","mshta.exe"]);
DeviceProcessEvents
| where FileName in~ (DownloadTools)
| where ProcessCommandLine has_any (
    "http://", "https://", "ftp://", "downloadstring",
    "invoke-webrequest", "iwr", "start-bitstransfer",
    "urlcache", "split", "transfer"
)
| where ProcessCommandLine has_any (
    "appdata", "programdata", "users\\public", "downloads",
    "desktop", "\\temp\\", ".exe", ".dll", ".ps1", ".hta", ".vbs"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

---

# 6. Discovery Command Clustering

## ATT&CK

- Tactic: Discovery
- Techniques:
  - T1082 - System Information Discovery
  - T1087 - Account Discovery
  - T1069 - Permission Groups Discovery
  - T1016 - System Network Configuration Discovery

## D3FEND Alignment

- D3-PSA - Process Spawn Analysis
- D3-PLA - Process Lineage Analysis
- D3-RAPA - Resource Access Pattern Analysis

## Hunt Logic

Look for multiple discovery commands executed by the same user/device in a short time window. Single discovery commands are common; clustering makes the hunt more useful.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("whoami.exe","ipconfig.exe","net.exe","net1.exe","nltest.exe","dsquery.exe","quser.exe","qwinsta.exe","systeminfo.exe","tasklist.exe")
  by _time Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process
| rename Processes.* as *
| bin _time span=10m
| stats dc(process_name) as distinct_discovery_tools values(process_name) as tools values(process) as commands min(firstTime) as firstSeen max(lastTime) as lastSeen by _time dest user parent_process_name
| where distinct_discovery_tools >= 4
| eval firstSeen=strftime(firstSeen,"%Y-%m-%d %H:%M:%S"), lastSeen=strftime(lastSeen,"%Y-%m-%d %H:%M:%S")
| table firstSeen lastSeen dest user parent_process_name distinct_discovery_tools tools commands
| sort - lastSeen
```

## CrowdStrike CQL

```
// Discovery command clustering - tune threshold and time window in UI if needed
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)\\(whoami|ipconfig|net|net1|nltest|dsquery|quser|qwinsta|systeminfo|tasklist)\.exe$/
| groupBy([ComputerName, UserName], function=[
    count(as=event_count),
    collect([ImageFileName, CommandLine, ParentBaseFileName])
  ])
| event_count >= 4
| sort(event_count, order=desc)
```

## Microsoft Defender KQL

```kql
let DiscoveryTools = dynamic([
    "whoami.exe", "ipconfig.exe", "net.exe", "net1.exe", "nltest.exe",
    "dsquery.exe", "quser.exe", "qwinsta.exe", "systeminfo.exe", "tasklist.exe"
]);
DeviceProcessEvents
| where FileName in~ (DiscoveryTools)
| summarize
    FirstSeen=min(Timestamp),
    LastSeen=max(Timestamp),
    DistinctDiscoveryTools=dcount(FileName),
    Tools=make_set(FileName, 20),
    Commands=make_set(ProcessCommandLine, 50),
    Parents=make_set(InitiatingProcessFileName, 20)
  by DeviceName, AccountName, bin(Timestamp, 10m)
| where DistinctDiscoveryTools >= 4
| order by LastSeen desc
```

---

# 7. Registry Run Key or Startup Persistence

## ATT&CK

- Tactic: Persistence / Privilege Escalation
- Technique: T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

## D3FEND Alignment

- D3-SICA - System Init Config Analysis
- D3-FIM - File Integrity Monitoring
- D3-SFA - System File Analysis

## Hunt Logic

Look for writes to Run/RunOnce registry keys or Startup folders where the configured command points to user-writable locations, script interpreters, or suspicious file types.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Registry
  by Registry.dest Registry.user Registry.registry_path Registry.registry_value_name Registry.registry_value_data Registry.process_name Registry.process
| rename Registry.* as *
| where match(lower(registry_path), "(\\\\software\\\\microsoft\\\\windows\\\\currentversion\\\\run|\\\\software\\\\microsoft\\\\windows\\\\currentversion\\\\runonce)")
   OR match(lower(registry_value_data), "(startup|appdata|programdata|users\\\\public|temp|powershell|wscript|cscript|mshta|rundll32|regsvr32|\.ps1|\.vbs|\.hta|\.dll)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user process_name process registry_path registry_value_name registry_value_data count
| sort - lastTime
```

## CrowdStrike CQL

```
// Registry Run/RunOnce persistence via reg.exe command line
#event_simpleName=ProcessRollup2
| ImageFileName=/\\reg\.exe$/i
| CommandLine=/(?i)(add|import).*(\\software\\microsoft\\windows\\currentversion\\run|\\software\\microsoft\\windows\\currentversion\\runonce)/
| CommandLine=/(?i)(appdata|programdata|users\\public|\\temp\\|powershell|wscript|cscript|mshta|rundll32|regsvr32|\.ps1|\.vbs|\.hta|\.dll)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceRegistryEvents
| where RegistryKey has_any (
    @"\Software\Microsoft\Windows\CurrentVersion\Run",
    @"\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
| where ActionType has_any ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryValueData has_any (
    "appdata", "programdata", "users\\public", "\\temp\\",
    "powershell", "wscript", "cscript", "mshta",
    "rundll32", "regsvr32", ".ps1", ".vbs", ".hta", ".dll"
)
| project Timestamp, DeviceName, InitiatingProcessAccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          RegistryKey, RegistryValueName, RegistryValueData, ActionType
| order by Timestamp desc
```

---

# 8. Security Control Tampering

## ATT&CK

- Tactic: Defense Evasion
- Technique: T1562.001 - Impair Defenses: Disable or Modify Tools

## D3FEND Alignment

- D3-PM - Platform Monitoring
- D3-PSA - Process Spawn Analysis
- D3-SCA - System Call Analysis

## Hunt Logic

Look for command-line attempts to disable Defender, tamper with exclusions, stop security services, modify firewall state, or stop EDR/AV services.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where match(lower(process), "(set-mppreference|add-mppreference|disableantispyware|disablerealtimemonitoring|exclusionpath|exclusionprocess|sc stop|net stop|stop-service|mpcmdrun|advfirewall set.*state off|tamper)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// Security control tampering command lines
#event_simpleName=ProcessRollup2
| CommandLine=/(?i)(set-mppreference|add-mppreference|disableantispyware|disablerealtimemonitoring|exclusionpath|exclusionprocess|sc\s+stop|net\s+stop|stop-service|mpcmdrun|advfirewall\s+set.*state\s+off|tamper)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any (
    "Set-MpPreference", "Add-MpPreference", "DisableAntiSpyware",
    "DisableRealtimeMonitoring", "ExclusionPath", "ExclusionProcess",
    "sc stop", "net stop", "Stop-Service", "MpCmdRun",
    "advfirewall set", "state off", "tamper"
)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

Optional Defender event-based variant:

```kql
DeviceEvents
| where ActionType has_any (
    "AntivirusSignatureVersionUpdated",
    "AntivirusError",
    "AntivirusMalwareActionFailed",
    "ExploitGuardNetworkProtectionBlocked",
    "TamperingAttempt"
)
| project Timestamp, DeviceName, ActionType, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp desc
```

---

# 9. WMI Remote Execution Indicators

## ATT&CK

- Tactic: Execution / Lateral Movement
- Technique: T1047 - Windows Management Instrumentation

## D3FEND Alignment

- D3-PLA - Process Lineage Analysis
- D3-NTA - Network Traffic Analysis
- D3-CAA - Connection Attempt Analysis

## Hunt Logic

Look for `wmic.exe`, PowerShell WMI/CIM execution, or `wmiprvse.exe` spawning suspicious child processes. WMI is common in admin activity, so focus on remote node usage, process creation, or unexpected child processes.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id Processes.parent_process_id
| rename Processes.* as *
| where (
    process_name="wmic.exe" AND match(lower(process), "(/node:|process call create|shadowcopy|startup)")
  )
  OR (
    lower(parent_process_name)="wmiprvse.exe" AND match(lower(process_name), "(cmd.exe|powershell.exe|pwsh.exe|rundll32.exe|regsvr32.exe|mshta.exe|schtasks.exe)")
  )
  OR match(lower(process), "(invoke-wmimethod|gwmi|gcim|invoke-cimmethod)")
| eval firstTime=strftime(firstTime,"%Y-%m-%d %H:%M:%S"), lastTime=strftime(lastTime,"%Y-%m-%d %H:%M:%S")
| table firstTime lastTime dest user parent_process_name process_name process process_id parent_process_id count
| sort - lastTime
```

## CrowdStrike CQL

```
// WMI remote execution and suspicious WMI child process patterns
#event_simpleName=ProcessRollup2
| (
    (ImageFileName=/\\wmic\.exe$/i AND CommandLine=/(?i)(\/node:|process\s+call\s+create|shadowcopy|startup)/)
    OR (ParentBaseFileName=/^wmiprvse\.exe$/i AND ImageFileName=/(?i)\\(cmd|powershell|pwsh|rundll32|regsvr32|mshta|schtasks)\.exe$/)
    OR CommandLine=/(?i)(invoke-wmimethod|\bgwmi\b|\bgcim\b|invoke-cimmethod)/
  )
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
DeviceProcessEvents
| where
    (FileName =~ "wmic.exe" and ProcessCommandLine has_any ("/node:", "process call create", "shadowcopy", "startup"))
    or (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","rundll32.exe","regsvr32.exe","mshta.exe","schtasks.exe"))
    or ProcessCommandLine has_any ("Invoke-WmiMethod", "gwmi", "gcim", "Invoke-CimMethod")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
          FileName, ProcessCommandLine, ProcessId, InitiatingProcessId,
          SHA256
| order by Timestamp desc
```

---

# 10. Archive Creation Followed by Outbound Network Connection

## ATT&CK

- Tactic: Collection / Exfiltration / Command and Control
- Techniques:
  - T1560 - Archive Collected Data
  - T1041 - Exfiltration Over C2 Channel

## D3FEND Alignment

- D3-NTA - Network Traffic Analysis
- D3-OTF - Outbound Traffic Filtering
- D3-NTPM - Network Traffic Policy Mapping

## Hunt Logic

Look for archive tools creating compressed data and then making outbound network connections soon after. This is noisy but useful as a hunt, especially on endpoints that do not normally use compression tools.

## Splunk SPL

```spl
| tstats summariesonly=false allow_old_summaries=true count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("7z.exe","7za.exe","rar.exe","winrar.exe","powershell.exe","tar.exe","makecab.exe")
  by _time Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process Processes.process_id
| rename Processes.* as *
| where match(lower(process), "(\.zip|\.7z|\.rar|\.cab|compress-archive| a | -a | -r )")
| bin _time span=30m
| stats min(firstTime) as firstSeen max(lastTime) as lastSeen values(process_name) as archive_tools values(process) as archive_commands count by _time dest user
| where count >= 1
| eval firstSeen=strftime(firstSeen,"%Y-%m-%d %H:%M:%S"), lastSeen=strftime(lastSeen,"%Y-%m-%d %H:%M:%S")
| table firstSeen lastSeen dest user archive_tools archive_commands count
| sort - lastSeen
```

> Splunk network correlation depends heavily on whether you have endpoint network events in CIM. If available, join/correlate this output with `datamodel=Network_Traffic` on `dest` and a 30-minute time window.

## CrowdStrike CQL

```
// Archive utilities creating compressed files or staging archives
#event_simpleName=ProcessRollup2
| ImageFileName=/(?i)\\(7z|7za|rar|winrar|powershell|tar|makecab)\.exe$/
| CommandLine=/(?i)(\.zip|\.7z|\.rar|\.cab|compress-archive|\s+a\s+|\s+-a\s+|\s+-r\s+)/
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
| sort(@timestamp, order=desc)
```

Optional network follow-up:

```
// Network connections from likely archive or script processes
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4 != "127.0.0.1"
| RemoteAddressIP4 != "::1"
| table([@timestamp, aid, ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort, Protocol])
| sort(@timestamp, order=desc)
```

## Microsoft Defender KQL

```kql
let ArchiveEvents =
DeviceProcessEvents
| where FileName in~ ("7z.exe","7za.exe","rar.exe","winrar.exe","powershell.exe","tar.exe","makecab.exe")
| where ProcessCommandLine has_any (".zip", ".7z", ".rar", ".cab", "Compress-Archive", " a ", " -a ", " -r ")
| project ArchiveTime=Timestamp, DeviceId, DeviceName, AccountName,
          ArchiveTool=FileName, ArchiveCommand=ProcessCommandLine, ProcessId;
let NetworkEvents =
DeviceNetworkEvents
| where RemoteIPType == "Public"
| project NetworkTime=Timestamp, DeviceId, DeviceName, InitiatingProcessId,
          InitiatingProcessFileName, RemoteUrl, RemoteIP, RemotePort, Protocol;
ArchiveEvents
| join kind=innerunique NetworkEvents on DeviceId
| where NetworkTime between (ArchiveTime .. ArchiveTime + 30m)
| project ArchiveTime, NetworkTime, DeviceName, AccountName, ArchiveTool,
          ArchiveCommand, InitiatingProcessFileName, RemoteUrl, RemoteIP, RemotePort, Protocol
| order by NetworkTime desc
```

---

## Suggested Repo Structure

```text
hunt-queries/
  mitre-attack-defend-hunt-pack.md
  splunk/
  crowdstrike/
  defender/
```

Optional later split:

```text
hunt-queries/
  T1059.001-powershell.md
  T1053.005-scheduled-task.md
  T1218-lolbin-proxy-execution.md
  T1003.001-lsass-credential-dumping.md
  T1105-ingress-tool-transfer.md
  T1547.001-run-key-startup-persistence.md
```

---

## Tuning Guidance

Before using these as detections:

1. Add known-good admin tooling allowlists.
2. Add expected parent process allowlists.
3. Add IT admin jump box exclusions where appropriate.
4. Add known software deployment tool exclusions.
5. Validate field names in each platform.
6. Add asset criticality and user context.
7. Run over 30 to 90 days to establish baseline.
8. Convert only the higher-confidence logic into scheduled detections.

---

## References

- MITRE ATT&CK Enterprise Matrix: https://attack.mitre.org/matrices/enterprise/
- MITRE ATT&CK T1059.001 PowerShell: https://attack.mitre.org/techniques/T1059/001/
- MITRE ATT&CK T1053.005 Scheduled Task: https://attack.mitre.org/techniques/T1053/005/
- MITRE D3FEND Matrix: https://d3fend.mitre.org/
- MITRE D3FEND Script Execution Analysis: https://d3fend.mitre.org/technique/d3f:ScriptExecutionAnalysis/
- MITRE D3FEND Process Spawn Analysis: https://d3fend.mitre.org/technique/d3f:ProcessSpawnAnalysis/
- MITRE D3FEND Process Analysis: https://d3fend.mitre.org/technique/d3f:ProcessAnalysis/
- MITRE D3FEND System Init Config Analysis: https://d3fend.mitre.org/technique/d3f:SystemInitConfigAnalysis/
- MITRE D3FEND Network Traffic Analysis: https://d3fend.mitre.org/technique/d3f:NetworkTrafficAnalysis/
- Microsoft Defender Advanced Hunting schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
- Microsoft Defender DeviceProcessEvents schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- Microsoft Defender DeviceEvents schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table
- CrowdStrike LogScale CQL syntax: https://library.humio.com/data-analysis/syntax.html
- CrowdStrike LogScale regex function: https://library.humio.com/data-analysis/functions-regex.html
- Splunk Search Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference

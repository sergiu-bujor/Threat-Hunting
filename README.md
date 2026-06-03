# MITRE ATT&CK + D3FEND Hunt Queries

A practical cyber threat hunting query pack that maps selected MITRE ATT&CK techniques to relevant MITRE D3FEND defensive concepts, then provides starter hunt queries for:

- Splunk SPL
- CrowdStrike Falcon LogScale / CQL-style hunting
- Microsoft Defender Advanced Hunting KQL

The main hunt pack is available in:

```text
mitre-attack-d3fend-hunt-pack.md
```

## Purpose

This repository is intended to help analysts, detection engineers, SOC engineers, and security platform engineers build practical threat hunts by linking:

1. **What adversaries do** using MITRE ATT&CK tactics and techniques.
2. **How defenders can reason about the activity** using MITRE D3FEND defensive techniques.
3. **How to hunt for the behaviour** across common security platforms.

The focus is behaviour-based hunting rather than single IOC matching.

## Current Coverage

The current hunt pack includes queries for activity such as:

- Suspicious PowerShell execution
- Scheduled task creation
- LOLBin proxy execution
- LSASS credential dumping indicators
- Download utility payload transfer
- Discovery command clustering
- Registry Run key and Startup persistence
- Security control tampering
- WMI remote execution indicators
- Archive creation followed by outbound network activity

Each section includes:

- ATT&CK tactic
- ATT&CK technique
- D3FEND defensive alignment
- Hunt logic
- Splunk query
- CrowdStrike query
- Microsoft Defender Advanced Hunting KQL query
- Tuning notes where relevant

## Platform Notes

### Splunk

The Splunk examples use the Splunk Common Information Model where possible, especially Endpoint data models such as:

- `Endpoint.Processes`
- `Endpoint.Registry`
- `Endpoint.Filesystem`
- `Authentication`

If your environment does not use CIM-normalised data, adjust the searches to match your indexes, sourcetypes, and field names.

### CrowdStrike

The CrowdStrike examples are written in Falcon LogScale / CQL-style hunting syntax.

Common fields used include:

- `#event_simpleName`
- `ImageFileName`
- `CommandLine`
- `ParentBaseFileName`
- `ComputerName`
- `UserName`
- `aid`
- `TargetProcessId`

Field names can vary depending on the CrowdStrike product area, parser, dataset, and log source. Validate the queries in your own environment before using them operationally.

### Microsoft Defender

The Microsoft queries are for Microsoft Defender XDR Advanced Hunting / Microsoft Defender for Endpoint.

They are **not** Sentinel analytics rules.

Common tables used include:

- `DeviceProcessEvents`
- `DeviceNetworkEvents`
- `DeviceRegistryEvents`
- `DeviceFileEvents`
- `DeviceLogonEvents`
- `DeviceEvents`

## Repository Structure

Suggested structure:

```text
.
├── README.md
├── mitre-attack-d3fend-hunt-pack.md
├── splunk/
├── crowdstrike/
└── defender/
```

Optional future structure if queries are split into individual files:

```text
.
├── README.md
├── mitre-attack-d3fend-hunt-pack.md
├── splunk/
│   ├── T1059.001-powershell.spl
│   ├── T1053.005-scheduled-task.spl
│   └── T1218-lolbin-proxy-execution.spl
├── crowdstrike/
│   ├── T1059.001-powershell.cql
│   ├── T1053.005-scheduled-task.cql
│   └── T1218-lolbin-proxy-execution.cql
└── defender/
    ├── T1059.001-powershell.kql
    ├── T1053.005-scheduled-task.kql
    └── T1218-lolbin-proxy-execution.kql
```

## How to Use

1. Open `mitre-attack-d3fend-hunt-pack.md`.
2. Pick the relevant ATT&CK technique or hunt theme.
3. Copy the query for your platform.
4. Adjust field names, indexes, event types, and time ranges.
5. Run the query over a suitable historical window.
6. Review the returned events manually.
7. Add local allowlists and known-good admin activity.
8. Convert only validated logic into scheduled detections or alerts.

## Tuning Guidance

These queries are designed as starting points. Before using them as detections:

- Validate platform-specific field names.
- Add known-good administrative tools.
- Add expected parent process allowlists.
- Exclude approved software deployment systems where appropriate.
- Exclude known IT admin jump boxes if relevant.
- Add asset criticality and user context.
- Review at least 30 to 90 days of historical results where possible.
- Separate high-confidence detection logic from broad hunt logic.
- Document false-positive patterns.

## Important Limitations

These queries are not guaranteed to work unchanged in every environment.

Reasons include:

- Different logging coverage
- Different endpoint products
- Different Splunk CIM mappings
- Different CrowdStrike dataset structures
- Missing command-line telemetry
- Local admin tools that resemble attacker tradecraft
- Product-specific parsing differences
- Benign automation that triggers suspicious patterns

Treat the content as a hunting baseline, not a finished detection library.

## Intended Audience

This repository is useful for:

- SOC analysts
- Detection engineers
- Threat hunters
- Security engineers
- Incident responders
- XDR engineers
- SIEM/SOAR platform engineers
- Blue team lab builders

## Future Improvements

Potential future additions:

- Sigma rule equivalents
- YARA-L or Chronicle queries
- XSIAM XQL versions
- Elastic EQL/KQL versions
- Dedicated detection engineering notes
- Severity and confidence scoring
- False-positive examples
- ATT&CK Navigator layer
- D3FEND mapping table
- Test data and replay examples
- Atomic Red Team validation references
- Per-platform query files
- Query changelog

## Disclaimer

This repository is for defensive security operations, detection engineering, and threat hunting.

The queries are provided as-is and should be validated in a controlled environment before being used in production monitoring or alerting.

Do not rely on these queries as the sole method of detecting a technique. Effective detection normally requires multiple telemetry sources, baselining, enrichment, and analyst review.

## References

- MITRE ATT&CK: https://attack.mitre.org/
- MITRE D3FEND: https://d3fend.mitre.org/
- Microsoft Defender Advanced Hunting: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview
- Splunk Search Processing Language: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference
- CrowdStrike Falcon LogScale Documentation: https://library.humio.com/

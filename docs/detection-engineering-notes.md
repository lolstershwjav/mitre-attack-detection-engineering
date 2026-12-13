# Detection Engineering Notes

## AS-001 — Office-launched suspicious PowerShell
- ATT&CK: T1059.001 (PowerShell), Execution.
- Source: Sysmon Process Create (Event ID 1).
- Logic: PowerShell executable with an Office parent plus encoded-command or hidden-window argument.
- False positives: Approved macros, software deployment, administrative automation, and security testing.
- Tuning: Add signed/approved parent-child exceptions only after validating local prevalence.

## AS-002 — Suspicious scheduled task action
- ATT&CK: T1053.005 (Scheduled Task), Persistence.
- Source: Windows Security Event ID 4698 or Sysmon Process Create for schtasks.exe.
- Logic: Task creation event includes a script interpreter or user-writable path in the normalized action/command field.
- False positives: Legitimate updater tasks and enterprise management agents.

## AS-003 — Scheduled task followed by script execution
- ATT&CK: T1053.005 (Scheduled Task), Persistence.
- Sources: Security Event ID 4698 followed by Sysmon Process Create (Event ID 1).
- Logic: Same-host task creation followed by a script interpreter process within a configurable time window.
- False positives: Routine task deployment and scheduled administration.

## SOC validation plan
1. Confirm audit policy and Sysmon configuration collect required event IDs.
2. Replay sanitized historical telemetry in a non-production environment.
3. Have analysts label true/false positives.
4. Measure precision, recall, alert volume, and time-to-triage.
5. Tune allowlists with change control and rerun regression tests.
6. Review ATT&CK mappings when framework versions or rule logic change.

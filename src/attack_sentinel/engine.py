"""Explainable deterministic detections for normalized Windows events."""
from __future__ import annotations
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable

REQUIRED = {"timestamp", "host", "event_id", "user", "image", "command_line"}
TECHNIQUES = {
    "T1059.001": {"name":"PowerShell","tactic":"Execution","url":"https://attack.mitre.org/techniques/T1059/001/"},
    "T1053.005": {"name":"Scheduled Task","tactic":"Persistence","url":"https://attack.mitre.org/techniques/T1053/005/"},
}

def parse_timestamp(value: str) -> datetime:
    try: parsed = datetime.fromisoformat(value.replace("Z","+00:00"))
    except (TypeError,ValueError) as exc: raise ValueError(f"Invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None: raise ValueError("Timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)

def normalize_event(raw: dict[str,Any], line_number: int=0) -> dict[str,Any]:
    missing=REQUIRED-raw.keys()
    if missing: raise ValueError(f"Missing required fields: {', '.join(sorted(missing))}")
    event=dict(raw); event["timestamp_dt"]=parse_timestamp(event["timestamp"])
    try: event["event_id"]=int(event["event_id"])
    except (TypeError,ValueError) as exc: raise ValueError("event_id must be an integer") from exc
    for key in ("host","user","image","command_line"):
        if not isinstance(event[key],str) or not event[key].strip(): raise ValueError(f"{key} must be a non-empty string")
    event["parent_image"]=str(event.get("parent_image","")); event["process_guid"]=str(event.get("process_guid",""))
    event["event_uid"]=str(event.get("event_uid",f"line-{line_number}"))
    return event

def _alert(rule_id,title,technique,severity,confidence,events,reasons):
    ordered=sorted(events,key=lambda e:e["timestamp_dt"]); tech=TECHNIQUES[technique]
    return {"rule_id":rule_id,"title":title,"severity":severity,"confidence":confidence,
      "technique":{"id":technique,**tech},"host":ordered[0]["host"],"user":ordered[0]["user"],
      "first_seen":ordered[0]["timestamp"],"last_seen":ordered[-1]["timestamp"],
      "event_uids":[e["event_uid"] for e in ordered],
      "evidence":[{"event_uid":e["event_uid"],"event_id":e["event_id"],"image":e["image"],
      "parent_image":e["parent_image"],"command_line":e["command_line"]} for e in ordered],
      "reasons":reasons,"analyst_guidance":"Validate user intent, parent process, command context, and change records before containment."}

def detect(events: Iterable[dict[str,Any]],window_minutes:int=10)->list[dict]:
    if not 1<=window_minutes<=1440: raise ValueError("window_minutes must be between 1 and 1440")
    normalized=[normalize_event(e,i+1) for i,e in enumerate(events)]
    normalized.sort(key=lambda e:(e["timestamp_dt"],e["host"],e["event_uid"]))
    alerts=[]; by_host=defaultdict(list)
    for event in normalized: by_host[event["host"].lower()].append(event)
    for host_events in by_host.values():
        for event in host_events:
            command=event["command_line"].lower(); image=event["image"].replace("/", "\\").lower()
            parent=event["parent_image"].replace("/", "\\").lower()
            office=any(x in parent for x in ("winword.exe","excel.exe","powerpnt.exe","outlook.exe"))
            powershell=image.endswith(("powershell.exe","pwsh.exe"))
            encoded=any(x in command for x in (" -enc "," -encodedcommand "," -e "))
            hidden=" -windowstyle hidden" in command or " -w hidden" in command
            if event["event_id"]==1 and powershell and office and (encoded or hidden):
                reasons=["PowerShell process creation observed (Sysmon Event ID 1)","Office application is the parent process"]
                if encoded: reasons.append("Command line contains an encoded-command switch")
                if hidden: reasons.append("Command line requests a hidden window")
                alerts.append(_alert("AS-001","Office-launched suspicious PowerShell","T1059.001","high","high",[event],reasons))
        for event in host_events:
            command=event["command_line"].lower().replace("/", "\\")
            task=event["event_id"]==4698 or (event["event_id"]==1 and "schtasks.exe" in event["image"].lower() and "/create" in command)
            suspicious=any(x in command for x in ("powershell","wscript","cscript","\\users\\public\\","\\appdata\\"))
            if task and suspicious:
                alerts.append(_alert("AS-002","Scheduled task configured with suspicious action","T1053.005","medium","medium",[event],
                  ["Scheduled-task creation observed (Security Event ID 4698 or schtasks process creation)","Task action references a script interpreter or user-writable location"]))
        creations=[e for e in host_events if e["event_id"]==4698 and any(x in e["command_line"].lower() for x in ("powershell","wscript","cscript","\\users\\public\\","\\appdata\\"))]
        for creation in creations:
            for execution in host_events:
                delta=(execution["timestamp_dt"]-creation["timestamp_dt"]).total_seconds()
                if 0<=delta<=window_minutes*60 and execution["event_id"]==1 and any(x in execution["image"].lower() for x in ("powershell.exe","pwsh.exe","wscript.exe","cscript.exe")):
                    alerts.append(_alert("AS-003","Suspicious scheduled task followed by script execution","T1053.005","high","high",[creation,execution],
                      ["Suspicious scheduled-task creation and subsequent script process observed on the same host",f"Events occurred within {window_minutes} minutes"]))
    unique={}
    for alert in alerts: unique[(alert["rule_id"],tuple(alert["event_uids"]))]=alert
    return sorted(unique.values(),key=lambda a:(a["first_seen"],a["rule_id"],a["host"]))

def coverage_report(alerts:list[dict])->dict:
    counts=defaultdict(int)
    for alert in alerts: counts[alert["technique"]["id"]]+=1
    return {"techniques_detected":len(counts),"alert_count":len(alerts),"coverage":[
      {"technique_id":tid,"name":TECHNIQUES[tid]["name"],"tactic":TECHNIQUES[tid]["tactic"],
       "alert_count":counts[tid],"url":TECHNIQUES[tid]["url"]} for tid in sorted(counts)]}

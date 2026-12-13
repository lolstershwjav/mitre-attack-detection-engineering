import pytest
from attack_sentinel.engine import detect,normalize_event,coverage_report

def event(uid="1",host="WS-1",event_id=1,image=r"C:\Windows\System32\notepad.exe",parent=r"C:\Windows\explorer.exe",cmd="notepad.exe notes.txt",ts="2026-12-01T09:00:00Z"):
    return {"timestamp":ts,"host":host,"event_id":event_id,"user":"alice","image":image,"parent_image":parent,"command_line":cmd,"event_uid":uid}

def test_benign_event_no_alert(): assert detect([event()])==[]
def test_office_encoded_powershell_detected():
    e=event(image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",parent=r"C:\Program Files\Microsoft Office\WINWORD.EXE",cmd="powershell.exe -NoProfile -EncodedCommand AAAA")
    alerts=detect([e]); assert len(alerts)==1 and alerts[0]["technique"]["id"]=="T1059.001" and alerts[0]["severity"]=="high"
def test_hidden_powershell_from_excel_detected():
    e=event(image="powershell.exe",parent="EXCEL.EXE",cmd="powershell.exe -w hidden"); assert detect([e])[0]["rule_id"]=="AS-001"
def test_scheduled_task_creation_detected():
    e=event(event_id=4698,image="TaskScheduler",cmd=r"TaskName=Updater Action=powershell.exe -File C:\Users\Public\x.ps1")
    assert any(a["rule_id"]=="AS-002" for a in detect([e]))
def test_task_creation_followed_by_execution_correlated():
    create=event("create",event_id=4698,image="TaskScheduler",cmd=r"Action=powershell.exe -File C:\Users\Public\x.ps1")
    run=event("run",image="powershell.exe",parent="svchost.exe",cmd="powershell.exe -File x.ps1",ts="2026-12-01T09:04:00Z")
    chain=[a for a in detect([create,run]) if a["rule_id"]=="AS-003"]
    assert len(chain)==1 and chain[0]["event_uids"]==["create","run"]
def test_no_cross_host_correlation():
    create=event("create",host="WS-1",event_id=4698,image="TaskScheduler",cmd=r"Action=powershell.exe C:\Users\Public\x.ps1")
    run=event("run",host="WS-2",image="powershell.exe",cmd="powershell.exe x.ps1",ts="2026-12-01T09:04:00Z")
    assert not any(a["rule_id"]=="AS-003" for a in detect([create,run]))
def test_window_respected():
    create=event("create",event_id=4698,image="TaskScheduler",cmd=r"Action=powershell.exe C:\Users\Public\x.ps1")
    run=event("run",image="powershell.exe",cmd="powershell.exe x.ps1",ts="2026-12-01T09:20:00Z")
    assert not any(a["rule_id"]=="AS-003" for a in detect([create,run],window_minutes=10))
def test_invalid_window():
    with pytest.raises(ValueError): detect([],0)
def test_timezone_required():
    with pytest.raises(ValueError): detect([event(ts="2026-12-01T09:00:00")])
def test_required_fields():
    with pytest.raises(ValueError,match="Missing required fields"): normalize_event({"host":"x"})
def test_coverage_report():
    e=event(image="powershell.exe",parent="WINWORD.EXE",cmd="powershell.exe -enc AAA")
    report=coverage_report(detect([e])); assert report["techniques_detected"]==1 and report["coverage"][0]["technique_id"]=="T1059.001"
def test_deterministic_order():
    a=event("a",image="powershell.exe",parent="WINWORD.EXE",cmd="powershell.exe -enc AAA")
    b=event("b",image="powershell.exe",parent="EXCEL.EXE",cmd="powershell.exe -enc BBB",ts="2026-12-01T09:01:00Z")
    assert detect([a,b])==detect([b,a])

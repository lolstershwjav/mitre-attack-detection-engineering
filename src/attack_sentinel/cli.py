from __future__ import annotations
import argparse,json
from pathlib import Path
from .engine import detect,coverage_report

def main():
    parser=argparse.ArgumentParser(description="Analyze normalized Windows events with ATT&CK-mapped detections")
    parser.add_argument("input",type=Path,help="JSONL file of normalized events")
    parser.add_argument("--output",type=Path,help="Write JSON report to this path")
    parser.add_argument("--window-minutes",type=int,default=10)
    args=parser.parse_args(); events=[]
    for number,line in enumerate(args.input.read_text(encoding="utf-8").splitlines(),1):
        if line.strip():
            try: events.append(json.loads(line))
            except json.JSONDecodeError as exc: parser.error(f"Invalid JSON on line {number}: {exc}")
    alerts=detect(events,args.window_minutes)
    report={"input_event_count":len(events),"alert_count":len(alerts),"alerts":alerts,"attack_coverage":coverage_report(alerts)}
    output=json.dumps(report,indent=2)+"\n"
    if args.output: args.output.write_text(output,encoding="utf-8")
    else: print(output,end="")
if __name__=="__main__": main()

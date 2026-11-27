"""JSON stdin/stdout runner for executing the Python Security Agent in RAM without temp files.

Supported commands via stdin JSON:
  {"command": "analyze", "email": {...}, "sensitivity": "balanced"}
  {"command": "analyze_batch", "emails": [...], "sensitivity": "balanced"}
  {"command": "campaigns", "reports": [...]}
  {"command": "lookup_indicator", "indicator": "example.com"}
  {"command": "threat_catalog"}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Ensure workspace root is importable
ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.agent.campaign_detector import detect_campaigns
from backend.agent.orchestrator import SecurityAgent
from backend.agent.modules.threat_intel import get_feed_catalog, lookup_indicator


def main() -> None:
    raw_input = sys.stdin.read()
    if not raw_input.strip():
        sys.stdout.write(json.dumps({"error": "Empty request payload"}))
        return

    try:
        req = json.loads(raw_input)
        cmd = req.get("command", "analyze")
        agent = SecurityAgent()

        if cmd == "analyze":
            sensitivity = str(req.get("sensitivity", "balanced"))
            report = agent.analyze_dict(req.get("email", {}), sensitivity=sensitivity)
            sys.stdout.write(json.dumps({"ok": True, "report": report}))
        elif cmd == "analyze_batch":
            sensitivity = str(req.get("sensitivity", "balanced"))
            emails = req.get("emails") or []
            reports = [agent.analyze_dict(e, sensitivity=sensitivity) for e in emails]
            campaigns = detect_campaigns(reports)
            sys.stdout.write(json.dumps({"ok": True, "reports": reports, "campaigns": campaigns}))
        elif cmd == "campaigns":
            campaigns = detect_campaigns(req.get("reports") or [])
            sys.stdout.write(json.dumps({"ok": True, "campaigns": campaigns}))
        elif cmd == "lookup_indicator":
            result = lookup_indicator(str(req.get("indicator", "")))
            sys.stdout.write(json.dumps({"ok": True, "result": result}))
        elif cmd == "threat_catalog":
            catalog = get_feed_catalog()
            sys.stdout.write(json.dumps({"ok": True, "catalog": catalog}))
        else:
            sys.stdout.write(json.dumps({"ok": False, "error": f"Unknown command: {cmd}"}))
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}))


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path.cwd()
REPORT_DIR = ROOT / "security_reports"
FP_PATH = ROOT / "security_agent" / "false_positives.json"


def run(command: list[str], cwd: Path = ROOT) -> tuple[int, str, str]:
    try:
        p = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def changed_lines(base: str, head: str) -> tuple[dict[str, set[int]], list[str]]:
    code, out, err = run(["git", "diff", "--no-ext-diff", "--unified=0", f"{base}...{head}", "--"])
    if code:
        raise RuntimeError(f"Cannot read PR diff ({base}...{head}): {err.strip() or out.strip()}")
    files: dict[str, set[int]] = defaultdict(set)
    current: str | None = None
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
            if current != "/dev/null":
                files.setdefault(current, set())
        elif line.startswith("@@") and current:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start, count = int(match.group(1)), int(match.group(2) or 1)
                files[current].update(range(start, start + count))
    return dict(files), out.splitlines()


def in_scope(file: str, line: int, changes: dict[str, set[int]]) -> bool:
    return file in changes and line in changes[file]


def stable_id(file: str, line: int, rule: str, title: str) -> str:
    raw = f"{file}:{line}:{rule}:{title}".encode()
    return "CR-" + hashlib.sha256(raw).hexdigest()[:10].upper()


def scanner_findings(changes: dict[str, set[int]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    findings: list[dict[str, Any]] = []
    scanner_status: list[dict[str, str]] = []
    # Bandit and Semgrep are both run over the checked-out tree. Results are
    # retained only when their reported location intersects a changed line.
    scanners = [
        ("bandit", [sys.executable, "-m", "bandit", "-r", ".", "-f", "json", "-q"], "json"),
        ("semgrep", ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "."], "json"),
    ]
    for name, cmd, _ in scanners:
        code, out, err = run(cmd)
        if code == 127 and ("No module named bandit" in err or "not recognized" in err.lower() or "No such file" in err):
            scanner_status.append({"scanner": name, "status": "unavailable", "detail": err.strip()})
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            scanner_status.append({"scanner": name, "status": "error", "detail": (err or out or f"exit {code}").strip()[:1000]})
            continue
        scanner_status.append({"scanner": name, "status": "completed" if code in (0, 1) else "error", "detail": err.strip()[:1000]})
        records = data.get("results", []) if name == "semgrep" else data.get("results", [])
        for item in records:
            if name == "bandit":
                file = Path(item.get("filename", "")).as_posix().removeprefix("./")
                line = int(item.get("line_number") or 1)
                rule = str(item.get("test_id", "bandit"))
                title = str(item.get("issue_text", rule))
                raw_sev = str(item.get("issue_severity", "MEDIUM")).upper()
                severity = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(raw_sev, "medium")
                confidence = str(item.get("issue_confidence", "MEDIUM")).lower()
                evidence = str(item.get("code", ""))
            else:
                loc = item.get("start", {})
                file = Path(loc.get("path", "")).as_posix().removeprefix("./")
                line = int(loc.get("line") or 1)
                rule = str(item.get("check_id", "semgrep"))
                extra = item.get("extra", {})
                title = str(extra.get("message", rule)).splitlines()[0]
                severity = str(extra.get("severity", "WARNING")).lower()
                severity = {"error": "high", "warning": "medium", "info": "low"}.get(severity, "medium")
                confidence = "medium"
                evidence = str(extra.get("lines", ""))
            if not in_scope(file, line, changes):
                continue
            findings.append({"source": name, "file": file, "line_start": line, "line_end": line,
                             "rule_id": rule, "title": title, "severity": severity,
                             "confidence": confidence, "evidence": evidence.strip()})
    return findings, scanner_status


def context_for(file: str, line: int) -> str:
    try:
        lines = (ROOT / file).read_text(encoding="utf-8", errors="replace").splitlines()
        lo, hi = max(1, line - 3), min(len(lines), line + 3)
        return "\n".join(f"{n}: {lines[n-1]}" for n in range(lo, hi + 1))
    except OSError:
        return ""


def classify(f: dict[str, Any]) -> dict[str, Any]:
    text = (f["title"] + " " + f["rule_id"] + " " + f["evidence"] + " " + f["context"]).lower()
    # Explanations are intentionally explicit and remain recommendations for human validation.
    if any(k in text for k in ("sql", "injection", "command injection")):
        stride, why = "Tampering", "Untrusted input may alter a command or query; confirm parameterization and input flow."
        impact, fix = "An attacker may read or change data or execute unintended operations.", "Use parameterized queries or safe APIs and validate input at the boundary."
    elif any(k in text for k in ("xss", "cross-site scripting", "template")):
        stride, why = "Tampering", "Unescaped attacker-controlled content may execute in another user's browser."
        impact, fix = "Session theft, unauthorized actions, or malicious content may affect users.", "Use context-aware escaping and avoid rendering untrusted HTML."
    elif any(k in text for k in ("secret", "password", "credential", "token")):
        stride, why = "Information Disclosure", "A credential or sensitive value may be exposed in source or output."
        impact, fix = "An exposed credential may enable unauthorized access.", "Remove the secret, rotate it, and load it from a managed secret store."
    elif any(k in text for k in ("path", "traversal", "file", "upload")):
        stride, why = "Elevation of Privilege", "A user-controlled path or uploaded file may cross an intended access boundary."
        impact, fix = "An attacker may read, overwrite, or serve files outside the intended area.", "Canonicalize and constrain paths; validate file type, name, and destination."
    elif any(k in text for k in ("csrf", "cross-site request")):
        stride, why = "Spoofing", "A forged cross-site request may act with a user's authenticated session."
        impact, fix = "An attacker may cause a victim to perform an unintended state change.", "Apply CSRF tokens and appropriate SameSite cookie protections."
    elif any(k in text for k in ("debug", "assert", "weak hash", "crypto")):
        stride, why = "Information Disclosure", "The flagged behavior may disclose internals or weaken a security control."
        impact, fix = "Sensitive implementation details or data protections may be weakened.", "Remove debug behavior and use established cryptographic primitives."
    else:
        stride, why = "Repudiation", "The scanner identifies a security-sensitive pattern; inspect its data flow and trust boundaries."
        impact, fix = "The effect depends on reachability and surrounding controls; verify before release.", "Use the safe alternative recommended for this rule and add a regression test."
    f.update({"stride": stride, "stride_reason": why, "impact": impact, "remediation": fix,
              "explanation": "Scanner evidence is correlated with the changed line and nearby source context. Human reviewers must confirm exploitability, reachability, and existing controls.",
              "human_review_status": "needs_review"})
    return f


def load_false_positives() -> list[dict[str, Any]]:
    try:
        obj = json.loads(FP_PATH.read_text(encoding="utf-8"))
        return obj.get("decisions", [])
    except (OSError, json.JSONDecodeError):
        return []


def approved_false_positive(f: dict[str, Any], decisions: list[dict[str, Any]]) -> dict[str, Any] | None:
    for d in decisions:
        if d.get("approved_by") and d.get("rule_id") == f["rule_id"] and d.get("file") == f["file"] and d.get("line_start") == f["line_start"]:
            return d
    return None


def normalize(raw: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Collapse reports from multiple scanners at the same location when their
    # security pattern overlaps; preserve every contributing scanner/rule.
    groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for f in raw:
        groups[(f["file"], f["line_start"])].append(f)
    out = []
    for (file, line), group in sorted(groups.items()):
        lead = dict(group[0])
        lead["sources"] = sorted({x["source"] for x in group})
        lead["related_rules"] = sorted({x["rule_id"] for x in group})
        lead["title"] = group[0]["title"] if len(group) == 1 else "Related security findings at the same changed line"
        lead["finding_id"] = stable_id(file, line, ",".join(lead["related_rules"]), lead["title"])
        lead["context"] = context_for(file, line)
        lead = classify(lead)
        decision = approved_false_positive(lead, decisions)
        if decision:
            lead["human_review_status"] = "human_approved_false_positive"
            lead["false_positive_reason"] = decision.get("reason", "")
            lead["approved_by"] = decision["approved_by"]
        out.append(lead)
    return out


def write_reports(report: dict[str, Any]) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "security-review.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = ["# CyberRange PR Security Review", "", f"- Generated: {report['generated_at']}", f"- Base/head: `{report['base']}` → `{report['head']}`", f"- Changed files: {len(report['changed_files'])}", "", "## Scanner status", ""]
    for s in report["scanners"]:
        lines.append(f"- **{s['scanner']}**: {s['status']}" + (f" — {s['detail']}" if s.get("detail") else ""))
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No actionable scanner findings were returned on changed lines. This is not a guarantee that the PR is secure.")
    for f in report["findings"]:
        lines += [f"### {f['finding_id']} — {f['title']}", "", f"- **Location:** `{f['file']}:{f['line_start']}`", f"- **Severity / confidence:** {f['severity']} / {f['confidence']}", f"- **STRIDE:** {f['stride']} — {f['stride_reason']}", f"- **Sources:** {', '.join(f['sources'])} ({', '.join(f['related_rules'])})", f"- **Status:** {f['human_review_status']}", f"- **Evidence:** {f['evidence'] or 'See context below.'}", f"- **Explanation:** {f['explanation']}", f"- **Impact:** {f['impact']}", f"- **Recommended remediation:** {f['remediation']}", "", "```text", f["context"] or "(context unavailable)", "```", ""]
        if f.get("false_positive_reason"):
            lines += [f"- **Approved false-positive rationale:** {f['false_positive_reason']}", ""]
    lines += ["## Human review", "", "Treat findings as review leads. A human must validate evidence and approve disposition. This agent never edits, commits, or merges application code.", ""]
    (REPORT_DIR / "security-review.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Review changed PR lines with Bandit and Semgrep")
    parser.add_argument("--base", default=os.getenv("BASE_SHA", ""))
    parser.add_argument("--head", default=os.getenv("HEAD_SHA", "HEAD"))
    args = parser.parse_args()
    if not args.base:
        parser.error("--base or BASE_SHA is required")
    try:
        changes, _ = changed_lines(args.base, args.head)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    raw, scanner_status = scanner_findings(changes)
    findings = normalize(raw, load_false_positives())
    report = {"schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
              "base": args.base, "head": args.head, "changed_files": sorted(changes),
              "changed_lines": {k: sorted(v) for k, v in changes.items()}, "scanners": scanner_status,
              "findings": findings, "human_approval_required": True,
              "limitations": ["Static analysis only; exploitability and business context require human review.", "Findings are restricted to scanner-reported locations on changed lines.", "Unavailable scanners are reported and reduce coverage."]}
    write_reports(report)
    print(f"Wrote {REPORT_DIR / 'security-review.md'} and security-review.json ({len(findings)} findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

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
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}


def run(command: list[str], cwd: Path = ROOT) -> tuple[int, str, str]:
    try:
        p = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        return 124, "", f"Command timed out after {exc.timeout} seconds: {command[0]}"
    except OSError as exc:
        return 127, "", str(exc)


def changed_lines(base: str, head: str) -> tuple[dict[str, set[int]], list[str]]:
    code, out, err = run(["git", "diff", "--no-ext-diff", "--unified=0", f"{base}...{head}", "--"])
    if code:
        raise RuntimeError(f"Cannot read PR diff ({base}...{head}): {err.strip() or out.strip()}")
    files: dict[str, set[int]] = defaultdict(set)
    current: str | None = None
    diff_lines = out.splitlines()
    for index, line in enumerate(diff_lines):
        if line.startswith("+++ "):
            path = line[4:].split("\t", 1)[0]
            if path == "/dev/null":
                # Keep deleted paths in the diff map with no added lines. The
                # scanner will skip them because they no longer exist in HEAD.
                if index and diff_lines[index - 1].startswith("--- "):
                    old_path = diff_lines[index - 1][4:].split("\t", 1)[0]
                    if old_path != "/dev/null":
                        files.setdefault(old_path.removeprefix("a/").removeprefix("./"), set())
                current = None
            else:
                current = path.removeprefix("b/").removeprefix("./")
            if current:
                files.setdefault(current, set())
        elif line.startswith("@@") and current:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start, count = int(match.group(1)), int(match.group(2) or 1)
                files[current].update(range(start, start + count))
    return dict(files), diff_lines


def in_scope(file: str, line_start: int, line_end: int, changes: dict[str, set[int]]) -> bool:
    return file in changes and any(line_start <= line <= line_end for line in changes[file])


def stable_id(file: str, line: int, rule: str, title: str) -> str:
    raw = f"{file}:{line}:{rule}:{title}".encode()
    return "CR-" + hashlib.sha256(raw).hexdigest()[:10].upper()


def normalize_scanner_path(raw_path: str) -> str:
    path = Path(raw_path)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ROOT.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
    return path.as_posix().removeprefix("./")


def scanner_findings(changes: dict[str, set[int]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    scanner_status: list[dict[str, Any]] = []
    changed_files = sorted(
        file for file in changes
        if (ROOT / file).is_file()
    )
    python_files = [file for file in changed_files if Path(file).suffix.lower() == ".py"]
    # Restrict both tools to changed files, then retain only locations on
    # added/modified lines. Bandit only receives changed Python files.
    scanners = [
        ("bandit", [sys.executable, "-m", "bandit", "-f", "json", "-q"], python_files),
        ("semgrep", ["semgrep", "scan", "--config", "auto", "--json", "--quiet"], changed_files),
    ]
    for name, cmd, targets in scanners:
        if not targets:
            scanner_status.append({
                "scanner": name,
                "status": "completed",
                "detail": "No changed files supported by this scanner were available.",
                "files_scanned": [],
            })
            continue
        cmd = [*cmd, *targets]
        code, out, err = run(cmd)
        error_text = f"{err}\n{out}".lower()
        missing_bandit_module = name == "bandit" and "no module named bandit" in error_text
        if code == 127 or missing_bandit_module:
            scanner_status.append({"scanner": name, "status": "unavailable", "detail": err.strip(), "files_scanned": targets})
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            scanner_status.append({"scanner": name, "status": "error", "detail": (err or out or f"exit {code}").strip()[:1000], "files_scanned": targets})
            continue
        scanner_status.append({
            "scanner": name,
            "status": "completed" if code in (0, 1) else "error",
            "detail": err.strip()[:1000],
            "files_scanned": targets,
        })
        records = data.get("results", []) if name == "semgrep" else data.get("results", [])
        for item in records:
            if name == "bandit":
                file = normalize_scanner_path(str(item.get("filename", "")))
                line = int(item.get("line_number") or 1)
                line_range = item.get("line_range")
                line_end = line
                if isinstance(line_range, list):
                    for value in line_range:
                        line_end = max(line_end, int(value))
                rule = str(item.get("test_id", "bandit"))
                title = str(item.get("issue_text", rule))
                raw_sev = str(item.get("issue_severity", "MEDIUM")).upper()
                severity = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(raw_sev, "medium")
                confidence = str(item.get("issue_confidence", "MEDIUM")).lower()
                evidence = str(item.get("code", ""))
            else:
                loc = item.get("start", {})
                file = normalize_scanner_path(str(loc.get("path", "")))
                line = int(loc.get("line") or 1)
                end = item.get("end", {})
                line_end = max(line, int(end.get("line") or line))
                rule = str(item.get("check_id", "semgrep"))
                extra = item.get("extra", {})
                title = str(extra.get("message", rule)).splitlines()[0]
                severity = str(extra.get("severity", "WARNING")).lower()
                severity = {"error": "high", "warning": "medium", "info": "low"}.get(severity, "medium")
                confidence = "medium"
                evidence = str(extra.get("lines", ""))
            if not in_scope(file, line, line_end, changes):
                continue
            findings.append({"source": name, "file": file, "line_start": line, "line_end": line_end,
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
        category, stride, why = "Injection / unsafe query or command handling", "Tampering", "Untrusted input may alter a command or query; confirm parameterization and input flow."
        impact, fix = "An attacker may read or change data or execute unintended operations.", "Use parameterized queries or safe APIs and validate input at the boundary."
    elif any(k in text for k in ("xss", "cross-site scripting", "template")):
        category, stride, why = "Cross-site scripting / output encoding", "Tampering", "Unescaped attacker-controlled content may execute in another user's browser."
        impact, fix = "Session theft, unauthorized actions, or malicious content may affect users.", "Use context-aware escaping and avoid rendering untrusted HTML."
    elif any(k in text for k in ("secret", "password", "credential", "token")):
        category, stride, why = "Secrets and credential management", "Information Disclosure", "A credential or sensitive value may be exposed in source or output."
        impact, fix = "An exposed credential may enable unauthorized access.", "Remove the secret, rotate it, and load it from a managed secret store."
    elif any(k in text for k in ("path", "traversal", "file", "upload")):
        category, stride, why = "Path traversal / unsafe file handling", "Elevation of Privilege", "A user-controlled path or uploaded file may cross an intended access boundary."
        impact, fix = "An attacker may read, overwrite, or serve files outside the intended area.", "Canonicalize and constrain paths; validate file type, name, and destination."
    elif any(k in text for k in ("csrf", "cross-site request")):
        category, stride, why = "Cross-site request forgery", "Spoofing", "A forged cross-site request may act with a user's authenticated session."
        impact, fix = "An attacker may cause a victim to perform an unintended state change.", "Apply CSRF tokens and appropriate SameSite cookie protections."
    elif any(k in text for k in ("debug", "assert", "weak hash", "crypto")):
        category, stride, why = "Security configuration / cryptography", "Information Disclosure", "The flagged behavior may disclose internals or weaken a security control."
        impact, fix = "Sensitive implementation details or data protections may be weakened.", "Remove debug behavior and use established cryptographic primitives."
    else:
        category, stride, why = "Security-sensitive pattern; confirm category during review", "Repudiation", "The scanner identifies a security-sensitive pattern; inspect its data flow and trust boundaries."
        impact, fix = "The effect depends on reachability and surrounding controls; verify before release.", "Use the safe alternative recommended for this rule and add a regression test."
    f.update({"security_category": category, "stride": stride, "stride_reason": why, "impact": impact, "remediation": fix,
              "explanation": "Scanner evidence is correlated with the changed line and nearby source context. Human reviewers must confirm exploitability, reachability, and existing controls.",
              "human_review_status": "needs_review"})
    return f


def load_false_positives() -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    try:
        obj = json.loads(FP_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], ["False-positive ledger is missing; no suppressions were applied."]
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"False-positive ledger could not be read; no suppressions were applied: {exc}"]

    records = obj.get("decisions") if isinstance(obj, dict) else None
    if not isinstance(records, list):
        return [], ["False-positive ledger has no decisions array; no suppressions were applied."]

    valid: list[dict[str, Any]] = []
    required_text = ("rule_id", "file", "reason", "approved_by")
    for index, record in enumerate(records):
        if (
            not isinstance(record, dict)
            or any(
                not isinstance(record.get(key), str) or not record[key].strip()
                for key in required_text
            )
            or not isinstance(record.get("line_start"), int)
            or isinstance(record.get("line_start"), bool)
            or record["line_start"] < 1
        ):
            warnings.append(
                f"False-positive decision {index + 1} is incomplete or invalid and was ignored."
            )
            continue
        valid.append(record)
    return valid, warnings


def approved_false_positive(f: dict[str, Any], decisions: list[dict[str, Any]]) -> dict[str, Any] | None:
    for d in decisions:
        if (
            d.get("rule_id") == f["rule_id"]
            and d.get("file") == f["file"]
            and d.get("line_start") == f["line_start"]
        ):
            return d
    return None


def assess_context(f: dict[str, Any]) -> tuple[str, str]:
    """Offer conservative code-context triage; every result still needs a human review."""
    path = f["file"].replace("\\", "/").lower()
    context = (f.get("evidence", "") + "\n" + f.get("context", "")).lower()
    if path.startswith("tests/") or "/tests/" in path or Path(path).name.startswith("test_"):
        return (
            "likely_false_positive",
            "The location is test code; verify whether the behavior is reachable in production before treating it as actionable.",
        )

    direct_sinks = (
        "eval(", "exec(", "os.system(", "subprocess.", "render_template_string(",
        "pickle.loads(", "yaml.load(", "mark_safe(", "send_file(",
    )
    if any(sink in context for sink in direct_sinks):
        return (
            "actionable_candidate",
            "The changed source context contains a security-sensitive sink; confirm attacker control, reachability, and existing safeguards.",
        )

    safe_signals = (
        "hmac.compare_digest", "secure_filename(", "send_from_directory(",
        "check_password_hash(", "parameterized", "csrf_token", "escape(",
    )
    if any(signal in context for signal in safe_signals):
        return (
            "possible_false_positive",
            "The nearby source includes a relevant security control; verify that it protects this exact data flow and changed line.",
        )

    return (
        "needs_context_review",
        "The scanner match and nearby lines do not establish exploitability; trace input control, data flow, and authorization manually.",
    )


def normalize(raw: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Correlate alerts reported at the same changed file and line while keeping
    # each scanner's original rule, message, severity, confidence, and evidence.
    groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for f in raw:
        groups[(f["file"], f["line_start"])].append(f)
    out = []
    for (file, line), group in sorted(groups.items()):
        group = sorted(group, key=lambda x: (x["source"], x["rule_id"], x["title"]))
        lead = dict(max(group, key=lambda x: SEVERITY_RANK.get(x["severity"], 0)))
        lead["sources"] = sorted({x["source"] for x in group})
        lead["related_rules"] = sorted({x["rule_id"] for x in group})
        lead["line_end"] = max(x["line_end"] for x in group)
        lead["alerts"] = [
            {key: x.get(key, "") for key in ("source", "rule_id", "title", "line_start", "line_end", "severity", "confidence", "evidence")}
            for x in group
        ]
        lead["correlation"] = (
            "Multiple scanner alerts at the same changed file and line."
            if len(group) > 1 else "Single scanner alert on a changed line."
        )
        lead["severity"] = max(
            (x["severity"] for x in group), key=lambda value: SEVERITY_RANK.get(value, 0)
        )
        lead["confidence"] = max(
            (x["confidence"] for x in group), key=lambda value: CONFIDENCE_RANK.get(value, 0)
        )
        lead["title"] = group[0]["title"] if len(group) == 1 else "Related security alerts at the same changed line"
        lead["finding_id"] = stable_id(file, line, ",".join(lead["related_rules"]), lead["title"])
        lead["context"] = context_for(file, line)
        lead = classify(lead)
        lead["context_assessment"], lead["context_assessment_reason"] = assess_context(lead)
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
        target_count = len(s.get("files_scanned", []))
        target_text = f" — scanned {target_count} changed file(s)" if target_count else ""
        detail = f" — {s['detail']}" if s.get("detail") else ""
        lines.append(f"- **{s['scanner']}**: {s['status']}{target_text}{detail}")
    for warning in report.get("false_positive_ledger_warnings", []):
        lines.append(f"- **False-positive ledger:** {warning}")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No actionable scanner findings were returned on changed lines. This is not a guarantee that the PR is secure.")
    for f in report["findings"]:
        line_range = str(f["line_start"]) if f["line_end"] == f["line_start"] else f"{f['line_start']}-{f['line_end']}"
        lines += [f"### {f['finding_id']} — {f['title']}", "", f"- **File:** `{f['file']}`", f"- **Line number(s):** `{line_range}`", f"- **Severity:** {f['severity']}", f"- **Confidence:** {f['confidence']}", f"- **Security category:** {f['security_category']}", f"- **STRIDE mapping:** {f['stride']} — {f['stride_reason']}", f"- **Context triage:** {f['context_assessment']} — {f['context_assessment_reason']}", f"- **Correlation:** {f['correlation']}", f"- **Sources / rules:** {', '.join(f['sources'])} ({', '.join(f['related_rules'])})", f"- **Human-review status:** {f['human_review_status']}", f"- **Evidence:** {f['evidence'] or 'See context below.'}", f"- **Explanation:** {f['explanation']}", f"- **Potential impact:** {f['impact']}", f"- **Recommended remediation:** {f['remediation']}"]
        if len(f.get("alerts", [])) > 1:
            lines += ["", "**Scanner alerts:**"]
            for alert in f["alerts"]:
                lines.append(f"- {alert['source']} `{alert['rule_id']}` ({alert['severity']}/{alert['confidence']}): {alert['title']}")
        lines += ["", "```text", f["context"] or "(context unavailable)", "```", ""]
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
    decisions, ledger_warnings = load_false_positives()
    findings = normalize(raw, decisions)
    report = {"schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
              "base": args.base, "head": args.head, "changed_files": sorted(changes),
              "changed_lines": {k: sorted(v) for k, v in changes.items()}, "scanners": scanner_status,
              "false_positive_ledger_warnings": ledger_warnings,
              "finding_required_fields": ["finding_id", "title", "file", "line_start", "line_end", "severity", "confidence", "security_category", "stride", "evidence", "explanation", "impact", "remediation", "human_review_status"],
              "findings": findings, "human_approval_required": True,
              "limitations": ["Static analysis only; exploitability and business context require human review.", "Security category and STRIDE labels are heuristic triage and require human confirmation.", "Findings are restricted to scanner-reported locations that overlap changed lines.", "Unavailable scanners are reported and reduce coverage."]}
    write_reports(report)
    print(f"Wrote {REPORT_DIR / 'security-review.md'} and security-review.json ({len(findings)} findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

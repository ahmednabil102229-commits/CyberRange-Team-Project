# CyberRange PR Security Review

**Status: Placeholder; no PR scan represented.** This tracked file is not a scan result. The pull-request workflow generates PR-specific Markdown and JSON reports and uploads them as the `cyberrange-security-review` artifact. The consolidated manual findings report is [findings-report.md](findings-report.md).

| Scanner | Status | Detail |
|---|---|---|
| Bandit | Not run | No PR workflow scan result is available in this workspace. |
| Semgrep | Not run | No PR workflow scan result is available in this workspace. |

No findings are reported in this placeholder. This is not a security assessment of the application. Open a successful PR workflow run and download its artifact for the actual review report.

## Required fields in each generated finding

The PR workflow report records these fields for every finding:

- Finding ID and title
- File and line number(s), including a line range when the scanner provides one
- Severity and confidence
- Security category and STRIDE mapping
- Evidence and explanation
- Potential impact
- Recommended remediation
- Human-review status

These are report requirements, not findings. The placeholder intentionally contains no sample or invented vulnerability records.

Generated security categories and STRIDE labels are heuristic triage and require human confirmation.

# AGENT_CHALLENGE.md — CyberRange Security Review Agent

## Objective and human role

This agent assists reviewers by identifying security scanner findings on changed pull request lines, correlating results, and presenting contextual evidence and remediation ideas. It does not replace manual review. Every actionable finding has `needs_review` status and must be validated by a human. The agent cannot modify or commit application source or merge a pull request.

## Review pipeline

1. Obtain the base-to-head Git diff and the added/modified line numbers.
2. Run Bandit and Semgrep, recording successful, failed, or unavailable status independently.
3. Normalize scanner alerts into a shared format, retaining tool and rule identifiers; combine alerts at the same changed location.
4. Keep only alerts on changed lines and attach nearby source context.
5. Provide evidence, severity, confidence, impact, remediation, and a tentative STRIDE mapping with a short rationale.
6. Match only exact, explicitly human-approved false-positive decisions scoped to rule, path, and line.
7. Generate Markdown and JSON reports for artifact upload and reviewer disposition.

## Severity and confidence

Scanner severity and confidence are preserved where provided. Semgrep severity is mapped from ERROR/WARNING/INFO to high/medium/low; its confidence is marked medium because the tool does not consistently provide a comparable confidence score. These values are triage inputs, not exploitability claims. Reviewers should adjust their assessment based on reachability, attacker capability, preconditions, affected assets, and compensating controls.

## STRIDE guidance

The mapping is deliberately heuristic: injection and XSS patterns map to Tampering; secrets and unsafe debug/cryptographic patterns to Information Disclosure; path/upload patterns to Elevation of Privilege; and CSRF patterns to Spoofing. Unrecognized findings receive a generic review prompt. A reviewer must verify the category against the application's actual trust boundaries and threat model.

## False-positive governance

The initial decision ledger is empty. A human reviewer may add a narrowly scoped decision to `security_agent/false_positives.json` only after review. Each record must identify `rule_id`, `file`, `line_start`, `reason`, and `approved_by`. The agent will label a matching result `human_approved_false_positive` and carry the rationale into reports. No scanner output alone can create a suppression.

## Safety and limitations

Scanners inspect the checked-out source tree, while reporting only locations mapped to added/modified lines. This avoids raising findings wholly unrelated to the PR but can miss a changed caller that activates a flaw in unchanged code. Findings can be false positives, and clean output is not proof of safety. Missing scanners and scanner errors are visible in report status. Dependency audits are not included because their results do not reliably identify changed source lines. The workflow is read-only and uploads reports; it does not post comments or change source.

## Human review checklist

- Confirm the finding location is still relevant and inspect surrounding data flow.
- Validate reachability, attacker control, authentication/authorization, and impact.
- Confirm STRIDE category, severity, and confidence against assets and trust boundaries.
- Record a false-positive decision only with a specific rationale and narrow scope.
- Request fixes and regression tests through the normal PR review process.

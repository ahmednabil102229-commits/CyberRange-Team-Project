"""Focused unit tests for PR diff parsing, scanner output, and triage."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_agent import review


class ReviewAgentTests(unittest.TestCase):
    def test_changed_lines_tracks_added_lines_and_ignores_deletions(self):
        diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -2,0 +3,2 @@
+unsafe_call(user_input)
+return result
diff --git a/app before.py b/app before.py
--- a/app before.py
+++ b/app before.py\t
@@ -1 +1,2 @@
-old baseline
+new baseline line
+another line
diff --git a/old.py b/old.py
--- a/old.py
+++ /dev/null
@@ -1 +0,0 @@
-old code
diff --git a/tests/test_demo.py b/tests/test_demo.py
--- a/tests/test_demo.py
+++ b/tests/test_demo.py
@@ -1 +1 @@
-old()
+new()
"""
        with patch.object(review, "run", return_value=(0, diff, "")):
            changed, _ = review.changed_lines("base", "head")

        self.assertEqual(changed["app.py"], {3, 4})
        self.assertEqual(changed["app before.py"], {1, 2})
        self.assertEqual(changed["tests/test_demo.py"], {1})
        self.assertEqual(changed["old.py"], set())

    def test_missing_scanners_are_reported_independently(self):
        results = [
            (1, "", "No module named bandit"),
            (127, "", "FileNotFoundError: No such file or directory: 'semgrep'"),
        ]
        with patch.object(review, "run", side_effect=results):
            findings, statuses = review.scanner_findings({"app.py": {1}})

        self.assertEqual(findings, [])
        self.assertEqual([item["status"] for item in statuses], ["unavailable", "unavailable"])

    def test_scanner_timeouts_are_errors_not_missing_tools(self):
        results = [
            (124, "", "Command timed out after 180 seconds: bandit"),
            (124, "", "Command timed out after 180 seconds: semgrep"),
        ]
        with patch.object(review, "run", side_effect=results):
            findings, statuses = review.scanner_findings({"app.py": {1}})

        self.assertEqual(findings, [])
        self.assertEqual([item["status"] for item in statuses], ["error", "error"])

    def test_scanners_keep_only_changed_lines(self):
        bandit = {
            "results": [
                {"filename": "./app.py", "line_number": 10, "test_id": "B307",
                 "issue_text": "Use of eval", "issue_severity": "HIGH",
                 "issue_confidence": "HIGH", "code": "value = eval(user_input)"},
                {"filename": "./app.py", "line_number": 11, "test_id": "B101",
                 "issue_text": "Use of assert", "issue_severity": "LOW",
                 "issue_confidence": "MEDIUM", "code": "assert value"},
            ]
        }
        semgrep = {
            "results": [{"start": {"path": "app.py", "line": 10},
                         "check_id": "python.lang.security.audit.eval-detected",
                         "extra": {"message": "Untrusted value reaches eval",
                                   "severity": "ERROR", "lines": "value = eval(user_input)"}}]
        }
        with patch.object(review, "run", side_effect=[
            (1, json.dumps(bandit), ""), (1, json.dumps(semgrep), "")
        ]):
            findings, statuses = review.scanner_findings({"app.py": {10}})

        self.assertEqual(len(findings), 2)
        self.assertEqual({item["line_start"] for item in findings}, {10})
        self.assertEqual([item["status"] for item in statuses], ["completed", "completed"])

    def test_scanners_receive_only_existing_changed_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "changed.py").write_text("value = 1\n", encoding="utf-8")
            (root / "unchanged.py").write_text("value = 2\n", encoding="utf-8")
            with patch.object(review, "ROOT", root), patch.object(
                review, "run", side_effect=[
                    (0, json.dumps({"results": []}), ""),
                    (0, json.dumps({"results": []}), ""),
                ]
            ) as run_mock:
                review.scanner_findings({"changed.py": {1}, "deleted.py": set()})

        calls = [call.args[0] for call in run_mock.call_args_list]
        self.assertIn("changed.py", calls[0])
        self.assertIn("changed.py", calls[1])
        self.assertNotIn("unchanged.py", calls[0])
        self.assertNotIn("unchanged.py", calls[1])
        self.assertNotIn("deleted.py", calls[0])
        self.assertNotIn("deleted.py", calls[1])

    def test_absolute_scanner_paths_are_mapped_to_repository_relative_paths(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with patch.object(review, "ROOT", root):
                normalized = review.normalize_scanner_path(str(root / "src" / "app.py"))

        self.assertEqual(normalized, "src/app.py")

    def test_normalization_correlates_alerts_without_dropping_details(self):
        alerts = [
            {"source": "bandit", "file": "app.py", "line_start": 10, "line_end": 10,
             "rule_id": "B307", "title": "Use of eval", "severity": "high",
             "confidence": "high", "evidence": "value = eval(user_input)"},
            {"source": "semgrep", "file": "app.py", "line_start": 10, "line_end": 10,
             "rule_id": "python.lang.security.eval", "title": "Untrusted eval",
             "severity": "medium", "confidence": "medium",
             "evidence": "value = eval(user_input)"},
        ]
        with patch.object(review, "context_for", return_value="10: value = eval(user_input)"):
            result = review.normalize(alerts, [])[0]

        self.assertEqual(result["sources"], ["bandit", "semgrep"])
        self.assertEqual(result["severity"], "high")
        self.assertEqual(len(result["alerts"]), 2)
        self.assertEqual(result["human_review_status"], "needs_review")
        self.assertEqual(result["context_assessment"], "actionable_candidate")

    def test_false_positive_ledger_requires_reason_and_reviewer(self):
        content = {
            "decisions": [
                {"rule_id": "B307", "file": "app.py", "line_start": 10,
                 "reason": "Validated constant input", "approved_by": "reviewer"},
                {"rule_id": "B307", "file": "app.py", "line_start": 11,
                 "reason": "   ", "approved_by": "reviewer"},
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            ledger = Path(temp_dir) / "false_positives.json"
            ledger.write_text(json.dumps(content), encoding="utf-8")
            with patch.object(review, "FP_PATH", ledger):
                decisions, warnings = review.load_false_positives()

        self.assertEqual(len(decisions), 1)
        self.assertEqual(len(warnings), 1)
        finding = {"rule_id": "B307", "file": "app.py", "line_start": 10}
        self.assertIsNotNone(review.approved_false_positive(finding, decisions))
        finding["line_start"] = 12
        self.assertIsNone(review.approved_false_positive(finding, decisions))

    def test_context_triage_is_advisory_and_explainable(self):
        status, reason = review.assess_context({
            "file": "app.py", "evidence": "value = eval(user_input)", "context": ""
        })
        self.assertEqual(status, "actionable_candidate")
        self.assertIn("confirm attacker control", reason)

        test_status, test_reason = review.assess_context({
            "file": "tests/test_security.py", "evidence": "eval(example)", "context": ""
        })
        self.assertEqual(test_status, "likely_false_positive")
        self.assertIn("verify whether", test_reason)


if __name__ == "__main__":
    unittest.main()

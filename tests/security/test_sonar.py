import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ci.security.gate import evaluate
from ci.security.result import Finding, ResultStatus, ScannerResult, Severity
from ci.security.sonar import (
    SonarCollection,
    SonarCollectorError,
    _summary,
    build_scan_plan,
    collect,
    error_collection,
    not_configured_collection,
    resolve_scan_identity,
    validate_roots,
    write_scan_properties,
)


SHA = "1" * 40
PROJECT = "diva-homelab"
HOST = "https://sonar.example.ts.net:9443"
TOKEN = "squ_test-token-value-1234567890"


def write_task_file(path: Path, *, host: str = HOST, project: str = PROJECT) -> None:
    path.write_text(
        f"serverUrl={host}\nprojectKey={project}\nceTaskUrl={host}/api/ce/task?id=task-123\n",
        encoding="utf-8",
    )


class SonarCollectorTests(unittest.TestCase):
    def _source_tree(self, root: Path) -> None:
        (root / "src").mkdir()
        (root / "tests").mkdir()

    def test_pull_request_uses_head_sha_and_builds_pr_properties(self):
        head_sha = "2" * 40
        payload = {
            "number": 17,
            "pull_request": {
                "head": {"sha": head_sha, "ref": "feature/fix", "repo": {"full_name": "KlockRC/diva-homelab"}},
                "base": {"ref": "development", "repo": {"full_name": "KlockRC/diva-homelab"}},
            },
        }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            plan = build_scan_plan(
                checkout_root=root,
                checkout_sha=head_sha,
                event_name="pull_request_target",
                event_payload=payload,
                host_url=HOST,
                project_key=PROJECT,
                source_roots='["src"]',
                test_roots='["tests"]',
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
            )

        self.assertEqual(plan.identity.sha, head_sha)
        self.assertEqual(plan.identity.pull_request, "17")
        self.assertEqual(plan.identity.pull_request_branch, "feature/fix")
        self.assertEqual(plan.properties["sonar.scm.revision"], head_sha)
        self.assertEqual(plan.properties["sonar.pullrequest.key"], "17")
        self.assertEqual(plan.properties["sonar.pullrequest.branch"], "feature/fix")
        self.assertEqual(plan.properties["sonar.pullrequest.base"], "development")
        self.assertEqual(plan.properties["sonar.sources"], "src")
        self.assertEqual(plan.properties["sonar.tests"], "tests")
        self.assertEqual(plan.coverage_warnings, ("coverage_artifact_missing",))

    def test_fork_pull_request_is_rejected_before_sonar_scan(self):
        payload = {
            "number": 18,
            "pull_request": {
                "head": {"sha": SHA, "ref": "feature/change", "repo": {"full_name": "someone/fork"}},
                "base": {"ref": "main", "repo": {"full_name": "KlockRC/diva-homelab"}},
            },
        }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            with self.assertRaises(SonarCollectorError) as caught:
                build_scan_plan(
                    checkout_root=root,
                    checkout_sha=SHA,
                    event_name="pull_request_target",
                    event_payload=payload,
                    host_url=HOST,
                    project_key=PROJECT,
                    source_roots=["src"],
                    test_roots=["tests"],
                    expected_repository="KlockRC/diva-homelab",
                    expected_run_id="12345",
                )
        self.assertEqual(caught.exception.code, "sonar_fork_not_allowed")

    def test_push_uses_after_sha_and_configured_branch(self):
        pushed_sha = "3" * 40

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            plan = build_scan_plan(
                checkout_root=root,
                checkout_sha=pushed_sha,
                event_name="push",
                event_payload={"ref": "refs/heads/homolog", "after": pushed_sha},
                host_url=HOST,
                project_key=PROJECT,
                source_roots=["src"],
                test_roots=["tests"],
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
            )

        self.assertEqual(plan.identity.sha, pushed_sha)
        self.assertEqual(plan.identity.branch, "homolog")
        self.assertIsNone(plan.identity.pull_request)
        self.assertEqual(plan.properties["sonar.scm.revision"], pushed_sha)
        self.assertEqual(plan.properties["sonar.branch.name"], "homolog")

    def test_push_to_main_uses_default_branch_without_branch_selector(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            plan = build_scan_plan(
                checkout_root=root,
                checkout_sha=SHA,
                event_name="push",
                event_payload={"ref": "refs/heads/main", "after": SHA},
                host_url=HOST,
                project_key=PROJECT,
                source_roots=["src"],
                test_roots=["tests"],
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
            )

        self.assertEqual(plan.identity.branch, "main")
        self.assertNotIn("sonar.branch.name", plan.properties)

    def test_checkout_sha_mismatch_is_rejected_before_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            with self.assertRaises(SonarCollectorError) as caught:
                build_scan_plan(
                    checkout_root=root,
                    checkout_sha=SHA,
                    event_name="push",
                    event_payload={"ref": "refs/heads/main", "after": "2" * 40},
                    host_url=HOST,
                    project_key=PROJECT,
                    source_roots=["src"],
                    test_roots=["tests"],
                    expected_repository="KlockRC/diva-homelab",
                    expected_run_id="12345",
                )
        self.assertEqual(caught.exception.code, "sonar_source_sha_mismatch")

    def test_source_and_test_roots_must_exist_inside_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            for roots in ('["../outside"]', '["missing"]', '["/tmp"]', '["src,tests"]'):
                with self.subTest(roots=roots), self.assertRaises(SonarCollectorError):
                    validate_roots(root, roots, label="sources")

    def test_source_root_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            root.mkdir()
            (root / "src").mkdir()
            symlink = Mock()
            symlink.is_symlink.return_value = True
            with patch("ci.security.sonar.os.scandir", return_value=[symlink]):
                with self.assertRaises(SonarCollectorError) as caught:
                    validate_roots(root, ["src"], label="sources")
        self.assertEqual(caught.exception.code, "sonar_source_link_rejected")

    def test_source_and_test_roots_cannot_overlap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src" / "tests").mkdir(parents=True)
            with self.assertRaises(SonarCollectorError) as caught:
                build_scan_plan(
                    checkout_root=root,
                    checkout_sha=SHA,
                    event_name="push",
                    event_payload={"ref": "refs/heads/main", "after": SHA},
                    host_url=HOST,
                    project_key=PROJECT,
                    source_roots=["src"],
                    test_roots=["src/tests"],
                    expected_repository="KlockRC/diva-homelab",
                    expected_run_id="12345",
                )
        self.assertEqual(caught.exception.code, "sonar_roots_overlap")

    def test_invalid_coverage_warns_while_valid_reports_remain_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            coverage = root / "coverage"
            coverage.mkdir()
            (coverage / "manifest.json").write_text(
                '{"version":1,"source_sha":"' + SHA + '","reports":['
                '{"language":"python","path":"python/coverage.xml"},'
                '{"language":"typescript","path":"../outside.info"}]}',
                encoding="utf-8",
            )
            (coverage / "python").mkdir()
            (coverage / "python" / "coverage.xml").write_text("<coverage />", encoding="utf-8")
            plan = build_scan_plan(
                checkout_root=root,
                checkout_sha=SHA,
                event_name="push",
                event_payload={"ref": "refs/heads/main", "after": SHA},
                host_url=HOST,
                project_key=PROJECT,
                source_roots=["src"],
                test_roots=["tests"],
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
                coverage_directory=coverage,
                artifact_repository="KlockRC/diva-homelab",
                artifact_run_id="12345",
            )

        self.assertIn("sonar.python.coverage.reportPaths", plan.properties)
        self.assertNotIn("sonar.javascript.lcov.reportPaths", plan.properties)
        self.assertIn("report_2_invalid_or_unsafe", plan.coverage_warnings)

    def test_scanner_properties_are_written_safely_outside_source_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._source_tree(root)
            plan = build_scan_plan(
                checkout_root=root,
                checkout_sha=SHA,
                event_name="push",
                event_payload={"ref": "refs/heads/main", "after": SHA},
                host_url=HOST,
                project_key=PROJECT,
                source_roots=["src"],
                test_roots=["tests"],
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
            )
            target = root.parent / (root.name + "-scanner.properties")
            write_scan_properties(target, plan)
            self.addCleanup(target.unlink, missing_ok=True)

            written = target.read_text(encoding="utf-8")

        self.assertIn("sonar.scm.revision=" + SHA, written)
        self.assertNotIn("sonar.token", written)
        self.assertNotIn(TOKEN, written)

    def test_scan_planning_never_executes_consumer_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            root.mkdir()
            self._source_tree(root)
            marker = Path(directory) / "consumer-code-ran"
            (root / "src" / "untrusted.py").write_text(
                f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )

            build_scan_plan(
                checkout_root=root,
                checkout_sha=SHA,
                event_name="push",
                event_payload={"ref": "refs/heads/main", "after": SHA},
                host_url=HOST,
                project_key=PROJECT,
                source_roots=["src"],
                test_roots=["tests"],
                expected_repository="KlockRC/diva-homelab",
                expected_run_id="12345",
            )

            self.assertFalse(marker.exists())

    def test_missing_sonar_settings_are_not_configured_and_nonblocking(self):
        collection = not_configured_collection(SHA)
        decision = evaluate([collection.result], SHA, expected_tools=())

        self.assertFalse(collection.configured)
        self.assertFalse(collection.quality_gate_failed)
        self.assertEqual(collection.result.status, ResultStatus.NOT_APPLICABLE)
        self.assertEqual(decision.status, "passed")
        self.assertIn("Sonar: not configured", _summary(collection))

    def test_polls_ce_and_sanitizes_mqr_findings_for_pull_request(self):
        calls = []
        task_responses = iter(
            [
                {"task": {"status": "IN_PROGRESS"}},
                {"task": {"status": "SUCCESS", "analysisId": "analysis-123"}},
            ]
        )

        def request_json(base_url, token, endpoint, parameters, **kwargs):
            calls.append((base_url, token, endpoint, parameters))
            if endpoint == "/api/ce/task":
                return next(task_responses)
            if endpoint == "/api/qualitygates/project_status":
                return {"projectStatus": {"status": "ERROR", "conditions": [{"message": "private gate details"}]}}
            if endpoint == "/api/issues/search":
                return {
                    "paging": {"total": 3},
                    "issues": [
                        {
                            "rule": "python:S2068",
                            "component": f"{PROJECT}:ci/security/example.py",
                            "textRange": {"startLine": 17, "endLine": 17},
                            "impacts": [
                                {"softwareQuality": "SECURITY", "severity": "HIGH"},
                                {"softwareQuality": "MAINTAINABILITY", "severity": "LOW"},
                            ],
                            "message": "synthetic private source snippet",
                        },
                        {
                            "rule": "python:S9999",
                            "component": f"{PROJECT}:ci/security/other.py",
                            "line": 21,
                            "impacts": [{"softwareQuality": "SECURITY", "severity": "BLOCKER"}],
                            "message": "synthetic matched value",
                        },
                        {
                            "rule": "python:S1000",
                            "component": f"{PROJECT}:ci/security/low.py",
                            "line": 3,
                            "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": "LOW"}],
                            "message": "must not escape into report",
                        },
                    ],
                }
            raise AssertionError(endpoint)

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            write_task_file(task_file)
            sleeps = []
            clock_values = iter([0.0, 0.1, 0.2])
            result = collect(
                HOST,
                TOKEN,
                SHA,
                PROJECT,
                task_file,
                pull_request="17",
                timeout_seconds=10,
                poll_interval_seconds=0.25,
                request_json=request_json,
                clock=lambda: next(clock_values, 0.3),
                sleep=sleeps.append,
            )

        self.assertEqual(result.result.status, ResultStatus.COMPLETED)
        self.assertEqual([finding.severity for finding in result.result.findings], [Severity.HIGH, Severity.CRITICAL, Severity.LOW])
        self.assertEqual(result.quality_gate_status, "ERROR")
        self.assertTrue(result.quality_gate_failed)
        self.assertEqual(sleeps, [0.25])
        issue_call = next(call for call in calls if call[2] == "/api/issues/search")
        self.assertEqual(issue_call[3]["pullRequest"], "17")
        self.assertEqual(issue_call[3]["issueStatuses"], "OPEN,CONFIRMED")
        self.assertNotIn("resolved", issue_call[3])
        self.assertNotIn("branch", issue_call[3])

        serialized = result.result.to_json()
        self.assertNotIn("synthetic", serialized)
        self.assertNotIn("private gate details", serialized)
        self.assertNotIn("message", serialized)
        self.assertNotIn(TOKEN, serialized)

        decision = evaluate([result.result], SHA, expected_tools=(), quality_gate_passed=False)
        self.assertEqual(decision.status, "blocked")
        self.assertEqual(len(decision.blocking_findings), 2)
        self.assertIn("sonar_quality_gate_failed", decision.warnings)

    def test_standard_severity_scan_error_is_warning_only(self):
        def request_json(base_url, token, endpoint, parameters, **kwargs):
            if endpoint == "/api/ce/task":
                return {"task": {"status": "FAILED", "errorMessage": "private server detail"}}
            raise AssertionError(endpoint)

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            write_task_file(task_file)
            with self.assertRaises(SonarCollectorError) as caught:
                collect(
                    HOST,
                    TOKEN,
                    SHA,
                    PROJECT,
                    task_file,
                    branch="development",
                    request_json=request_json,
                    clock=lambda: 0.0,
                    sleep=lambda _: None,
                )

        self.assertEqual(caught.exception.code, "sonar_ce_task_failed")
        self.assertNotIn("private server detail", str(caught.exception))
        self.assertNotIn(TOKEN, str(caught.exception))
        decision = evaluate([error_collection(SHA, caught.exception.code).result], SHA, expected_tools=())
        self.assertEqual(decision.status, "passed")
        self.assertIn("sonar:sonar_ce_task_failed", decision.warnings)

    def test_unknown_quality_gate_is_reported_as_warning_not_blocker(self):
        result = error_collection(SHA, "sonar_api_unavailable")

        self.assertEqual(result.quality_gate_status, "UNKNOWN")
        self.assertTrue(result.quality_gate_failed)
        decision = evaluate(
            [result.result],
            SHA,
            expected_tools=(),
            quality_gate_passed=not result.quality_gate_failed,
        )
        self.assertEqual(decision.status, "passed")
        self.assertIn("sonar_quality_gate_failed", decision.warnings)

    def test_validated_coverage_warnings_are_partial_and_nonblocking(self):
        def request_json(base_url, token, endpoint, parameters, **kwargs):
            if endpoint == "/api/ce/task":
                return {"task": {"status": "SUCCESS", "analysisId": "analysis-123"}}
            if endpoint == "/api/qualitygates/project_status":
                return {"projectStatus": {"status": "OK"}}
            if endpoint == "/api/issues/search":
                return {"paging": {"total": 0}, "issues": []}
            raise AssertionError(endpoint)

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            write_task_file(task_file)
            result = collect(
                HOST,
                TOKEN,
                SHA,
                PROJECT,
                task_file,
                branch="main",
                coverage_warnings=("coverage_artifact_missing",),
                request_json=request_json,
                clock=lambda: 0.0,
                sleep=lambda _: None,
            )

        self.assertEqual(result.result.status, ResultStatus.PARTIAL)
        self.assertEqual(result.result.partial_coverage, ("coverage_artifact_missing",))

    def test_foreign_ce_task_url_is_rejected_before_api_request(self):
        called = []

        def request_json(*args, **kwargs):
            called.append(True)
            raise AssertionError("must not send the token to a task URL from another host")

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            task_file.write_text(
                "serverUrl=https://sonar.example.ts.net:9443\n"
                f"projectKey={PROJECT}\n"
                "ceTaskUrl=https://evil.example/api/ce/task?id=task-123\n",
                encoding="utf-8",
            )
            with self.assertRaises(SonarCollectorError) as caught:
                collect(HOST, TOKEN, SHA, PROJECT, task_file, branch="main", request_json=request_json)

        self.assertEqual(caught.exception.code, "sonar_task_url_invalid")
        self.assertEqual(called, [])

    def test_old_issue_api_filter_falls_back_without_logging_response_body(self):
        calls = []

        def request_json(base_url, token, endpoint, parameters, **kwargs):
            calls.append(dict(parameters))
            if endpoint == "/api/ce/task":
                return {"task": {"status": "SUCCESS", "analysisId": "analysis-123"}}
            if endpoint == "/api/qualitygates/project_status":
                return {"projectStatus": {"status": "OK"}}
            if endpoint == "/api/issues/search" and "issueStatuses" in parameters:
                raise SonarCollectorError("sonar_api_bad_request")
            if endpoint == "/api/issues/search":
                return {"paging": {"total": 0}, "issues": []}
            raise AssertionError(endpoint)

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            write_task_file(task_file)
            result = collect(
                HOST,
                TOKEN,
                SHA,
                PROJECT,
                task_file,
                branch="development",
                request_json=request_json,
                clock=lambda: 0.0,
                sleep=lambda _: None,
            )

        issue_calls = [call for call in calls if "componentKeys" in call]
        self.assertEqual(issue_calls[0]["issueStatuses"], "OPEN,CONFIRMED")
        self.assertEqual(issue_calls[1]["resolved"], "false")
        self.assertEqual(result.result.status, ResultStatus.COMPLETED)

    def test_public_https_endpoint_is_rejected(self):
        with self.assertRaises(SonarCollectorError) as caught:
            collect(
                "https://sonar.example.com",
                TOKEN,
                SHA,
                PROJECT,
                Path("missing-report-task.txt"),
                branch="main",
            )

        self.assertEqual(caught.exception.code, "sonar_host_not_tailscale_https")

    def test_github_summary_escapes_issue_path_markup(self):
        sanitized = SonarCollection(
            result=ScannerResult(
                tool="sonar",
                sha=SHA,
                status=ResultStatus.COMPLETED,
                findings=(Finding("python:S2068", Severity.HIGH, "Sonar issue", path="<script>|[x]`&.py", line=1),),
            ),
            quality_gate_status="OK",
        )

        summary = _summary(sanitized)

        self.assertNotIn("<script>", summary)
        self.assertNotIn("|[x]`&.py", summary)
        self.assertIn("&lt;script&gt;&#124;&#91;x&#93;&#96;&amp;.py", summary)

    def test_invalid_response_preserves_only_safe_error_code(self):
        def request_json(base_url, token, endpoint, parameters, **kwargs):
            if endpoint == "/api/ce/task":
                return {"task": {"status": "SUCCESS", "analysisId": "analysis-123"}}
            if endpoint == "/api/qualitygates/project_status":
                return {"projectStatus": {"status": "OK"}}
            if endpoint == "/api/issues/search":
                return {"paging": {"total": 1}, "issues": [{"rule": "x", "message": "secret text"}]}
            raise AssertionError(endpoint)

        with tempfile.TemporaryDirectory() as directory:
            task_file = Path(directory) / "report-task.txt"
            write_task_file(task_file)
            result = collect(
                HOST,
                TOKEN,
                SHA,
                PROJECT,
                task_file,
                branch="main",
                request_json=request_json,
                clock=lambda: 0.0,
                sleep=lambda _: None,
            )

        self.assertEqual(result.result.status, ResultStatus.PARTIAL)
        self.assertEqual(result.result.partial_coverage, ("sonar_issue_unrecognized",))
        self.assertEqual(result.result.findings, ())
        self.assertNotIn("secret text", result.result.to_json())


if __name__ == "__main__":
    unittest.main()

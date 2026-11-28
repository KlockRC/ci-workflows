import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from ci.security.result import ResultStatus, Severity
from ci.security.trivy import (
    TOOL_VERSION,
    build_fs_command,
    build_image_command,
    classify_image_target,
    parse_output,
    run_filesystem_scan,
    scan_image_digest,
)


SHA = "c" * 40
DIGEST_REF = "ghcr.io/diva/app@sha256:" + "d" * 64


class TrivyAdapterTests(unittest.TestCase):
    def test_manifest_vulnerability_is_normalized_without_raw_details(self):
        output = {
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-1234",
                            "PkgName": "some-package",
                            "InstalledVersion": "1.2.3",
                            "Severity": "HIGH",
                            "Description": "synthetic-secret-value",
                        }
                    ],
                }
            ]
        }

        result = parse_output(json.dumps(output), SHA, 0)

        self.assertEqual(result.status, ResultStatus.COMPLETED)
        self.assertEqual(result.findings[0].severity, Severity.HIGH)
        self.assertEqual(result.findings[0].path, "package-lock.json")
        self.assertNotIn("synthetic-secret-value", result.to_json())

    def test_image_scan_uses_the_revision_digest(self):
        command = build_image_command(DIGEST_REF)

        self.assertEqual(command[-1], DIGEST_REF)
        self.assertIn("--scanners", command)
        self.assertEqual(TOOL_VERSION, "0.76.2")

    def test_image_is_not_applicable_when_repository_has_no_build(self):
        result = classify_image_target(SHA, build_expected=False)

        self.assertEqual(result.status, ResultStatus.NOT_APPLICABLE)
        self.assertEqual(result.not_applicable_target, "repository container image build")

    def test_expected_image_build_failure_is_an_error(self):
        result = classify_image_target(SHA, build_expected=True, build_succeeded=False)

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error_code, "image_build_failed")

    def test_image_reference_without_immutable_digest_is_rejected(self):
        runner = Mock()

        result = scan_image_digest("ghcr.io/diva/app:latest", SHA, runner=runner)

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error_code, "invalid_image_digest")
        runner.assert_not_called()

    def test_filesystem_scan_includes_dependency_iac_and_secret_scanners(self):
        command = build_fs_command(Path("source"))

        self.assertIn("vuln,misconfig,secret", command)
        self.assertIn("--format", command)
        self.assertIn("json", command)
        self.assertIn("--ignorefile=", command)
        self.assertIn("--secret-config=", command)

    def test_filesystem_scan_normalizes_misconfigurations_and_secrets(self):
        marker = "synthetic-secret-value"
        output = {
            "Results": [
                {
                    "Target": "infra/main.tf",
                    "Misconfigurations": [{"ID": "AVD-TEST-001", "Severity": "HIGH", "Message": marker}],
                    "Secrets": [{"RuleID": "generic-secret", "Severity": "CRITICAL", "StartLine": 8, "Match": marker}],
                }
            ]
        }
        runner = Mock(return_value=SimpleNamespace(stdout=json.dumps(output), returncode=0))

        result = run_filesystem_scan(Path("checkout"), SHA, runner=runner)

        self.assertEqual(result.status, ResultStatus.COMPLETED)
        self.assertEqual([finding.severity for finding in result.findings], [Severity.HIGH, Severity.CRITICAL])
        self.assertNotIn(marker, result.to_json())
        self.assertIn("vuln,misconfig,secret", runner.call_args.args[0])

    def test_invalid_output_is_error_without_echoing_payload(self):
        result = parse_output("synthetic-secret-value", SHA, 0)

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error_code, "invalid_output")
        self.assertNotIn("synthetic-secret-value", result.to_json())

    def test_partial_target_error_keeps_confirmed_findings(self):
        output = {
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Error": "synthetic-secret-value",
                    "Vulnerabilities": [{"VulnerabilityID": "CVE-2026-1234", "Severity": "HIGH"}],
                }
            ]
        }

        result = parse_output(json.dumps(output), SHA, 0)

        self.assertEqual(result.status, ResultStatus.PARTIAL)
        self.assertEqual(result.findings[0].severity, Severity.HIGH)
        self.assertEqual(result.partial_coverage, ("target_scan_error_1",))
        self.assertNotIn("synthetic-secret-value", result.to_json())

    def test_filesystem_timeout_and_unavailable_cli_are_sanitized(self):
        cases = (
            (subprocess.TimeoutExpired(cmd="trivy", timeout=1, output="synthetic-secret-value"), "scanner_timeout"),
            (OSError("synthetic-secret-value"), "scanner_unavailable"),
        )
        for error, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                result = run_filesystem_scan(Path("checkout"), SHA, runner=Mock(side_effect=error))

                self.assertEqual(result.status, ResultStatus.ERROR)
                self.assertEqual(result.error_code, expected_code)
                self.assertNotIn("synthetic-secret-value", result.to_json())

    def test_image_scan_parses_findings_from_the_required_digest(self):
        output = {"Results": [{"Target": "ghcr.io/diva/app", "Vulnerabilities": [{"VulnerabilityID": "CVE-2026-1234", "Severity": "CRITICAL"}]}]}
        runner = Mock(return_value=SimpleNamespace(stdout=json.dumps(output), returncode=0))

        result = scan_image_digest(DIGEST_REF, SHA, runner=runner)

        self.assertEqual(result.status, ResultStatus.COMPLETED)
        self.assertEqual(result.tool, "trivy-image")
        self.assertEqual(result.findings[0].severity, Severity.CRITICAL)
        self.assertEqual(runner.call_args.args[0][-1], DIGEST_REF)

    def test_image_scan_timeout_and_unavailable_cli_are_sanitized(self):
        cases = (
            (subprocess.TimeoutExpired(cmd="trivy", timeout=1, output="synthetic-secret-value"), "scanner_timeout"),
            (OSError("synthetic-secret-value"), "scanner_unavailable"),
        )
        for error, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                result = scan_image_digest(DIGEST_REF, SHA, runner=Mock(side_effect=error))

                self.assertEqual(result.status, ResultStatus.ERROR)
                self.assertEqual(result.error_code, expected_code)
                self.assertNotIn("synthetic-secret-value", result.to_json())

    def test_successful_image_build_still_requires_immutable_digest(self):
        result = classify_image_target(SHA, build_expected=True, build_succeeded=True)

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error_code, "image_digest_required")


if __name__ == "__main__":
    unittest.main()

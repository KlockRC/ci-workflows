from pathlib import Path
import re
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "tests.yml"
SECURITY_WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "security.yml"


def _top_level_block(lines: list[str], name: str) -> list[str]:
    marker = f"{name}:"
    start = next((index for index, line in enumerate(lines) if line == marker), None)
    if start is None:
        return []
    end = next(
        (index for index in range(start + 1, len(lines)) if lines[index] and not lines[index][0].isspace()),
        len(lines),
    )
    block = lines[start + 1 : end]
    while block and not block[-1]:
        block.pop()
    return block


def _job_block(lines: list[str], name: str) -> str:
    marker = f"  {name}:"
    start = next((index for index, line in enumerate(lines) if line == marker), None)
    if start is None:
        return ""
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index].startswith("  ") and not lines[index].startswith("    ")
        ),
        len(lines),
    )
    return "\n".join(lines[start:end])


def _step_block(job: str, name: str) -> str:
    marker = f"      - name: {name}"
    lines = job.splitlines()
    start = next((index for index, line in enumerate(lines) if line == marker), None)
    if start is None:
        return ""
    end = next(
        (index for index in range(start + 1, len(lines)) if lines[index].startswith("      - name:")),
        len(lines),
    )
    return "\n".join(lines[start:end])


class WorkflowContractTests(unittest.TestCase):
    def test_central_self_test_workflow_is_read_only_and_runs_on_main(self):
        content = WORKFLOW.read_text(encoding="utf-8")
        lines = content.splitlines()

        triggers = _top_level_block(lines, "on")
        self.assertIn("  pull_request:", triggers)
        self.assertIn("  push:", triggers)
        self.assertEqual(
            triggers,
            [
                "  pull_request:",
                "    branches:",
                "      - main",
                "  push:",
                "    branches:",
                "      - main",
            ],
        )

        permissions = _top_level_block(lines, "permissions")
        self.assertEqual(permissions, ["  contents: read"])
        self.assertEqual(sum(line.strip() == "permissions:" for line in lines), 1)
        self.assertNotRegex(content, r"(?im)^\s*(?:id-token|actions|contents|packages):\s*write\s*$")
        self.assertNotRegex(content, r"(?i)secrets\.|SONAR_TOKEN|tailscale")

        self.assertIn("run: python -B -m unittest discover -s tests/security -p 'test_*.py' -v", content)
        pinned_actions = re.findall(r"(?m)^\s*uses:\s+actions/[^@\s]+@([0-9a-f]{40})\s*$", content)
        self.assertEqual(len(pinned_actions), 2)

    def test_shared_security_workflow_contract_and_privilege_boundaries(self):
        content = SECURITY_WORKFLOW.read_text(encoding="utf-8")
        lines = content.splitlines()
        triggers = _top_level_block(lines, "on")
        self.assertIn("  workflow_call:", triggers)

        call = "\n".join(triggers)
        for expected in (
            "      sonar-project-key:",
            "      source-roots:",
            "      test-roots:",
            "      coverage-artifact-id:",
            "      trivy-image-digest:",
            "      tailscale-client-id:",
            "      tailscale-audience:",
            "      tailscale-tag:",
            "      SONAR_TOKEN:",
            "      SONAR_HOST_URL:",
            "      decision:",
            "      source_sha:",
            "      blocking_count:",
        ):
            self.assertIn(expected, call)

        self.assertIn("permissions: {}", content)
        self.assertEqual(content.count("id-token: write"), 1)
        self.assertIn("group: shared-security-${{ github.repository }}-${{ github.event.pull_request.number || github.ref }}", content)
        self.assertIn("cancel-in-progress: true", content)

        free_scans = _job_block(lines, "free_scans")
        self.assertTrue(free_scans)
        self.assertIn("Run Semgrep CE", free_scans)
        self.assertIn("Run Trivy filesystem scanners", free_scans)
        self.assertIn("Run Gitleaks on the PR commit range", free_scans)
        self.assertNotRegex(free_scans, r"(?i)secrets\.|id-token:|TAILSCALE_")
        self.assertIn("permissions:\n      contents: read", free_scans)

        sonar_config = _job_block(lines, "sonar_config")
        self.assertIn("head.repo.full_name == github.repository", sonar_config)
        self.assertIn("permissions: {}", sonar_config)
        self.assertNotIn("id-token: write", sonar_config)

        sonar = _job_block(lines, "sonar")
        self.assertIn("needs: sonar_config", sonar)
        self.assertIn("needs.sonar_config.outputs.configured == 'true'", sonar)
        self.assertIn("id-token: write", sonar)
        self.assertIn("SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}", sonar)
        self.assertIn("SONAR_HOST_URL: ${{ secrets.SONAR_HOST_URL }}", sonar)
        self.assertIn("oauth-client-id: ${{ inputs['tailscale-client-id'] }}", sonar)
        self.assertIn(
            'run: python -m ci.security.sonar --prepare-scan --github-output "$GITHUB_OUTPUT"',
            sonar,
        )

        policy_checkouts = re.findall(
            r"repository: \$\{\{ job\.workflow_repository \}\}\s+ref: \$\{\{ job\.workflow_sha \}\}",
            content,
        )
        self.assertEqual(len(policy_checkouts), 3)
        self.assertIn("refs/pull/${{ github.event.pull_request.number }}/head", free_scans)
        self.assertIn("EXPECTED_HEAD_SHA: ${{ github.event.pull_request.head.sha }}", free_scans)
        self.assertIn('if [ "$actual_head" != "$EXPECTED_HEAD_SHA" ]; then', free_scans)

        gate = _job_block(lines, "gate")
        self.assertIn("needs: [free_scans, sonar_config, sonar]", gate)
        self.assertIn("if: always()", gate)
        self.assertIn("--expected-tool sonar", gate)
        self.assertIn("exit \"$gate_status\"", gate)
        final_gate = _step_block(gate, "Publish final High/Critical gate decision")
        self.assertTrue(final_gate)
        self.assertNotIn("continue-on-error:", final_gate)
        for expected in (
            "value: ${{ jobs.gate.outputs.decision }}",
            "value: ${{ jobs.gate.outputs.source_sha }}",
            "value: ${{ jobs.gate.outputs.blocking_count }}",
        ):
            self.assertIn(expected, call)


if __name__ == "__main__":
    unittest.main()

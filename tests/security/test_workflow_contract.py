from pathlib import Path
import re
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "tests.yml"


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


if __name__ == "__main__":
    unittest.main()

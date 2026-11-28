# Shared GitHub security workflows

This public repository contains reusable GitHub Actions workflows, scanner
rules, and result adapters. It contains no consumer secrets or application
configuration.

## What the workflow does

The central workflow runs only when a consumer calls
`.github/workflows/security.yml` through `workflow_call`. It does not start
scans from pushes or pull requests in this repository.

For pull requests, it runs Semgrep CE, Trivy, and Gitleaks. It runs Sonar when
the consumer supplies a project key, the Sonar endpoint and token, and a
Tailscale identity. Only confirmed High or Critical findings fail the gate.
Scanner errors, missing coverage, Sonar API failures, and report upload
failures appear as warnings and do not block by themselves.

Fork pull requests still receive the free scans. The caller must keep the
coverage job free of secrets and skip test execution for fork code. The central
workflow skips Sonar for forks; the Sonar job is the only job that receives
the Sonar credentials and requests an OIDC token.

## Enroll a repository

Add a caller workflow and the required repository settings to the consumer.
Keep scanner scripts and policy in this repository; do not copy them into the
consumer.

The default branch filters are `development`, `homolog`, and `main` for both
pull requests and pushes. Change the caller's two branch filters to use a
different set. The central workflow reads the event SHA: the pull request
head for a pull request and the pushed commit for a branch scan.

The caller needs a coverage producer in the same workflow run. It uploads a
`manifest.json` and the report files, then passes the upload step's
`artifact-id` to the shared workflow. The report must describe the same source
SHA that the caller asks the central workflow to analyze.

Use this skeleton as a starting point. Replace the owner, branch policy,
source roots, test roots, and full commit SHA with values for the consumer.
Keep credentials out of the coverage job.

```yaml
name: Shared security

on:
  pull_request_target:
    types: [opened, reopened, synchronize]
    branches: [development, homolog, main]
  push:
    branches: [development, homolog, main]

permissions: {}

jobs:
  coverage:
    if: ${{ github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.full_name == github.repository }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
    outputs:
      artifact_id: ${{ steps.upload.outputs.artifact-id }}
    steps:
      - name: Check out the analyzed revision without credentials
        uses: actions/checkout@<PINNED_40_CHARACTER_ACTION_SHA>
        with:
          repository: ${{ github.repository }}
          ref: ${{ github.event_name == 'pull_request_target' && format('refs/pull/{0}/head', github.event.pull_request.number) || github.sha }}
          path: source
          persist-credentials: false
          submodules: false
          lfs: false
          allow-unsafe-pr-checkout: true
      - name: Generate consumer reports and manifest
        working-directory: source
        run: |
          # Replace with commands that write coverage/manifest.json and reports.
          ./scripts/generate-coverage
      - name: Upload this run's reports
        id: upload
        uses: actions/upload-artifact@<PINNED_40_CHARACTER_ACTION_SHA>
        with:
          name: coverage-${{ github.run_id }}-${{ github.run_attempt }}
          path: coverage/

  security:
    needs: coverage
    if: ${{ !cancelled() }}
    permissions:
      actions: read
      contents: read
      id-token: write
    uses: <OWNER>/ci-workflows/.github/workflows/security.yml@<FULL_40_CHARACTER_COMMIT_SHA>
    with:
      sonar-project-key: ${{ vars.SONAR_PROJECT_KEY }}
      source-roots: '["src"]'
      test-roots: '["tests"]'
      coverage-artifact-id: ${{ needs.coverage.outputs.artifact_id }}
      tailscale-client-id: ${{ (github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.full_name == github.repository) && vars.TS_OAUTH_CLIENT_ID || '' }}
      tailscale-audience: ${{ (github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.full_name == github.repository) && vars.TS_AUDIENCE || '' }}
      tailscale-tag: tag:sonar-ci
    secrets:
      SONAR_TOKEN: ${{ (github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.full_name == github.repository) && secrets.SONAR_TOKEN || '' }}
      SONAR_HOST_URL: ${{ (github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.full_name == github.repository) && secrets.SONAR_HOST_URL || '' }}
```

The local coverage job runs only for same-repository pull requests and pushes.
The shared workflow receives blank Sonar and Tailscale settings for a fork.
Its free scanners use the pull request code as data.

### Inputs and settings

| Input or setting | Use |
| --- | --- |
| `sonar-project-key` | Selects the consumer's Sonar project. Leave it empty to skip Sonar. |
| `source-roots` | JSON list of source directories relative to the checkout. Defaults to `ci`. |
| `test-roots` | JSON list of test directories relative to the checkout. Defaults to `tests`. |
| `coverage-artifact-id` | Optional artifact ID uploaded during the current workflow run. |
| `trivy-image-digest` | Optional immutable `image@sha256:digest` reference for image scanning. |
| `tailscale-client-id` | Consumer Tailscale OAuth client ID, normally from a repository variable. |
| `tailscale-audience` | Consumer OIDC audience, normally from a repository variable. |
| `tailscale-tag` | Tailscale tag for the consumer's Sonar endpoint; defaults to `tag:sonar-ci`. |

Set `SONAR_TOKEN` and `SONAR_HOST_URL` as repository secrets. Use a Sonar token
restricted to the consumer's project. The Sonar URL must be an HTTPS Tailscale
MagicDNS hostname ending in `.ts.net`, reachable by the consumer's Tailscale
identity. Configure the Tailscale OAuth trust and network policy for that
consumer before enabling Sonar. Source and test roots must exist inside the
consumer checkout; the central workflow rejects symlinked or overlapping
roots.

The central workflow returns `decision`, `source_sha`, and `blocking_count`.
Use a local check job to compare `source_sha` with the expected event SHA and
to publish the decision to branch protection. Require the exact final check
name `security-gate` after the consumer has completed its acceptance run.

## Coverage reports

Each consumer generates its reports in its own CI. The reusable workflow
imports reports as data and does not run consumer tests. Put every report
inside the uploaded artifact and list its relative path in `manifest.json`.
Use manifest version `1` and the exact analyzed source SHA:

```json
{
  "version": 1,
  "source_sha": "0000000000000000000000000000000000000000",
  "reports": [
    {"language": "python", "path": "python/coverage.xml"}
  ]
}
```

The accepted language identifiers and report formats are:

| Language | Report format | Sonar property |
| --- | --- | --- |
| `python` | Cobertura XML | `sonar.python.coverage.reportPaths` |
| `java` | JaCoCo XML | `sonar.coverage.jacoco.xmlReportPaths` |
| `go` | `go test -coverprofile` profile | `sonar.go.coverage.reportPaths` |
| `scala` | Scoverage XML | `sonar.scala.coverage.reportPaths` |
| `javascript` | LCOV | `sonar.javascript.lcov.reportPaths` |
| `typescript` | LCOV | `sonar.javascript.lcov.reportPaths` |

For Java projects, `java_binaries` may list directories in the artifact that
contain compiled classes. The importer checks manifest paths, report formats,
artifact identity, workflow run ID, and source SHA before it configures Sonar.
Missing or invalid reports produce a coverage warning and do not fail the gate
by themselves.

Artifact retention follows the consumer repository's Actions settings. The
caller does not set `retention-days`, and the central repository does not store
consumer artifacts.

## Keep workflow references current

Pin the reusable workflow to a full 40-character commit SHA. Do not replace the
SHA with a branch or mutable tag. The consumer's `.github/dependabot.yml` can
track the `github-actions` ecosystem and propose reference updates on a
schedule. Review each proposed SHA update like any other code change.

## Preview, cutover, and rollback

During preview, run the shared check alongside the existing required check.
Keep the preview check temporary and compare its result with the existing
pipeline for the same source SHA. Do not require the preview check or remove
the existing workflows until the live acceptance matrix passes for an internal
pull request, a fork pull request, and pushes on every configured branch.

After acceptance, use the exact local check name `security-gate` in branch
protection, then remove only the superseded workflow triggers. Keep the previous
caller SHA and original workflow files in version control.

To roll back, restore the previous full SHA in the caller and revert the
workflow deletion or rename in the same change. Keep the prior required check
until the rollback run passes. Do not put real domains, credentials, tokens, or
host values in this public repository or in its examples.

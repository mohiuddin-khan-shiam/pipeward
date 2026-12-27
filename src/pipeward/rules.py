"""Rule registry containing definitions for PW001 through PW015."""

from __future__ import annotations

from pipeward.models import RuleDefinition, Severity

RULES: dict[str, RuleDefinition] = {
    "PW001": RuleDefinition(
        rule_id="PW001",
        title="Script injection via untrusted expression",
        default_severity=Severity.ERROR,
        category="security",
        description=(
            "Untrusted ${{ github.event.* }} or ${{ github.head_ref }} context data is "
            "interpolated directly inside a `run:` shell command, enabling arbitrary command "
            "injection."
        ),
        remediation=(
            "Pass untrusted expressions through an intermediate `env:` variable and reference "
            'the quoted shell variable (e.g., "$TITLE") instead of direct `${{ ... }}` '
            "interpolation."
        ),
        cwe="CWE-78",
        doc_url="https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections",
    ),
    "PW002": RuleDefinition(
        rule_id="PW002",
        title="Dangerous pull_request_target checkout of PR head",
        default_severity=Severity.CRITICAL,
        category="security",
        description=(
            "Workflow uses the privileged `pull_request_target` trigger and checks out an "
            "untrusted pull request head ref/SHA, allowing forked PR code to run with write "
            "tokens and repository secrets (pwn request)."
        ),
        remediation=(
            "Use `pull_request` for untrusted code, or never execute code checked out from "
            "`github.event.pull_request.head.*` inside a `pull_request_target` workflow."
        ),
        cwe="CWE-94",
        doc_url="https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
    ),
    "PW003": RuleDefinition(
        rule_id="PW003",
        title="Unpinned third-party action",
        default_severity=Severity.WARNING,
        category="supply-chain",
        description=(
            "Action reference uses a mutable branch or tag instead of an immutable 40-character "
            "Git commit SHA."
        ),
        remediation=(
            "Pin the action to a full 40-character commit SHA with a trailing version comment, "
            "e.g., `owner/action@<40-char-sha> # vX.Y.Z`."
        ),
        cwe="CWE-829",
        doc_url="https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",
    ),
    "PW004": RuleDefinition(
        rule_id="PW004",
        title="Deprecated action version or Node.js runtime",
        default_severity=Severity.WARNING,
        category="deprecation",
        description=(
            "Action references a deprecated major version running on EOL Node.js 16 or "
            "deprecated Node.js 20 runtimes."
        ),
        remediation=(
            "Upgrade to a supported major version running on a current Node.js runtime "
            "(Node.js 24+) and pin its commit SHA."
        ),
        doc_url="https://github.blog/changelog/",
    ),
    "PW005": RuleDefinition(
        rule_id="PW005",
        title="Missing explicit permissions block",
        default_severity=Severity.WARNING,
        category="permissions",
        description=(
            "Neither the workflow nor the job declares an explicit `permissions:` block, so "
            "GITHUB_TOKEN inherits the repository default scope (potentially read/write)."
        ),
        remediation=(
            "Add a top-level least-privilege block such as `permissions: { contents: read }` "
            "(or `permissions: {}` when no token access is required) and elevate only per job."
        ),
        cwe="CWE-276",
        doc_url="https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token",
    ),
    "PW006": RuleDefinition(
        rule_id="PW006",
        title="Overly broad token permissions",
        default_severity=Severity.ERROR,
        category="permissions",
        description=(
            "Workflow or job grants `write-all` or excessive write scopes (such as "
            "`contents: write`) on read-only or untrusted triggers."
        ),
        remediation=(
            "Replace `write-all` with explicit minimal scopes (e.g., `contents: read`) and "
            "restrict write permissions to trusted jobs and triggers."
        ),
        cwe="CWE-250",
    ),
    "PW007": RuleDefinition(
        rule_id="PW007",
        title="Missing job timeout-minutes",
        default_severity=Severity.WARNING,
        category="cost-hygiene",
        description=(
            "Job omits `timeout-minutes:`, falling back to GitHub Actions' 360-minute (6-hour) "
            "default and risking runaway runner billing on hung steps."
        ),
        remediation="Set an explicit `timeout-minutes:` (e.g., 10-30 minutes) on every job.",
    ),
    "PW008": RuleDefinition(
        rule_id="PW008",
        title="Missing concurrency cancellation group",
        default_severity=Severity.INFO,
        category="cost-hygiene",
        description=(
            "Workflow triggered by `push` or `pull_request` omits a `concurrency:` block with "
            "`cancel-in-progress: true`, wasting runner minutes on superseded runs."
        ),
        remediation=(
            "Add `concurrency:` with `group: ${{ github.workflow }}-${{ github.ref }}` and "
            "`cancel-in-progress: true` for branch/PR workflows."
        ),
    ),
    "PW009": RuleDefinition(
        rule_id="PW009",
        title="Deprecated workflow command in run step",
        default_severity=Severity.ERROR,
        category="deprecation",
        description=(
            "Shell step invokes a deprecated or disabled GitHub Actions workflow command "
            "(`::set-output`, `::save-state`, `::set-env`, or `::add-path`)."
        ),
        remediation=(
            'Write to environment files instead: `>> "$GITHUB_OUTPUT"`, `>> "$GITHUB_STATE"`, '
            '`>> "$GITHUB_ENV"`, or `>> "$GITHUB_PATH"`.'
        ),
        cwe="CWE-74",
    ),
    "PW010": RuleDefinition(
        rule_id="PW010",
        title="Hardcoded credential or token pattern",
        default_severity=Severity.CRITICAL,
        category="secrets",
        description=(
            "Potential hardcoded API token, cloud key, private key, or bearer credential was "
            "detected in workflow `env:` or `run:` content."
        ),
        remediation=(
            "Revoke and rotate the exposed credential immediately. Store credentials in GitHub "
            "Secrets or use OIDC federation and reference `${{ secrets.NAME }}`."
        ),
        cwe="CWE-798",
    ),
    "PW011": RuleDefinition(
        rule_id="PW011",
        title="Checkout persists credentials on disk",
        default_severity=Severity.WARNING,
        category="security",
        description=(
            "`actions/checkout` omits `persist-credentials: false` on a read-only or pull-request "
            "workflow, leaving GITHUB_TOKEN accessible to subsequent steps."
        ),
        remediation=(
            "Set `with: { persist-credentials: false }` on `actions/checkout` whenever follow-up "
            "steps do not need to push back to Git."
        ),
        cwe="CWE-522",
    ),
    "PW012": RuleDefinition(
        rule_id="PW012",
        title="Self-hosted runner on untrusted PR trigger",
        default_severity=Severity.WARNING,
        category="security",
        description=(
            "Job uses `runs-on: self-hosted` on a workflow triggered by `pull_request` or "
            "`pull_request_target`, exposing persistent runner hosts to untrusted fork code."
        ),
        remediation=(
            "Use ephemeral GitHub-hosted runners for public/PR workflows, or gate self-hosted "
            "jobs behind trusted events and maintainer approval."
        ),
        cwe="CWE-265",
    ),
    "PW013": RuleDefinition(
        rule_id="PW013",
        title="Cron schedule syntax or congestion issue",
        default_severity=Severity.INFO,
        category="cost-hygiene",
        description=(
            "Scheduled `cron` expression is invalid (must contain 5 valid fields) or fires on "
            "round minute `0`, contributing to GitHub runner queue congestion."
        ),
        remediation=(
            "Use a valid 5-field POSIX cron expression and pick an off-peak minute "
            "(e.g., `'41 4 * * 1'`)."
        ),
    ),
    "PW014": RuleDefinition(
        rule_id="PW014",
        title="Inline suppression directive issue",
        default_severity=Severity.WARNING,
        category="config",
        description=(
            "An inline `# pipeward: ignore=...` comment is malformed, references an unknown rule "
            "ID, is unused/stale, or suppresses a `critical` finding."
        ),
        remediation=(
            "Fix or remove stale/malformed inline ignore comments. Avoid suppressing `critical` "
            "security findings inline; remediate the underlying issue instead."
        ),
    ),
    "PW015": RuleDefinition(
        rule_id="PW015",
        title="Unreferenced env key or duplicated step pattern",
        default_severity=Severity.INFO,
        category="maintainability",
        description=(
            "Top-level workflow `env:` key appears unreferenced within the workflow, or an "
            "identical step definition is duplicated across jobs."
        ),
        remediation=(
            "Remove dead `env:` keys or extract repeated step sequences into a composite action "
            "or reusable workflow."
        ),
    ),
}


def get_rule(rule_id: str) -> RuleDefinition | None:
    """Look up a rule definition by case-insensitive ID."""
    return RULES.get(rule_id.upper())


def all_rules() -> list[RuleDefinition]:
    """Return all rule definitions ordered by rule ID."""
    return [RULES[key] for key in sorted(RULES)]

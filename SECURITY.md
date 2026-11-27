# Security Policy

Repo Guard exists to prevent secrets, credentials, and private infrastructure metadata from entering Git history. Security bugs in the scanner, policy engine, or Git hook wrappers are treated with high priority.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` / `main` | Yes |
| `< 0.1.0` | No |

## What Counts as a Security Issue

Please report issues privately when they involve any of the following:

- **Detection bypasses**: False negatives that allow hard-ceiling leaks (`RG-FILE-001`, `RG-SEC-*`, `RG-PATH-001`, `RG-NET-001..003`, `RG-ID-001`) to pass `check-staged`, `check-commit-msg`, `check-push`, or `audit-repo --strict`.
- **Policy escalation**: Any defect allowing `.repo-guard.json` to weaken or disable hard-ceiling rules.
- **Execution or parsing flaws**: Argument or command injection in `git_ops.py`, path traversal, or regular-expression denial-of-service (ReDoS) on adversarial diffs.
- **Secret exposure**: Unredacted secrets emitted in terminal output or `--json` payloads, or overly permissive file modes on `private-patterns.json` (which must remain `0600`).

## Reporting a Vulnerability

Do **not** open a public issue or pull request containing bypass payloads, exploit steps, or real credentials.

- **Upstream repository (GitHub)**: Submit a confidential report via [GitHub Private Vulnerability Reporting](https://github.com/hugonis-lab/repo-guard/security/advisories/new).
- **Self-hosted Forgejo mirrors**: Report issues privately to your Forgejo repository maintainers rather than opening a public issue. Maintainers coordinate upstream patches before public disclosure.

Include the following details in your report:

1. The affected subcommand (`init-local`, `check-staged`, `check-commit-msg`, `check-push`, or `audit-repo`) and rule ID, if applicable.
2. Minimal, synthetic reproduction steps using placeholder values (`example.com`, RFC 5737 `192.0.2.x` addresses, or clearly fake tokens — never live secrets).
3. Observed vs. expected output and exit code, along with your Python and Git versions.

## Disclosure Process

- Maintainers aim to acknowledge private reports within 3 business days.
- Once reproduced, we develop a patch with regression unit tests and document the fix in [`CHANGELOG.md`](CHANGELOG.md).
- Please keep vulnerability details confidential until a fix is published or a coordinated disclosure date is agreed upon.

## Operational Hygiene Reminders

- Keep `private-patterns.json` strictly outside any Git repository with `0600` permissions (created automatically by `repo-guard init-local`).
- Do not bypass global Git hooks with `git commit --no-verify` or `git push --no-verify`.

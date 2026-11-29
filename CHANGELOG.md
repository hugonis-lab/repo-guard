# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial release of 12-Factor `repo-guard` deterministic scanner and global Git hooks (`pre-commit`, `commit-msg`, `pre-push`, `audit-repo`).
- `.env.example` template, GitHub Actions and Forgejo Actions CI workflows, and project metadata URLs.
- `RG-UI-001` deterministic zero-emoji gate for user-facing UI source files.
- `RG-DOC-001` strict audit gate requiring a non-empty root `CHANGELOG.md` in `audit-repo --strict` mode.
- Dedicated unit test suites for `git_ops.py`, `emoji.py`, `cli.py`, and scanner edge cases.
- Repository hygiene documentation: `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md`.
- Root repository agent contract (`AGENTS.md`) capturing invariants, Tier-0 status, verification commands, and strict `repo-guard` hygiene rules.

### Changed
- Rewrote `README.md` for human readability, quick-start output clarity, and writing-gate compliance.
- Added O(1) token prefiltering and eliminated regex backtracking in `scanner.py`.

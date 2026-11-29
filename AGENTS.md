# Repo Guard Agent Contract

Deterministic global Git hook suite (`pre-commit`, `commit-msg`, `pre-push`) and strict pre-publish repository auditor (`audit-repo --strict`) that blocks secrets, personal identities, private hostnames, tailnet domains, hardcoded user home paths, private LAN IPs, missing changelogs (`RG-DOC-001`), and UI emojis (`RG-UI-001`) from entering Git history.

Repo-local invariants that are not obvious from reading a single file. Update this file in the same commit whenever an invariant changes.

## 1. Zero Runtime Dependencies & Deterministic Linear-Time Scans

- Keep `dependencies = []` in [`pyproject.toml`](pyproject.toml). Every module under `repo_guard/`, `bin/repo-guard`, and `tests/` must run on Python `>= 3.10` standard library only with `from __future__ import annotations` and zero network calls.
- Keep regular expressions in `repo_guard/scanner.py` and `repo_guard/emoji.py` linear-time with no nested quantifiers or catastrophic backtracking.

**Why:** Repo Guard runs synchronously on every Git commit and push across every repository on a machine; slow, flaky, or third-party-dependent hooks break developer flow and invite hook bypasses.

## 2. Immutable Hard-Ceiling Invariants

Never allow repository-local `.repo-guard.json` configuration (`repo_guard/config.py`) to weaken, silence, or disable hard-ceiling rule categories (`secret`, `tailnet_fqdn`, `private_ip`, `home_path`, `personal_identity`). Preserve deterministic `RG-DOC-001` (non-empty root `CHANGELOG.md` in `--strict` audits) and `RG-UI-001` (zero emojis in user-facing UI source files).

**Why:** Hard ceilings guarantee that a misconfigured or untrusted repository config cannot silently disable credential or personal-data leak protection.

## 3. Private Patterns Outside Git & Synthetic Test Fixtures

- Keep machine-local personal identity and hostname patterns strictly outside Git in `$XDG_CONFIG_HOME/repo-guard/private-patterns.json` (`0600`, initialized via `repo-guard init-local`) or `REPO_GUARD_CONFIG`.
- All unit tests in `tests/` must isolate state in temporary directories and use only RFC 2606 / RFC 5737 synthetic values (`example.com`, `127.0.0.1`, `192.0.2.x`).

**Why:** Prevents the leak-prevention tool itself from ever containing or depending on real operator identities or network topology.

## 4. Tier-0 Autonomy & Verification Status

- **Tier-0 (safe, reversible local execution):** Unit tests and strict self-audits (`python3 bin/repo-guard audit-repo --strict .`) run completely offline with zero network calls or host Git-config mutations.
- **Externally gated:** Modifying host global Git hook configuration outside explicit setup and pushing to public GitHub remotes require explicit operator approval.

## 5. 12-Factor, Privacy & Zero-Emoji Hygiene

- Read config overrides strictly from environment variables documented in [`.env.example`](.env.example) (`REPO_GUARD_CONFIG`, `REPO_GUARD_BIN`).
- Never commit `.env` files, private pattern catalogs, personal names, hardcoded user home directory paths, private hostnames, tailnet domains, private LAN IPs, or live secrets.
- Keep CLI output, docs, and UI-facing fixtures free of Unicode emojis, and never bypass Git hooks with `--no-verify`.
- Record user-visible additions, rule changes, and fixes under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md), and follow [`CONTRIBUTING.md`](CONTRIBUTING.md).

**Why:** Enforces dogfooding of the exact 12-Factor and open-source hygiene standards `repo-guard` audits everywhere else.

## Verification

Run the full unit test suite and strict self-audit (matching `.forgejo/workflows/ci.yml`, `.github/workflows/ci.yml`, and `CONTRIBUTING.md`):

```bash
python3 -m unittest discover -s tests -v
python3 bin/repo-guard audit-repo --strict .
```

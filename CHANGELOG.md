# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added
- Behaviour rules mapped to the agent-worm kill chain: `hidden-unicode`, `instruction-override`, `permission-bypass`, `remote-instructions`, `pipe-to-shell`, `git-hook-persistence`, `persistence`, `auto-exec`, `self-replication`, `exfiltration`, `secret-access`, `concealment`, `encoded-blob`.
- De-obfuscation before matching: Unicode-tag decoding, zero-width/bidi stripping, NFKC, base64 decoding, phrases split across two lines. The report shows `revealed:` hidden text.
- Integrity lock (`--lock`, `.agent-guard.lock`): flags any new, modified or deleted agent config file, and refuses to lock files with high findings.
- Custom rules and file patterns via `.agent-guard.json` (add-only).
- `--json` and `--sarif` output; composite GitHub Action with optional SARIF file.
- Safe demo (`npm run demo`) and terminal demo image.
- Project hardening: SHA-pinned actions, CodeQL, OpenSSF Scorecard, Dependabot, release workflow, CODEOWNERS, issue/PR templates, contributing guide.
- Integrity lock ignores CRLF vs LF line endings (no false tamper alerts on Windows checkouts).

[Unreleased]: https://github.com/ma7bor/agent-guard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ma7bor/agent-guard/releases/tag/v0.1.0

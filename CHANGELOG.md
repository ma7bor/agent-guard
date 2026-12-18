# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Gatekeeper**: `agent-guard exec <agent>` scans the repo and home configs and refuses to start the agent on high findings. `--hook` mode for Claude Code's `UserPromptSubmit` hook (exit 2 blocks the prompt).
- **Home-folder scan** (`--home`, lockable): `~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`, `~/.cursor`, `~/.codeium`, `~/.continue`, `~/.config/opencode`.
- **Import following**: `@path` imports in agent markdown are scanned and pinned in the lock (max depth 5). Imports outside the root are flagged (`external-import`) but never read.
- **Multilingual rules** for override, concealment, self-replication and exfiltration: Arabic, French, Spanish, Portuguese, German, Russian, Chinese, Japanese.
- **More de-obfuscation**: hex, `%xx`, `\xNN`, `\uNNNN`, `&#NN;`, Arabic diacritics and tatweel. New `hidden-comment` rule for HTML/markdown comments.
- `permission-bypass` also catches Codex `sandbox_mode = "danger-full-access"`.

### Changed
- `exfiltration` now requires a sending action (pipe to curl, `curl -d/-F`, "send … to https://"). A secret mentioned next to a URL is `secret-access` (medium).
- File-kind aware: code in agent folders gets only execution rules; `~/.claude.json` gets only permission/execution rules; data files in agent folders are skipped.

### Fixed
- False positives found by scanning real-world configs (awesome-cursorrules, openai/codex, anthropics/claude-code, a real `~/.claude`): `"Bash": N` counters and hook matchers, joiner characters in code, defensive lines that quote attack phrases, "don't X without asking the user", "each test is a folder…". Each is now a regression test.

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

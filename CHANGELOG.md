# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added (languages + GIFs)
- Hebrew (with niqqud stripping), Korean (South and North Korean spellings/vocabulary, e.g. 리용자, 지령), Thai, Traditional Chinese, and more Russian phrasings: now 12 languages for override, concealment, self-replication and exfiltration.
- Six README GIFs recorded from real runs (`node demo/gifs.js`, maintainer tool: Playwright + ffmpeg).

### Fixed
- Rule patterns get the same NFKC normalization as scanned text (Thai ำ was split by NFKC and stopped matching).
- Report shows Hebrew, Korean, Thai and CJK text instead of "hidden chars".
- `auto-exec` no longer matches `base_url` / `endpointUrl` keys.

### Added (Hugging Face)
- Hugging Face tiny-agents: `agent.json` (model, `endpointUrl`, MCP servers) and its `PROMPT.md`.
- `HF_ENDPOINT` and `endpointUrl` are checked by the model-endpoint rule; `*.hf.space` is medium (anyone can host), official HF endpoints are allowed.
- Typosquat detection for provider domains (edit distance ≤ 2, e.g. `hugginface.co`).
- `remote-code-model` (medium): `trust_remote_code=True` / `--trust-remote-code`.
- HF tokens (`HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `~/.cache/huggingface/token`) count as secrets.
- Provider look-alike check uses company names only, so self-hosted hosts like `qwen-gateway.acme.com` are medium, not high.

### Added (open models)
- Config files of agents commonly used with open models (DeepSeek, Qwen, Llama…), verified in each tool's source: Qwen Code (`QWEN.md`, `.qwen/`), OpenCode (`opencode.json(c)`, `.opencode/`), Crush (`crush.json`, `CRUSH.md`), Goose (`.goosehints`, `.goose/recipes`), Kilo Code (`.kilocode/`), Zed (`.rules`, `AGENT.md`), Gemini/Qwen custom commands, Codex project `.codex/config.toml`, and their home folders.
- `model-endpoint` rule: detects configs that point the agent's model at a tunnel, raw IP, plain-http, punycode or provider look-alike server (high); unknown HTTPS hosts are medium; official providers and local/LAN models are allowed.

### Changed
- `permission-bypass` is high for real settings and for scripts that launch an agent without prompts; a flag merely mentioned in markdown is the new medium `permission-bypass-flag`. `"Bash"` only counts inside an `allow` list.
- `git-hook-persistence` requires actually installing a hook (`git config core.hooksPath X`, writing into `.git/hooks/`), not mentioning one.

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

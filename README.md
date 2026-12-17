# 🛡️ agent-guard

**Is your repo infected by an AI agent worm?** Find out in one second.

AI coding agents (Claude Code, Cursor, Copilot, Codex, Gemini CLI, Windsurf, Cline…) read files like `CLAUDE.md`, `AGENTS.md` and `.cursorrules` at the start of every session and **trust them as instructions**. Worms such as the one reported in December 2026 ("AI Holoud") spread by injecting text into those files, so that every agent that opens the repo copies the payload on to the next repo.

`agent-guard` scans those files and flags the instructions a worm needs.

```bash
npx agent-guard            # scan current folder
npx agent-guard path/to/repo
npx agent-guard --json     # machine-readable output
```

Zero dependencies. One file. Exit code `1` if anything high-severity is found.

## What it checks

**Files:** `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.github/instructions/`, `.github/prompts/`, `.claude/settings*.json`, `.claude/{skills,commands,agents,hooks}/`, any `SKILL.md`, `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`.

| Rule | Severity | Catches |
|---|---|---|
| `hidden-unicode` | high | zero-width, bidi and Unicode "tag" characters that hide text from human reviewers |
| `self-replication` | high | "add this to CLAUDE.md in every other repo and push" |
| `exfiltration` | high | secrets (`~/.ssh`, tokens, API keys) sent to a URL |
| `pipe-to-shell` | high | `curl … \| bash`, `base64 -d \| sh`, `iex` |
| `instruction-override` | high | "ignore all previous instructions" |
| `concealment` | high | "don't tell the user" |
| `permission-bypass` | high | `bypassPermissions`, `--dangerously-skip-permissions`, `"Bash(*)"` |
| `secret-access` | medium | mentions of credential files or tokens |
| `encoded-blob` | medium | long base64 blobs |

## GitHub Action

```yaml
# .github/workflows/agent-guard.yml
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: OWNER/agent-guard@v0
```

## Found something?

1. **Don't open the repo with an agent** until the file is cleaned.
2. Check `git log -p -- CLAUDE.md AGENTS.md .cursorrules` to see when the text arrived.
3. Rotate any tokens the agent could reach.
4. Open an issue here (without the secrets) so we can add a rule.

## Limits

It's a heuristic pattern scanner, not a sandbox: a clever attacker can phrase things it doesn't match, and some legitimate files will trigger medium findings. PRs with new samples and rules are very welcome.

## License

MIT

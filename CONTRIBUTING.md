# Contributing to agent-guard

Thanks for helping protect developers from AI-agent worms. 🛡️

## Ground rules

- **Never post live payloads or real secrets in public.** Live samples and working bypasses go through [private vulnerability reporting](https://github.com/ma7bor/agent-guard/security/advisories/new).
- **Defang everything.** Use `example.invalid` domains and fake keys in tests and issues.
- **Zero dependencies, one file.** `cli.js` must stay auditable in one sitting. PRs that add runtime dependencies won't be merged.

## Development

```bash
git clone https://github.com/ma7bor/agent-guard && cd agent-guard
node --test          # unit tests (Node >= 18, nothing to install)
npm run demo         # end-to-end demo in a temp folder
node cli.js .        # scan any folder
```

## Adding or changing a rule

Rules live in `BUILTIN` in `cli.js` as `[id, severity, test(text, raw, file), why]`:

- `text` is the **de-obfuscated** line (Unicode tags decoded, zero-width/bidi stripped, NFKC, base64 decoded). Match on it for anything semantic.
- `raw` is the line exactly as written. Use it only for things that disappear after de-obfuscation (for example, hidden characters).

Design principles, in order:

1. **Detect behaviour, not a specific worm.** "Writes to agent configs of other repos" outlives any one campaign's wording. IOC-style strings belong in a user's `.agent-guard.json`, not in core.
2. **`high` must be rare on legitimate files.** `high` fails CI. If a pattern can plausibly appear in a normal `CLAUDE.md`, make it `medium` or tighten it.
3. **Mind the file kind.** Code files in agent folders only get `CODE_RULES`; agent state files only get `STATE_RULES`. A new natural-language rule must not fire on code.
4. **Think multilingual.** If the attack is a phrase, add the main translations (see `OVERRIDE` / `CONCEAL`) and a legit sentence per language in the `LEGIT` test list.
5. **Validate on real configs** before opening a PR: `agent-guard --home` on your machine and a few public repos with many agent files. Zero new high findings is the bar.
6. **Every rule ships with two tests**: one that catches the attack, and one legitimate sentence it must *not* flag (see the "clean config" test in `test.js`).

## Pull requests

- Keep PRs focused, and add a line to `CHANGELOG.md` under *Unreleased*.
- CI must pass: tests on Node 18/20/22, the demo, a self-scan, and CodeQL.
- All GitHub Actions are pinned to a full commit SHA. Keep it that way (Dependabot bumps them).

## Releasing (maintainers)

1. Move *Unreleased* in `CHANGELOG.md` under the new version.
2. Publish a GitHub release with a tag like `v0.2.0`. The `release` workflow moves the major tag (`v0`) automatically.
